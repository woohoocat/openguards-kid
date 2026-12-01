"""Tests for the parent audit log page ``GET /audit`` (CONTRACT 7S9, 7S10, 8).

Everything runs offline against ``TestClient`` with an in-memory database and
``Settings(cookie_secure=False)``.  Time is controlled by monkeypatching
``app.clock.now_ms``.

Notes on the approach:

* Several tests need to read (or add) ``audit_log`` rows directly.  ``make_client``
  from ``tests.helpers`` does not expose the engine, so the ``env`` fixture builds
  the same kind of app itself (in-memory engine, same settings) and keeps the engine.
* The contract names only some audit actions (``register``, ``login_success``,
  ``consent_pairing_code_created``, ``device_enrolled``, ``policy_updated`` ...).
  For the others (child creation, command, device revoke) the test does not guess a
  name: it reads the raw action of the rows the product wrote during that step and
  checks that exactly those names are shown.
* The ownership oracle (``owned_count``) is a literal transcription of the five
  rules in 7S10.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, and_, func, or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import make_engine
from app.main import create_app
from app.models.tables import AuditLog, Child, Device, PolicyRow
from common.signing import generate_keypair
from tests.helpers import (
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

TEST_IP = "testclient"  # request.client.host of Starlette's TestClient
PAGE_SIZE = 50

EXPECTED_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}

ARTICLE_RE = re.compile(r"<article\b([^>]*)>(.*?)</article\s*>", re.IGNORECASE | re.DOTALL)
AUDIT_ID_RE = re.compile(r"""data-audit-id\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
PRE_RE = re.compile(
    r"<details\b[^>]*>.*?<pre\b[^>]*>(.*?)</pre\s*>", re.IGNORECASE | re.DOTALL
)
SCRIPT_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
URL_ATTR_RE = re.compile(
    r"""\b(?:src|href|action|formaction|poster|srcset|hx-get|hx-post|hx-put|hx-delete)"""
    r"""\s*=\s*["']([^"']*)["']""",
    re.IGNORECASE,
)
EXTERNAL_URL_RE = re.compile(r"^(?:[a-z][a-z0-9+.\-]*:|//)", re.IGNORECASE)
PAGING_RE = re.compile(r"paging_row_(\d{3})")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


class FakeClock:
    """Controllable replacement for ``app.clock.now_ms``."""

    def __init__(self, start_ms: int) -> None:
        self.t = start_ms

    def now_ms(self) -> int:
        return self.t

    def tick(self, ms: int = 1000) -> int:
        self.t += ms
        return self.t


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock(1_800_000_000_000)
    monkeypatch.setattr("app.clock.now_ms", fake.now_ms)
    return fake


@dataclass
class Env:
    client: TestClient
    engine: Engine
    app: Any


@pytest.fixture
def env() -> Iterator[Env]:
    """Fresh in-memory app that also hands the engine to the test."""
    private, public = generate_keypair()
    settings = Settings(
        token_secret=b"t" * 32,
        signing_private_key_b64u=private,
        signing_public_key_b64u=public,
        cookie_secure=False,
    )
    engine = make_engine("sqlite://")
    app = create_app(settings=settings, engine=engine)
    client = TestClient(app)
    try:
        yield Env(client=client, engine=engine, app=app)
    finally:
        client.close()
        engine.dispose()


# --------------------------------------------------------------------------- #
# HTML helpers
# --------------------------------------------------------------------------- #


@dataclass
class Article:
    audit_id: str
    html: str


def parse_articles(html: str) -> list[Article]:
    out: list[Article] = []
    for m in ARTICLE_RE.finditer(html):
        id_match = AUDIT_ID_RE.search(m.group(1))
        assert id_match is not None, f"<article> without data-audit-id: {m.group(1)!r}"
        assert id_match.group(1) != "", "empty data-audit-id"
        out.append(Article(audit_id=id_match.group(1), html=m.group(2)))
    return out


def get_audit(client: TestClient, page: str | None = None) -> str:
    params = None if page is None else {"page": page}
    r = client.get("/audit", params=params, follow_redirects=False)
    assert r.status_code == 200, f"page={page!r}: {r.status_code} {r.text[:300]}"
    assert r.headers["content-type"].startswith("text/html")
    return r.text


def audit_ids(client: TestClient, page: str | None = None) -> list[str]:
    return [a.audit_id for a in parse_articles(get_audit(client, page))]


def assert_security_headers(resp: Any) -> None:
    for name, expected in EXPECTED_HEADERS.items():
        assert resp.headers.get(name) == expected, (
            f"{name}: expected {expected!r}, got {resp.headers.get(name)!r}"
        )


# --------------------------------------------------------------------------- #
# Data helpers
# --------------------------------------------------------------------------- #


def parent_id_of(client: TestClient) -> str:
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 200, r.text
    return str(r.json()["parent_id"])


def put_domain_rule(client: TestClient, csrf: str, child_id: str, domain: str) -> None:
    """Policy change: replace the parent domain rules with one distinctive rule."""
    r = client.get(f"/api/v1/children/{child_id}/policy")
    assert r.status_code == 200, r.text
    cur = r.json()
    web = dict(cur["web"])
    web["domains"] = [
        {
            "domain": domain,
            "category": "uncategorized",
            "action": "block",
            "subdomains": True,
            "source": "parent",
        }
    ]
    body = {
        "time": cur["time"],
        "apps": cur["apps"],
        "web": web,
        "always_allow": cur["always_allow"],
    }
    r = client.put(
        f"/api/v1/children/{child_id}/policy", json=body, headers=csrf_headers(csrf)
    )
    assert r.status_code == 201, r.text


def issue_lock_command(client: TestClient, csrf: str, device_id: str) -> None:
    r = client.post(
        f"/api/v1/devices/{device_id}/commands",
        json={"type": "lock_now", "params": {}},
        headers=csrf_headers(csrf),
    )
    assert r.status_code == 201, r.text


def revoke_device(client: TestClient, csrf: str, device_id: str) -> None:
    r = client.delete(f"/api/v1/devices/{device_id}", headers=csrf_headers(csrf))
    assert r.status_code == 204, r.text


def seed_world(
    client: TestClient,
    clock: FakeClock,
    *,
    email: str,
    child_name: str,
    device_name: str,
    fingerprint: str,
    domain: str,
) -> dict[str, str]:
    """Register/login, child, enrolled device, one policy change and one command."""
    csrf = register_login(client, email=email)
    clock.tick()
    child_id = create_child(client, csrf, child_name)
    clock.tick()
    enrolled = enroll_device(client, csrf, child_id, fingerprint=fingerprint, name=device_name)
    device_id = str(enrolled["device_id"])
    clock.tick()
    put_domain_rule(client, csrf, child_id, domain)
    clock.tick()
    issue_lock_command(client, csrf, device_id)
    clock.tick()
    return {
        "csrf": csrf,
        "parent_id": parent_id_of(client),
        "child_id": child_id,
        "device_id": device_id,
        "domain": domain,
    }


def new_audit_rows(engine: Engine, after_id: int) -> tuple[list[tuple[str, str | None]], int]:
    """(action, ip) of audit rows written after ``after_id``, plus the new high-water mark."""
    with Session(engine) as s:
        rows = s.execute(
            select(AuditLog.id, AuditLog.action, AuditLog.ip)
            .where(AuditLog.id > after_id)
            .order_by(AuditLog.id)
        ).all()
    last = int(rows[-1][0]) if rows else after_id
    return [(str(r.action), r.ip) for r in rows], last


def owned_count(engine: Engine, parent_id: str) -> int:
    """Number of audit rows that CONTRACT 7S10 says belong to ``parent_id``."""
    with Session(engine) as s:
        child_ids = list(s.scalars(select(Child.child_id).where(Child.parent_id == parent_id)))
        device_ids = list(s.scalars(select(Device.device_id).where(Device.child_id.in_(child_ids))))
        policy_ids = [
            str(p)
            for p in s.scalars(select(PolicyRow.policy_id).where(PolicyRow.child_id.in_(child_ids)))
        ]
        belongs = or_(
            and_(AuditLog.actor_type == "parent", AuditLog.actor_id == parent_id),
            and_(AuditLog.target_type == "parent", AuditLog.target_id == parent_id),
            and_(AuditLog.target_type == "child", AuditLog.target_id.in_(child_ids)),
            and_(AuditLog.target_type == "device", AuditLog.target_id.in_(device_ids)),
            and_(AuditLog.target_type == "policy", AuditLog.target_id.in_(policy_ids)),
        )
        total = s.scalar(select(func.count()).select_from(AuditLog).where(belongs))
    return int(total or 0)


def insert_paging_rows(engine: Engine, parent_id: str, count: int) -> None:
    """``count`` parent-owned rows ``paging_row_000`` ... with increasing ts.

    ts is fixed and higher than anything the register/login steps write, and every
    third row shares its ts with the previous two, so the id tie-break is exercised.
    """
    base = 1_900_000_000_000
    with Session(engine) as s:
        for k in range(count):
            s.add(
                AuditLog(
                    ts=base + (k // 3) * 1000,
                    actor_type="parent",
                    actor_id=parent_id,
                    ip="198.51.100.9",
                    action=f"paging_row_{k:03d}",
                    target_type="parent",
                    target_id=parent_id,
                    old_value_json=None,
                    new_value_json=None,
                )
            )
        s.commit()


# --------------------------------------------------------------------------- #
# 1. Actions appear, with the IP
# --------------------------------------------------------------------------- #


def test_every_action_appears_with_ip(env: Env, clock: FakeClock) -> None:
    client, engine = env.client, env.engine
    domain = "rule-visible.example.com"
    steps: dict[str, list[tuple[str, str | None]]] = {}
    mark = 0

    def close_step(name: str) -> None:
        nonlocal mark
        steps[name], mark = new_audit_rows(engine, mark)

    clock.tick()
    csrf = register_login(client)  # register + login
    close_step("register_login")

    clock.tick()
    child_id = create_child(client, csrf, "Bi")
    close_step("create_child")

    clock.tick()
    enrolled = enroll_device(client, csrf, child_id)  # pairing code + enroll
    device_id = str(enrolled["device_id"])
    close_step("enroll")

    clock.tick()
    put_domain_rule(client, csrf, child_id, domain)
    close_step("policy_change")

    clock.tick()
    issue_lock_command(client, csrf, device_id)
    close_step("command")

    clock.tick()
    revoke_device(client, csrf, device_id)
    close_step("revoke")

    # Fixture check: every step wrote at least one audit row, and the named ones exist.
    for name, rows in steps.items():
        assert rows, f"step {name} wrote no audit row"
    known = {
        "register_login": {"register", "login_success"},
        "enroll": {"consent_pairing_code_created", "device_enrolled"},
        "policy_change": {"policy_updated"},
    }
    for name, actions in known.items():
        written = {a for a, _ in steps[name]}
        assert actions <= written, f"step {name}: expected {actions}, wrote {written}"

    html = get_audit(client)
    articles = parse_articles(html)

    # Every row the steps produced is shown, with its raw action name and the IP.
    wanted = Counter(action for rows in steps.values() for action, _ in rows)
    for action, n in wanted.items():
        hits = [a for a in articles if action in a.html and TEST_IP in a.html]
        assert len(hits) >= n, f"{action!r}: {len(hits)} rows with the IP, expected {n}"
    for name, rows in steps.items():
        for action, ip in rows:
            assert ip == TEST_IP, f"step {name}: action {action!r} stored ip {ip!r}"

    # Nothing is missing and nothing extra (single parent, one page).
    expected_total = owned_count(engine, parent_id_of(client))
    assert expected_total == sum(wanted.values())
    assert 0 < expected_total <= PAGE_SIZE
    assert len(articles) == expected_total

    # The policy change shows its values inside <details><pre>.
    policy_rows = [a for a in articles if "policy_updated" in a.html]
    assert len(policy_rows) == 1
    pres = PRE_RE.findall(policy_rows[0].html)
    assert pres, "policy_updated row has no <details><pre>"
    assert any(domain in p for p in pres)


# --------------------------------------------------------------------------- #
# 2. Another parent's rows never appear
# --------------------------------------------------------------------------- #


def test_other_parents_rows_never_appear(env: Env, clock: FakeClock) -> None:
    client_a = env.client
    client_b = TestClient(env.app)  # second browser: own cookie jar, same app and DB
    try:
        world_a = seed_world(
            client_a,
            clock,
            email="a@example.com",
            child_name="Child-of-A",
            device_name="PC-A",
            fingerprint="a" * 64,
            domain="rule-of-parent-a.example.org",
        )
        world_b = seed_world(
            client_b,
            clock,
            email="b@example.com",
            child_name="Child-of-B",
            device_name="PC-B",
            fingerprint="b" * 64,
            domain="rule-of-parent-b.example.net",
        )
        # B also revokes its device, so a device-targeted row exists for B.
        revoke_device(client_b, world_b["csrf"], world_b["device_id"])

        html_a = get_audit(client_a)
        html_b = get_audit(client_b)
        arts_a = parse_articles(html_a)
        arts_b = parse_articles(html_b)

        # Each page shows the parent's own distinctive rule ...
        assert world_a["domain"] in html_a
        assert world_b["domain"] in html_b
        # ... and never the other parent's data.
        for key in ("child_id", "device_id", "parent_id"):
            assert world_b[key] not in html_a, f"B's {key} leaked into A's page"
            assert world_a[key] not in html_b, f"A's {key} leaked into B's page"
        assert world_b["domain"] not in html_a
        assert world_a["domain"] not in html_b
        assert "b@example.com" not in html_a
        assert "a@example.com" not in html_b

        # Row counts match the 7S10 ownership rules exactly, and the row sets are disjoint.
        owned_a = owned_count(env.engine, world_a["parent_id"])
        owned_b = owned_count(env.engine, world_b["parent_id"])
        assert 0 < owned_a <= PAGE_SIZE and 0 < owned_b <= PAGE_SIZE
        assert len(arts_a) == owned_a
        assert len(arts_b) == owned_b
        ids_a = {a.audit_id for a in arts_a}
        ids_b = {a.audit_id for a in arts_b}
        assert len(ids_a) == owned_a and len(ids_b) == owned_b
        assert ids_a.isdisjoint(ids_b)
    finally:
        client_b.close()


def test_failed_login_with_unknown_email_belongs_to_nobody(env: Env, clock: FakeClock) -> None:
    client = env.client
    clock.tick()
    register_login(client)
    before = audit_ids(client)
    assert before, "fixture: register/login must have produced rows"

    clock.tick()
    r = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody-here@example.com", "password": "some-wrong-password"},
    )
    assert r.status_code == 401, r.text
    with Session(env.engine) as s:
        unknown_rows = s.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.target_id == "unknown")
        )
    assert unknown_rows, "fixture: the failed login must have written a target_id 'unknown' row"

    assert audit_ids(client) == before


# --------------------------------------------------------------------------- #
# 3. Paging
# --------------------------------------------------------------------------- #


def _paging_fixture(env: Env, clock: FakeClock) -> tuple[str, int]:
    clock.tick()
    register_login(env.client)
    parent_id = parent_id_of(env.client)
    insert_paging_rows(env.engine, parent_id, 60)
    total = owned_count(env.engine, parent_id)
    assert PAGE_SIZE + 10 < total <= 2 * PAGE_SIZE  # 60 inserted + register/login rows
    return parent_id, total


def test_paging_splits_into_50_and_the_rest_without_duplicates(env: Env, clock: FakeClock) -> None:
    client = env.client
    _, total = _paging_fixture(env, clock)

    arts1 = parse_articles(get_audit(client, "1"))
    arts2 = parse_articles(get_audit(client, "2"))
    arts3 = parse_articles(get_audit(client, "3"))

    assert len(arts1) == PAGE_SIZE
    assert len(arts2) == total - PAGE_SIZE
    assert arts3 == []

    # No duplicates, and together the pages hold every row exactly once.
    ids = [a.audit_id for a in arts1 + arts2]
    assert len(ids) == total
    assert len(set(ids)) == total

    # Newest first: the 60 inserted rows are newer than the register/login rows.
    mine1 = [int(m.group(1)) for a in arts1 if (m := PAGING_RE.search(a.html))]
    assert mine1 == list(range(59, 9, -1))
    mine2 = [int(m.group(1)) for a in arts2 if (m := PAGING_RE.search(a.html))]
    assert mine2 == list(range(9, -1, -1))
    assert [i for i, a in enumerate(arts2) if PAGING_RE.search(a.html)] == list(range(10))

    # The default page is page 1.
    assert audit_ids(client) == [a.audit_id for a in arts1]


@pytest.mark.parametrize(
    "bad",
    ["0", "-1", "-5", "abc", "", "1.5", "2.0", "1e1", "0x2", "2abc", "\u0662", "\u00b2"],
)
def test_bad_page_values_behave_as_page_1(env: Env, clock: FakeClock, bad: str) -> None:
    client = env.client
    _paging_fixture(env, clock)

    page1 = audit_ids(client, "1")
    assert len(page1) == PAGE_SIZE
    assert audit_ids(client, bad) == page1, f"page={bad!r} is not page 1"


def test_huge_page_values_are_capped_and_empty(env: Env, clock: FakeClock) -> None:
    client = env.client
    _paging_fixture(env, clock)

    for huge in ("1000000", "9" * 40):
        assert audit_ids(client, huge) == [], f"page={huge!r}"


# --------------------------------------------------------------------------- #
# 4. Hostile names are escaped
# --------------------------------------------------------------------------- #


def test_hostile_child_and_device_names_are_escaped() -> None:
    """A hostile free-text value stored in an audit row (an app rule_id) is escaped."""
    client = make_client()
    csrf = register_login(client)
    child_id = create_child(client, csrf, "Bi")
    url = f"/api/v1/children/{child_id}/policy"
    apps = client.get(url).json()["apps"]
    apps["rules"] = [{"rule_id": "<script>alert(1)</script>", "name": "game.exe",
                      "sha256": None, "category": "games", "action": "block",
                      "source": "parent"}]
    r = client.put(url, json={"apps": apps}, headers=csrf_headers(csrf))
    assert r.status_code == 201, r.text
    page = client.get("/audit")
    assert page.status_code == 200
    assert "<script>alert(1)" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text


# --------------------------------------------------------------------------- #
# 5. Session, headers, no inline code, no external URL
# --------------------------------------------------------------------------- #


def test_without_a_session_the_page_redirects_to_login() -> None:
    client = make_client()

    r = client.get("/audit", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert_security_headers(r)
    assert "<article" not in r.text

    # A cookie that names no session is the same as no cookie.
    r = client.get("/audit", headers={"Cookie": "ogk_session=not-a-real-session"}, follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert_security_headers(r)


def test_after_logout_the_page_redirects_to_login(clock: FakeClock) -> None:
    client = make_client()
    clock.tick()
    csrf = register_login(client)
    assert get_audit(client)  # the session works before logout

    r = client.post("/api/v1/auth/logout", headers=csrf_headers(csrf))
    assert r.status_code == 204, r.text

    r = client.get("/audit", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"
    assert_security_headers(r)


def test_security_headers_on_the_page(clock: FakeClock) -> None:
    client = make_client()
    clock.tick()
    register_login(client)

    r = client.get("/audit", follow_redirects=False)
    assert r.status_code == 200
    assert_security_headers(r)
    assert parse_articles(r.text), "fixture: register/login rows expected"


def test_page_has_no_inline_script_or_style_and_no_external_url(clock: FakeClock) -> None:
    client = make_client()
    world = seed_world(
        client,
        clock,
        email="p@example.com",
        child_name="Bi",
        device_name="PC",
        fingerprint="a" * 64,
        domain="rule-visible.example.com",
    )
    html = get_audit(client)
    articles = parse_articles(html)
    assert articles, "fixture: rows expected"
    # The fixture produced rows with values, so the <details><pre> path is rendered too.
    assert any(world["domain"] in p for p in PRE_RE.findall(html))

    # No inline script: every <script> has a src and an empty body.
    scripts = SCRIPT_RE.findall(html)
    assert len(scripts) == len(re.findall(r"<script\b", html, re.IGNORECASE))
    for attrs, body in scripts:
        assert re.search(r"\bsrc\s*=", attrs, re.IGNORECASE), f"inline script: {attrs!r}"
        assert body.strip() == "", "script tag with inline code"
    # No inline style, no inline event handlers, no javascript: URLs.
    assert not re.search(r"<style\b", html, re.IGNORECASE)
    assert not re.search(r"<[^>]+\sstyle\s*=", html, re.IGNORECASE)
    assert not re.search(r"<[^>]+\son[a-z]+\s*=", html, re.IGNORECASE)
    assert "javascript:" not in html.lower()

    # No external URL in any attribute that can load or navigate.
    for value in URL_ATTR_RE.findall(html):
        stripped = value.strip()
        if stripped.lower().startswith("data:image/"):
            continue
        assert not EXTERNAL_URL_RE.match(stripped), f"external URL in page: {value!r}"