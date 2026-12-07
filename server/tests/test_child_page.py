"""Tests for child-view summary page ``GET /child`` (CONTRACT 7S3, 7S7, 7S8, 7S9, 7S11).

Runs offline against ``TestClient`` with an in-memory SQLite database,
``Settings(cookie_secure=False)``, and controllable ``app.clock.now_ms``.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from app.config import Settings
from app.db import make_engine
from app.main import create_app
from app.models.tables import ChildRequest, PolicyRow
from common.signing import generate_keypair
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    register_login,
)

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

DAY_MS = 86_400_000
MINUTE_MS = 60_000
SESSION_TTL_MS = 30 * MINUTE_MS
CHILD_COOKIE_NAME = "ogk_child_view"
PARENT_COOKIE_NAME = "ogk_session"

EXPECTED_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}

HREF_RE = re.compile(r"""\bhref\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
URL_ATTR_RE = re.compile(
    r"""\b(?:src|href|action|formaction|poster|srcset|hx-get|hx-post|hx-put|hx-delete)"""
    r"""\s*=\s*["']([^"']*)["']""",
    re.IGNORECASE,
)
EXTERNAL_URL_RE = re.compile(r"^(?:[a-z][a-z0-9+.\-]*:|//)", re.IGNORECASE)


# --------------------------------------------------------------------------- #
# Fixtures & clock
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
    """Fresh in-memory app with plain-http cookies and DB engine access."""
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
# Helpers
# --------------------------------------------------------------------------- #


def assert_security_headers(resp: Any) -> None:
    for name, expected in EXPECTED_HEADERS.items():
        assert resp.headers.get(name) == expected, (
            f"{name}: expected {expected!r}, got {resp.headers.get(name)!r}"
        )


def assert_safe_child_html(html: str) -> None:
    lower = html.lower()
    assert "<script" not in lower, "inline <script> found in child HTML"
    assert "<style" not in lower, "inline <style> found in child HTML"
    assert "style=" not in lower, "inline style= attribute found in child HTML"
    for value in URL_ATTR_RE.findall(html):
        stripped = value.strip()
        if stripped.lower().startswith("data:image/"):
            continue
        assert not EXTERNAL_URL_RE.match(stripped), f"external URL found: {value!r}"


def open_child_session(
    client: TestClient,
    device_auth: dict[str, Any],
    *,
    follow_to_child: bool = False,
) -> Any:
    """Request a ticket via device Bearer token and consume it to set ``ogk_child_view``."""
    r_ticket = client.post("/api/v1/child-view/ticket", headers=bearer(device_auth))
    assert r_ticket.status_code == 201, r_ticket.text
    ticket_payload = r_ticket.json()
    assert isinstance(ticket_payload["expires_at"], int)

    parsed = urlparse(ticket_payload["url"])
    qs = parse_qs(parsed.query)
    ticket_val = qs["ticket"][0]
    path_and_query = f"{parsed.path}?ticket={ticket_val}"

    r_open = client.get(path_and_query, follow_redirects=False)
    assert r_open.status_code == 303, r_open.text
    assert r_open.headers.get("location") == "/child"
    assert r_open.headers.get("cache-control") == "no-store"
    assert r_open.headers.get("referrer-policy") == "no-referrer"
    assert CHILD_COOKIE_NAME in client.cookies

    if not follow_to_child:
        return r_open

    r_child = client.get("/child", follow_redirects=False)
    assert r_child.status_code == 200, r_child.text
    return r_child


def latest_policy_id(engine: Engine, child_id: str) -> int:
    with Session(engine) as s:
        row = (
            s.query(PolicyRow)
            .filter(PolicyRow.child_id == child_id)
            .order_by(PolicyRow.version.desc())
            .first()
        )
        assert row is not None
        return int(row.policy_id)


def post_events(
    client: TestClient,
    device_auth: dict[str, Any],
    events: list[dict[str, Any]],
) -> None:
    r = client.post(
        "/api/v1/events",
        json={"batch_id": str(uuid.uuid4()), "events": events},
        headers=bearer(device_auth),
    )
    assert r.status_code == 200, r.text


def insert_child_request_row(
    engine: Engine,
    *,
    child_id: str,
    device_id: str,
    kind: str,
    subject: str | None,
    status: str,
    created_at: int,
    decided_at: int | None = None,
    decided_by: str | None = None,
    response_note: str | None = None,
) -> str:
    req_id = str(uuid.uuid4())
    with Session(engine) as s:
        s.add(
            ChildRequest(
                request_id=req_id,
                child_id=child_id,
                device_id=device_id,
                kind=kind,
                subject=subject,
                status=status,
                created_at=created_at,
                decided_at=decided_at,
                decided_by=decided_by,
                response_note=response_note,
            )
        )
        s.commit()
    return req_id


# --------------------------------------------------------------------------- #
# 1–4. Unauthenticated / invalid / expired / revoked session -> 401
# --------------------------------------------------------------------------- #


def test_child_page_without_session_returns_friendly_401_html(env: Env) -> None:
    r = env.client.get("/child", follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert "khay hệ thống" in r.text
    assert "<svg" in r.text.lower()
    assert_safe_child_html(r.text)

    hrefs = {h.split("?", 1)[0] for h in HREF_RE.findall(r.text)}
    for forbidden in ("/login", "/audit", "/rules", "/requests", "/reports"):
        assert forbidden not in hrefs


def test_child_page_with_parent_session_only_still_returns_401(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    create_child(env.client, csrf, "Bi")
    assert PARENT_COOKIE_NAME in env.client.cookies
    assert CHILD_COOKIE_NAME not in env.client.cookies

    r = env.client.get("/child", follow_redirects=False)
    assert r.status_code == 401
    assert_security_headers(r)
    assert "khay hệ thống" in r.text


def test_child_page_with_expired_cookie_returns_401(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Bi")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="1" * 64, name="Laptop-Bi")

    r_ok = open_child_session(env.client, enrolled, follow_to_child=True)
    assert r_ok.status_code == 200

    clock.tick(SESSION_TTL_MS + MINUTE_MS)
    r_exp = env.client.get("/child", follow_redirects=False)
    assert r_exp.status_code == 401
    assert_security_headers(r_exp)
    assert "khay hệ thống" in r_exp.text


def test_child_page_after_device_revoked_returns_401(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Bi")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="2" * 64, name="Tablet-Bi")

    r_ok = open_child_session(env.client, enrolled, follow_to_child=True)
    assert r_ok.status_code == 200

    r_rev = env.client.delete(
        f"/api/v1/devices/{enrolled['device_id']}",
        headers=csrf_headers(csrf),
    )
    assert r_rev.status_code == 204

    r_after = env.client.get("/child", follow_redirects=False)
    assert r_after.status_code == 401
    assert_security_headers(r_after)
    assert "khay hệ thống" in r_after.text


# --------------------------------------------------------------------------- #
# 5–7. Authenticated rendering, empty state, daily & weekly summaries
# --------------------------------------------------------------------------- #


def test_child_page_renders_empty_state_and_security_headers(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Minh")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="3" * 64, name="PC-Minh")

    r = open_child_session(env.client, enrolled, follow_to_child=True)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert "Minh" in r.text
    assert "PC-Minh" in r.text
    assert "0 phút" in r.text
    assert "Chưa có dữ liệu" in r.text
    assert "<svg" in r.text.lower()
    assert_safe_child_html(r.text)


def test_child_page_renders_daily_usage_apps_domains_blocked_and_requests(
    env: Env, clock: FakeClock
) -> None:
    clock.tick(10 * MINUTE_MS)
    now = clock.now_ms()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "An")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="4" * 64, name="May-An")
    device_id = str(enrolled["device_id"])
    policy_id = latest_policy_id(env.engine, child_id)

    # Send heartbeat so device has last_seen_at in today's local window and quota_used_sec.
    r_hb = env.client.post(
        "/api/v1/heartbeat",
        json={
            "policy_version": 1,
            "quota_used_sec": 30,
            "locked": False,
            "agent_version": "1.0.0",
            "command_results": [],
        },
        headers=bearer(enrolled),
    )
    assert r_hb.status_code == 200, r_hb.text

    # Emit usage (30s -> "dưới 1 phút", 1800s -> "30 phút"), domain query, and blocked events.
    post_events(
        env.client,
        enrolled,
        [
            {
                "ts": now - 5 * MINUTE_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "chrome.exe",
                "duration_sec": 30,
                "policy_id": policy_id,
            },
            {
                "ts": now - 4 * MINUTE_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "scratch.exe",
                "duration_sec": 1800,
                "policy_id": policy_id,
            },
            {
                "ts": now - 3 * MINUTE_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "domain_query",
                "subject": "youtube.com",
                "duration_sec": 0,
                "policy_id": policy_id,
            },
            {
                "ts": now - 2 * MINUTE_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "blocked_app",
                "subject": "game.exe",
                "duration_sec": 0,
                "policy_id": policy_id,
            },
            {
                "ts": now - MINUTE_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "blocked_domain",
                "subject": "sim-inappropriate-01.test",
                "duration_sec": 0,
                "policy_id": policy_id,
            },
        ],
    )

    insert_child_request_row(
        env.engine,
        child_id=child_id,
        device_id=device_id,
        kind="unblock_site",
        subject="khanacademy.org",
        status="approved",
        created_at=now - 6 * MINUTE_MS,
        decided_at=now - MINUTE_MS,
        decided_by=None,
        response_note="Cho phép học bài nhé",
    )

    open_child_session(env.client, enrolled, follow_to_child=False)
    r = env.client.get("/child", follow_redirects=False)
    assert r.status_code == 200
    assert_security_headers(r)
    assert "An" in r.text
    assert "chrome.exe" in r.text
    assert "scratch.exe" in r.text
    assert "dưới 1 phút" in r.text
    assert "30 phút" in r.text
    assert "youtube.com" in r.text
    assert "khanacademy.org" in r.text
    assert "Cho phép học bài nhé" in r.text
    assert "May-An" in r.text
    assert_safe_child_html(r.text)


def test_child_page_renders_weekly_period(env: Env, clock: FakeClock) -> None:
    clock.tick()
    now = clock.now_ms()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Lan")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="5" * 64, name="PC-Lan")
    device_id = str(enrolled["device_id"])
    policy_id = latest_policy_id(env.engine, child_id)

    # Event 2 days ago (within 7-day window) and 10 days ago (outside 7-day window).
    post_events(
        env.client,
        enrolled,
        [
            {
                "ts": now - 2 * DAY_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "chrome.exe",
                "duration_sec": 3600,
                "policy_id": policy_id,
            },
            {
                "ts": now - 10 * DAY_MS,
                "device_id": device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "vlc.exe",
                "duration_sec": 7200,
                "policy_id": policy_id,
            },
        ],
    )

    open_child_session(env.client, enrolled, follow_to_child=False)
    r = env.client.get("/child?period=week", follow_redirects=False)
    assert r.status_code == 200
    assert_security_headers(r)
    assert "1 giờ 0 phút" in r.text
    assert "chrome.exe" in r.text
    assert "vlc.exe" not in r.text
    assert_safe_child_html(r.text)


# --------------------------------------------------------------------------- #
# 8. Invalid query parameters -> 422
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("query", ["period=year", "date=not-a-date", "period=month&date=2026-12-02"])
def test_child_page_invalid_period_or_date_returns_422_with_security_headers(
    env: Env, clock: FakeClock, query: str
) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Bi")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="6" * 64, name="PC-Bi")
    open_child_session(env.client, enrolled, follow_to_child=False)

    r = env.client.get(f"/child?{query}", follow_redirects=False)
    assert r.status_code == 422
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert_safe_child_html(r.text)


# --------------------------------------------------------------------------- #
# 9–11. Navigation isolation, data isolation, and XSS escaping
# --------------------------------------------------------------------------- #


def test_child_page_has_only_child_navigation_and_no_parent_links(
    env: Env, clock: FakeClock
) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    child_id = create_child(env.client, csrf, "Bi")
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="7" * 64, name="PC-Bi")

    r = open_child_session(env.client, enrolled, follow_to_child=True)
    assert r.status_code == 200
    assert_security_headers(r)

    hrefs = {h.split("?", 1)[0] for h in HREF_RE.findall(r.text)}
    assert "/child" in hrefs
    assert "/child/rules" in hrefs
    assert "/child/changes" in hrefs

    for forbidden in ("/audit", "/rules", "/requests", "/reports", "/login"):
        assert forbidden not in hrefs, f"parent route {forbidden!r} leaked into child page"


def test_child_page_isolates_other_children_data(env: Env, clock: FakeClock) -> None:
    clock.tick()
    now = clock.now_ms()
    csrf = register_login(env.client, email="parent@example.com")

    child_1 = create_child(env.client, csrf, "ChildOne")
    dev_1 = enroll_device(env.client, csrf, child_1, fingerprint="8" * 64, name="PC-One")
    pol_1 = latest_policy_id(env.engine, child_1)

    child_2 = create_child(env.client, csrf, "ChildTwo")
    dev_2 = enroll_device(env.client, csrf, child_2, fingerprint="9" * 64, name="PC-Two")
    pol_2 = latest_policy_id(env.engine, child_2)

    post_events(
        env.client,
        dev_1,
        [
            {
                "ts": now - MINUTE_MS,
                "device_id": str(dev_1["device_id"]),
                "child_id": child_1,
                "type": "app_stop",
                "subject": "chrome.exe",
                "duration_sec": 600,
                "policy_id": pol_1,
            }
        ],
    )
    post_events(
        env.client,
        dev_2,
        [
            {
                "ts": now - MINUTE_MS,
                "device_id": str(dev_2["device_id"]),
                "child_id": child_2,
                "type": "app_stop",
                "subject": "roblox.exe",
                "duration_sec": 2400,
                "policy_id": pol_2,
            },
            {
                "ts": now - MINUTE_MS,
                "device_id": str(dev_2["device_id"]),
                "child_id": child_2,
                "type": "domain_query",
                "subject": "example.org",
                "duration_sec": 0,
                "policy_id": pol_2,
            },
        ],
    )
    insert_child_request_row(
        env.engine,
        child_id=child_2,
        device_id=str(dev_2["device_id"]),
        kind="unblock_site",
        subject="minecraft.exe",
        status="pending",
        created_at=now - 2 * MINUTE_MS,
    )

    open_child_session(env.client, dev_1, follow_to_child=False)
    r = env.client.get("/child", follow_redirects=False)
    assert r.status_code == 200
    assert "ChildOne" in r.text
    assert "chrome.exe" in r.text
    assert "ChildTwo" not in r.text
    assert "roblox.exe" not in r.text
    assert "example.org" not in r.text
    assert "minecraft.exe" not in r.text


def test_child_page_escapes_hostile_display_name(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf = register_login(env.client, email="parent@example.com")
    hostile_name = "<script>alert(1)</script>"
    child_id = create_child(env.client, csrf, hostile_name)
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint="a" * 64, name="PC-XSS")

    r = open_child_session(env.client, enrolled, follow_to_child=True)
    assert r.status_code == 200
    assert_security_headers(r)
    assert hostile_name not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    
def _create_child_with_device(
    env: Env,
    clock: FakeClock,
    *,
    parent_email: str = "parent@example.com",
    child_name: str = "Bi",
    fingerprint: str | None = None,
    device_name: str = "PC-Bi",
) -> tuple[str, str, dict[str, Any]]:
    """Register/log in a parent (if not already logged in), create a child, and enroll a device."""
    if PARENT_COOKIE_NAME not in env.client.cookies:
        csrf = register_login(env.client, email=parent_email)
    else:
        r_me = env.client.get("/api/v1/auth/me")
        assert r_me.status_code == 200, r_me.text
        csrf = str(r_me.json()["csrf_token"])
    child_id = create_child(env.client, csrf, child_name)
    fp = fingerprint or ("b" * 64)
    enrolled = enroll_device(env.client, csrf, child_id, fingerprint=fp, name=device_name)
    return csrf, child_id, enrolled


def _current_csrf(client: TestClient) -> str:
    r_me = client.get("/api/v1/auth/me")
    assert r_me.status_code == 200, r_me.text
    return str(r_me.json()["csrf_token"])


def test_child_rules_without_session_returns_friendly_401(env: Env) -> None:
    r = env.client.get("/child/rules", follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert "khay hệ thống" in r.text
    assert "<svg" in r.text.lower()
    assert_safe_child_html(r.text)

    hrefs = {h.split("?", 1)[0] for h in HREF_RE.findall(r.text)}
    for forbidden in ("/login", "/audit", "/rules", "/requests", "/reports"):
        assert forbidden not in hrefs


def test_child_rules_renders_quotas_schedule_apps_categories_and_exempt_hosts(
    env: Env, clock: FakeClock
) -> None:
    clock.tick()
    csrf, child_id, enrolled = _create_child_with_device(
        env, clock, child_name="Minh", fingerprint="c" * 64, device_name="PC-Minh"
    )

    r_pol = env.client.get(f"/api/v1/children/{child_id}/policy")
    assert r_pol.status_code == 200, r_pol.text
    current_pol = r_pol.json()

    custom_schedule = ["0" * 48 for _ in range(7)]
    custom_schedule[0] = "0" * 16 + "1" * 10 + "0" * 22
    updated_payload = {
        "time": {
            "daily_quota_min": {"weekday": 75, "weekend": 150},
            "schedule": custom_schedule,
            "group_budget_min": {"games": 30},
            "warn_before_min": current_pol["time"]["warn_before_min"],
            "grace_sec": 90,
            "idle_timeout_sec": 600,
        },
        "apps": {
            "mode": "blocklist",
            "rules": [
                {
                    "rule_id": "rule-game-1",
                    "name": "roblox.exe",
                    "sha256": None,
                    "category": "games",
                    "action": "block",
                    "source": "parent",
                }
            ],
        },
        "web": {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": "allow",
            },
            "domains": [
                {
                    "domain": "khanacademy.org",
                    "category": "education",
                    "action": "allow",
                    "subdomains": True,
                    "source": "parent",
                }
            ],
            "safesearch": False,
            "doh_block": current_pol["web"]["doh_block"],
        },
        "always_allow": ["truonghoc.edu.vn"],
    }
    r_put = env.client.put(
        f"/api/v1/children/{child_id}/policy",
        json=updated_payload,
        headers=csrf_headers(csrf),
    )
    assert r_put.status_code == 201, r_put.text

    open_child_session(env.client, enrolled, follow_to_child=False)
    r = env.client.get("/child/rules", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert_safe_child_html(r.text)

    assert "Minh" in r.text
    assert "1 giờ 15 phút" in r.text
    assert "2 giờ 30 phút" in r.text
    assert "90 giây" in r.text
    assert "10 phút" in r.text
    assert "00:00" in r.text and "23:30" in r.text
    assert "roblox.exe" in r.text
    assert "Đang tắt" in r.text
    assert "khanacademy.org" in r.text
    assert "tongdai111.vn" in r.text
    assert "moet.gov.vn" in r.text
    assert "truonghoc.edu.vn" in r.text

    hrefs = {h.split("?", 1)[0] for h in HREF_RE.findall(r.text)}
    assert "/child" in hrefs
    assert "/child/rules" in hrefs
    assert "/child/changes" in hrefs
    for forbidden in ("/audit", "/rules", "/requests", "/reports", "/login"):
        assert forbidden not in hrefs


def test_child_changes_without_session_returns_friendly_401(env: Env) -> None:
    r = env.client.get("/child/changes", follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert "khay hệ thống" in r.text
    assert "<svg" in r.text.lower()
    assert_safe_child_html(r.text)


def test_child_changes_lists_policy_created_and_updated_with_ip_and_hides_reissue_and_emails(
    env: Env, clock: FakeClock
) -> None:
    from urllib.parse import parse_qs, urlparse

    from app.services.policy_service import reissue_if_expiring

    clock.tick()
    parent_email = "secret-parent@example.com"
    csrf, child_id, enrolled = _create_child_with_device(
        env,
        clock,
        parent_email=parent_email,
        child_name="An",
        fingerprint="d" * 64,
        device_name="PC-An",
    )
    _, other_child_id, _ = _create_child_with_device(
        env,
        clock,
        parent_email=parent_email,
        child_name="Khac",
        fingerprint="e" * 64,
        device_name="PC-Khac",
    )

    r_pol = env.client.get(f"/api/v1/children/{child_id}/policy")
    assert r_pol.status_code == 200, r_pol.text
    pol_body = r_pol.json()
    r_upd = env.client.put(
        f"/api/v1/children/{child_id}/policy",
        json={
            "time": {
                **pol_body["time"],
                "daily_quota_min": {"weekday": 60, "weekend": 120},
            },
            "apps": pol_body["apps"],
            "web": {
                "category_actions": pol_body["web"]["category_actions"],
                "domains": [],
                "safesearch": pol_body["web"]["safesearch"],
                "doh_block": pol_body["web"]["doh_block"],
            },
            "always_allow": ["hocmai.vn"],
        },
        headers=csrf_headers(csrf),
    )
    assert r_upd.status_code == 201, r_upd.text

    # Update second child's policy before advancing clock so its changes do not leak.
    r_other_pol = env.client.get(f"/api/v1/children/{other_child_id}/policy")
    assert r_other_pol.status_code == 200, r_other_pol.text
    other_body = r_other_pol.json()
    r_other_upd = env.client.put(
        f"/api/v1/children/{other_child_id}/policy",
        json={
            "time": other_body["time"],
            "apps": other_body["apps"],
            "web": {
                "category_actions": other_body["web"]["category_actions"],
                "domains": [],
                "safesearch": other_body["web"]["safesearch"],
                "doh_block": other_body["web"]["doh_block"],
            },
            "always_allow": ["other-only-domain.test"],
        },
        headers=csrf_headers(csrf),
    )
    assert r_other_upd.status_code == 201, r_other_upd.text

    # Trigger reissue within the < 7 days window (30-day TTL -> advance 25 days).
    clock.tick(25 * 24 * 60 * 60 * 1000)
    settings = env.app.state.settings
    with Session(env.engine) as db:
        reissue_if_expiring(
            db,
            child_id=child_id,
            private_key_b64u=settings.signing_private_key_b64u,
            now_ms=clock.now_ms(),
        )
        db.commit()

    # Refresh device token and open a fresh child-view ticket/cookie at the advanced clock.
    r_ref = env.client.post(
        "/api/v1/token/refresh",
        json={"refresh_token": enrolled["refresh_token"]},
    )
    assert r_ref.status_code == 200, r_ref.text
    refreshed_auth = {**enrolled, "access_token": r_ref.json()["access_token"]}

    r_ticket = env.client.post("/api/v1/child-view/ticket", headers=bearer(refreshed_auth))
    assert r_ticket.status_code == 201, r_ticket.text
    parsed = urlparse(r_ticket.json()["url"])
    ticket_val = parse_qs(parsed.query)["ticket"][0]
    r_open = env.client.get(f"{parsed.path}?ticket={ticket_val}", follow_redirects=False)
    assert r_open.status_code == 303, r_open.text

    r = env.client.get("/child/changes", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert_security_headers(r)
    assert_safe_child_html(r.text)

    assert "Tạo bộ quy tắc ban đầu" in r.text
    assert "Cập nhật quy tắc" in r.text
    assert "Phụ huynh" in r.text
    assert "hocmai.vn" in r.text
    assert "other-only-domain.test" not in r.text
    assert "policy_reissued" not in r.text
    assert parent_email not in r.text
    assert "actor_id" not in r.text


def test_child_changes_pagination_and_hostile_escaping(env: Env, clock: FakeClock) -> None:
    clock.tick()
    csrf, child_id, enrolled = _create_child_with_device(
        env, clock, child_name="Bao", fingerprint="f" * 64, device_name="PC-Bao"
    )

    hostile_rule_id = '<script>alert("xss")</script>'
    for idx in range(22):
        r_pol = env.client.get(f"/api/v1/children/{child_id}/policy")
        assert r_pol.status_code == 200, r_pol.text
        pol_body = r_pol.json()
        app_rules = (
            [
                {
                    "rule_id": hostile_rule_id,
                    "name": "game.exe",
                    "sha256": None,
                    "category": "games",
                    "action": "block",
                    "source": "parent",
                }
            ]
            if idx == 21
            else pol_body["apps"]["rules"]
        )
        r_put = env.client.put(
            f"/api/v1/children/{child_id}/policy",
            json={
                "time": {
                    **pol_body["time"],
                    "daily_quota_min": {"weekday": 40 + (idx % 50), "weekend": 120},
                },
                "apps": {
                    "mode": pol_body["apps"]["mode"],
                    "rules": app_rules,
                },
                "web": {
                    "category_actions": pol_body["web"]["category_actions"],
                    "domains": [],
                    "safesearch": pol_body["web"]["safesearch"],
                    "doh_block": pol_body["web"]["doh_block"],
                },
                "always_allow": [f"site-{idx}.example.com"],
            },
            headers=csrf_headers(csrf),
        )
        assert r_put.status_code == 201, r_put.text

    open_child_session(env.client, enrolled, follow_to_child=False)

    r_p1 = env.client.get("/child/changes?page=1", follow_redirects=False)
    assert r_p1.status_code == 200
    assert_security_headers(r_p1)
    assert_safe_child_html(r_p1.text)
    assert "Trang 1 / 2" in r_p1.text
    assert hostile_rule_id not in r_p1.text
    assert "&lt;script&gt;" in r_p1.text

    r_p2 = env.client.get("/child/changes?page=2", follow_redirects=False)
    assert r_p2.status_code == 200
    assert_security_headers(r_p2)
    assert "Trang 2 / 2" in r_p2.text

    r_bad = env.client.get("/child/changes?page=abc", follow_redirects=False)
    assert r_bad.status_code == 200
    assert "Trang 1 / 2" in r_bad.text