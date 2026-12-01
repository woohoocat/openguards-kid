"""Tests for the parent dashboard "Child requests" page (CONTRACT 7c, 7d, 7S9, 8).

GET /requests is the full page, GET /partials/requests is the fragment that the
"Lam moi" button loads through HTMX. Pending requests are rendered as
``<article data-request-id="...">`` and are listed before decided ones. Deciding
is done in the browser through POST /api/v1/requests/{id}/decision (JSON API plus
``X-CSRF-Token``); there is no write endpoint on the page itself.

Every test builds its own data (parent, children, devices, requests) and asserts
only on that data. Time is controlled by monkeypatching ``app.clock.now_ms``.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from app import clock as app_clock
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

API = "/api/v1"
PAGE = "/requests"
PARTIAL = "/partials/requests"
LOGIN = "/login"
REQUESTS_JS = "/static/requests.js"

CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

ARTICLE_RE = re.compile(
    r"""<article\b[^>]*?\bdata-request-id\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

# The page and the fragment must behave the same for everything below.
BOTH = pytest.mark.parametrize("path", [PAGE, PARTIAL], ids=["page", "partial"])


# --------------------------------------------------------------------------- fixtures


class FakeClock:
    """Callable replacement for ``app.clock.now_ms``; starts at the real time."""

    def __init__(self, start_ms: int) -> None:
        self.now = start_ms

    def __call__(self) -> int:
        return self.now

    def advance(self, ms: int) -> None:
        self.now += ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock(int(time.time() * 1000))
    monkeypatch.setattr(app_clock, "now_ms", fake)
    return fake


@pytest.fixture
def client(clock: FakeClock) -> TestClient:
    # ``clock`` first, so the patch is in place before the app is built.
    return make_client()


# --------------------------------------------------------------------------- helpers


@dataclass
class Kid:
    """One child with one enrolled device, owned by the parent behind ``client``."""

    client: TestClient
    csrf: str
    child_id: str
    name: str
    device: dict[str, Any]

    def ask(self, kind: str, subject: str | None = None) -> str:
        """The child's device files a request; returns its request_id."""
        body: dict[str, Any] = {"kind": kind}
        if subject is not None:
            body["subject"] = subject
        r = self.client.post(f"{API}/requests", json=body, headers=bearer(self.device))
        assert r.status_code == 201, r.text
        return str(r.json()["request_id"])

    def decide(self, request_id: str, decision: str, note: str | None = None) -> None:
        """The parent decides, exactly as the browser does."""
        body: dict[str, Any] = {"decision": decision}
        if note is not None:
            body["note"] = note
        r = self.client.post(
            f"{API}/requests/{request_id}/decision",
            json=body,
            headers=csrf_headers(self.csrf),
        )
        assert r.status_code == 200, r.text


def make_kid(client: TestClient, csrf: str, name: str, fingerprint: str) -> Kid:
    child_id = create_child(client, csrf, name=name)
    device = enroll_device(client, csrf, child_id, fingerprint=fingerprint, name="PC")
    return Kid(client=client, csrf=csrf, child_id=child_id, name=name, device=device)


def get_html(client: TestClient, path: str) -> str:
    r = client.get(path)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/html"), r.headers["content-type"]
    return r.text


def article_ids(html: str) -> list[str]:
    """request_ids of the ``<article data-request-id>`` elements, in document order."""
    return ARTICLE_RE.findall(html)


class Scan(HTMLParser):
    """Collects every start tag with its attributes and the text of <script> elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.script_text: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag == "script":
            self._in_script = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.script_text.append(data)


def scan(html: str) -> Scan:
    parser = Scan()
    parser.feed(html)
    parser.close()
    return parser


def assert_security_headers(headers: Any) -> None:
    assert headers["content-security-policy"] == CSP
    assert headers["cache-control"] == "no-store"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-content-type-options"] == "nosniff"


# --------------------------------------------------------------------------- content


@BOTH
def test_own_pending_and_decided_requests_are_shown(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf = register_login(client)
    minh = make_kid(client, csrf, "Minh-Test-Kid", "a" * 64)
    lan = make_kid(client, csrf, "Lan-Test-Kid", "b" * 64)

    pending_site = minh.ask("unblock_site", "pending-site.example.com")
    clock.advance(1000)
    pending_exe = lan.ask("unblock_site", "gamelauncher.exe")
    clock.advance(1000)
    approved = minh.ask("more_time")
    clock.advance(1000)
    minh.decide(approved, "approved", "Duoc them gio hoc bai")
    clock.advance(1000)
    denied = lan.ask("unblock_site", "denied-site.example.com")
    clock.advance(1000)
    lan.decide(denied, "denied", "Chua den gio choi")

    html = get_html(client, path)

    # Pending: article per request, with child name and subject.
    ids = article_ids(html)
    assert pending_site in ids
    assert pending_exe in ids
    assert "pending-site.example.com" in html
    assert "gamelauncher.exe" in html
    # Decided: child name, subject (when there is one) and the parent's note.
    assert "Duoc them gio hoc bai" in html
    assert "denied-site.example.com" in html
    assert "Chua den gio choi" in html
    # Both children are named.
    assert "Minh-Test-Kid" in html
    assert "Lan-Test-Kid" in html


@BOTH
def test_other_parents_requests_never_appear(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf_a = register_login(client)
    kid_a = make_kid(client, csrf_a, "Minh-Test-Kid", "a" * 64)
    mine = kid_a.ask("unblock_site", "mine-site.example.com")

    other_client = TestClient(client.app)  # type: ignore[attr-defined]
    csrf_b = register_login(other_client, email="q@example.com")
    kid_b = make_kid(other_client, csrf_b, "Quynh-Other-Kid", "b" * 64)
    theirs_pending = kid_b.ask("unblock_site", "theirs-pending.example.com")
    clock.advance(1000)
    theirs_decided = kid_b.ask("unblock_site", "theirs-decided.example.com")
    kid_b.decide(theirs_decided, "denied", "OtherParentNote")

    html_a = get_html(client, path)
    assert mine in article_ids(html_a)
    assert "mine-site.example.com" in html_a
    for forbidden in (
        "Quynh-Other-Kid",
        "theirs-pending.example.com",
        "theirs-decided.example.com",
        "OtherParentNote",
        theirs_pending,
        theirs_decided,
    ):
        assert forbidden not in html_a

    # Sanity of the fixture: the other parent does see their own data.
    html_b = get_html(other_client, path)
    assert theirs_pending in article_ids(html_b)
    assert "theirs-decided.example.com" in html_b
    assert "OtherParentNote" in html_b
    assert "Quynh-Other-Kid" in html_b
    assert mine not in html_b
    assert "mine-site.example.com" not in html_b


@BOTH
def test_decided_request_no_longer_has_a_pending_article(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf = register_login(client)
    kid = make_kid(client, csrf, "Minh-Test-Kid", "a" * 64)
    to_deny = kid.ask("unblock_site", "to-deny.example.com")
    clock.advance(1000)
    stays_pending = kid.ask("more_time")
    clock.advance(1000)
    to_approve = kid.ask("more_time")
    clock.advance(1000)

    before = article_ids(get_html(client, path))
    assert to_deny in before
    assert stays_pending in before
    assert to_approve in before

    kid.decide(to_deny, "denied", "Khong duoc")
    kid.decide(to_approve, "approved")

    after = article_ids(get_html(client, path))
    assert stays_pending in after
    assert to_deny not in after
    assert to_approve not in after


@BOTH
def test_pending_requests_are_listed_before_decided_ones(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf = register_login(client)
    kid = make_kid(client, csrf, "Minh-Test-Kid", "a" * 64)

    # The pending ones are OLDER than the decided ones, so a plain newest-first
    # list would put the decided ones on top.
    pending_one = kid.ask("unblock_site", "pending-one.example.com")
    clock.advance(1000)
    pending_two = kid.ask("unblock_site", "pending-two.example.com")
    clock.advance(1000)
    decided_one = kid.ask("unblock_site", "decided-one.example.com")
    clock.advance(1000)
    decided_two = kid.ask("unblock_site", "decided-two.example.com")
    clock.advance(1000)
    kid.decide(decided_one, "denied", "Ghi chu mot")
    clock.advance(1000)
    kid.decide(decided_two, "denied", "Ghi chu hai")

    html = get_html(client, path)

    ids = article_ids(html)
    assert pending_one in ids
    assert pending_two in ids
    assert decided_one not in ids
    assert decided_two not in ids

    pending_pos = [html.index(s) for s in ("pending-one.example.com", "pending-two.example.com")]
    decided_pos = [html.index(s) for s in ("decided-one.example.com", "decided-two.example.com")]
    assert max(pending_pos) < min(decided_pos)
    # The last pending article starts before the first decided subject as well.
    last_article_start = max(m.start() for m in ARTICLE_RE.finditer(html))
    assert last_article_start < min(decided_pos)


# --------------------------------------------------------------------------- escaping

HOSTILE_NAME = "<img src=x onerror=alert(1)>Kid"
HOSTILE_NOTE = "<script>alert(2)</script>"


@BOTH
def test_hostile_child_name_and_response_note_are_escaped(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf = register_login(client)
    kid = make_kid(client, csrf, HOSTILE_NAME, "a" * 64)
    pending = kid.ask("unblock_site", "hostile-pending.example.com")
    clock.advance(1000)
    decided = kid.ask("more_time")
    kid.decide(decided, "denied", HOSTILE_NOTE)

    html = get_html(client, path)

    # Fixture check: both rows are there.
    assert pending in article_ids(html)
    assert "hostile-pending.example.com" in html

    # Raw markup never reaches the page ...
    assert HOSTILE_NAME not in html
    assert HOSTILE_NOTE not in html
    assert "<script>alert" not in html
    # ... it is shown as text.
    assert "&lt;img src=x onerror=alert(1)&gt;Kid" in html
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html

    # And the parsed document has no element or script made from them.
    parsed = scan(html)
    assert not any(tag == "img" and "onerror" in attrs for tag, attrs in parsed.tags)
    assert not any("alert(" in text for text in parsed.script_text)


# --------------------------------------------------------------------------- no session


def test_page_without_session_redirects_to_login(client: TestClient) -> None:
    r = client.get(PAGE, follow_redirects=False)
    assert r.status_code == 303
    assert urlsplit(r.headers["location"]).path == LOGIN


def test_partial_without_session_answers_401_with_hx_redirect(client: TestClient) -> None:
    r = client.get(PARTIAL, follow_redirects=False)
    assert r.status_code == 401
    assert "hx-redirect" in r.headers
    assert urlsplit(r.headers["hx-redirect"]).path == LOGIN


# --------------------------------------------------------------------------- hardening


@BOTH
def test_security_headers_on_html_responses(client: TestClient, path: str) -> None:
    register_login(client)
    r = client.get(path)
    assert r.status_code == 200, r.text
    assert_security_headers(r.headers)


def test_security_headers_on_login_redirect(client: TestClient) -> None:
    r = client.get(PAGE, follow_redirects=False)
    assert r.status_code == 303
    assert_security_headers(r.headers)


@BOTH
def test_no_inline_script_or_style_and_no_external_url(client: TestClient, clock: FakeClock, path: str) -> None:
    csrf = register_login(client)
    kid = make_kid(client, csrf, "Minh-Test-Kid", "a" * 64)
    pending = kid.ask("unblock_site", "pending-site.example.com")
    clock.advance(1000)
    decided = kid.ask("more_time")
    kid.decide(decided, "approved", "Duoc them gio")

    html = get_html(client, path)
    # Fixture check: the markup under test includes a pending row with its controls.
    assert pending in article_ids(html)

    parsed = scan(html)
    for tag, attrs in parsed.tags:
        # No inline style.
        assert tag != "style", "inline <style> element"
        assert "style" not in attrs, f"style attribute on <{tag}>"
        for name, value in attrs.items():
            # No inline script: no event-handler attributes, no javascript: URLs.
            assert not name.startswith("on"), f"inline handler {name} on <{tag}>"
            assert not name.startswith("hx-on"), f"inline handler {name} on <{tag}>"
            assert not (value or "").strip().lower().startswith("javascript:"), f"javascript: in {name}"
            # No third-party requests: nothing absolute or protocol-relative.
            assert not re.match(r"(?i)\s*(https?:)?//", value or ""), f"external URL in {name}={value!r}"
        if tag == "script":
            assert attrs.get("src"), "inline <script> element"
    assert not any(text.strip() for text in parsed.script_text)


def test_requests_js_is_served(client: TestClient) -> None:
    register_login(client)
    r = client.get(REQUESTS_JS)
    assert r.status_code == 200
    assert r.content.strip()
    assert "javascript" in r.headers["content-type"]


def test_requests_page_loads_requests_js(client: TestClient) -> None:
    register_login(client)
    html = get_html(client, PAGE)
    sources = [attrs.get("src") or "" for tag, attrs in scan(html).tags if tag == "script"]
    assert REQUESTS_JS in [s.split("?")[0] for s in sources]