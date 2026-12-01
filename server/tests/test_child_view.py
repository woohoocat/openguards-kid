"""Tests for the child-view feature (CONTRACT 7S3, 7S8).

Time is controlled by monkeypatching ``app.clock.now_ms``. Modules that bound
the function by name (``from app.clock import now_ms``) are patched as well,
see the ``clock`` fixture.

Cookies: every test sets the TestClient cookie jar explicitly (``World.as_*``)
so that parent and child cookies never leak into each other.
"""

from __future__ import annotations

import json
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from http.cookies import Morsel, SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

import app.clock as clock_module
from app.deps import COOKIE_NAME as PARENT_COOKIE
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

API = "/api/v1"
CV = "/api/v1/child-view"
CHILD_COOKIE = "ogk_child_view"

# 2026-03-10 12:00 in Asia/Ho_Chi_Minh (UTC+7), the default policy timezone.
T0_MS = int(datetime(2026, 3, 10, 5, 0, tzinfo=timezone.utc).timestamp() * 1000)
SEC = 1000
MIN = 60 * SEC
DAY = 24 * 60 * MIN

SESSION_PATHS = ["/me", "/reports/summary", "/reports/requests", "/policy", "/changelog"]
SUMMARY_KEYS = {
    "child_id", "timezone", "period", "from_date", "to_date",
    "days", "top_apps", "top_domains", "blocked", "devices",
}
DEVICE_KEYS = {"device_name", "last_seen_at", "quota_used_sec", "locked"}
POLICY_VIEW_KEYS = {
    "version", "issued_at", "timezone", "time", "apps",
    "category_actions", "safesearch", "parent_domains", "always_allow",
}
CHANGELOG_ITEM_KEYS = {"ts", "actor_type", "actor_label", "action", "ip", "old", "new"}


# --------------------------------------------------------------------------
# Clock
# --------------------------------------------------------------------------


class FakeClock:
    def __init__(self, start_ms: int) -> None:
        self.now = start_ms

    def __call__(self) -> int:
        return self.now

    def advance(self, ms: int) -> None:
        self.now += ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    """Patch ``app.clock.now_ms`` (and every module that bound it by name)."""
    make_client()  # import every (auto-discovered) router BEFORE patching
    fake = FakeClock(T0_MS)
    original = clock_module.now_ms
    monkeypatch.setattr(clock_module, "now_ms", fake)
    for name, module in list(sys.modules.items()):
        if name.startswith("app.") and getattr(module, "now_ms", None) is original:
            monkeypatch.setattr(module, "now_ms", fake)
    return fake


# --------------------------------------------------------------------------
# World: one parent, two children (Alice, Bob), one device each
# --------------------------------------------------------------------------


def set_cookies(client: TestClient, **cookies: str) -> None:
    client.cookies.clear()
    for key, value in cookies.items():
        client.cookies.set(key, value)


@dataclass
class Kid:
    name: str
    child_id: str
    device_id: str
    enroll: dict[str, Any]

    @property
    def policy_id(self) -> int:
        return int(self.enroll["policy"]["policy_id"])


class World:
    def __init__(self, client: TestClient, csrf: str, parent_cookie: str,
                 parent_id: str, email: str, alice: Kid, bob: Kid) -> None:
        self.client = client
        self.csrf = csrf
        self.parent_cookie = parent_cookie
        self.parent_id = parent_id
        self.email = email
        self.alice = alice
        self.bob = bob

    def as_parent(self) -> None:
        set_cookies(self.client, **{PARENT_COOKIE: self.parent_cookie})

    def as_child(self, value: str) -> None:
        set_cookies(self.client, **{CHILD_COOKIE: value})

    def as_both(self, value: str) -> None:
        set_cookies(self.client, **{PARENT_COOKIE: self.parent_cookie, CHILD_COOKIE: value})

    def as_nobody(self) -> None:
        set_cookies(self.client)


def build_world(**overrides: Any) -> World:
    client = make_client(**overrides)
    if overrides.get("cookie_secure"):
        client.base_url = "https://testserver"
    csrf = register_login(client)
    parent_cookie = str(client.cookies.get(PARENT_COOKIE))
    me = client.get(f"{API}/auth/me")
    assert me.status_code == 200, me.text
    kids: list[Kid] = []
    for name, fingerprint in (("Alice", "a" * 64), ("Bob", "b" * 64)):
        child_id = create_child(client, csrf, name)
        enroll = enroll_device(client, csrf, child_id, fingerprint, f"PC-{name}")
        kids.append(Kid(name, child_id, str(enroll["device_id"]), enroll))
    return World(client, csrf, parent_cookie, str(me.json()["parent_id"]),
                 str(me.json()["email"]), kids[0], kids[1])


@pytest.fixture
def world(clock: FakeClock) -> World:
    return build_world()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def error_code(response: httpx.Response) -> str:
    body = response.json()
    assert set(body) == {"error"}, body
    assert set(body["error"]) == {"code", "message"}, body
    assert isinstance(body["error"]["message"], str)
    return str(body["error"]["code"])


def issue_ticket(world: World, kid: Kid) -> dict[str, Any]:
    r = world.client.post(f"{CV}/ticket", headers=bearer(kid.enroll))
    assert r.status_code == 201, r.text
    return dict(r.json())


def ticket_token(url: str) -> str:
    return parse_qs(urlsplit(url).query)["ticket"][0]


def open_ticket(world: World, token: str) -> httpx.Response:
    return world.client.get(f"{CV}/open", params={"ticket": token}, follow_redirects=False)


def child_cookie_of(response: httpx.Response) -> Morsel[str]:
    jar: SimpleCookie = SimpleCookie()
    jar.load(response.headers["set-cookie"])
    return jar[CHILD_COOKIE]


def start_session(world: World, kid: Kid) -> str:
    token = ticket_token(issue_ticket(world, kid)["url"])
    r = open_ticket(world, token)
    assert r.status_code == 303, r.text
    return child_cookie_of(r).value


def child_get(world: World, cookie: str, path: str, **params: Any) -> httpx.Response:
    world.as_child(cookie)
    return world.client.get(f"{CV}{path}", params=params or None)


def swap(char: str) -> str:
    return "B" if char == "A" else "A"


def tamper_variants(token: str) -> dict[str, str]:
    payload, mac = token.split(".")
    return {
        "payload": f"{payload[:2]}{swap(payload[2])}{payload[3:]}.{mac}",
        "mac": f"{payload}.{mac[:-1]}{swap(mac[-1])}",
        "truncated": token[:-5],
        "no_dot": token.replace(".", ""),
        "extra_part": f"{token}.x",
        "garbage": "garbage",
        "short_parts": "a.b",
    }


def post_events(world: World, kid: Kid, now: int, rows: list[tuple[str, str | None, int]]) -> None:
    events = [
        {
            "ts": now, "device_id": kid.device_id, "child_id": kid.child_id,
            "type": kind, "subject": subject, "duration_sec": duration,
            "policy_id": kid.policy_id,
        }
        for kind, subject, duration in rows
    ]
    r = world.client.post(
        f"{API}/events",
        json={"batch_id": str(uuid.uuid4()), "events": events},
        headers=bearer(kid.enroll),
    )
    assert r.status_code == 200, r.text


def post_more_time(world: World, kid: Kid) -> str:
    r = world.client.post(f"{API}/requests", json={"kind": "more_time"}, headers=bearer(kid.enroll))
    assert r.status_code == 201, r.text
    return str(r.json()["request_id"])


def deny_request(world: World, request_id: str) -> None:
    world.as_parent()
    r = world.client.post(
        f"{API}/requests/{request_id}/decision",
        json={"decision": "denied", "note": "later"},
        headers=csrf_headers(world.csrf),
    )
    assert r.status_code == 200, r.text


def put_parent_domain(world: World, kid: Kid, domain: str) -> dict[str, Any]:
    """Replace the parent domain rows of the child's web part by exactly one rule."""
    world.as_parent()
    current = world.client.get(f"{API}/children/{kid.child_id}/policy")
    assert current.status_code == 200, current.text
    row = {"domain": domain, "category": "entertainment", "action": "block",
           "subdomains": True, "source": "parent"}
    web = {**current.json()["web"], "domains": [row]}
    r = world.client.put(
        f"{API}/children/{kid.child_id}/policy",
        json={"web": web},
        headers=csrf_headers(world.csrf),
    )
    assert r.status_code == 201, r.text
    return row


def revoke_device(world: World, kid: Kid) -> None:
    world.as_parent()
    r = world.client.delete(f"{API}/devices/{kid.device_id}", headers=csrf_headers(world.csrf))
    assert r.status_code == 204, r.text


@dataclass
class Populated:
    alice_requests: list[str]  # oldest first
    bob_requests: list[str]
    alice_row: dict[str, Any]
    bob_row: dict[str, Any]


@pytest.fixture
def populated(world: World, clock: FakeClock) -> Populated:
    now = clock()
    post_events(world, world.alice, now, [
        ("app_stop", "chrome.exe", 600),
        ("app_stop", "code.exe", 300),
        ("domain_query", "youtube.com", 0),
        ("domain_query", "youtube.com", 0),
        ("domain_query", "hcmus.edu.vn", 0),
    ])
    post_events(world, world.bob, now, [
        ("app_stop", "game.exe", 120),
        ("domain_query", "roblox.com", 0),
    ])
    a1 = post_more_time(world, world.alice)
    clock.advance(SEC)
    deny_request(world, a1)
    clock.advance(SEC)
    a2 = post_more_time(world, world.alice)
    clock.advance(SEC)
    b1 = post_more_time(world, world.bob)
    clock.advance(SEC)
    alice_row = put_parent_domain(world, world.alice, "alice-rule.test")
    clock.advance(SEC)
    bob_row = put_parent_domain(world, world.bob, "bob-rule.test")
    clock.advance(SEC)
    return Populated([a1, a2], [b1], alice_row, bob_row)


# --------------------------------------------------------------------------
# Ticket
# --------------------------------------------------------------------------


def test_ticket_shape_and_lifetime(world: World, clock: FakeClock) -> None:
    body = issue_ticket(world, world.alice)
    assert set(body) == {"url", "expires_at"}
    assert body["expires_at"] == clock() + 60_000
    assert isinstance(body["expires_at"], int)
    assert body["url"].startswith("https://localhost:8000/api/v1/child-view/open?ticket=")
    assert ticket_token(body["url"])


def test_ticket_url_uses_public_base_url_without_double_slash(clock: FakeClock) -> None:
    world = build_world(public_base_url="https://kids.example.test/")
    url = issue_ticket(world, world.alice)["url"]
    assert url.startswith("https://kids.example.test/api/v1/child-view/open?ticket=")


def test_tickets_are_unique(world: World) -> None:
    first = issue_ticket(world, world.alice)["url"]
    second = issue_ticket(world, world.alice)["url"]
    assert ticket_token(first) != ticket_token(second)


def test_ticket_requires_device_auth(world: World) -> None:
    world.as_nobody()
    assert world.client.post(f"{CV}/ticket").status_code == 401
    assert world.client.post(f"{CV}/ticket", headers={"Authorization": "Bearer nope"}).status_code == 401
    world.as_parent()
    assert world.client.post(f"{CV}/ticket", headers={"X-CSRF-Token": world.csrf}).status_code == 401


def test_revoked_device_cannot_get_ticket(world: World) -> None:
    revoke_device(world, world.alice)
    r = world.client.post(f"{CV}/ticket", headers=bearer(world.alice.enroll))
    assert r.status_code == 401
    assert error_code(r) == "device_revoked"


def test_ticket_is_single_use(world: World) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    assert open_ticket(world, token).status_code == 303
    second = open_ticket(world, token)
    assert second.status_code == 401
    assert error_code(second) == "invalid_ticket"
    assert CHILD_COOKIE not in second.headers.get("set-cookie", "")


def test_ticket_valid_just_before_60_seconds(world: World, clock: FakeClock) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    clock.advance(59 * SEC)
    assert open_ticket(world, token).status_code == 303


def test_ticket_expired_after_60_seconds(world: World, clock: FakeClock) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    clock.advance(61 * SEC)
    r = open_ticket(world, token)
    assert r.status_code == 401
    assert error_code(r) == "invalid_ticket"


@pytest.mark.parametrize("mode", [
    "payload", "mac", "truncated", "no_dot", "extra_part", "garbage", "short_parts",
])
def test_tampered_ticket_is_rejected_and_does_not_burn_the_real_one(world: World, mode: str) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    r = open_ticket(world, tamper_variants(token)[mode])
    assert r.status_code == 401
    assert error_code(r) == "invalid_ticket"
    assert open_ticket(world, token).status_code == 303


def test_missing_or_empty_ticket_is_invalid_ticket(world: World) -> None:
    missing = world.client.get(f"{CV}/open", follow_redirects=False)
    assert missing.status_code == 401
    assert error_code(missing) == "invalid_ticket"
    empty = open_ticket(world, "")
    assert empty.status_code == 401
    assert error_code(empty) == "invalid_ticket"


def test_ticket_of_another_server_is_rejected(world: World) -> None:
    other = build_world(token_secret=b"x" * 32)
    foreign = ticket_token(issue_ticket(other, other.alice)["url"])
    r = open_ticket(world, foreign)
    assert r.status_code == 401
    assert error_code(r) == "invalid_ticket"


def test_open_needs_no_cookie_and_does_not_accept_post(world: World) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    world.as_nobody()
    assert open_ticket(world, token).status_code == 303
    assert world.client.post(f"{CV}/open", params={"ticket": token}).status_code == 405


# --------------------------------------------------------------------------
# Open: redirect, cookie flags, headers
# --------------------------------------------------------------------------


def test_open_redirects_with_headers_and_cookie_flags(world: World) -> None:
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    r = open_ticket(world, token)
    assert r.status_code == 303
    assert r.headers["location"] == "/child"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["referrer-policy"] == "no-referrer"
    cookie = child_cookie_of(r)
    assert cookie.value
    assert cookie["path"] == "/"
    assert cookie["max-age"] == "1800"
    assert cookie["httponly"]
    assert str(cookie["samesite"]).lower() == "lax"
    assert not cookie["secure"]  # cookie_secure=False in the test settings


def test_open_cookie_is_secure_when_configured(clock: FakeClock) -> None:
    world = build_world(cookie_secure=True)
    token = ticket_token(issue_ticket(world, world.alice)["url"])
    r = open_ticket(world, token)
    assert r.status_code == 303
    assert child_cookie_of(r)["secure"]


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------


@pytest.mark.parametrize("path", SESSION_PATHS)
def test_session_endpoints_work_with_a_fresh_session(world: World, path: str) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, cookie, path)
    assert r.status_code == 200, r.text


def test_session_expires_after_30_minutes(world: World, clock: FakeClock) -> None:
    cookie = start_session(world, world.alice)
    clock.advance(29 * MIN + 59 * SEC)
    assert child_get(world, cookie, "/me").status_code == 200
    clock.advance(2 * SEC)  # 30 min 1 s after opening
    r = child_get(world, cookie, "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


def test_session_outlives_the_ticket(world: World, clock: FakeClock) -> None:
    cookie = start_session(world, world.alice)
    clock.advance(10 * MIN)  # ticket lifetime (60 s) is long over
    assert child_get(world, cookie, "/me").status_code == 200


@pytest.mark.parametrize("path", SESSION_PATHS)
def test_missing_cookie_is_invalid_session(world: World, path: str) -> None:
    world.as_nobody()
    r = world.client.get(f"{CV}{path}")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


@pytest.mark.parametrize("mode", [
    "payload", "mac", "truncated", "no_dot", "extra_part", "garbage", "short_parts",
])
def test_tampered_cookie_is_invalid_session(world: World, mode: str) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, tamper_variants(cookie)[mode], "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


def test_cookie_of_another_server_is_invalid_session(world: World) -> None:
    other = build_world(token_secret=b"x" * 32)
    foreign = start_session(other, other.alice)
    r = child_get(world, foreign, "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


@pytest.mark.parametrize("path", SESSION_PATHS)
def test_revoked_device_ends_the_session(world: World, path: str) -> None:
    cookie = start_session(world, world.alice)
    assert child_get(world, cookie, path).status_code == 200
    revoke_device(world, world.alice)
    r = child_get(world, cookie, path)
    assert r.status_code == 401
    assert error_code(r) == "device_revoked"


def test_revoking_another_device_does_not_end_the_session(world: World) -> None:
    cookie = start_session(world, world.alice)
    second = enroll_device(world.client, world.csrf, world.alice.child_id, "c" * 64, "PC-2")
    revoke_device(world, Kid("Alice", world.alice.child_id, str(second["device_id"]), second))
    revoke_device(world, world.bob)
    assert child_get(world, cookie, "/me").status_code == 200


def test_session_endpoints_are_read_only(world: World) -> None:
    cookie = start_session(world, world.alice)
    world.as_child(cookie)
    for path in SESSION_PATHS:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            r = world.client.request(method, f"{CV}{path}", json={})
            assert r.status_code == 405, (method, path, r.status_code)


def test_ids_in_the_query_are_ignored(world: World) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, cookie, "/me", child_id=world.bob.child_id, device_id=world.bob.device_id)
    assert r.status_code == 200
    assert r.json()["display_name"] == "Alice"


def test_parent_cookie_in_the_jar_does_not_change_the_child_identity(world: World) -> None:
    cookie = start_session(world, world.alice)
    world.as_both(cookie)
    r = world.client.get(f"{CV}/me")
    assert r.status_code == 200
    assert r.json() == {"display_name": "Alice", "timezone": "Asia/Ho_Chi_Minh"}


def test_me_shape(world: World) -> None:
    cookie = start_session(world, world.bob)
    r = child_get(world, cookie, "/me")
    assert r.json() == {"display_name": "Bob", "timezone": "Asia/Ho_Chi_Minh"}


# --------------------------------------------------------------------------
# Separation of credentials
# --------------------------------------------------------------------------


def test_ticket_is_rejected_as_session_cookie(world: World) -> None:
    ticket = ticket_token(issue_ticket(world, world.alice)["url"])
    r = child_get(world, ticket, "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


def test_ticket_is_rejected_as_device_access_token(world: World) -> None:
    ticket = ticket_token(issue_ticket(world, world.alice)["url"])
    world.as_nobody()
    r = world.client.get(f"{API}/policy", headers={"Authorization": f"Bearer {ticket}"})
    assert r.status_code == 401
    assert error_code(r) == "invalid_token"
    r = world.client.post(f"{CV}/ticket", headers={"Authorization": f"Bearer {ticket}"})
    assert r.status_code == 401


def test_access_token_is_rejected_as_ticket_and_as_cookie(world: World) -> None:
    access = str(world.alice.enroll["access_token"])
    r = open_ticket(world, access)
    assert r.status_code == 401
    assert error_code(r) == "invalid_ticket"
    r = child_get(world, access, "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


def test_session_cookie_is_rejected_as_ticket_and_as_access_token(world: World) -> None:
    cookie = start_session(world, world.alice)
    r = open_ticket(world, cookie)
    assert r.status_code == 401
    assert error_code(r) == "invalid_ticket"
    world.as_nobody()
    r = world.client.get(f"{API}/policy", headers={"Authorization": f"Bearer {cookie}"})
    assert r.status_code == 401
    assert error_code(r) == "invalid_token"


def test_child_cookie_cannot_call_parent_endpoints(world: World) -> None:
    cookie = start_session(world, world.alice)
    world.as_child(cookie)
    child_id = world.alice.child_id
    for path in (
        f"{API}/auth/me",
        f"{API}/children",
        f"{API}/children/{child_id}/policy",
        f"{API}/children/{child_id}/policy/history",
        f"{API}/children/{child_id}/requests",
        f"{API}/children/{child_id}/reports/summary",
        f"{API}/children/{child_id}/reports/requests",
        f"{API}/devices/{world.alice.device_id}/commands",
    ):
        r = world.client.get(path)
        assert r.status_code == 401, (path, r.status_code)


def test_child_cookie_cannot_act_as_a_device(world: World) -> None:
    cookie = start_session(world, world.alice)
    world.as_child(cookie)
    assert world.client.get(f"{API}/policy").status_code == 401
    assert world.client.get(f"{API}/requests").status_code == 401
    assert world.client.post(f"{CV}/ticket").status_code == 401


def test_parent_session_cannot_call_child_endpoints(world: World) -> None:
    world.as_parent()
    for path in SESSION_PATHS:
        r = world.client.get(f"{CV}{path}")
        assert r.status_code == 401, path
        assert error_code(r) == "invalid_session"


def test_parent_session_value_is_rejected_as_child_cookie(world: World) -> None:
    r = child_get(world, world.parent_cookie, "/me")
    assert r.status_code == 401
    assert error_code(r) == "invalid_session"


# --------------------------------------------------------------------------
# Reports (shape)
# --------------------------------------------------------------------------


def test_summary_shape_and_devices_have_exactly_four_keys(world: World) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, cookie, "/reports/summary")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == SUMMARY_KEYS
    assert body["child_id"] == world.alice.child_id
    assert body["period"] == "day"
    assert len(body["devices"]) == 1
    for item in body["devices"]:
        assert set(item) == DEVICE_KEYS
    assert body["devices"][0]["device_name"] == "PC-Alice"
    assert world.alice.device_id not in r.text


def test_summary_week_has_seven_days(world: World) -> None:
    cookie = start_session(world, world.alice)
    body = child_get(world, cookie, "/reports/summary", period="week").json()
    assert body["period"] == "week"
    assert len(body["days"]) == 7
    assert body["days"][-1]["date"] == body["to_date"]
    assert set(body["devices"][0]) == DEVICE_KEYS


@pytest.mark.parametrize("params", [
    {"period": "month"},
    {"date": "2026-13-01"},
    {"date": "10/03/2026"},
    {"date": "not-a-date"},
])
def test_summary_bad_query_is_validation_error(world: World, params: dict[str, str]) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, cookie, "/reports/summary", **params)
    assert r.status_code == 422
    assert error_code(r) == "validation_error"


@pytest.mark.parametrize("path", ["/reports/requests", "/changelog"])
@pytest.mark.parametrize("params", [
    {"limit": 0}, {"limit": 101}, {"limit": "abc"}, {"offset": -1}, {"offset": "x"},
])
def test_paging_bad_query_is_validation_error(world: World, path: str, params: dict[str, Any]) -> None:
    cookie = start_session(world, world.alice)
    r = child_get(world, cookie, path, **params)
    assert r.status_code == 422
    assert error_code(r) == "validation_error"


def test_requests_report_is_newest_first_and_pages(world: World, clock: FakeClock, populated: Populated) -> None:
    cookie = start_session(world, world.alice)
    body = child_get(world, cookie, "/reports/requests").json()
    assert set(body) == {"items", "total", "limit", "offset"}
    assert (body["total"], body["limit"], body["offset"]) == (2, 20, 0)
    ids = [item["request_id"] for item in body["items"]]
    assert ids == list(reversed(populated.alice_requests))
    assert body["items"][0]["created_at"] > body["items"][1]["created_at"]
    assert body["items"][1]["status"] == "denied"

    page = child_get(world, cookie, "/reports/requests", limit=1, offset=1).json()
    assert page["total"] == 2
    assert [item["request_id"] for item in page["items"]] == [populated.alice_requests[0]]
    empty = child_get(world, cookie, "/reports/requests", limit=1, offset=5).json()
    assert empty["items"] == [] and empty["total"] == 2


# --------------------------------------------------------------------------
# Isolation between children
# --------------------------------------------------------------------------


def test_reports_summary_is_isolated(world: World, populated: Populated) -> None:
    alice = child_get(world, start_session(world, world.alice), "/reports/summary")
    bob = child_get(world, start_session(world, world.bob), "/reports/summary")
    a, b = alice.json(), bob.json()

    assert a["child_id"] == world.alice.child_id
    assert a["top_apps"] == [
        {"subject": "chrome.exe", "duration_sec": 600},
        {"subject": "code.exe", "duration_sec": 300},
    ]
    assert a["top_domains"] == [
        {"subject": "youtube.com", "count": 2},
        {"subject": "hcmus.edu.vn", "count": 1},
    ]
    assert a["days"][-1] == {"date": "2026-03-10", "usage_sec": 900}
    assert [d["device_name"] for d in a["devices"]] == ["PC-Alice"]

    assert b["child_id"] == world.bob.child_id
    assert b["top_apps"] == [{"subject": "game.exe", "duration_sec": 120}]
    assert b["top_domains"] == [{"subject": "roblox.com", "count": 1}]
    assert b["days"][-1] == {"date": "2026-03-10", "usage_sec": 120}
    assert [d["device_name"] for d in b["devices"]] == ["PC-Bob"]

    for forbidden in ("game.exe", "roblox.com", "PC-Bob"):
        assert forbidden not in alice.text
    for forbidden in ("chrome.exe", "youtube.com", "PC-Alice"):
        assert forbidden not in bob.text


def test_requests_are_isolated(world: World, populated: Populated) -> None:
    alice = child_get(world, start_session(world, world.alice), "/reports/requests").json()
    bob = child_get(world, start_session(world, world.bob), "/reports/requests").json()
    assert alice["total"] == 2
    assert {i["request_id"] for i in alice["items"]} == set(populated.alice_requests)
    assert bob["total"] == 1
    assert {i["request_id"] for i in bob["items"]} == set(populated.bob_requests)


def test_policy_is_isolated(world: World, populated: Populated) -> None:
    alice = child_get(world, start_session(world, world.alice), "/policy")
    bob = child_get(world, start_session(world, world.bob), "/policy")
    assert alice.json()["parent_domains"] == [populated.alice_row]
    assert bob.json()["parent_domains"] == [populated.bob_row]
    assert "bob-rule.test" not in alice.text
    assert "alice-rule.test" not in bob.text


def test_changelog_is_isolated(world: World, populated: Populated) -> None:
    alice = child_get(world, start_session(world, world.alice), "/changelog")
    bob = child_get(world, start_session(world, world.bob), "/changelog")
    for response, own, other in ((alice, "alice-rule.test", "bob-rule.test"),
                                 (bob, "bob-rule.test", "alice-rule.test")):
        body = response.json()
        assert body["total"] == 2
        assert [i["action"] for i in body["items"]] == ["policy_updated", "policy_created"]
        assert own in response.text
        assert other not in response.text


def test_isolation_holds_with_both_sessions_in_turn(world: World, populated: Populated) -> None:
    alice_cookie = start_session(world, world.alice)
    bob_cookie = start_session(world, world.bob)
    assert child_get(world, alice_cookie, "/me").json()["display_name"] == "Alice"
    assert child_get(world, bob_cookie, "/me").json()["display_name"] == "Bob"
    assert child_get(world, alice_cookie, "/me").json()["display_name"] == "Alice"


# --------------------------------------------------------------------------
# Policy view
# --------------------------------------------------------------------------


def test_policy_view_shape_and_no_default_rows(world: World) -> None:
    world.as_parent()
    full = world.client.get(f"{API}/children/{world.alice.child_id}/policy").json()
    assert any(row["source"] == "default" for row in full["web"]["domains"])  # sanity

    r = child_get(world, start_session(world, world.alice), "/policy")
    assert r.status_code == 200
    view = r.json()
    assert set(view) == POLICY_VIEW_KEYS
    assert "domains" not in view and "signature" not in view and "doh_block" not in view
    assert view["version"] == 1
    assert view["parent_domains"] == []
    assert '"default"' not in json.dumps(view)
    assert view["category_actions"] == full["web"]["category_actions"]
    assert view["always_allow"] == full["always_allow"]
    assert view["time"] == full["time"]


def test_policy_view_lists_only_parent_rows(world: World, clock: FakeClock) -> None:
    row = put_parent_domain(world, world.alice, "alice-only.test")
    view = child_get(world, start_session(world, world.alice), "/policy").json()
    assert view["version"] == 2
    assert view["parent_domains"] == [row]
    assert all(r["source"] == "parent" for r in view["parent_domains"])
    assert '"default"' not in json.dumps(view)


# --------------------------------------------------------------------------
# Changelog
# --------------------------------------------------------------------------


def test_changelog_of_a_new_child_has_policy_created_only(world: World) -> None:
    r = child_get(world, start_session(world, world.alice), "/changelog")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"items", "total", "limit", "offset"}
    assert (body["total"], body["limit"], body["offset"]) == (1, 20, 0)
    item = body["items"][0]
    assert set(item) == CHANGELOG_ITEM_KEYS
    assert item["action"] == "policy_created"
    assert item["actor_type"] == "parent"
    assert item["actor_label"] == "Phụ huynh"
    assert item["old"] is None
    assert set(item["new"]) == {"time", "apps", "web", "always_allow"}
    assert "parent_domains" in item["new"]["web"] and "domains" not in item["new"]["web"]
    assert isinstance(item["ip"], str) and item["ip"]


def test_changelog_order_paging_and_content(world: World, clock: FakeClock) -> None:
    domains = ["rule-one.test", "rule-two.test", "rule-three.test"]
    for domain in domains:
        clock.advance(SEC)
        put_parent_domain(world, world.alice, domain)
    cookie = start_session(world, world.alice)

    full = child_get(world, cookie, "/changelog", limit=100).json()
    assert full["total"] == 4
    assert [i["action"] for i in full["items"]] == [
        "policy_updated", "policy_updated", "policy_updated", "policy_created",
    ]
    stamps = [i["ts"] for i in full["items"]]
    assert stamps == sorted(stamps, reverse=True) and len(set(stamps)) == 4

    newest, middle, oldest_update = full["items"][0], full["items"][1], full["items"][2]
    for item, domain in zip((newest, middle, oldest_update), reversed(domains)):
        assert set(item) == CHANGELOG_ITEM_KEYS
        assert item["actor_type"] == "parent"
        assert item["actor_label"] == "Phụ huynh"
        assert item["ip"] == "testclient"
        assert set(item["new"]) == {"web"}  # only the changed part
        assert [r["domain"] for r in item["new"]["web"]["parent_domains"]] == [domain]
        assert "domains" not in item["new"]["web"]
    assert [r["domain"] for r in newest["old"]["web"]["parent_domains"]] == ["rule-two.test"]
    assert oldest_update["old"]["web"]["parent_domains"] == []

    page1 = child_get(world, cookie, "/changelog", limit=2, offset=0).json()
    page2 = child_get(world, cookie, "/changelog", limit=2, offset=2).json()
    page3 = child_get(world, cookie, "/changelog", limit=2, offset=4).json()
    assert (page1["total"], page1["limit"], page1["offset"]) == (4, 2, 0)
    assert page2["offset"] == 2
    assert page1["items"] + page2["items"] == full["items"]
    assert page3["items"] == [] and page3["total"] == 4


def test_changelog_has_no_actor_id_or_email(world: World, clock: FakeClock) -> None:
    put_parent_domain(world, world.alice, "rule-one.test")
    r = child_get(world, start_session(world, world.alice), "/changelog")
    for item in r.json()["items"]:
        assert "actor_id" not in item and "email" not in item
    assert world.parent_id not in r.text
    assert world.email not in r.text


def test_changelog_never_lists_policy_reissued(world: World, clock: FakeClock) -> None:
    put_parent_domain(world, world.alice, "rule-one.test")
    cookie = start_session(world, world.alice)
    before = child_get(world, cookie, "/changelog", limit=100).json()
    world.as_parent()
    history_before = world.client.get(f"{API}/children/{world.alice.child_id}/policy/history").json()

    # 24 days later the policy (30 days) has < 7 days left: a heartbeat re-issues it.
    clock.advance(24 * DAY)
    refreshed = world.client.post(
        f"{API}/token/refresh",
        json={"refresh_token": world.alice.enroll["refresh_token"]},
    )
    assert refreshed.status_code == 200, refreshed.text
    headers = {"Authorization": f"Bearer {refreshed.json()['access_token']}"}
    beat = world.client.post(
        f"{API}/heartbeat",
        json={"policy_version": 2, "quota_used_sec": 0, "locked": False,
              "agent_version": "test", "command_results": []},
        headers=headers,
    )
    assert beat.status_code == 200, beat.text

    clock.advance(-24 * DAY)  # the 12 h parent session is only valid at the original time
    world.as_parent()
    history_after = world.client.get(f"{API}/children/{world.alice.child_id}/policy/history").json()
    clock.advance(24 * DAY)
    assert len(history_after) == len(history_before) + 1
    assert history_after[0]["created_by"] == "system"  # the re-issue really happened

    cookie = start_session_with_headers(world, world.alice, headers)
    after = child_get(world, cookie, "/changelog", limit=100).json()
    assert after["total"] == before["total"]
    assert after["items"] == before["items"]
    assert all(i["action"] in {"policy_created", "policy_updated"} for i in after["items"])
    view = child_get(world, cookie, "/policy").json()
    assert view["version"] == history_after[0]["version"]
    assert [r["domain"] for r in view["parent_domains"]] == ["rule-one.test"]


def start_session_with_headers(world: World, kid: Kid, headers: dict[str, str]) -> str:
    """Like ``start_session`` but with an explicit (refreshed) access token."""
    r = world.client.post(f"{CV}/ticket", headers=headers)
    assert r.status_code == 201, r.text
    opened = open_ticket(world, ticket_token(r.json()["url"]))
    assert opened.status_code == 303, opened.text
    return child_cookie_of(opened).value