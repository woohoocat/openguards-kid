"""Tests for the parent dashboard overview (CONTRACT 7S4, 7S7, 7S9, 8).

Covers ``GET /``, ``GET /partials/children/{child_id}/devices``, ``GET /privacy``
and ``/static/overview.js``.

The templates are not part of the contract, so these tests never depend on exact
Vietnamese UI strings. They check:

* data the test itself put in (child names, device names, minutes),
* parsed HTML structure (inputs, links, script/style tags, attribute values),
* differences between two renders that must differ (connected vs not, locked
  vs not), with everything else held equal.

Time is controlled by monkeypatching ``app.clock.now_ms``. Devices get their
state (``last_seen_at``, ``quota_used_sec``, ``locked``) through the real
``POST /api/v1/heartbeat``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any

import pytest
from fastapi.testclient import TestClient

from tests.helpers import (
    bearer,
    create_child,
    enroll_device,
    make_client,
    register_login,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# 2026-03-10 05:00 UTC = 12:00 in Asia/Ho_Chi_Minh (UTC+7): far from midnight.
T0 = int(datetime(2026, 3, 10, 5, 0, tzinfo=timezone.utc).timestamp() * 1000)
# 2026-03-10 16:50 UTC = 23:50 local, ten minutes before local midnight.
T_BEFORE_MIDNIGHT = int(datetime(2026, 3, 10, 16, 50, tzinfo=timezone.utc).timestamp() * 1000)

SEC = 1000
HOUR_MS = 3600 * SEC
SESSION_MS = 12 * HOUR_MS

EXPECTED_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
}

XSS_CHILD = "<script>alert(1)</script>"
XSS_DEVICE = "<img src=x onerror=alert(2)>"

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

URL_ATTRS = {
    "src",
    "href",
    "action",
    "formaction",
    "data",
    "poster",
    "srcset",
    "hx-get",
    "hx-post",
    "hx-put",
    "hx-patch",
    "hx-delete",
}


# ---------------------------------------------------------------------------
# Time control
# ---------------------------------------------------------------------------


class FakeNow:
    """Callable replacement for ``app.clock.now_ms``."""

    def __init__(self, start_ms: int) -> None:
        self.now = start_ms

    def __call__(self) -> int:
        return self.now

    def set(self, ms: int) -> None:
        self.now = ms

    def advance_sec(self, sec: int) -> None:
        self.now += sec * SEC

    def advance_ms(self, ms: int) -> None:
        self.now += ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeNow:
    fake = FakeNow(T0)
    monkeypatch.setattr("app.clock.now_ms", fake)
    return fake


# ---------------------------------------------------------------------------
# HTML helpers
# ---------------------------------------------------------------------------


class Doc(HTMLParser):
    """Collects tags, attributes, visible text and inline script bodies."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.chunks: list[str] = []
        self.script_bodies: list[str] = []
        self.style_bodies: list[str] = []
        self._open: str | None = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: (v or "") for k, v in attrs}))
        if tag in {"script", "style"}:
            self._open = tag

    def handle_endtag(self, tag: str) -> None:
        if tag == self._open:
            self._open = None

    def handle_data(self, data: str) -> None:
        if self._open == "script":
            self.script_bodies.append(data)
        elif self._open == "style":
            self.style_bodies.append(data)
        else:
            self.chunks.append(data)

    def find(self, tag: str) -> list[dict[str, str]]:
        return [a for t, a in self.tags if t == tag]

    @property
    def text(self) -> str:
        """Visible text with UUIDs removed (their hex digits would fake number matches)."""
        joined = " ".join(" ".join(self.chunks).split())
        return UUID_RE.sub("", joined)


def has_number(text: str, n: int) -> bool:
    return re.search(rf"(?<!\d){n}(?!\d)", text) is not None


def digits_stripped(html: str) -> str:
    """Raw HTML with every digit run replaced: drops relative-time counters only."""
    return re.sub(r"\d+", "#", html)


# ---------------------------------------------------------------------------
# World builders
# ---------------------------------------------------------------------------


def hb(
    client: TestClient,
    enrolled: dict[str, Any],
    *,
    quota_sec: int = 0,
    locked: bool = False,
) -> None:
    """Send a real heartbeat (stores last_seen_at, quota_used_sec, locked)."""
    r = client.post(
        "/api/v1/heartbeat",
        headers=bearer(enrolled),
        json={
            "policy_version": 1,
            "quota_used_sec": quota_sec,
            "locked": locked,
            "agent_version": "test-1.0",
            "command_results": [],
        },
    )
    assert r.status_code == 200, r.text


@dataclass
class World:
    """Parent A (two children) and parent B (one child), all on one app."""

    a: TestClient
    b: TestClient
    csrf_a: str
    csrf_b: str
    child_a1: str
    child_a2: str
    child_b: str
    dev_a1: dict[str, Any]
    dev_a2: dict[str, Any]
    dev_b: dict[str, Any]


NAME_A1, NAME_A2, NAME_B = "Kidalpha", "Kidbeta", "Kidzeta"
DEV_A1, DEV_A2, DEV_B = "PC-Alpha", "Phone-Beta", "PC-Zeta"


@pytest.fixture
def world(clock: FakeNow) -> World:
    a = make_client()
    csrf_a = register_login(a, "parent-a@example.com")
    child_a1 = create_child(a, csrf_a, NAME_A1)
    child_a2 = create_child(a, csrf_a, NAME_A2)
    dev_a1 = enroll_device(a, csrf_a, child_a1, fingerprint="a" * 64, name=DEV_A1)
    dev_a2 = enroll_device(a, csrf_a, child_a2, fingerprint="b" * 64, name=DEV_A2)

    b = TestClient(a.app)  # type: ignore[attr-defined]  # same app + DB, own cookie jar
    csrf_b = register_login(b, "parent-b@example.com")
    child_b = create_child(b, csrf_b, NAME_B)
    dev_b = enroll_device(b, csrf_b, child_b, fingerprint="c" * 64, name=DEV_B)
    return World(a, b, csrf_a, csrf_b, child_a1, child_a2, child_b, dev_a1, dev_a2, dev_b)


@pytest.fixture
def solo(clock: FakeNow) -> tuple[TestClient, str, dict[str, Any]]:
    """One parent, one child, one enrolled device, no heartbeat yet."""
    client = make_client()
    csrf = register_login(client)
    child_id = create_child(client, csrf, "Kidsolo")
    enrolled = enroll_device(client, csrf, child_id, name="PC-Solo")
    return client, child_id, enrolled


def partial_url(child_id: str) -> str:
    return f"/partials/children/{child_id}/devices"


def get_html(client: TestClient, path: str) -> str:
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:300]}"
    return r.text


# ---------------------------------------------------------------------------
# GET /: children and devices, isolation
# ---------------------------------------------------------------------------


def test_overview_lists_own_children_and_device_names(world: World) -> None:
    r = world.a.get("/", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    text = Doc(r.text).text
    for name in (NAME_A1, NAME_A2, DEV_A1, DEV_A2):
        assert name in text


def test_overview_never_shows_another_parents_data(world: World) -> None:
    html_a = get_html(world.a, "/")
    assert NAME_B not in html_a
    assert DEV_B not in html_a
    assert world.child_b not in html_a
    assert "parent-b@example.com" not in html_a

    html_b = get_html(world.b, "/")
    assert NAME_B in Doc(html_b).text
    assert DEV_B in Doc(html_b).text
    for leaked in (NAME_A1, NAME_A2, DEV_A1, DEV_A2, world.child_a1, world.child_a2):
        assert leaked not in html_b
    assert "parent-a@example.com" not in html_b


def test_overview_points_the_device_refresh_at_the_partial_of_each_own_child(
    world: World,
) -> None:
    html = get_html(world.a, "/")
    assert partial_url(world.child_a1) in html
    assert partial_url(world.child_a2) in html
    assert partial_url(world.child_b) not in html


def test_overview_without_children_is_ok(clock: FakeNow) -> None:
    client = make_client()
    register_login(client)
    html = get_html(client, "/")
    for bad in ("None", "null", "undefined", "Traceback"):
        assert bad not in Doc(html).text


def test_overview_child_without_devices_is_ok(clock: FakeNow) -> None:
    client = make_client()
    csrf = register_login(client)
    create_child(client, csrf, "Kidnodev")
    html = get_html(client, "/")
    assert "Kidnodev" in Doc(html).text
    assert "None" not in Doc(html).text


def test_overview_without_session_redirects_to_login(clock: FakeNow) -> None:
    client = make_client()
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


def test_overview_session_lasts_12_hours(world: World, clock: FakeNow) -> None:
    clock.advance_ms(SESSION_MS - 60 * SEC)
    assert world.a.get("/", follow_redirects=False).status_code == 200
    clock.advance_ms(120 * SEC)
    r = world.a.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/login"


# ---------------------------------------------------------------------------
# Escaping
# ---------------------------------------------------------------------------


@pytest.fixture
def hostile(clock: FakeNow) -> tuple[TestClient, str]:
    client = make_client()
    csrf = register_login(client)
    child_id = create_child(client, csrf, XSS_CHILD)
    enroll_device(client, csrf, child_id, name=XSS_DEVICE)
    return client, child_id


def test_child_name_with_script_tag_is_escaped_on_overview(
    hostile: tuple[TestClient, str],
) -> None:
    client, _ = hostile
    html = get_html(client, "/")
    assert XSS_CHILD not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    doc = Doc(html)
    # The name is visible as text, and the only <script> elements are external files.
    assert XSS_CHILD in doc.text
    assert doc.script_bodies == [] or all(not b.strip() for b in doc.script_bodies)
    assert all(a.get("src") for a in doc.find("script"))


def test_hostile_names_are_escaped_in_the_device_partial(
    hostile: tuple[TestClient, str],
) -> None:
    client, child_id = hostile
    html = get_html(client, partial_url(child_id))
    assert XSS_DEVICE not in html
    assert "<img" not in html
    assert "&lt;img" in html
    assert "<script" not in html


# ---------------------------------------------------------------------------
# Device state: connected (180 s), locked, minutes, missing data
# ---------------------------------------------------------------------------


def test_partial_connected_window_is_180_seconds(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, child_id, enrolled = solo
    hb(client, enrolled)

    clock.advance_sec(170)
    inside = get_html(client, partial_url(child_id))
    clock.advance_sec(20)  # 190 s after the heartbeat
    outside = get_html(client, partial_url(child_id))

    # Digits are stripped so that a relative "N minutes ago" counter cannot be
    # the difference: what remains is the connected / not connected rendering.
    assert digits_stripped(inside) != digits_stripped(outside)


def test_partial_shows_used_minutes_from_the_last_heartbeat(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, child_id, enrolled = solo
    hb(client, enrolled, quota_sec=37 * 60)
    text = Doc(get_html(client, partial_url(child_id))).text
    assert has_number(text, 37)

    hb(client, enrolled, quota_sec=52 * 60)
    text = Doc(get_html(client, partial_url(child_id))).text
    assert has_number(text, 52)
    assert not has_number(text, 37)


def test_overview_also_shows_used_minutes(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, _, enrolled = solo
    hb(client, enrolled, quota_sec=37 * 60)
    assert has_number(Doc(get_html(client, "/")).text, 37)


def test_used_minutes_do_not_carry_over_past_local_midnight(clock: FakeNow) -> None:
    """7S4: "today" is the local day of the policy timezone (Asia/Ho_Chi_Minh)."""
    clock.set(T_BEFORE_MIDNIGHT)
    client = make_client()
    csrf = register_login(client)
    child_id = create_child(client, csrf, "Kidmidnight")
    enrolled = enroll_device(client, csrf, child_id, name="PC-Midnight")
    hb(client, enrolled, quota_sec=37 * 60)
    assert has_number(Doc(get_html(client, partial_url(child_id))).text, 37)

    clock.advance_sec(20 * 60)  # 00:10 local, next day
    assert not has_number(Doc(get_html(client, partial_url(child_id))).text, 37)


def test_partial_locked_state_is_rendered_differently(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, child_id, enrolled = solo
    hb(client, enrolled, quota_sec=600, locked=False)
    unlocked = get_html(client, partial_url(child_id))
    hb(client, enrolled, quota_sec=600, locked=True)  # same clock, same minutes
    locked = get_html(client, partial_url(child_id))
    hb(client, enrolled, quota_sec=600, locked=False)
    unlocked_again = get_html(client, partial_url(child_id))

    assert locked != unlocked
    assert unlocked_again == unlocked


def test_overview_locked_state_is_rendered_differently(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, _, enrolled = solo
    hb(client, enrolled, quota_sec=600, locked=False)
    unlocked = get_html(client, "/")
    hb(client, enrolled, quota_sec=600, locked=True)
    locked = get_html(client, "/")
    assert locked != unlocked


@pytest.mark.parametrize("path_kind", ["overview", "partial"])
def test_device_with_no_heartbeat_yet_renders_without_placeholders_leaking(
    solo: tuple[TestClient, str, dict[str, Any]], path_kind: str
) -> None:
    client, child_id, _ = solo
    path = "/" if path_kind == "overview" else partial_url(child_id)
    doc = Doc(get_html(client, path))
    assert "PC-Solo" in doc.text
    for bad in ("None", "null", "undefined", "NaN", "Traceback"):
        assert bad not in doc.text


def test_never_seen_device_differs_from_a_connected_one(
    solo: tuple[TestClient, str, dict[str, Any]], clock: FakeNow
) -> None:
    client, child_id, enrolled = solo
    never = digits_stripped(get_html(client, partial_url(child_id)))
    hb(client, enrolled)
    connected = digits_stripped(get_html(client, partial_url(child_id)))
    assert never != connected


# ---------------------------------------------------------------------------
# GET /partials/children/{child_id}/devices
# ---------------------------------------------------------------------------


def test_partial_is_200_for_the_owner_and_lists_only_that_childs_devices(
    world: World,
) -> None:
    r = world.a.get(partial_url(world.child_a1), follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    text = Doc(r.text).text
    assert DEV_A1 in text
    assert DEV_A2 not in text  # device of another child of the same parent
    assert DEV_B not in text


def test_partial_is_a_fragment_not_a_full_page(world: World) -> None:
    html = get_html(world.a, partial_url(world.child_a1))
    assert "<html" not in html.lower()
    assert "<body" not in html.lower()


def test_partial_is_404_for_another_parents_child(world: World) -> None:
    r = world.b.get(partial_url(world.child_a1), follow_redirects=False)
    assert r.status_code == 404
    assert NAME_A1 not in r.text
    assert DEV_A1 not in r.text

    r = world.a.get(partial_url(world.child_b), follow_redirects=False)
    assert r.status_code == 404
    assert DEV_B not in r.text


def test_partial_is_404_for_an_unknown_child(world: World) -> None:
    r = world.a.get(
        partial_url("00000000-0000-4000-8000-000000000000"), follow_redirects=False
    )
    assert r.status_code == 404


def test_partial_without_session_is_401_with_hx_redirect(world: World) -> None:
    anonymous = TestClient(world.a.app)  # type: ignore[attr-defined]
    r = anonymous.get(partial_url(world.child_a1), follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["hx-redirect"] == "/login"
    assert NAME_A1 not in r.text
    assert DEV_A1 not in r.text


def test_partial_after_session_expiry_is_401_with_hx_redirect(
    world: World, clock: FakeNow
) -> None:
    clock.advance_ms(SESSION_MS + 60 * SEC)
    r = world.a.get(partial_url(world.child_a1), follow_redirects=False)
    assert r.status_code == 401
    assert r.headers["hx-redirect"] == "/login"


# ---------------------------------------------------------------------------
# Consent checkbox and /privacy
# ---------------------------------------------------------------------------


def test_overview_has_the_pairing_consent_checkbox(world: World) -> None:
    doc = Doc(get_html(world.a, "/"))
    checkboxes = [a for a in doc.find("input") if a.get("type", "").lower() == "checkbox"]
    assert checkboxes, "no consent checkbox on the overview"
    # It must be tied to a label (id/for, or the input sits inside a <label>).
    labels = doc.find("label")
    assert labels, "consent checkbox has no label"


def test_overview_links_to_privacy(world: World) -> None:
    doc = Doc(get_html(world.a, "/"))
    assert any(a.get("href") == "/privacy" for a in doc.find("a"))


def test_privacy_is_200_without_login(clock: FakeNow) -> None:
    client = make_client()
    r = client.get("/privacy", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert Doc(r.text).text.strip()


def test_privacy_is_200_when_logged_in_too(world: World) -> None:
    assert world.a.get("/privacy", follow_redirects=False).status_code == 200


def test_privacy_page_contains_no_personal_data(world: World) -> None:
    html = get_html(world.a, "/privacy")
    for leaked in (NAME_A1, DEV_A1, "parent-a@example.com", world.child_a1):
        assert leaked not in html


# ---------------------------------------------------------------------------
# Security headers, no inline code, no external URL
# ---------------------------------------------------------------------------


def page_paths(world: World) -> dict[str, str]:
    return {
        "overview": "/",
        "privacy": "/privacy",
        "partial": partial_url(world.child_a1),
    }


@pytest.fixture(params=["overview", "privacy", "partial"])
def page(request: pytest.FixtureRequest, world: World) -> tuple[str, str]:
    """(name, html) of one page, fetched by the logged-in parent A."""
    path = page_paths(world)[request.param]
    return request.param, get_html(world.a, path)


@pytest.mark.parametrize("name", ["overview", "privacy", "partial"])
def test_security_headers_on_every_page(world: World, name: str) -> None:
    r = world.a.get(page_paths(world)[name], follow_redirects=False)
    assert r.status_code == 200
    for header, expected in EXPECTED_HEADERS.items():
        assert r.headers.get(header) == expected, header


def test_security_headers_on_privacy_without_session(clock: FakeNow) -> None:
    r = make_client().get("/privacy", follow_redirects=False)
    for header, expected in EXPECTED_HEADERS.items():
        assert r.headers.get(header) == expected, header


def test_security_headers_on_the_login_redirect(clock: FakeNow) -> None:
    r = make_client().get("/", follow_redirects=False)
    assert r.status_code == 303
    for header, expected in EXPECTED_HEADERS.items():
        assert r.headers.get(header) == expected, header


def test_no_inline_script_or_style(page: tuple[str, str]) -> None:
    _, html = page
    doc = Doc(html)
    for attrs in doc.find("script"):
        assert attrs.get("src"), "inline <script> element"
    assert all(not body.strip() for body in doc.script_bodies), "inline script body"
    assert doc.find("style") == [], "<style> element"
    assert doc.style_bodies == []
    for tag, attrs in doc.tags:
        assert "style" not in attrs, f"style attribute on <{tag}>"
        inline_handlers = [k for k in attrs if k.startswith("on")]
        assert not inline_handlers, f"inline event handler on <{tag}>: {inline_handlers}"
        for value in attrs.values():
            assert not value.lower().startswith("javascript:"), f"javascript: URL on <{tag}>"


def test_no_external_url(page: tuple[str, str]) -> None:
    _, html = page
    assert not re.search(r"https?://", html, re.IGNORECASE)
    for tag, attrs in Doc(html).tags:
        for key in URL_ATTRS & attrs.keys():
            value = attrs[key]
            assert value == "" or value.startswith(("/", "#")), (
                f"<{tag} {key}={value!r}> is not a same-origin relative URL"
            )
            assert not value.startswith("//"), f"<{tag} {key}={value!r}> is protocol-relative"


def test_every_script_and_stylesheet_the_overview_loads_is_local_and_served(
    world: World,
) -> None:
    doc = Doc(get_html(world.a, "/"))
    sources = [a["src"] for a in doc.find("script") if a.get("src")]
    sources += [
        a["href"]
        for a in doc.find("link")
        if a.get("href") and "stylesheet" in a.get("rel", "").lower()
    ]
    assert any(s.endswith("/overview.js") for s in sources), sources
    for src in sources:
        assert src.startswith("/static/"), src
        r = world.a.get(src, follow_redirects=False)
        assert r.status_code == 200, src
        assert r.content, src


# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------


def test_static_overview_js_is_served(clock: FakeNow) -> None:
    client = make_client()  # no login needed for static files
    r = client.get("/static/overview.js", follow_redirects=False)
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]
    assert r.text.strip()
    assert not re.search(r"https?://", r.text), "overview.js must not reference external URLs"


def test_static_htmx_is_local(clock: FakeNow) -> None:
    r = make_client().get("/static/htmx.min.js", follow_redirects=False)
    assert r.status_code == 200
    assert "javascript" in r.headers["content-type"]