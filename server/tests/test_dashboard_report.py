"""Tests for the parent dashboard report pages (CONTRACT 7b purge, 7S7, 7S9, 8).

Covers ``GET /reports``, ``GET /children/{id}/report`` and
``GET /partials/children/{id}/report``: content and duration formats, the day and
week periods, ownership isolation, session handling, escaping, the delete-data
controls, security headers and the "no inline code, no external URL" rule.

Time is controlled by monkeypatching ``app.clock.now_ms`` (parent session: 12 h,
device access token: 15 min). The clock is frozen at ``NOW`` (05:00 UTC, i.e. midday
in Vietnam) and only moves when a test advances it, so all seeded events fall on the
same local day whatever the timezone of the default policy is.
"""

from __future__ import annotations

import itertools
import re
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode, urlparse

import pytest
from fastapi.testclient import TestClient
from httpx import Response

from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

# --------------------------------------------------------------------------- constants

NOW = int(datetime(2026, 3, 7, 5, 0, tzinfo=timezone.utc).timestamp() * 1000)
SECOND = 1000
MINUTE = 60 * SECOND
HOUR = 60 * MINUTE
DAY = 24 * HOUR

PASSWORD = "correct-horse-battery"  # default password of tests.helpers.register_login
EMPTY_TEXT = "Chưa có dữ liệu"
DELETE_BUTTON_TEXT = "Xóa toàn bộ dữ liệu của con tôi"

EXPECTED_CSP = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
EXPECTED_SECURITY_HEADERS = {
    "Content-Security-Policy": EXPECTED_CSP,
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}

KINDS = ["page", "partial"]


# --------------------------------------------------------------------------- clock


class FakeClock:
    """Callable replacement for ``app.clock.now_ms``."""

    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> int:
        return self.now

    def advance(self, ms: int) -> None:
        self.now += ms


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr("app.clock.now_ms", fake)
    return fake


@pytest.fixture
def client(clock: FakeClock) -> Iterator[TestClient]:
    test_client = make_client()
    yield test_client
    test_client.close()


@pytest.fixture
def new_client(client: TestClient) -> Iterator[Callable[[], TestClient]]:
    """Factory of extra clients (own cookie jar) bound to the SAME app and database."""
    made: list[TestClient] = []

    def factory() -> TestClient:
        extra = TestClient(client.app)  # type: ignore[arg-type]
        made.append(extra)
        return extra

    yield factory
    for extra in made:
        extra.close()


# --------------------------------------------------------------------------- HTML scanning


_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "source", "track", "wbr",
}  # fmt: skip


class Scan(HTMLParser):
    """Tiny HTML scanner: tags with attributes, visible text, inline code, button texts."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.inline_script_text: list[str] = []
        self.inline_style_text: list[str] = []
        self.buttons: list[str] = []
        self._chunks: list[str] = []
        self._open: list[str] = []
        self._button_chunks: list[str] | None = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: (v or "") for k, v in attrs}))
        if tag in _VOID_TAGS:
            return
        self._open.append(tag)
        if tag == "button":
            self._button_chunks = []

    def handle_endtag(self, tag: str) -> None:
        if tag in self._open:
            while self._open and self._open.pop() != tag:
                pass
        if tag == "button" and self._button_chunks is not None:
            self.buttons.append(" ".join("".join(self._button_chunks).split()))
            self._button_chunks = None

    def handle_data(self, data: str) -> None:
        if "script" in self._open:
            self.inline_script_text.append(data)
        elif "style" in self._open:
            self.inline_style_text.append(data)
        else:
            self._chunks.extend((" ", data))
            if self._button_chunks is not None:
                self._button_chunks.append(data)

    @property
    def text(self) -> str:
        return " ".join("".join(self._chunks).split())

    def attr_values(self, tag: str, attr: str) -> list[str]:
        return [a[attr] for t, a in self.tags if t == tag and attr in a]


def scan(response: Response) -> Scan:
    return Scan(response.text)


def inline_code_violations(page: Scan) -> list[str]:
    """Everything that breaks 'no inline script or style' (CONTRACT 7S9)."""
    found: list[str] = []
    for tag, attrs in page.tags:
        if tag == "script" and "src" not in attrs:
            found.append("inline <script>")
        if tag == "style":
            found.append("<style> element")
        for name, value in attrs.items():
            if name.lower().startswith("on"):
                found.append(f"<{tag} {name}=...> event handler")
            if name.lower() == "style":
                found.append(f"<{tag} style=...> attribute")
            if value.strip().lower().startswith("javascript:"):
                found.append(f"<{tag} {name}=javascript:...>")
    if any(chunk.strip() for chunk in page.inline_script_text):
        found.append("script body")
    if any(chunk.strip() for chunk in page.inline_style_text):
        found.append("style body")
    return found


_EXTERNAL = re.compile(r"""(?:^|[\s(\"'])(?:https?:)?//""")


def external_url_violations(page: Scan) -> list[str]:
    """Attribute values that point outside the origin (namespace declarations excluded)."""
    found: list[str] = []
    for tag, attrs in page.tags:
        for name, value in attrs.items():
            if name.lower().startswith("xmlns"):
                continue
            if _EXTERNAL.search(value) or "http://" in value or "https://" in value:
                found.append(f"<{tag} {name}={value!r}>")
    return found


def row_has(text: str, label: str, value: str) -> bool:
    """``value`` appears within a short window after ``label`` in the visible text."""
    pattern = re.escape(label) + r".{0,60}?(?<![\d/:.\-])" + re.escape(value) + r"(?!\d)"
    return re.search(pattern, text) is not None


def has_number(text: str, number: int) -> bool:
    """A standalone number (not part of a date, a time or a longer number)."""
    return re.search(rf"(?<![\d/:.\-]){number}(?![\d/:.\-])", text) is not None


def dd_mm(iso_date: str) -> str:
    year, month, day = iso_date.split("-")
    return f"{day}/{month}"


def shows_date(text: str, iso_date: str) -> bool:
    """The date is listed as dd/mm/yyyy (or dd/mm), or as an ISO date."""
    return dd_mm(iso_date) in text or iso_date in text


# --------------------------------------------------------------------------- data builders


@dataclass
class Family:
    """A logged-in parent with one child, one enrolled device and the dates of the week."""

    client: TestClient
    csrf: str
    child_id: str
    enrolled: dict[str, Any]
    dates: list[str]  # the 7 local days ending today, oldest first

    @property
    def today(self) -> str:
        return self.dates[-1]

    @property
    def yesterday(self) -> str:
        return self.dates[-2]


def week_dates(client: TestClient, child_id: str) -> list[str]:
    r = client.get(f"/api/v1/children/{child_id}/reports/summary", params={"period": "week"})
    assert r.status_code == 200, r.text
    dates = [str(day["date"]) for day in r.json()["days"]]
    assert len(dates) == 7
    return dates


def seed_family(
    client: TestClient,
    *,
    email: str = "p@example.com",
    child_name: str = "Bi",
    fingerprint: str = "a" * 64,
    device_name: str = "PC",
) -> Family:
    csrf = register_login(client, email=email)
    child_id = create_child(client, csrf, child_name)
    enrolled = enroll_device(client, csrf, child_id, fingerprint=fingerprint, name=device_name)
    return Family(client, csrf, child_id, enrolled, week_dates(client, child_id))


class Feed:
    """Collects events for one device and posts them through the real API."""

    def __init__(self, client: TestClient, enrolled: dict[str, Any]) -> None:
        self.client = client
        self.enrolled = enrolled
        self._seq = itertools.count(1)
        self._events: list[dict[str, Any]] = []

    def add(
        self,
        type_: str,
        subject: str | None,
        duration_sec: int = 0,
        *,
        days_back: int = 0,
        times: int = 1,
    ) -> None:
        for _ in range(times):
            ts = NOW - days_back * DAY - next(self._seq) * MINUTE  # unique, a minute apart
            self._events.append(
                {
                    "ts": ts,
                    "device_id": self.enrolled["device_id"],
                    "child_id": self.enrolled["child_id"],
                    "type": type_,
                    "subject": subject,
                    "duration_sec": duration_sec,
                    "policy_id": self.enrolled["policy"]["policy_id"],
                }
            )

    def send(self) -> None:
        for start in range(0, len(self._events), 100):
            chunk = self._events[start : start + 100]
            r = self.client.post(
                "/api/v1/events",
                json={"batch_id": str(uuid.uuid4()), "events": chunk},
                headers=bearer(self.enrolled),
            )
            assert r.status_code == 200, r.text
            assert r.json()["accepted"] == len(chunk)
        self._events.clear()


def child_request(client: TestClient, enrolled: dict[str, Any], kind: str, subject: str | None = None) -> str:
    body: dict[str, Any] = {"kind": kind}
    if subject is not None:
        body["subject"] = subject
    r = client.post("/api/v1/requests", json=body, headers=bearer(enrolled))
    assert r.status_code == 201, r.text
    return str(r.json()["request_id"])


def decide(client: TestClient, csrf: str, request_id: str, decision: str, note: str | None = None) -> None:
    body: dict[str, Any] = {"decision": decision}
    if note is not None:
        body["note"] = note
    r = client.post(
        f"/api/v1/requests/{request_id}/decision", json=body, headers=csrf_headers(csrf)
    )
    assert r.status_code == 200, r.text


def seed_activity(family: Family) -> None:
    """Today: apps, domains, blocked events, two requests. Yesterday: one app."""
    feed = Feed(family.client, family.enrolled)
    # Apps: chrome.exe is split over two sessions (3000 + 725 = 3725 s = 1 h 2 min).
    feed.add("app_start", "chrome.exe")
    feed.add("app_stop", "chrome.exe", 3000)
    feed.add("app_stop", "chrome.exe", 725)
    feed.add("app_stop", "word.exe", 600)  # 10 min
    feed.add("app_stop", "sec59.exe", 59)  # under a minute
    feed.add("app_stop", "sec60.exe", 60)  # 1 min
    feed.add("app_stop", "sec119.exe", 119)  # floored to 1 min
    feed.add("app_stop", "zero.exe", 0)  # zero totals are omitted (7S7)
    # Domains: one domain_query event per visit.
    feed.add("domain_query", "youtube.com", times=3)
    feed.add("domain_query", "khanacademy.org", times=2)
    # Blocked events.
    feed.add("blocked_app", "roblox.exe", times=17)
    feed.add("blocked_domain", "tiktok.com", times=23)
    # Yesterday.
    feed.add("app_stop", "yesterday.exe", 900, days_back=1)
    feed.send()
    # Requests: one denied with a note, one pending.
    denied = child_request(family.client, family.enrolled, "unblock_site", "example-unblock.org")
    decide(family.client, family.csrf, denied, "denied", "Finish homework first")
    child_request(family.client, family.enrolled, "more_time")


@pytest.fixture
def family(client: TestClient) -> Family:
    fam = seed_family(client)
    seed_activity(fam)
    return fam


# --------------------------------------------------------------------------- request helpers


def report_path(kind: str, child_id: str) -> str:
    if kind == "page":
        return f"/children/{child_id}/report"
    return f"/partials/children/{child_id}/report"


def fetch(client: TestClient, kind: str, child_id: str, **query: str) -> Response:
    path = report_path(kind, child_id)
    if query:
        path += "?" + urlencode(query)
    return client.get(path, follow_redirects=False)


def assert_redirect(response: Response, path: str) -> None:
    assert response.status_code == 303, response.text
    assert urlparse(response.headers["location"]).path == path


def assert_ok_html(response: Response) -> None:
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")


# --------------------------------------------------------------------------- GET /reports


def test_reports_index_redirects_to_first_child(client: TestClient, clock: FakeClock) -> None:
    csrf = register_login(client)
    first = create_child(client, csrf, "Bi")
    clock.advance(SECOND)  # distinct creation times
    create_child(client, csrf, "Mai")
    r = client.get("/reports", follow_redirects=False)
    assert_redirect(r, f"/children/{first}/report")


def test_reports_index_only_considers_own_children(
    client: TestClient, new_client: Callable[[], TestClient], clock: FakeClock
) -> None:
    csrf = register_login(client)
    mine = create_child(client, csrf, "Bi")
    clock.advance(SECOND)
    other = new_client()
    other_csrf = register_login(other, email="other@example.com")
    theirs = create_child(other, other_csrf, "Zed")
    assert_redirect(client.get("/reports", follow_redirects=False), f"/children/{mine}/report")
    assert_redirect(other.get("/reports", follow_redirects=False), f"/children/{theirs}/report")


def test_reports_index_without_children_is_a_page_not_a_redirect(client: TestClient) -> None:
    register_login(client)
    r = client.get("/reports", follow_redirects=False)
    assert_ok_html(r)


# --------------------------------------------------------------------------- day report


def _day_query(variant: str, family: Family) -> dict[str, str]:
    if variant == "default":
        return {}
    if variant == "explicit":
        return {"period": "day"}
    return {"period": "day", "date": family.today}


@pytest.mark.parametrize("variant", ["default", "explicit", "dated"])
@pytest.mark.parametrize("kind", KINDS)
def test_day_report_apps_and_durations(family: Family, kind: str, variant: str) -> None:
    r = fetch(family.client, kind, family.child_id, **_day_query(variant, family))
    assert_ok_html(r)
    text = scan(r).text
    # chrome.exe summed over two sessions: 3725 s -> "<h> giờ <m> phút".
    assert row_has(text, "chrome.exe", "1 giờ 2 phút"), text
    # "<m> phút", floored minutes.
    assert row_has(text, "word.exe", "10 phút"), text
    assert row_has(text, "sec60.exe", "1 phút"), text
    assert row_has(text, "sec119.exe", "1 phút"), text
    # "dưới 1 phút".
    assert row_has(text, "sec59.exe", "dưới 1 phút"), text
    # Largest first.
    assert text.index("chrome.exe") < text.index("word.exe")
    assert text.index("word.exe") < text.index("sec119.exe")
    # Zero totals are omitted; other days do not leak into a day report.
    assert "zero.exe" not in text
    assert "yesterday.exe" not in text
    # The day itself is shown.
    assert shows_date(text, family.today), text


@pytest.mark.parametrize("kind", KINDS)
def test_day_report_domains_blocked_counts_and_requests(family: Family, kind: str) -> None:
    r = fetch(family.client, kind, family.child_id, period="day")
    assert_ok_html(r)
    text = scan(r).text
    assert row_has(text, "youtube.com", "3"), text
    assert row_has(text, "khanacademy.org", "2"), text
    assert text.index("youtube.com") < text.index("khanacademy.org")
    # Blocked counts (17 blocked apps, 23 blocked domains).
    assert has_number(text, 17), text
    assert has_number(text, 23), text
    # Requests of the child: subject and the parent's response note.
    assert "example-unblock.org" in text
    assert "Finish homework first" in text


@pytest.mark.parametrize("kind", KINDS)
def test_date_parameter_selects_the_day(family: Family, kind: str) -> None:
    r = fetch(family.client, kind, family.child_id, period="day", date=family.yesterday)
    assert_ok_html(r)
    text = scan(r).text
    assert row_has(text, "yesterday.exe", "15 phút"), text
    assert "chrome.exe" not in text
    assert "youtube.com" not in text
    assert shows_date(text, family.yesterday)


@pytest.mark.parametrize("kind", KINDS)
def test_day_without_data_shows_placeholders(family: Family, kind: str) -> None:
    r = fetch(family.client, kind, family.child_id, period="day", date="2020-01-01")
    assert_ok_html(r)
    text = scan(r).text
    assert EMPTY_TEXT in text
    for name in ("chrome.exe", "yesterday.exe", "youtube.com"):
        assert name not in text


@pytest.mark.parametrize("kind", KINDS)
def test_new_child_shows_placeholders_and_zero_duration(client: TestClient, kind: str) -> None:
    fam = seed_family(client)  # no activity at all
    r = fetch(client, kind, fam.child_id)
    assert_ok_html(r)
    text = scan(r).text
    # Apps, domains and requests are all empty lists.
    assert text.count(EMPTY_TEXT) >= 3, text
    # "0 phút" as its own duration (not the tail of "10 phút", "20 phút", ...).
    assert re.search(r"(?<!\d)0 phút", text), text


# --------------------------------------------------------------------------- week report


@pytest.mark.parametrize("kind", KINDS)
def test_week_report_lists_seven_dates_and_totals(client: TestClient, kind: str) -> None:
    fam = seed_family(client)
    feed = Feed(client, fam.enrolled)
    for k in range(7):  # the 7 days ending today
        feed.add("app_stop", "chrome.exe", 300 * (k + 1), days_back=k)
        feed.add("domain_query", "youtube.com", days_back=k)
    feed.add("app_stop", "outside.exe", 6000, days_back=7)  # one day before the window
    feed.send()
    child_request(client, fam.enrolled, "unblock_site", "weekly-request.org")

    r = fetch(client, kind, fam.child_id, period="week")
    assert_ok_html(r)
    text = scan(r).text
    assert len(fam.dates) == 7 and len(set(fam.dates)) == 7
    for iso in fam.dates:
        assert shows_date(text, iso), f"{iso} missing from the week view: {text}"
    before_window = (date.fromisoformat(fam.dates[0]) - timedelta(days=1)).isoformat()
    assert not shows_date(text, before_window), "an 8th date is listed"
    # 300 + 600 + ... + 2100 = 8400 s = 2 h 20 min; the event outside the window is ignored.
    assert row_has(text, "chrome.exe", "2 giờ 20 phút"), text
    assert "outside.exe" not in text
    assert row_has(text, "youtube.com", "7"), text
    assert "weekly-request.org" in text


@pytest.mark.parametrize("kind", KINDS)
def test_week_report_with_explicit_date_ends_on_that_date(family: Family, kind: str) -> None:
    r = fetch(family.client, kind, family.child_id, period="week", date=family.yesterday)
    assert_ok_html(r)
    text = scan(r).text
    window = [d for d in family.dates[:-1]]  # 6 known dates ending yesterday
    for iso in window:
        assert shows_date(text, iso), text
    # The window ends yesterday: yesterday's app counts, today's apps do not.
    assert "yesterday.exe" in text
    assert "chrome.exe" not in text


# --------------------------------------------------------------------------- invalid input


INVALID_QUERIES = [
    {"period": "month"},
    {"period": "DAY"},
    {"period": "week", "date": "2026-02-30"},
    {"date": "2026-13-01"},
    {"date": "07-03-2026"},
    {"date": "2026-3-7"},
    {"date": "garbage"},
    {"period": "day", "date": "<script>alert(9)</script>"},
    {"period": "<script>alert(9)</script>"},
]


@pytest.mark.parametrize("query", INVALID_QUERIES, ids=lambda q: urlencode(q))
@pytest.mark.parametrize("kind", KINDS)
def test_invalid_period_or_date_is_422_html(family: Family, kind: str, query: dict[str, str]) -> None:
    r = fetch(family.client, kind, family.child_id, **query)
    assert r.status_code == 422, r.text
    assert r.headers["content-type"].startswith("text/html")
    assert r.text.strip()
    assert "<script>alert(9)" not in r.text  # never reflected unescaped
    for header, value in EXPECTED_SECURITY_HEADERS.items():
        assert r.headers.get(header) == value, header


@pytest.mark.parametrize("kind", KINDS)
def test_valid_queries_are_accepted(family: Family, kind: str) -> None:
    for query in (
        {},
        {"period": "day"},
        {"period": "week"},
        {"period": "day", "date": family.today},
        {"period": "week", "date": family.today},
        {"date": "2020-01-01"},
    ):
        r = fetch(family.client, kind, family.child_id, **query)
        assert r.status_code == 200, (query, r.text)


# --------------------------------------------------------------------------- isolation


@pytest.fixture
def other_family(client: TestClient, new_client: Callable[[], TestClient], family: Family) -> Family:
    """A second parent, on the same app, with a child that has recognisable data."""
    other = new_client()
    fam = seed_family(
        other,
        email="other@example.com",
        child_name="ZedSecretChild",
        fingerprint="b" * 64,
        device_name="OtherPC",
    )
    feed = Feed(other, fam.enrolled)
    feed.add("app_stop", "secretapp.exe", 5000)
    feed.add("domain_query", "secret-domain.org", times=4)
    feed.send()
    child_request(other, fam.enrolled, "unblock_site", "secret-unblock.org")
    return fam


@pytest.mark.parametrize("kind", KINDS)
def test_another_parents_child_is_404(family: Family, other_family: Family, kind: str) -> None:
    r = fetch(family.client, kind, other_family.child_id)
    assert r.status_code == 404
    r = fetch(family.client, kind, other_family.child_id, period="week")
    assert r.status_code == 404
    r = fetch(other_family.client, kind, family.child_id)
    assert r.status_code == 404


@pytest.mark.parametrize("kind", KINDS)
def test_unknown_child_is_404(family: Family, kind: str) -> None:
    assert fetch(family.client, kind, str(uuid.uuid4())).status_code == 404


@pytest.mark.parametrize("period", ["day", "week"])
@pytest.mark.parametrize("kind", KINDS)
def test_other_childs_data_never_appears(
    family: Family, other_family: Family, kind: str, period: str
) -> None:
    mine = fetch(family.client, kind, family.child_id, period=period)
    assert_ok_html(mine)
    for secret in (
        "secretapp.exe",
        "secret-domain.org",
        "secret-unblock.org",
        "ZedSecretChild",
        other_family.child_id,
        other_family.enrolled["device_id"],
    ):
        assert secret not in mine.text, secret
    assert "chrome.exe" in mine.text or period == "week"

    theirs = fetch(other_family.client, kind, other_family.child_id, period=period)
    assert_ok_html(theirs)
    assert "secretapp.exe" in theirs.text
    assert "secret-domain.org" in theirs.text
    for private in ("chrome.exe", "youtube.com", "example-unblock.org", family.child_id):
        assert private not in theirs.text, private


# --------------------------------------------------------------------------- session handling


def test_pages_without_session_redirect_to_login(
    family: Family, new_client: Callable[[], TestClient]
) -> None:
    anon = new_client()
    assert_redirect(anon.get("/reports", follow_redirects=False), "/login")
    assert_redirect(fetch(anon, "page", family.child_id), "/login")
    assert_redirect(fetch(anon, "page", family.child_id, period="week"), "/login")


def test_partial_without_session_is_401_with_hx_redirect(
    family: Family, new_client: Callable[[], TestClient]
) -> None:
    anon = new_client()
    r = fetch(anon, "partial", family.child_id)
    assert r.status_code == 401
    assert urlparse(r.headers["HX-Redirect"]).path == "/login"


def test_pages_after_logout_redirect_to_login(family: Family) -> None:
    r = family.client.post("/api/v1/auth/logout", headers=csrf_headers(family.csrf))
    assert r.status_code == 204, r.text
    assert_redirect(family.client.get("/reports", follow_redirects=False), "/login")
    assert_redirect(fetch(family.client, "page", family.child_id), "/login")
    r = fetch(family.client, "partial", family.child_id)
    assert r.status_code == 401
    assert urlparse(r.headers["HX-Redirect"]).path == "/login"


def test_session_is_still_valid_just_before_12_hours(family: Family, clock: FakeClock) -> None:
    clock.advance(12 * HOUR - MINUTE)
    assert_ok_html(fetch(family.client, "page", family.child_id))
    assert_ok_html(fetch(family.client, "partial", family.child_id))


def test_session_expires_after_12_hours(family: Family, clock: FakeClock) -> None:
    clock.advance(12 * HOUR + SECOND)
    assert_redirect(family.client.get("/reports", follow_redirects=False), "/login")
    assert_redirect(fetch(family.client, "page", family.child_id), "/login")
    r = fetch(family.client, "partial", family.child_id)
    assert r.status_code == 401
    assert urlparse(r.headers["HX-Redirect"]).path == "/login"


# --------------------------------------------------------------------------- escaping

HOSTILE_CHILD = "<img src=x onerror=alert(5)>"
HOSTILE_DEVICE = "<iframe src=//evil.example></iframe>"
HOSTILE_APP = "<script>alert(1)</script>.exe"
HOSTILE_DOMAIN = "<svg onload=alert(2)>.example"
HOSTILE_SUBJECT = "<b onmouseover=alert(3)>evil.org"
HOSTILE_NOTE = "<script>alert(4)</script>"
RAW_FRAGMENTS = [
    "<script>alert",
    "<img src=x",
    "<iframe",
    "<svg onload",
    "<b onmouseover",
]


@pytest.fixture
def hostile_family(client: TestClient) -> Family:
    """Free text the API accepts (child name, device name, response note) is hostile;
    event and request subjects are valid, because the API rejects anything else."""
    fam = seed_family(client, child_name=HOSTILE_CHILD, device_name=HOSTILE_DEVICE)
    feed = Feed(client, fam.enrolled)
    feed.add("app_stop", "valid-app.exe", 600)
    feed.add("domain_query", "valid-domain.org", times=2)
    feed.send()
    request_id = child_request(client, fam.enrolled, "unblock_site", "valid-request.org")
    decide(client, fam.csrf, request_id, "denied", HOSTILE_NOTE)
    return fam


@pytest.mark.parametrize("period", ["day", "week"])
@pytest.mark.parametrize("kind", KINDS)
def test_hostile_values_are_escaped(hostile_family: Family, kind: str, period: str) -> None:
    r = fetch(hostile_family.client, kind, hostile_family.child_id, period=period)
    assert_ok_html(r)
    for fragment in RAW_FRAGMENTS:
        assert fragment not in r.text, fragment
    page = scan(r)
    assert inline_code_violations(page) == []
    assert "iframe" not in {tag for tag, _ in page.tags}
    # The hostile strings are shown, as text.
    # Valid subjects are listed; the hostile free text below is shown as text.
    assert "valid-app.exe" in r.text
    assert "valid-domain.org" in r.text
    assert "valid-request.org" in r.text
    assert "&lt;script&gt;alert(4)&lt;/script&gt;" in r.text  # response note
    if kind == "page":
        assert "&lt;img src=x onerror=alert(5)&gt;" in r.text  # child name


# --------------------------------------------------------------------------- delete-data controls


def test_page_has_delete_button_and_password_input(family: Family) -> None:
    r = fetch(family.client, "page", family.child_id)
    assert_ok_html(r)
    page = scan(r)
    assert DELETE_BUTTON_TEXT in page.buttons
    assert any(t == "input" and a.get("type") == "password" for t, a in page.tags)
 
 
@pytest.mark.parametrize(
    ("event_type", "subject"),
    [
        ("app_stop", HOSTILE_APP),
        ("blocked_app", HOSTILE_APP),
        ("domain_query", HOSTILE_DOMAIN),
        ("blocked_domain", HOSTILE_DOMAIN),
    ],
)
def test_hostile_event_subject_is_rejected_and_not_stored(
    hostile_family: Family, event_type: str, subject: str
) -> None:
    feed = Feed(hostile_family.client, hostile_family.enrolled)
    feed.add(event_type, subject, 600 if event_type == "app_stop" else 0)
    r = hostile_family.client.post(
        "/api/v1/events",
        json={"batch_id": str(uuid.uuid4()), "events": feed._events},
        headers=bearer(hostile_family.enrolled),
    )
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"
    for kind in KINDS:
        page = fetch(hostile_family.client, kind, hostile_family.child_id, period="week")
        assert_ok_html(page)
        assert "alert(1)" not in page.text and "alert(2)" not in page.text


def test_hostile_request_subject_is_rejected(hostile_family: Family) -> None:
    r = hostile_family.client.post(
        "/api/v1/requests",
        json={"kind": "unblock_site", "subject": HOSTILE_SUBJECT},
        headers=bearer(hostile_family.enrolled),
    )
    assert r.status_code == 422, r.text
    page = fetch(hostile_family.client, "page", hostile_family.child_id)
    assert "alert(3)" not in page.text

 
 # --------------------------------------------------------------------------- delete-data controls


def test_purge_through_the_api_empties_the_report(family: Family) -> None:
    before = fetch(family.client, "page", family.child_id, period="week")
    assert "chrome.exe" in before.text or "yesterday.exe" in before.text

    r = family.client.post(
        f"/api/v1/children/{family.child_id}/purge",
        json={"password": PASSWORD},
        headers=csrf_headers(family.csrf),
    )
    assert r.status_code == 200, r.text

    for kind in KINDS:
        for period in ("day", "week"):
            r = fetch(family.client, kind, family.child_id, period=period)
            assert_ok_html(r)
            text = scan(r).text
            assert text.count(EMPTY_TEXT) >= 3, (kind, period, text)
            for gone in (
                "chrome.exe",
                "word.exe",
                "yesterday.exe",
                "youtube.com",
                "khanacademy.org",
                "example-unblock.org",
                "Finish homework first",
            ):
                assert gone not in text, (kind, period, gone)
            assert not has_number(text, 17), (kind, period)
            assert not has_number(text, 23), (kind, period)
    # The child itself is kept (children/devices/policies are not purged, CONTRACT 7b).
    assert "Bi" in fetch(family.client, "page", family.child_id).text


# --------------------------------------------------------------------------- headers, inline code, static


def _html_responses(family: Family, anon: TestClient) -> list[tuple[str, Response]]:
    return [
        ("page 200", fetch(family.client, "page", family.child_id)),
        ("page week 200", fetch(family.client, "page", family.child_id, period="week")),
        ("partial 200", fetch(family.client, "partial", family.child_id)),
        ("page 422", fetch(family.client, "page", family.child_id, period="month")),
        ("partial 422", fetch(family.client, "partial", family.child_id, date="nope")),
        ("reports redirect to child", family.client.get("/reports", follow_redirects=False)),
        ("page redirect to login", fetch(anon, "page", family.child_id)),
    ]


def test_security_headers_on_every_report_response(
    family: Family, new_client: Callable[[], TestClient]
) -> None:
    for label, response in _html_responses(family, new_client()):
        for header, value in EXPECTED_SECURITY_HEADERS.items():
            assert response.headers.get(header) == value, f"{label}: {header}"


@pytest.mark.parametrize("kind", KINDS)
def test_no_inline_script_or_style_and_no_external_url(family: Family, kind: str) -> None:
    for period in ("day", "week"):
        r = fetch(family.client, kind, family.child_id, period=period)
        assert_ok_html(r)
        page = scan(r)
        assert inline_code_violations(page) == [], (kind, period)
        assert external_url_violations(page) == [], (kind, period)
        for src in page.attr_values("script", "src"):
            assert src.startswith("/static/"), src
        for href in page.attr_values("link", "href"):
            assert href.startswith("/static/"), href


def test_full_page_loads_only_served_local_scripts(family: Family) -> None:
    r = fetch(family.client, "page", family.child_id)
    assert_ok_html(r)
    sources = scan(r).attr_values("script", "src")
    assert "/static/report.js" in sources, sources
    for src in sources:
        served = family.client.get(src)
        assert served.status_code == 200, src
        assert "html" not in served.headers["content-type"], src


def test_report_js_is_served(client: TestClient, new_client: Callable[[], TestClient]) -> None:
    for who in (client, new_client()):  # static files need no session
        r = who.get("/static/report.js")
        assert r.status_code == 200
        assert r.content.strip()
        assert "javascript" in r.headers["content-type"]