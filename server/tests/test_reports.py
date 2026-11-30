"""Tests of the parent reports (CONTRACT 7S7) and the heartbeat fields they show (7S4)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

import tests.helpers
from app import clock as app_clock
from app.db import make_engine
from app.models.tables import Device
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

TZ_NAME = "Asia/Ho_Chi_Minh"
TZ = ZoneInfo(TZ_NAME)
EMAIL = "p@example.com"
PASSWORD = "correct-horse-battery"
API = "/api/v1"


def local_ms(day: str, hour: int = 0, minute: int = 0, second: int = 0, ms: int = 0) -> int:
    """Epoch milliseconds of a local wall time in the policy timezone."""
    local = datetime.fromisoformat(day).replace(
        hour=hour, minute=minute, second=second, tzinfo=TZ
    )
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (local - epoch) // timedelta(milliseconds=1) + ms


TODAY = "2026-11-30"
NOON_TODAY = local_ms(TODAY, 12)
WEEK = [f"2026-11-{day}" for day in range(24, 31)]


@dataclass
class FakeNow:
    """Mutable value returned by the patched ``app.clock.now_ms``."""

    ms: int


@dataclass
class Family:
    """One logged-in parent with one child."""

    client: TestClient
    csrf: str
    child_id: str


@pytest.fixture
def now(monkeypatch: pytest.MonkeyPatch) -> FakeNow:
    fake = FakeNow(NOON_TODAY)
    monkeypatch.setattr(app_clock, "now_ms", lambda: fake.ms)
    return fake


@pytest.fixture
def engines(monkeypatch: pytest.MonkeyPatch) -> list[Engine]:
    """Capture the in-memory engine that ``make_client`` creates."""
    created: list[Engine] = []

    def capture(url: str) -> Engine:
        engine = make_engine(url)
        created.append(engine)
        return engine

    monkeypatch.setattr(tests.helpers, "make_engine", capture)
    return created


def new_family() -> Family:
    client = make_client()
    csrf = register_login(client, EMAIL, PASSWORD)
    return Family(client, csrf, create_child(client, csrf))


def add_device(
    family: Family, child_id: str | None = None, fingerprint: str = "a", name: str = "PC"
) -> dict[str, Any]:
    return enroll_device(
        family.client,
        family.csrf,
        child_id or family.child_id,
        fingerprint=fingerprint * 64,
        name=name,
    )


def relogin(family: Family) -> None:
    """New parent session, needed after moving the clock past the 12 h lifetime."""
    r = family.client.post(f"{API}/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 200, r.text
    family.csrf = str(r.json()["csrf_token"])


def event(
    device: dict[str, Any], type_: str, ts: int, subject: str | None = None, duration_sec: int = 0
) -> dict[str, Any]:
    return {
        "ts": ts,
        "device_id": device["device_id"],
        "child_id": device["child_id"],
        "type": type_,
        "subject": subject,
        "duration_sec": duration_sec,
        "policy_id": device["policy"]["policy_id"],
    }


def app_stop(device: dict[str, Any], ts: int, exe: str, sec: int) -> dict[str, Any]:
    return event(device, "app_stop", ts, exe, sec)


def send(family: Family, device: dict[str, Any], events: Sequence[dict[str, Any]]) -> None:
    r = family.client.post(
        f"{API}/events",
        json={"batch_id": str(uuid.uuid4()), "events": list(events)},
        headers=bearer(device),
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"accepted": len(events), "duplicate": False}


def heartbeat(
    family: Family,
    device: dict[str, Any],
    quota_used_sec: int,
    locked: bool,
    agent_version: str = "1.0.0",
) -> None:
    r = family.client.post(
        f"{API}/heartbeat",
        json={
            "policy_version": device["policy"]["version"],
            "quota_used_sec": quota_used_sec,
            "locked": locked,
            "agent_version": agent_version,
            "command_results": [],
        },
        headers=bearer(device),
    )
    assert r.status_code == 200, r.text


def summary(family: Family, child_id: str | None = None, **params: str) -> dict[str, Any]:
    r = family.client.get(
        f"{API}/children/{child_id or family.child_id}/reports/summary", params=params
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def request_page(family: Family, child_id: str | None = None, **params: int) -> dict[str, Any]:
    r = family.client.get(
        f"{API}/children/{child_id or family.child_id}/reports/requests", params=params
    )
    assert r.status_code == 200, r.text
    return dict(r.json())


def devices_by_id(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["device_id"]: item for item in report["devices"]}


def usage_days(dates: Sequence[str], usage: dict[str, int]) -> list[dict[str, Any]]:
    return [{"date": day, "usage_sec": usage.get(day, 0)} for day in dates]


# --------------------------------------------------------------------------- #
# Shape, periods and day boundaries
# --------------------------------------------------------------------------- #


def test_empty_summary_defaults_to_today(now: FakeNow) -> None:
    family = new_family()

    assert summary(family) == {
        "child_id": family.child_id,
        "timezone": TZ_NAME,
        "period": "day",
        "from_date": TODAY,
        "to_date": TODAY,
        "days": [{"date": TODAY, "usage_sec": 0}],
        "top_apps": [],
        "top_domains": [],
        "blocked": {"apps": 0, "domains": 0},
        "devices": [],
    }


def test_empty_week_lists_every_day_oldest_first(now: FakeNow) -> None:
    family = new_family()

    report = summary(family, period="week")

    assert report["period"] == "week"
    assert (report["from_date"], report["to_date"]) == (WEEK[0], TODAY)
    assert report["days"] == usage_days(WEEK, {})


def test_default_date_is_the_local_day_not_the_utc_day(now: FakeNow) -> None:
    now.ms = local_ms(TODAY, 0, 30)  # still 2026-11-29 in UTC
    family = new_family()
    device = add_device(family)
    send(family, device, [app_stop(device, local_ms(TODAY, 0, 10), "a.exe", 60)])

    report = summary(family)

    assert report["to_date"] == TODAY
    assert report["days"] == [{"date": TODAY, "usage_sec": 60}]


def test_events_around_local_midnight_fall_on_the_right_day(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    send(
        family,
        device,
        [
            app_stop(device, local_ms("2026-11-27", 23, 59, 59, 999), "before.exe", 100),
            app_stop(device, local_ms("2026-11-28"), "first.exe", 20),
            app_stop(device, local_ms("2026-11-28", 23, 59, 59, 999), "last.exe", 3),
            app_stop(device, local_ms("2026-11-29"), "after.exe", 4000),
            event(device, "blocked_app", local_ms("2026-11-27", 23, 59, 59, 999), "x.exe"),
            event(device, "blocked_app", local_ms("2026-11-28"), "x.exe"),
            event(device, "domain_query", local_ms("2026-11-28", 23, 59, 59, 999), "in.com"),
            event(device, "domain_query", local_ms("2026-11-29"), "out.com"),
        ],
    )

    report = summary(family, date="2026-11-28")

    assert (report["from_date"], report["to_date"]) == ("2026-11-28", "2026-11-28")
    assert report["days"] == [{"date": "2026-11-28", "usage_sec": 23}]
    assert report["top_apps"] == [
        {"subject": "first.exe", "duration_sec": 20},
        {"subject": "last.exe", "duration_sec": 3},
    ]
    assert report["top_domains"] == [{"subject": "in.com", "count": 1}]
    assert report["blocked"] == {"apps": 1, "domains": 0}
    assert summary(family, date="2026-11-27")["days"][0]["usage_sec"] == 100
    assert summary(family, date="2026-11-29")["days"][0]["usage_sec"] == 4000


def test_week_covers_seven_local_days_ending_on_date(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    send(
        family,
        device,
        [
            app_stop(device, local_ms("2026-11-23", 23, 59, 59, 999), "old.exe", 1000),
            app_stop(device, local_ms("2026-11-24"), "a.exe", 10),
            app_stop(device, local_ms("2026-11-27", 9), "a.exe", 20),
            app_stop(device, local_ms("2026-11-27", 23, 59, 59, 999), "a.exe", 5),
            app_stop(device, local_ms(TODAY, 23, 59, 59, 999), "a.exe", 40),
            app_stop(device, local_ms("2026-12-01"), "new.exe", 2000),
            event(device, "blocked_domain", local_ms("2026-11-23", 23, 59, 59, 999), "b.com"),
            event(device, "blocked_domain", local_ms("2026-11-24"), "b.com"),
            event(device, "blocked_domain", local_ms("2026-12-01"), "b.com"),
        ],
    )

    report = summary(family, period="week", date=TODAY)

    assert (report["from_date"], report["to_date"]) == (WEEK[0], TODAY)
    assert report["days"] == usage_days(
        WEEK, {"2026-11-24": 10, "2026-11-27": 25, TODAY: 40}
    )
    assert report["top_apps"] == [{"subject": "a.exe", "duration_sec": 75}]
    assert report["blocked"] == {"apps": 0, "domains": 1}


# --------------------------------------------------------------------------- #
# Aggregates
# --------------------------------------------------------------------------- #


def test_only_app_stop_counts_as_usage_and_zero_totals_are_omitted(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    ts = local_ms(TODAY, 9)
    send(
        family,
        device,
        [
            app_stop(device, ts, "used.exe", 30),
            app_stop(device, ts + 1, "used.exe", 12),
            app_stop(device, ts + 2, "zero.exe", 0),
            app_stop(device, ts + 3, "zero.exe", 0),
            event(device, "app_start", ts + 4, "started.exe"),
            event(device, "quota_warning", ts + 5, None, 600),
            event(device, "override_granted", ts + 6, "add_time", 900),
        ],
    )

    report = summary(family)

    assert report["days"] == [{"date": TODAY, "usage_sec": 42}]
    assert report["top_apps"] == [{"subject": "used.exe", "duration_sec": 42}]


def test_top_apps_limit_order_and_ties(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    ts = local_ms(TODAY, 9)
    totals = {
        "big.exe": 500,
        "tie-b.exe": 400,
        "tie-a.exe": 400,
        "c.exe": 300,
        "d.exe": 290,
        "e.exe": 280,
        "f.exe": 270,
        "g.exe": 260,
        "h.exe": 250,
        "cut-b.exe": 100,  # ties with cut-a.exe for the tenth place
        "cut-a.exe": 100,
        "small.exe": 1,
    }
    events: list[dict[str, Any]] = []
    for exe, total in reversed(list(totals.items())):
        # Two sessions per app: the ranking must use the sum.
        events.append(app_stop(device, ts + len(events), exe, total // 2))
        events.append(app_stop(device, ts + len(events), exe, total - total // 2))
    send(family, device, events)

    report = summary(family)

    expected = [
        "big.exe",
        "tie-a.exe",
        "tie-b.exe",
        "c.exe",
        "d.exe",
        "e.exe",
        "f.exe",
        "g.exe",
        "h.exe",
        "cut-a.exe",
    ]
    assert report["top_apps"] == [
        {"subject": exe, "duration_sec": totals[exe]} for exe in expected
    ]
    # usage_sec covers every app, not only the top 10.
    assert report["days"][0]["usage_sec"] == sum(totals.values())


def test_top_domains_counts_limit_order_and_ties(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    ts = local_ms(TODAY, 9)
    counts = {
        "big.com": 12,
        "tie-b.com": 11,
        "tie-a.com": 11,
        "c.com": 9,
        "d.com": 8,
        "e.com": 7,
        "f.com": 6,
        "g.com": 5,
        "h.com": 4,
        "cut-b.com": 2,  # ties with cut-a.com for the tenth place
        "cut-a.com": 2,
        "small.com": 1,
    }
    events: list[dict[str, Any]] = []
    for domain, count in reversed(list(counts.items())):
        for _ in range(count):
            events.append(event(device, "domain_query", ts + len(events), domain))
    # Blocked hits are not domain queries.
    for _ in range(20):
        events.append(event(device, "blocked_domain", ts + len(events), "blocked.com"))
    send(family, device, events)

    report = summary(family)

    expected = [
        "big.com",
        "tie-a.com",
        "tie-b.com",
        "c.com",
        "d.com",
        "e.com",
        "f.com",
        "g.com",
        "h.com",
        "cut-a.com",
    ]
    assert report["top_domains"] == [
        {"subject": domain, "count": counts[domain]} for domain in expected
    ]
    assert report["blocked"] == {"apps": 0, "domains": 20}
    assert report["top_apps"] == []


def test_blocked_counts_events(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    ts = local_ms(TODAY, 9)
    send(
        family,
        device,
        [
            event(device, "blocked_app", ts, "game.exe"),
            event(device, "blocked_app", ts + 1, "game.exe"),
            event(device, "blocked_app", ts + 2, "other.exe"),
            event(device, "blocked_domain", ts + 3, "b.com"),
            event(device, "blocked_domain", ts + 4, "b.com"),
        ],
    )

    assert summary(family)["blocked"] == {"apps": 3, "domains": 2}


def test_devices_of_one_child_are_summed_and_other_children_excluded(now: FakeNow) -> None:
    family = new_family()
    first = add_device(family, fingerprint="a", name="PC")
    second = add_device(family, fingerprint="b", name="Laptop")
    other_child = create_child(family.client, family.csrf, "Na")
    other = add_device(family, other_child, fingerprint="c", name="Other")
    ts = local_ms(TODAY, 9)
    for device, seconds in ((first, 100), (second, 50)):
        send(
            family,
            device,
            [
                app_stop(device, ts, "shared.exe", seconds),
                event(device, "domain_query", ts, "shared.com"),
                event(device, "blocked_app", ts, "game.exe"),
                event(device, "blocked_domain", ts, "b.com"),
            ],
        )
    send(
        family,
        other,
        [
            app_stop(other, ts, "secret.exe", 7000),
            app_stop(other, ts + 1, "shared.exe", 8000),
            event(other, "domain_query", ts, "secret.com"),
            event(other, "blocked_app", ts, "game.exe"),
            event(other, "blocked_domain", ts, "b.com"),
        ],
    )
    heartbeat(family, other, 15000, True)

    report = summary(family)

    assert report["days"] == [{"date": TODAY, "usage_sec": 150}]
    assert report["top_apps"] == [{"subject": "shared.exe", "duration_sec": 150}]
    assert report["top_domains"] == [{"subject": "shared.com", "count": 2}]
    assert report["blocked"] == {"apps": 2, "domains": 2}
    assert set(devices_by_id(report)) == {first["device_id"], second["device_id"]}
    assert summary(family, other_child)["days"][0]["usage_sec"] == 15000


# --------------------------------------------------------------------------- #
# Devices block
# --------------------------------------------------------------------------- #


def test_heartbeat_values_are_stored_and_shown(now: FakeNow) -> None:
    family = new_family()
    first = add_device(family, fingerprint="a", name="PC")
    second = add_device(family, fingerprint="b", name="Laptop")
    heartbeat(family, first, 1200, True, "1.2.3")

    shown = devices_by_id(summary(family))

    assert shown[first["device_id"]] == {
        "device_id": first["device_id"],
        "device_name": "PC",
        "last_seen_at": now.ms,
        "quota_used_sec": 1200,
        "locked": True,
        "agent_version": "1.2.3",
    }
    silent = shown[second["device_id"]]
    assert silent["device_name"] == "Laptop"
    assert silent["quota_used_sec"] is None
    assert silent["locked"] is None
    assert silent["agent_version"] is None

    # The next heartbeat replaces the values; 0 and False are real values, not null.
    now.ms += 60_000
    heartbeat(family, first, 0, False, "1.2.4")

    latest = devices_by_id(summary(family))[first["device_id"]]
    assert latest["last_seen_at"] == now.ms
    assert latest["quota_used_sec"] == 0
    assert latest["locked"] is False
    assert latest["agent_version"] == "1.2.4"


def test_quota_is_null_once_last_seen_is_before_local_midnight(now: FakeNow) -> None:
    now.ms = local_ms("2026-11-29", 23, 59, 59, 999)
    seen_at = now.ms
    family = new_family()
    device = add_device(family)
    heartbeat(family, device, 3000, True, "1.0.0")
    assert summary(family)["devices"][0]["quota_used_sec"] == 3000

    now.ms += 1  # local midnight; UTC is still on 2026-11-29

    for report in (summary(family), summary(family, date="2026-11-29")):
        item = report["devices"][0]
        assert item["quota_used_sec"] is None
        assert item["last_seen_at"] == seen_at
        assert item["locked"] is True
        assert item["agent_version"] == "1.0.0"


def test_quota_seen_today_is_shown_even_for_a_past_report_date(now: FakeNow) -> None:
    now.ms = local_ms(TODAY)
    family = new_family()
    device = add_device(family)
    heartbeat(family, device, 5, False)
    now.ms = local_ms(TODAY, 11)  # within the 12 h session

    report = summary(family, date="2026-11-01")

    assert report["devices"][0]["quota_used_sec"] == 5


def test_quota_is_null_days_later(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    heartbeat(family, device, 900, False)
    now.ms = local_ms("2026-12-02", 12)
    relogin(family)

    assert summary(family)["devices"][0]["quota_used_sec"] is None


def test_revoked_device_is_absent_but_its_usage_remains(now: FakeNow) -> None:
    family = new_family()
    kept = add_device(family, fingerprint="a", name="PC")
    revoked = add_device(family, fingerprint="b", name="Laptop")
    for device in (kept, revoked):
        send(family, device, [app_stop(device, local_ms(TODAY, 9), "a.exe", 10)])
        heartbeat(family, device, 10, False)

    r = family.client.delete(
        f"{API}/devices/{revoked['device_id']}", headers=csrf_headers(family.csrf)
    )
    assert r.status_code == 204, r.text

    report = summary(family)
    assert set(devices_by_id(report)) == {kept["device_id"]}
    assert report["days"][0]["usage_sec"] == 20  # "all devices of the child"


def test_purge_nulls_quota_and_locked_on_every_device_of_the_child(
    now: FakeNow, engines: list[Engine]
) -> None:
    family = new_family()
    first = add_device(family, fingerprint="a", name="PC")
    revoked = add_device(family, fingerprint="b", name="Laptop")
    other_child = create_child(family.client, family.csrf, "Na")
    other = add_device(family, other_child, fingerprint="c", name="Other")
    for device in (first, revoked, other):
        send(family, device, [app_stop(device, local_ms(TODAY, 9), "a.exe", 10)])
        heartbeat(family, device, 600, True, "2.0.0")
    r = family.client.post(
        f"{API}/requests", json={"kind": "more_time"}, headers=bearer(first)
    )
    assert r.status_code == 201, r.text
    r = family.client.delete(
        f"{API}/devices/{revoked['device_id']}", headers=csrf_headers(family.csrf)
    )
    assert r.status_code == 204, r.text

    r = family.client.post(
        f"{API}/children/{family.child_id}/purge",
        json={"password": PASSWORD},
        headers=csrf_headers(family.csrf),
    )
    assert r.status_code == 200, r.text

    report = summary(family)
    assert report["days"] == [{"date": TODAY, "usage_sec": 0}]
    assert report["top_apps"] == []
    assert report["devices"] == [
        {
            "device_id": first["device_id"],
            "device_name": "PC",
            "last_seen_at": now.ms,
            "quota_used_sec": None,
            "locked": None,
            "agent_version": "2.0.0",
        }
    ]
    assert request_page(family)["total"] == 0

    # A revoked device is not in the report, so read its row directly.
    with Session(engines[0]) as db:
        row = db.get(Device, revoked["device_id"])
        assert row is not None
        assert row.quota_used_sec is None
        assert row.locked is None

    untouched = summary(family, other_child)["devices"][0]
    assert untouched["quota_used_sec"] == 600
    assert untouched["locked"] is True


# --------------------------------------------------------------------------- #
# Requests page
# --------------------------------------------------------------------------- #


def make_requests(
    family: Family, now: FakeNow, devices: Sequence[dict[str, Any]], count: int
) -> list[str]:
    """Create requests one second apart; returns their ids, oldest first."""
    ids: list[str] = []
    for index in range(count):
        now.ms += 1000
        body: dict[str, str] = (
            {"kind": "more_time"}
            if index % 2 == 0
            else {"kind": "unblock_site", "subject": f"site{index}.com"}
        )
        r = family.client.post(
            f"{API}/requests", json=body, headers=bearer(devices[index % len(devices)])
        )
        assert r.status_code == 201, r.text
        ids.append(str(r.json()["request_id"]))
    return ids


def test_requests_page_total_limit_offset_newest_first(now: FakeNow) -> None:
    family = new_family()
    devices = [add_device(family, fingerprint="a"), add_device(family, fingerprint="b")]
    other_child = create_child(family.client, family.csrf, "Na")
    other = add_device(family, other_child, fingerprint="c")
    ids = make_requests(family, now, devices, 5)
    other_ids = make_requests(family, now, [other], 2)
    newest_first = ids[::-1]

    for offset, expected in (
        (0, newest_first[0:2]),
        (2, newest_first[2:4]),
        (4, newest_first[4:5]),
        (5, []),
        (100, []),
    ):
        page = request_page(family, limit=2, offset=offset)
        assert set(page) == {"items", "total", "limit", "offset"}
        assert (page["total"], page["limit"], page["offset"]) == (5, 2, offset)
        assert [item["request_id"] for item in page["items"]] == expected

    other_page = request_page(family, other_child)
    assert other_page["total"] == 2
    assert [item["request_id"] for item in other_page["items"]] == other_ids[::-1]


def test_requests_page_defaults_and_limit_bounds(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    newest_first = make_requests(family, now, [device], 21)[::-1]

    page = request_page(family)
    assert (page["total"], page["limit"], page["offset"]) == (21, 20, 0)
    assert [item["request_id"] for item in page["items"]] == newest_first[:20]
    assert len(request_page(family, limit=1)["items"]) == 1
    assert len(request_page(family, limit=100)["items"]) == 21


def test_requests_page_items_are_request_rows(now: FakeNow) -> None:
    family = new_family()
    device = add_device(family)
    make_requests(family, now, [device], 2)

    items = request_page(family)["items"]

    assert set(items[0]) == {
        "request_id",
        "child_id",
        "device_id",
        "kind",
        "subject",
        "status",
        "created_at",
        "decided_at",
        "decided_by",
        "response_note",
    }
    listed = family.client.get(f"{API}/children/{family.child_id}/requests")
    assert listed.status_code == 200, listed.text
    assert items == listed.json()


def test_empty_requests_page(now: FakeNow) -> None:
    family = new_family()

    assert request_page(family) == {"items": [], "total": 0, "limit": 20, "offset": 0}


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("report", "params"),
    [
        ("summary", {"date": ""}),
        ("summary", {"date": "today"}),
        ("summary", {"date": "30-11-2026"}),
        ("summary", {"date": "2026/11/30"}),
        ("summary", {"date": "20261130"}),
        ("summary", {"date": "2026-1-5"}),
        ("summary", {"date": "2026-13-01"}),
        ("summary", {"date": "2026-02-30"}),
        ("summary", {"date": "2026-11-30T00:00:00"}),
        ("summary", {"period": ""}),
        ("summary", {"period": "month"}),
        ("summary", {"period": "DAY"}),
        ("requests", {"limit": "0"}),
        ("requests", {"limit": "101"}),
        ("requests", {"limit": "-1"}),
        ("requests", {"limit": "abc"}),
        ("requests", {"limit": "1.5"}),
        ("requests", {"offset": "-1"}),
        ("requests", {"offset": "abc"}),
        ("requests", {"offset": "1.5"}),
    ],
)
def test_bad_query_values_are_422(now: FakeNow, report: str, params: dict[str, str]) -> None:
    family = new_family()

    r = family.client.get(
        f"{API}/children/{family.child_id}/reports/{report}", params=params
    )

    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"


@pytest.mark.parametrize("report", ["summary", "requests"])
def test_without_parent_session_is_401(now: FakeNow, report: str) -> None:
    family = new_family()
    device = add_device(family)
    url = f"{API}/children/{family.child_id}/reports/{report}"
    family.client.cookies.clear()

    assert family.client.get(url).status_code == 401
    # A device token is not a parent session.
    assert family.client.get(url, headers=bearer(device)).status_code == 401


@pytest.mark.parametrize("report", ["summary", "requests"])
def test_expired_parent_session_is_401(now: FakeNow, report: str) -> None:
    family = new_family()
    url = f"{API}/children/{family.child_id}/reports/{report}"
    assert family.client.get(url).status_code == 200

    now.ms += 12 * 60 * 60 * 1000 + 1

    assert family.client.get(url).status_code == 401


@pytest.mark.parametrize("report", ["summary", "requests"])
def test_foreign_or_missing_child_is_404(now: FakeNow, report: str) -> None:
    family = new_family()
    # The client's session cookie now belongs to a second parent.
    register_login(family.client, "q@example.com", PASSWORD)

    for child_id in (family.child_id, str(uuid.uuid4())):
        r = family.client.get(f"{API}/children/{child_id}/reports/{report}")
        assert r.status_code == 404, r.text
        assert r.json()["error"]["code"] == "not_found"