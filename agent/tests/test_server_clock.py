"""Tests for agent.core.server_clock (offline, FakeClock only)."""

from datetime import datetime, timezone
from email.utils import format_datetime

import pytest

from agent.core.clock import FakeClock
from agent.core.server_clock import ServerClock

SERVER = datetime(2026, 11, 30, 7, 0, 0, tzinfo=timezone.utc)
SERVER_MS = int(SERVER.timestamp()) * 1000
DATE = format_datetime(SERVER, usegmt=True)  # "Mon, 30 Nov 2026 07:00:00 GMT"


def make(wall_ms: int = 5, mono_ms: int = 1_000_000) -> tuple[ServerClock, FakeClock]:
    clock = FakeClock(wall_ms=wall_ms, mono_ms=mono_ms)
    return ServerClock(clock), clock


def test_unknown_before_the_first_observation():
    sc, _ = make()
    assert sc.now_ms() is None
    assert sc.estimate(1234) == 1234


def test_observe_parses_a_date_header_and_anchors_the_estimate():
    sc, _ = make()
    assert sc.observe(DATE) is True
    assert sc.now_ms() == SERVER_MS
    assert sc.estimate(1234) == SERVER_MS


def test_monotonic_time_advances_the_estimate():
    sc, clock = make()
    sc.observe(DATE)
    clock.advance(5_000)
    assert sc.now_ms() == SERVER_MS + 5_000
    clock.advance(250)
    assert sc.estimate(0) == SERVER_MS + 5_250


def test_wall_clock_changes_do_not_matter():
    sc, clock = make()
    sc.observe(DATE)
    clock.advance(1_000)
    clock.set_wall(0)
    assert sc.now_ms() == SERVER_MS + 1_000
    clock.set_wall(10**13)
    assert sc.now_ms() == SERVER_MS + 1_000
    clock.set_mono(clock.mono_ms() + 2_000)  # only monotonic time counts
    assert sc.now_ms() == SERVER_MS + 3_000


def test_zone_offsets_and_the_unzoned_form_are_read_as_utc():
    sc, _ = make()
    assert sc.observe("Mon, 30 Nov 2026 14:00:00 +0700") is True
    assert sc.now_ms() == SERVER_MS
    sc2, _ = make()
    assert sc2.observe("Mon, 30 Nov 2026 07:00:00 -0000") is True
    assert sc2.now_ms() == SERVER_MS


@pytest.mark.parametrize(
    "bad",
    [None, "", "   ", "garbage", "Mon, 99 Foo 2026 xx:yy:zz GMT", "2026-11-30T07:00:00Z", 123, b"Mon"],
)
def test_garbage_and_none_are_ignored_without_changing_state(bad):
    sc, clock = make()
    assert sc.observe(bad) is False  # type: ignore[arg-type]
    assert sc.now_ms() is None
    sc.observe(DATE)
    clock.advance(1_000)
    assert sc.observe(bad) is False  # type: ignore[arg-type]
    assert sc.now_ms() == SERVER_MS + 1_000  # anchor unchanged


def test_a_pre_1970_date_is_rejected():
    sc, _ = make()
    assert sc.observe("Wed, 01 Jan 1969 00:00:00 GMT") is False
    assert sc.now_ms() is None


def test_a_newer_header_re_anchors():
    sc, clock = make()
    sc.observe(DATE)
    clock.advance(10_000)
    later = format_datetime(datetime(2026, 11, 30, 7, 5, 0, tzinfo=timezone.utc), usegmt=True)
    assert sc.observe(later) is True
    assert sc.now_ms() == SERVER_MS + 300_000
    clock.advance(1_000)
    assert sc.now_ms() == SERVER_MS + 301_000


def test_never_decreases_when_an_older_header_arrives():
    sc, clock = make()
    sc.observe(DATE)
    clock.advance(10_000)
    high = sc.now_ms()
    assert high == SERVER_MS + 10_000
    assert sc.observe(DATE) is True  # an older (or equal) server time
    assert sc.now_ms() == high
    clock.advance(1_000)
    assert sc.now_ms() == high  # still held until the new anchor catches up
    clock.advance(10_000)
    assert sc.now_ms() == SERVER_MS + 11_000


def test_never_decreases_when_the_monotonic_clock_goes_backwards():
    sc, clock = make(mono_ms=1_000_000)
    sc.observe(DATE)
    clock.advance(5_000)
    high = sc.now_ms()
    clock.set_mono(0)  # simulated reboot
    assert sc.now_ms() == high
    clock.advance(1_000)
    assert sc.now_ms() == high
    # a header after the reboot re-anchors, the estimate stays monotonic
    assert sc.observe(format_datetime(datetime(2026, 11, 30, 8, 0, 0, tzinfo=timezone.utc), usegmt=True))
    assert sc.now_ms() == SERVER_MS + 3_600_000


def test_estimate_falls_back_only_before_the_first_observation():
    sc, _ = make()
    assert sc.estimate(42) == 42
    sc.observe(DATE)
    assert sc.estimate(42) == SERVER_MS