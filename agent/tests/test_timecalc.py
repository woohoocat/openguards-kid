"""Offline tests for agent.core.timecalc (no clock, no Windows modules).

Every function under test takes an explicit ``ts_ms``, so no Clock (real or fake)
is involved: the timestamps below are built from fixed calendar dates.
Reference calendar: 2026-11-30 is a Monday; 2026-12-05/06 are Saturday/Sunday;
US DST: spring forward 2026-03-08 (02:00 EST -> 03:00 EDT), fall back 2026-11-01
(02:00 EDT -> 01:00 EST).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest

from agent.core.timecalc import (
    daily_quota_sec,
    day_key,
    is_slot_allowed,
    is_weekend,
    local_dt,
    ms_until_schedule_block,
    next_local_midnight_ms,
)
from common.models import DailyQuotaMin

HCM = "Asia/Ho_Chi_Minh"
NY = "America/New_York"
UTC = "UTC"

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS = timedelta(milliseconds=1)
HOUR = 3_600_000
DAY = 24 * HOUR

DEFAULT_ROW = "0" * 14 + "1" * 28 + "0" * 6  # allowed 07:00-21:00
DEFAULT_SCHEDULE = tuple([DEFAULT_ROW] * 7)
ALL_ALLOWED = tuple(["1" * 48] * 7)
QUOTA = DailyQuotaMin(weekday=90, weekend=120)


def ms(y: int, mo: int, d: int, h: int = 0, mi: int = 0, tz: str = HCM) -> int:
    """Epoch ms of a wall-clock time in ``tz`` (fold=0)."""
    return (datetime(y, mo, d, h, mi, tzinfo=ZoneInfo(tz)) - _EPOCH) // _MS


def schedule_with(**rows: str) -> tuple[str, ...]:
    """All-allowed schedule with some weekday rows replaced (mon..sun)."""
    names = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    return tuple(rows.get(n, "1" * 48) for n in names)


# --------------------------------------------------------------------------- #
# local_dt / is_weekend / day_key
# --------------------------------------------------------------------------- #


def test_local_dt_uses_policy_timezone() -> None:
    local = local_dt(ms(2026, 11, 30, 7, 0, UTC), HCM)
    assert (local.year, local.month, local.day, local.hour, local.minute) == (2026, 11, 30, 14, 0)
    assert local.utcoffset() == timedelta(hours=7)
    assert getattr(local.tzinfo, "key", None) == HCM


def test_local_dt_keeps_milliseconds_exactly() -> None:
    local = local_dt(ms(2026, 11, 30, 7, 0, HCM) + 123, HCM)
    assert local.microsecond == 123_000


def test_local_dt_across_us_dst_change() -> None:
    before = local_dt(ms(2026, 3, 8, 6, 59, UTC), NY)  # still EST
    after = local_dt(ms(2026, 3, 8, 7, 0, UTC), NY)  # EDT
    assert (before.hour, before.minute, before.utcoffset()) == (1, 59, timedelta(hours=-5))
    assert (after.hour, after.minute, after.utcoffset()) == (3, 0, timedelta(hours=-4))


def test_local_dt_rejects_bad_input() -> None:
    with pytest.raises(ZoneInfoNotFoundError):
        local_dt(0, "Not/AZone")
    for bad in (1.5, "0", True, None):
        with pytest.raises(TypeError):
            local_dt(bad, HCM)  # type: ignore[arg-type]


def test_is_weekend_saturday_and_sunday_only() -> None:
    assert is_weekend(ms(2026, 12, 4, 23, 59), HCM) is False  # Friday
    assert is_weekend(ms(2026, 12, 5, 0, 0), HCM) is True  # Saturday
    assert is_weekend(ms(2026, 12, 6, 23, 59), HCM) is True  # Sunday
    assert is_weekend(ms(2026, 12, 7, 0, 0), HCM) is False  # Monday


def test_policy_timezone_beats_utc_for_weekday_and_day_key() -> None:
    # 2026-01-17 03:00 UTC is Saturday in UTC and Vietnam but still Friday 22:00 in New York.
    ts = ms(2026, 1, 17, 3, 0, UTC)
    assert is_weekend(ts, UTC) is True
    assert is_weekend(ts, NY) is False
    assert day_key(ts, UTC) == "2026-01-17"
    assert day_key(ts, NY) == "2026-01-16"
    # Sunday 03:00 UTC is Saturday evening in New York (weekend); Monday 03:00 UTC is Sunday evening.
    assert is_weekend(ms(2026, 1, 18, 3, 0, UTC), NY) is True
    assert is_weekend(ms(2026, 1, 19, 3, 0, UTC), NY) is True
    assert is_weekend(ms(2026, 1, 20, 3, 0, UTC), NY) is False  # Monday 22:00 in New York


def test_day_key_format_and_boundaries() -> None:
    assert day_key(ms(2026, 11, 30, 0, 0), HCM) == "2026-11-30"
    assert day_key(ms(2026, 11, 30, 0, 0) - 1, HCM) == "2026-11-29"
    assert day_key(ms(2026, 2, 3, 12, 0), HCM) == "2026-02-03"  # zero padded


# --------------------------------------------------------------------------- #
# is_slot_allowed
# --------------------------------------------------------------------------- #


def test_default_policy_schedule_slots_14_to_41() -> None:
    allowed = [
        slot
        for slot in range(48)
        if is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, slot // 2, (slot % 2) * 30), HCM)
    ]
    assert allowed == list(range(14, 42))


def test_default_schedule_boundaries_morning() -> None:
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 6, 59), HCM) is False
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 7, 0) - 1, HCM) is False
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 7, 0), HCM) is True


def test_default_schedule_boundaries_evening() -> None:
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 20, 59), HCM) is True
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 21, 0) - 1, HCM) is True
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 21, 0), HCM) is False


def test_schedule_index_zero_is_monday_and_each_day_has_its_own_row() -> None:
    only_monday_open = ("1" * 48,) + ("0" * 48,) * 6
    assert is_slot_allowed(only_monday_open, ms(2026, 11, 30, 12, 0), HCM) is True  # Monday
    assert is_slot_allowed(only_monday_open, ms(2026, 12, 1, 12, 0), HCM) is False  # Tuesday
    assert is_slot_allowed(only_monday_open, ms(2026, 12, 6, 12, 0), HCM) is False  # Sunday
    only_sunday_open = ("0" * 48,) * 6 + ("1" * 48,)
    assert is_slot_allowed(only_sunday_open, ms(2026, 12, 6, 12, 0), HCM) is True
    assert is_slot_allowed(only_sunday_open, ms(2026, 12, 7, 12, 0), HCM) is False


def test_slot_halves_are_30_minutes() -> None:
    row = "1" + "0" * 47  # only 00:00-00:30 allowed
    sched = schedule_with(mon=row)
    assert is_slot_allowed(sched, ms(2026, 11, 30, 0, 29), HCM) is True
    assert is_slot_allowed(sched, ms(2026, 11, 30, 0, 30), HCM) is False


def test_slot_uses_policy_timezone_not_utc() -> None:
    ts = ms(2026, 11, 30, 1, 0, UTC)  # 01:00 UTC = 08:00 in Hanoi = 20:00 (previous day) in New York
    assert is_slot_allowed(DEFAULT_SCHEDULE, ts, HCM) is True
    assert is_slot_allowed(DEFAULT_SCHEDULE, ts, UTC) is False
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 8, 0, UTC), NY) is False  # 03:00 local
    assert is_slot_allowed(DEFAULT_SCHEDULE, ms(2026, 11, 30, 12, 0, UTC), NY) is True  # 07:00 local


def test_slot_on_dst_days_follows_wall_clock() -> None:
    # Spring forward: 02:00-02:30 (slot 4) never occurs; blocking it changes nothing.
    sched = schedule_with(sun="1" * 4 + "0" + "1" * 43)
    assert is_slot_allowed(sched, ms(2026, 3, 8, 6, 59, UTC), NY) is True  # 01:59 EST
    assert is_slot_allowed(sched, ms(2026, 3, 8, 7, 0, UTC), NY) is True  # 03:00 EDT
    # Fall back: 01:00-02:00 happens twice; slot 2 blocked blocks both passes.
    sched2 = schedule_with(sun="1" * 2 + "0" + "1" * 45)
    assert is_slot_allowed(sched2, ms(2026, 11, 1, 5, 0, UTC), NY) is False  # 01:00 EDT
    assert is_slot_allowed(sched2, ms(2026, 11, 1, 6, 0, UTC), NY) is False  # 01:00 EST (second pass)
    assert is_slot_allowed(sched2, ms(2026, 11, 1, 6, 30, UTC), NY) is True  # 01:30 EST -> slot 3


@pytest.mark.parametrize(
    "bad",
    [
        (),
        ("1" * 48,) * 6,
        ("1" * 48,) * 8,
        ("1" * 47,) + ("1" * 48,) * 6,
        ("1" * 49,) + ("1" * 48,) * 6,
        ("2" * 48,) + ("1" * 48,) * 6,
        "1" * 48,
    ],
)
def test_malformed_schedule_is_rejected(bad: object) -> None:
    with pytest.raises(ValueError):
        is_slot_allowed(bad, ms(2026, 11, 30, 12, 0), HCM)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ms_until_schedule_block(bad, ms(2026, 11, 30, 12, 0), HCM)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# daily_quota_sec
# --------------------------------------------------------------------------- #


def test_weekday_quota_in_seconds() -> None:
    for day in (30, 1, 2, 3, 4):  # Mon 11-30 .. Fri 12-04
        month = 11 if day == 30 else 12
        assert daily_quota_sec(QUOTA, ms(2026, month, day, 12, 0), HCM) == 90 * 60


def test_weekend_quota_in_seconds() -> None:
    assert daily_quota_sec(QUOTA, ms(2026, 12, 5, 12, 0), HCM) == 120 * 60  # Saturday
    assert daily_quota_sec(QUOTA, ms(2026, 12, 6, 12, 0), HCM) == 120 * 60  # Sunday


def test_quota_switches_exactly_at_local_midnight() -> None:
    assert daily_quota_sec(QUOTA, ms(2026, 12, 5, 0, 0) - 1, HCM) == 90 * 60  # Friday 23:59:59.999
    assert daily_quota_sec(QUOTA, ms(2026, 12, 5, 0, 0), HCM) == 120 * 60
    assert daily_quota_sec(QUOTA, ms(2026, 12, 7, 0, 0) - 1, HCM) == 120 * 60
    assert daily_quota_sec(QUOTA, ms(2026, 12, 7, 0, 0), HCM) == 90 * 60


def test_quota_extremes_and_zero() -> None:
    assert daily_quota_sec(DailyQuotaMin(weekday=0, weekend=0), ms(2026, 12, 5, 12, 0), HCM) == 0
    big = DailyQuotaMin(weekday=1440, weekend=1440)
    assert daily_quota_sec(big, ms(2026, 12, 1, 12, 0), HCM) == 86_400


def test_quota_follows_policy_timezone() -> None:
    ts = ms(2026, 1, 17, 3, 0, UTC)  # Saturday in UTC, Friday evening in New York
    assert daily_quota_sec(QUOTA, ts, UTC) == 120 * 60
    assert daily_quota_sec(QUOTA, ts, NY) == 90 * 60


# --------------------------------------------------------------------------- #
# next_local_midnight_ms
# --------------------------------------------------------------------------- #


def test_next_midnight_midday() -> None:
    assert next_local_midnight_ms(ms(2026, 11, 30, 12, 0), HCM) == ms(2026, 12, 1, 0, 0)


def test_next_midnight_is_strictly_after_ts() -> None:
    midnight = ms(2026, 11, 30, 0, 0)
    assert next_local_midnight_ms(midnight, HCM) == midnight + DAY
    assert next_local_midnight_ms(midnight - 1, HCM) == midnight
    assert next_local_midnight_ms(midnight + DAY - 1, HCM) == midnight + DAY


def test_next_midnight_month_and_year_rollover() -> None:
    assert next_local_midnight_ms(ms(2026, 12, 31, 23, 0), HCM) == ms(2027, 1, 1, 0, 0)
    assert next_local_midnight_ms(ms(2028, 2, 28, 10, 0), HCM) == ms(2028, 2, 29, 0, 0)  # leap year


def test_next_midnight_uses_policy_timezone() -> None:
    ts = ms(2026, 1, 17, 3, 0, UTC)  # 22:00 Friday in New York
    assert next_local_midnight_ms(ts, NY) == ms(2026, 1, 17, 5, 0, UTC)  # 00:00 EST Saturday
    assert next_local_midnight_ms(ts, UTC) == ms(2026, 1, 18, 0, 0, UTC)


def test_next_midnight_across_us_spring_forward() -> None:
    # Sunday 2026-03-08 is 23 h long: 00:30 EST -> next midnight is 00:00 EDT on Monday.
    start = ms(2026, 3, 8, 5, 30, UTC)  # 00:30 EST
    result = next_local_midnight_ms(start, NY)
    assert result == ms(2026, 3, 9, 4, 0, UTC)
    assert result - start == 22 * HOUR + HOUR // 2
    assert local_dt(result, NY).hour == 0


def test_next_midnight_across_us_fall_back() -> None:
    # Sunday 2026-11-01 is 25 h long.
    start = ms(2026, 11, 1, 4, 0, UTC)  # 00:00 EDT
    result = next_local_midnight_ms(start, NY)
    assert result == ms(2026, 11, 2, 5, 0, UTC)  # 00:00 EST
    assert result - start == 25 * HOUR
    assert next_local_midnight_ms(ms(2026, 11, 1, 12, 0, UTC), NY) == result


def test_next_midnight_when_local_midnight_does_not_exist() -> None:
    # Cuba springs forward at 00:00 -> 01:00 on 2026-03-08; the day starts at the transition.
    ts = ms(2026, 3, 7, 12, 0, UTC)
    result = next_local_midnight_ms(ts, "America/Havana")
    assert result == ms(2026, 3, 8, 5, 0, UTC)
    assert local_dt(result, "America/Havana").hour == 1
    assert local_dt(result - 1, "America/Havana").day == 7


# --------------------------------------------------------------------------- #
# ms_until_schedule_block
# --------------------------------------------------------------------------- #


def test_current_slot_blocked_returns_zero() -> None:
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 21, 0), HCM) == 0
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 3, 15), HCM) == 0
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 6, 59) + 59_999, HCM) == 0


def test_until_evening_block_from_slot_boundary_and_mid_slot() -> None:
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 20, 0), HCM) == HOUR
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 20, 59), HCM) == 60_000
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 21, 0) - 1, HCM) == 1
    assert ms_until_schedule_block(DEFAULT_SCHEDULE, ms(2026, 11, 30, 7, 0), HCM) == 14 * HOUR


def test_block_on_the_next_day() -> None:
    sched = schedule_with(tue="0" * 10 + "1" * 38)  # Tuesday blocked 00:00-05:00
    assert ms_until_schedule_block(sched, ms(2026, 11, 30, 12, 0), HCM) == 12 * HOUR
    assert ms_until_schedule_block(sched, ms(2026, 12, 1, 0, 0) - 1, HCM) == 1


def test_block_several_days_ahead() -> None:
    sched = schedule_with(fri="1" * 20 + "0" * 28)  # Friday blocked from 10:00
    # Monday 12:00 -> Friday 10:00 = 3 days 22 h
    assert ms_until_schedule_block(sched, ms(2026, 11, 30, 12, 0), HCM) == 3 * DAY + 22 * HOUR


def test_block_wraps_to_next_week_within_seven_days() -> None:
    row = "1" * 24 + "0" + "1" * 23  # Monday 12:00-12:30 blocked
    sched = schedule_with(mon=row)
    now = ms(2026, 11, 30, 12, 30)  # just after the block ended
    assert ms_until_schedule_block(sched, now, HCM) == 7 * DAY - HOUR // 2


def test_all_allowed_schedule_has_no_block() -> None:
    assert ms_until_schedule_block(ALL_ALLOWED, ms(2026, 11, 30, 12, 0), HCM) is None
    assert ms_until_schedule_block(ALL_ALLOWED, ms(2026, 11, 30, 12, 0), NY) is None


def test_all_blocked_schedule_is_zero() -> None:
    assert ms_until_schedule_block(("0" * 48,) * 7, ms(2026, 11, 30, 12, 0), HCM) == 0


def test_all_allowed_still_validates_timezone() -> None:
    with pytest.raises(ZoneInfoNotFoundError):
        ms_until_schedule_block(ALL_ALLOWED, 0, "Not/AZone")


def test_until_block_across_us_spring_forward_counts_real_time() -> None:
    # Sunday allowed until 03:00 wall clock; from 01:00 EST the block starts in ONE real hour.
    sched = schedule_with(sun="1" * 6 + "0" * 42)
    assert ms_until_schedule_block(sched, ms(2026, 3, 8, 6, 0, UTC), NY) == HOUR


def test_until_block_across_us_fall_back_counts_real_time() -> None:
    # Block starts at 02:00 wall clock; from 00:30 EDT the clock repeats 01:00-02:00, so it is 2.5 h.
    sched = schedule_with(sun="1" * 4 + "0" * 44)
    start = ms(2026, 11, 1, 4, 30, UTC)  # 00:30 EDT
    assert ms_until_schedule_block(sched, start, NY) == 2 * HOUR + HOUR // 2


def test_until_block_in_a_timezone_other_than_utc_offset_multiple_of_30() -> None:
    # Asia/Kathmandu is UTC+05:45: slot boundaries are not on UTC half hours.
    ts = ms(2026, 11, 30, 11, 50, "Asia/Kathmandu")
    sched = schedule_with(mon="1" * 24 + "0" * 24)  # blocked from 12:00
    assert ms_until_schedule_block(sched, ts, "Asia/Kathmandu") == 10 * 60_000