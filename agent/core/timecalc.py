"""Pure local-time helpers for the agent (CONTRACT section 3).

All functions take an explicit Unix-epoch-millisecond timestamp and the policy's
IANA timezone name (``policy.timezone``, never the Windows timezone). Nothing
here reads a clock, the environment or the machine's local timezone, so the
callers inject time through ``agent.core.clock.Clock`` and pass ``ts_ms`` in.

Schedule model (CONTRACT section 3): 7 strings (index 0 = Monday) of 48 chars;
char ``i`` covers local wall-clock minutes ``[i*30, i*30+30)``; ``"1"`` = allowed.
Slots are always evaluated on the local wall clock, so a DST change simply skips
(spring forward) or repeats (fall back) the affected slots.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from common.models import DailyQuotaMin

__all__ = [
    "daily_quota_sec",
    "day_key",
    "is_slot_allowed",
    "is_weekend",
    "local_dt",
    "ms_until_schedule_block",
    "next_local_midnight_ms",
]

SLOT_MINUTES = 30
SLOTS_PER_DAY = 48
DAYS_PER_WEEK = 7

_SLOT_MS = SLOT_MINUTES * 60 * 1000
_LOOKAHEAD_MS = DAYS_PER_WEEK * 24 * 60 * 60 * 1000
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_ONE_MS = timedelta(milliseconds=1)
_ALL_ALLOWED_ROW = "1" * SLOTS_PER_DAY


def _check_ts(ts_ms: int) -> None:
    if isinstance(ts_ms, bool) or not isinstance(ts_ms, int):
        raise TypeError("ts_ms must be an int (epoch milliseconds)")


def _check_schedule(schedule: Sequence[str]) -> None:
    if isinstance(schedule, str) or len(schedule) != DAYS_PER_WEEK:
        raise ValueError("schedule must contain exactly 7 day strings")
    for row in schedule:
        if not isinstance(row, str) or len(row) != SLOTS_PER_DAY or row.strip("01"):
            raise ValueError("every schedule row must be 48 characters of 0/1")


def _slot_of(local: datetime) -> int:
    return (local.hour * 60 + local.minute) // SLOT_MINUTES


def _allowed_at(schedule: Sequence[str], local: datetime) -> bool:
    return schedule[local.weekday()][_slot_of(local)] == "1"


def local_dt(ts_ms: int, tz_name: str) -> datetime:
    """Return the timezone-aware local datetime for ``ts_ms`` in ``tz_name``.

    Raises ``zoneinfo.ZoneInfoNotFoundError`` for an unknown timezone and
    ``TypeError`` if ``ts_ms`` is not an int.
    """
    _check_ts(ts_ms)
    return (_EPOCH + timedelta(milliseconds=ts_ms)).astimezone(ZoneInfo(tz_name))


def is_weekend(ts_ms: int, tz_name: str) -> bool:
    """True on local Saturday and Sunday."""
    return local_dt(ts_ms, tz_name).weekday() >= 5


def day_key(ts_ms: int, tz_name: str) -> str:
    """Local calendar date as ``YYYY-MM-DD``."""
    return local_dt(ts_ms, tz_name).date().isoformat()


def is_slot_allowed(schedule: Sequence[str], ts_ms: int, tz_name: str) -> bool:
    """True if the 30-minute local slot containing ``ts_ms`` is marked ``"1"``."""
    _check_schedule(schedule)
    return _allowed_at(schedule, local_dt(ts_ms, tz_name))


def daily_quota_sec(quota: DailyQuotaMin, ts_ms: int, tz_name: str) -> int:
    """Quota in seconds for the local day of ``ts_ms`` (weekend on Sat/Sun)."""
    minutes = quota.weekend if is_weekend(ts_ms, tz_name) else quota.weekday
    return minutes * 60


def next_local_midnight_ms(ts_ms: int, tz_name: str) -> int:
    """Epoch ms of the start of the next local calendar day (strictly after ``ts_ms``).

    If midnight does not exist on that day (DST gap at 00:00) the result is the
    first instant of that day, i.e. the transition instant.
    """
    local = local_dt(ts_ms, tz_name)
    next_day = local.date() + timedelta(days=1)
    start = datetime.combine(next_day, time.min).replace(tzinfo=ZoneInfo(tz_name))
    return (start - _EPOCH) // _ONE_MS


def ms_until_schedule_block(schedule: Sequence[str], ts_ms: int, tz_name: str) -> int | None:
    """Milliseconds until the next local slot that is NOT allowed.

    * 0 if the slot containing ``ts_ms`` is already blocked.
    * Otherwise the distance to the start of the next blocked slot (a slot
      boundary, or the DST transition instant that brings that slot).
    * ``None`` if nothing is blocked within the next 7 days.
    """
    _check_schedule(schedule)
    local_dt(ts_ms, tz_name)  # validates ts_ms and tz_name even on the fast path
    if all(row == _ALL_ALLOWED_ROW for row in schedule):
        return None
    horizon = ts_ms + _LOOKAHEAD_MS
    t = ts_ms
    while t < horizon:
        local = local_dt(t, tz_name)
        if not _allowed_at(schedule, local):
            return t - ts_ms
        into_slot_ms = (
            ((local.minute % SLOT_MINUTES) * 60 + local.second) * 1000
            + local.microsecond // 1000
        )
        t += _SLOT_MS - into_slot_ms
    return None