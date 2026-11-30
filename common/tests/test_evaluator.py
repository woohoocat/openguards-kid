"""Offline tests for agent.core.evaluator (pure state machine, explicit time).

``tick`` receives time only through ``Observation``; the ``Rig`` below plays the
role of the engine loop (it owns ``trusted_ms`` and advances it by the mono delta
after every tick), so no clock, real or fake, is involved.
Reference calendar (Asia/Ho_Chi_Minh, no DST): 2026-11-30 Monday, 2026-12-01
Tuesday, 2026-12-05 Saturday.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from agent.core import timecalc
from agent.core.evaluator import (
    Decision,
    EngineState,
    Evaluator,
    Notice,
    Observation,
    PendingEvent,
)
from agent.core.usage import UsageState
from common.models import Event, TimeRules

HCM = "Asia/Ho_Chi_Minh"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS = timedelta(milliseconds=1)
MIN = 60_000

ALLOWED = EngineState.ALLOWED
WARNING = EngineState.WARNING
GRACE = EngineState.GRACE
LOCKED = EngineState.LOCKED

DEFAULT_ROW = "0" * 14 + "1" * 28 + "0" * 6  # allowed 07:00-21:00
DEFAULT_SCHEDULE = (DEFAULT_ROW,) * 7
ALL_ALLOWED = ("1" * 48,) * 7

MON = "2026-11-30"
TUE = "2026-12-01"


def ms(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0) -> int:
    return (datetime(y, mo, d, h, mi, s, tzinfo=ZoneInfo(HCM)) - _EPOCH) // _MS


MON_NOON = ms(2026, 11, 30, 12, 0, 0)


def make_rules(
    *,
    quota_weekday: int = 90,
    quota_weekend: int = 120,
    schedule: Sequence[str] = ALL_ALLOWED,
    group_budget: dict[str, int] | None = None,
    warn: Sequence[int] = (10, 5, 1),
    grace: int = 60,
    idle: int = 300,
) -> TimeRules:
    return TimeRules.model_validate(
        {
            "daily_quota_min": {"weekday": quota_weekday, "weekend": quota_weekend},
            "schedule": list(schedule),
            "group_budget_min": {"games": 45} if group_budget is None else dict(group_budget),
            "warn_before_min": list(warn),
            "grace_sec": grace,
            "idle_timeout_sec": idle,
        }
    )


def used(minutes: float, day_key: str = MON) -> UsageState:
    return UsageState(day_key=day_key, total_ms=round(minutes * MIN))


def used_ms(total_ms: int, day_key: str = MON) -> UsageState:
    return UsageState(day_key=day_key, total_ms=total_ms)


class Rig:
    """Plays the engine loop: owns trusted_ms and advances it by the mono delta."""

    def __init__(self, rules: TimeRules, start_ms: int = MON_NOON, usage: UsageState | None = None):
        self.rules = rules
        self.t = start_ms
        self.ev = Evaluator(usage or UsageState(day_key=timecalc.day_key(start_ms, HCM)))

    def step(
        self,
        n: int = 1,
        *,
        delta: int = 1000,
        idle_sec: int = 0,
        session_active: bool = True,
        workstation_locked: bool = False,
        category: str | None = None,
    ) -> list[Decision]:
        out = []
        for _ in range(n):
            obs = Observation(
                trusted_ms=self.t,
                mono_delta_ms=delta,
                idle_sec=idle_sec,
                session_active=session_active,
                workstation_locked=workstation_locked,
                foreground_category=category,
            )
            out.append(self.ev.tick(self.rules, HCM, obs))
            self.t += delta
        return out

    def jump_to(self, ts_ms: int) -> None:
        self.t = ts_ms


def events_of(decisions: Sequence[Decision]) -> list[tuple[str, str | None, int]]:
    return [(e.type, e.subject, e.duration_sec) for d in decisions for e in d.events]


def notices_of(decisions: Sequence[Decision]) -> list[Notice]:
    return [n for d in decisions for n in d.notices]


QW = "quota_warning"


# --------------------------------------------------------------------------- #
# Acceptance scenario and counting
# --------------------------------------------------------------------------- #


def test_acceptance_three_minute_quota() -> None:
    rig = Rig(make_rules(quota_weekday=3, grace=60))
    decs = rig.step(240)
    states = [d.state for d in decs]

    assert states[:179] == [WARNING] * 179
    assert states[179:239] == [GRACE] * 60
    assert states[239] == LOCKED

    assert events_of(decs) == [(QW, None, 300), (QW, None, 60), ("locked", "quota", 0)]
    assert decs[0].events == (PendingEvent(QW, None, 300),)
    assert decs[119].events == (PendingEvent(QW, None, 60),)
    assert decs[239].events == (PendingEvent("locked", "quota", 0),)

    assert sum(d.counted_ms for d in decs) == 180_000
    assert rig.ev.usage.total_ms == 180_000
    assert decs[0].effective_rem_sec == 179
    assert (decs[0].quota_used_sec, decs[0].quota_total_sec) == (1, 180)
    assert decs[179].effective_rem_sec == 0 and decs[179].limit_reason == "quota"
    assert Notice("grace", value=60) in decs[179].notices
    assert Notice("locked", reason="quota") in decs[239].notices
    assert Notice("warning", value=5) in decs[0].notices

    assert [decs[i].grace_rem_sec for i in (179, 180, 238, 239)] == [60, 59, 1, 0]
    assert decs[239].lock_reason == "quota" and decs[239].limit_reason == "quota"
    assert decs[100].lock_reason is None


def test_pending_events_are_valid_contract_events() -> None:
    rig = Rig(make_rules(quota_weekday=3, grace=60))
    decs = rig.step(240)
    pending = [e for d in decs for e in d.events]
    assert len(pending) == 3
    for e in pending:
        Event.model_validate(
            {
                "ts": MON_NOON,
                "device_id": "11111111-1111-4111-8111-111111111111",
                "child_id": "22222222-2222-4222-8222-222222222222",
                "type": e.type,
                "subject": e.subject,
                "duration_sec": e.duration_sec,
                "policy_id": 1,
            }
        )


def test_3600_ticks_count_exactly_one_hour() -> None:
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE))
    decs = rig.step(3600)
    assert all(d.counted_ms == 1000 for d in decs)
    assert sum(d.counted_ms for d in decs) == 3_600_000
    assert rig.ev.usage.total_ms == 3_600_000
    assert decs[-1].quota_used_sec == 3600
    assert decs[-1].state is ALLOWED and events_of(decs) == []


@pytest.mark.parametrize(
    "kwargs",
    [
        {"idle_sec": 300},  # == idle_timeout_sec
        {"idle_sec": 301},
        {"workstation_locked": True},
        {"session_active": False},
        {"delta": 0},
    ],
)
def test_no_counting_when_inactive(kwargs: dict[str, Any]) -> None:
    rig = Rig(make_rules())
    decs = rig.step(30, **kwargs)
    assert sum(d.counted_ms for d in decs) == 0
    assert rig.ev.usage.total_ms == 0 and rig.ev.usage.group_ms == {}


def test_idle_just_below_the_timeout_still_counts() -> None:
    rig = Rig(make_rules())
    decs = rig.step(5, idle_sec=299)
    assert sum(d.counted_ms for d in decs) == 5000


def test_grace_and_locked_count_nothing() -> None:
    rig = Rig(make_rules(), usage=used(90))
    first = rig.step(1)[0]
    assert first.state is GRACE and first.counted_ms == 0
    assert sum(d.counted_ms for d in rig.step(30)) == 0  # still GRACE
    assert rig.ev.state is GRACE
    rig.step(40)
    assert rig.ev.state is LOCKED
    assert sum(d.counted_ms for d in rig.step(30)) == 0
    assert rig.ev.usage.total_ms == 90 * MIN


def test_group_time_is_counted_under_the_foreground_category() -> None:
    rig = Rig(make_rules())
    rig.step(10, category="games")
    rig.step(5, category="education")
    rig.step(3)
    assert rig.ev.usage.group_ms == {"games": 10_000, "education": 5_000, "uncategorized": 3_000}
    assert rig.ev.usage.total_ms == 18_000


def test_weekday_and_weekend_quota_totals() -> None:
    assert Rig(make_rules()).step(1)[0].quota_total_sec == 90 * 60
    saturday = Rig(make_rules(), start_ms=ms(2026, 12, 5, 12))
    assert saturday.step(1)[0].quota_total_sec == 120 * 60


def test_observation_validation() -> None:
    rig = Rig(make_rules())
    with pytest.raises(ValueError):
        rig.step(1, delta=-1)
    with pytest.raises(ValueError):
        rig.step(1, idle_sec=-1)


# --------------------------------------------------------------------------- #
# Schedule
# --------------------------------------------------------------------------- #


def test_crossing_21_00_gives_grace_then_locked_schedule() -> None:
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE, quota_weekday=1440), ms(2026, 11, 30, 20, 58, 0))
    before = rig.step(120)  # 20:58:00 .. 20:59:59
    assert all(d.state is WARNING for d in before)
    assert events_of(before) == [(QW, None, 300), (QW, None, 60)]
    assert before[-1].effective_rem_sec == 1  # one second of schedule left at 20:59:59

    at_21 = rig.step(1)[0]  # 21:00:00
    assert at_21.state is GRACE and at_21.limit_reason == "schedule"
    assert at_21.counted_ms == 0
    assert Notice("grace", value=60) in at_21.notices

    rest = rig.step(60)
    assert [d.state for d in rest[:-1]] == [GRACE] * 59
    assert rest[-1].state is LOCKED and rest[-1].lock_reason == "schedule"
    assert events_of(rest) == [("locked", "schedule", 0)]
    assert rig.ev.usage.total_ms == 120_000  # only the 120 s before 21:00


def test_before_07_00_is_locked_schedule() -> None:
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=0), ms(2026, 11, 30, 6, 30, 0))
    d = rig.step(1)[0]
    assert d.state is LOCKED and d.lock_reason == "schedule" and d.limit_reason == "schedule"
    assert d.events == (PendingEvent("locked", "schedule", 0),)
    assert d.counted_ms == 0 and d.effective_rem_sec == 0

    rig.jump_to(ms(2026, 11, 30, 7, 0, 0))
    opened = rig.step(1)[0]
    assert opened.state is ALLOWED and opened.lock_reason is None
    assert Notice("unlocked") in opened.notices and opened.events == ()


def test_before_07_00_with_grace_goes_through_grace() -> None:
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=60), ms(2026, 11, 30, 6, 30, 0))
    decs = rig.step(61)
    assert [d.state for d in decs[:60]] == [GRACE] * 60
    assert decs[60].state is LOCKED and decs[60].lock_reason == "schedule"


def test_schedule_wins_over_quota_when_both_apply() -> None:
    both = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=0), ms(2026, 11, 30, 21, 30), used(90))
    d = both.step(1)[0]
    assert (d.state, d.lock_reason, d.limit_reason) == (LOCKED, "schedule", "schedule")

    quota_only = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=0), MON_NOON, used(90))
    q = quota_only.step(1)[0]
    assert (q.state, q.lock_reason, q.limit_reason) == (LOCKED, "quota", "quota")


def test_grace_keeps_the_reason_stored_when_it_began() -> None:
    # Grace starts because of the quota; the schedule closes meanwhile; the lock stays "quota".
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=60), ms(2026, 11, 30, 20, 59, 30), used(90))
    first = rig.step(1)[0]
    assert first.state is GRACE and first.limit_reason == "quota"
    decs = rig.step(60)  # crosses 21:00 during grace
    assert decs[-1].state is LOCKED and decs[-1].lock_reason == "quota"


# --------------------------------------------------------------------------- #
# Warnings
# --------------------------------------------------------------------------- #


def test_each_threshold_warns_once_per_day() -> None:
    rig = Rig(make_rules(quota_weekday=11))
    decs = rig.step(659)
    assert events_of(decs) == [(QW, None, 600), (QW, None, 300), (QW, None, 60)]
    assert decs[58].state is ALLOWED and decs[58].effective_rem_sec == 601
    assert decs[59].state is WARNING and decs[59].events == (PendingEvent(QW, None, 600),)
    assert decs[359].events == (PendingEvent(QW, None, 300),)
    assert decs[599].events == (PendingEvent(QW, None, 60),)
    assert all(d.state is WARNING for d in decs[59:])
    assert rig.ev.to_dict()["warned"] == [[MON, 1], [MON, 5], [MON, 10]]


def test_several_thresholds_at_once_emit_only_the_smallest() -> None:
    rig = Rig(make_rules(quota_weekday=4))  # first tick: 239 s left -> 10 and 5 crossed
    first = rig.step(1)[0]
    assert first.events == (PendingEvent(QW, None, 300),)
    assert first.notices == (Notice("warning", value=5),)
    assert rig.ev.to_dict()["warned"] == [[MON, 5], [MON, 10]]
    assert events_of(rig.step(100)) == []  # 10 and 5 are marked, 1 not crossed yet

    low = Rig(make_rules(quota_weekday=4), usage=used(3.5))  # 29 s left -> 10, 5 and 1 crossed
    d = low.step(1)[0]
    assert d.events == (PendingEvent(QW, None, 60),)
    assert low.ev.to_dict()["warned"] == [[MON, 1], [MON, 5], [MON, 10]]
    assert events_of(low.step(20)) == []


def test_warnings_re_arm_after_add_time() -> None:
    rig = Rig(make_rules(quota_weekday=4), usage=used(3.5))
    assert rig.step(1)[0].events == (PendingEvent(QW, None, 60),)
    grant = rig.ev.add_time("g1", 5, rig.t, HCM)
    assert grant.ms_left == 5 * MIN
    after = rig.step(1)[0]  # 28 s of quota + 300 s of pool = 328 s -> only "10" is crossed
    assert after.effective_rem_sec == 328
    assert after.state is WARNING
    assert after.events == (PendingEvent(QW, None, 600),)
    assert after.notices == (Notice("warning", value=10),)


def test_duplicate_add_time_does_not_re_arm_warnings() -> None:
    rig = Rig(make_rules(quota_weekday=4), usage=used(3.5))
    rig.step(1)
    rig.ev.add_time("g1", 5, rig.t, HCM)
    rig.step(1)
    warned_before = rig.ev.to_dict()["warned"]
    again = rig.ev.add_time("g1", 5, rig.t, HCM)
    assert again.command_id == "g1"
    assert rig.ev.to_dict()["warned"] == warned_before


def test_warnings_reset_on_the_next_day() -> None:
    rig = Rig(make_rules(quota_weekday=4), ms(2026, 11, 30, 23, 0, 0))
    rig.step(1)
    assert rig.ev.to_dict()["warned"] == [[MON, 5], [MON, 10]]
    rig.jump_to(ms(2026, 12, 1, 12, 0, 0))
    tue = rig.step(1)[0]
    assert tue.events == (PendingEvent(QW, None, 300),)  # warns again on the new day
    assert rig.ev.to_dict()["warned"] == [[TUE, 5], [TUE, 10]]


def test_empty_warn_list_never_warns_and_never_enters_warning() -> None:
    rig = Rig(make_rules(quota_weekday=3, warn=()))
    decs = rig.step(179)
    assert all(d.state is ALLOWED for d in decs) and events_of(decs) == []


# --------------------------------------------------------------------------- #
# add_time and the pool
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "minutes,expected",
    [(15, ALLOWED), (5, WARNING)],
)
def test_add_time_during_grace_returns_to_allowed_or_warning(minutes: int, expected: Any) -> None:
    rig = Rig(make_rules(), usage=used_ms(90 * MIN - 2000))
    rig.step(2)
    assert rig.ev.state is GRACE
    rig.ev.add_time("g", minutes, rig.t, HCM)
    d = rig.step(1)[0]
    assert d.state is expected and d.lock_reason is None and d.grace_rem_sec == 0
    assert d.counted_ms == 0  # the state at the start of this tick was GRACE
    assert Notice("unlocked") not in d.notices
    assert d.pool_left_sec == minutes * 60


def test_add_time_during_locked_quota_unlocks_with_a_notice() -> None:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(61)
    assert rig.ev.state is LOCKED
    rig.ev.add_time("g", 5, rig.t, HCM)
    d = rig.step(1)[0]
    assert d.state is WARNING and d.lock_reason is None
    assert Notice("unlocked") in d.notices
    assert d.events == (PendingEvent(QW, None, 300),)  # nothing was warned yet; 300 s <= 10 min


def test_add_time_during_locked_schedule_unlocks_too() -> None:
    rig = Rig(make_rules(schedule=DEFAULT_SCHEDULE, grace=0), ms(2026, 11, 30, 21, 30))
    assert rig.step(1)[0].lock_reason == "schedule"
    rig.ev.add_time("g", 30, rig.t, HCM)
    d = rig.step(1)[0]
    assert d.state is ALLOWED and Notice("unlocked") in d.notices and d.limit_reason == "schedule"


def test_blocked_base_draws_from_the_pool_and_locks_when_it_is_empty() -> None:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(61)
    rig.ev.add_time("g", 1, rig.t, HCM)  # one minute of pool
    transition = rig.step(1)[0]
    assert transition.state is WARNING and transition.counted_ms == 0
    assert transition.pool_left_sec == 60

    drawn = rig.step(60, category="education")
    assert [d.counted_ms for d in drawn] == [1000] * 60
    assert [d.pool_left_sec for d in drawn[:3]] == [59, 58, 57]
    assert rig.ev.usage.total_ms == 90 * MIN  # the quota itself is not touched
    assert rig.ev.usage.group_ms["education"] == 60_000
    assert drawn[-1].state is GRACE and drawn[-1].pool_left_sec == 0
    assert drawn[-1].limit_reason == "quota"

    tail = rig.step(60)
    assert tail[-1].state is LOCKED and tail[-1].lock_reason == "quota"
    assert events_of(tail) == [("locked", "quota", 0)]
    assert sum(d.counted_ms for d in tail) == 0


def test_pool_is_drawn_earliest_expiry_first_through_the_engine() -> None:
    rig = Rig(make_rules(grace=0), usage=used(90))
    rig.step(1)
    rig.ev.add_time("a", 1, rig.t, HCM)
    rig.ev.add_time("b", 1, rig.t, HCM)
    rig.step(1)  # unlock tick
    rig.step(70)
    by_id = {g.command_id: g.ms_left for g in rig.ev.usage.grants}
    assert by_id == {"b": 50_000}  # "a" (listed first, same expiry) drained and dropped, then 10 s of "b"
    assert rig.ev.usage.total_ms == 90 * MIN


def test_pool_expires_at_local_midnight() -> None:
    rig = Rig(make_rules(grace=0), ms(2026, 11, 30, 23, 59, 0), used(90))
    assert rig.step(1)[0].lock_reason == "quota"
    rig.ev.add_time("g", 60, rig.t, HCM)  # expires 2026-12-01 00:00 local
    open_ = rig.step(1)[0]
    assert open_.state is ALLOWED and open_.pool_left_sec == 3600
    rig.jump_to(ms(2026, 11, 30, 23, 59, 59))
    late = rig.step(1)[0]
    assert late.pool_left_sec > 0 and late.counted_ms == 1000
    midnight = rig.step(1)[0]  # 2026-12-01 00:00:00
    assert midnight.pool_left_sec == 0
    assert rig.ev.usage.grants == []
    assert rig.ev.usage.day_key == TUE
    assert rig.ev.usage.total_ms == 1000  # only this tick's own second, counted on the new day
    assert midnight.state is ALLOWED


# --------------------------------------------------------------------------- #
# Manual lock
# --------------------------------------------------------------------------- #


def test_manual_lock_beats_the_pool_and_emits_one_locked_event() -> None:
    rig = Rig(make_rules())
    rig.ev.add_time("g", 30, rig.t, HCM)
    rig.ev.set_manual_lock(True)
    assert rig.ev.manual_lock is True
    decs = rig.step(30)
    assert all(d.state is LOCKED and d.lock_reason == "manual" for d in decs)
    assert events_of(decs) == [("locked", "manual", 0)]
    assert decs[0].notices == (Notice("locked", reason="manual"),)
    assert decs[0].pool_left_sec == 30 * 60 and decs[0].effective_rem_sec > 0
    # The state at the START of the first tick was still ALLOWED, so that tick counts; later ones do not.
    assert decs[0].counted_ms == 1000
    assert sum(d.counted_ms for d in decs[1:]) == 0


def test_manual_lock_during_grace_locks_immediately_without_grace() -> None:
    rig = Rig(make_rules(), usage=used(90))
    assert rig.step(1)[0].state is GRACE
    rig.ev.set_manual_lock(True)
    d = rig.step(1)[0]
    assert d.state is LOCKED and d.lock_reason == "manual" and d.grace_rem_sec == 0
    assert d.events == (PendingEvent("locked", "manual", 0),)


def test_reason_change_emits_a_new_locked_event() -> None:
    rig = Rig(make_rules(grace=0), usage=used(90))
    first = rig.step(1)[0]
    assert first.events == (PendingEvent("locked", "quota", 0),)
    assert events_of(rig.step(10)) == []

    rig.ev.set_manual_lock(True)
    manual = rig.step(1)[0]
    assert manual.lock_reason == "manual"
    assert manual.events == (PendingEvent("locked", "manual", 0),)
    assert manual.notices == (Notice("locked", reason="manual"),)
    assert events_of(rig.step(10)) == []


def test_release_with_limits_exhausted_locks_with_the_limit_and_no_grace() -> None:
    rig = Rig(make_rules(grace=60), usage=used(90))
    rig.ev.set_manual_lock(True)
    assert rig.step(1)[0].lock_reason == "manual"
    rig.ev.set_manual_lock(False)
    d = rig.step(1)[0]
    assert d.state is LOCKED and d.lock_reason == "quota" and d.grace_rem_sec == 0
    assert d.events == (PendingEvent("locked", "quota", 0),)
    assert Notice("unlocked") not in d.notices
    assert events_of(rig.step(20)) == []


def test_release_with_time_left_unlocks_with_a_notice() -> None:
    rig = Rig(make_rules())
    rig.ev.set_manual_lock(True)
    rig.step(3)
    rig.ev.set_manual_lock(False)
    d = rig.step(1)[0]
    assert d.state is ALLOWED and d.lock_reason is None
    assert d.notices == (Notice("unlocked"),) and d.events == ()
    assert rig.step(1)[0].counted_ms == 1000  # counting resumes on the next tick


# --------------------------------------------------------------------------- #
# Midnight rollover and group budgets
# --------------------------------------------------------------------------- #


def test_midnight_rollover_unlocks_a_quota_lock_and_resets_counters() -> None:
    rig = Rig(make_rules(), ms(2026, 11, 30, 23, 50, 0), used_ms(90 * MIN - 5000))
    rig.step(5, category="games")
    assert rig.ev.state is GRACE
    rig.step(60)
    assert rig.ev.state is LOCKED and rig.ev.usage.group_ms == {"games": 5000}
    rig.jump_to(ms(2026, 12, 1, 0, 0, 0))
    d = rig.step(1)[0]
    assert d.state is ALLOWED and d.lock_reason is None
    assert Notice("unlocked") in d.notices
    assert rig.ev.usage.day_key == TUE
    assert (rig.ev.usage.total_ms, rig.ev.usage.group_ms) == (0, {})
    assert (d.quota_used_sec, d.quota_total_sec) == (0, 90 * 60)


def test_group_budget_exhausted_blocks_the_category_but_not_the_machine() -> None:
    rig = Rig(make_rules(group_budget={"games": 1}))
    first = rig.step(59, category="games")
    assert all(d.group_blocked == frozenset() for d in first)
    d = rig.step(1, category="games")[0]
    assert d.group_blocked == frozenset({"games"})
    assert d.state is ALLOWED and d.events == () and d.counted_ms == 1000
    assert rig.step(1, category="education")[0].group_blocked == frozenset({"games"})


def test_absent_group_budget_means_unlimited() -> None:
    rig = Rig(make_rules(group_budget={}))
    rig.step(100, category="games")
    assert rig.step(1)[0].group_blocked == frozenset()


# --------------------------------------------------------------------------- #
# purge_local
# --------------------------------------------------------------------------- #


def test_purge_local_keeps_totals_and_manual_lock_clears_grants_and_warned() -> None:
    rig = Rig(make_rules(quota_weekday=4), usage=used(3.5))
    rig.step(5, category="games")
    rig.ev.add_time("g", 5, rig.t, HCM)
    rig.step(1)  # 5 min of pool on top of ~25 s: the "10 minutes" warning fires and is recorded
    rig.ev.set_manual_lock(True)
    rig.step(2)
    assert rig.ev.state is LOCKED
    total, groups = rig.ev.usage.total_ms, dict(rig.ev.usage.group_ms)
    assert rig.ev.to_dict()["warned"] != [] and rig.ev.usage.grants != []

    rig.ev.purge_local()
    snap = rig.ev.to_dict()
    assert snap["warned"] == [] and snap["usage"]["grants"] == []
    assert (rig.ev.usage.total_ms, rig.ev.usage.group_ms) == (total, groups)
    assert rig.ev.manual_lock is True and rig.ev.state is LOCKED
    d = rig.step(1)[0]
    assert d.state is LOCKED and d.lock_reason == "manual" and d.pool_left_sec == 0


# --------------------------------------------------------------------------- #
# to_dict / from_dict
# --------------------------------------------------------------------------- #


def run_pair(
    a: Evaluator,
    b: Evaluator,
    rules: TimeRules,
    start_ms: int,
    n: int,
    actions: dict[int, Callable[[Evaluator, int], None]] | None = None,
) -> list[Decision]:
    out = []
    t = start_ms
    for i in range(n):
        if actions and i in actions:
            actions[i](a, t)
            actions[i](b, t)
        obs = Observation(
            trusted_ms=t,
            mono_delta_ms=1000,
            idle_sec=0,
            session_active=True,
            workstation_locked=False,
            foreground_category="games" if i % 7 == 0 else None,
        )
        da, db = a.tick(rules, HCM, obs), b.tick(rules, HCM, obs)
        assert da == db, f"decisions diverged at tick {i}"
        out.append(da)
        t += 1000
    assert a.to_dict() == b.to_dict()
    return out


SCRIPT: dict[int, Callable[[Evaluator, int], None]] = {
    20: lambda ev, t: ev.add_time("x", 2, t, HCM),
    100: lambda ev, t: ev.set_manual_lock(True),
    150: lambda ev, t: ev.set_manual_lock(False),
}


def _restore(ev: Evaluator) -> Evaluator:
    return Evaluator.from_dict(json.loads(json.dumps(ev.to_dict())))


def test_round_trip_in_the_middle_of_grace() -> None:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(31)  # GRACE with 30 s left
    assert rig.ev.state is GRACE
    snap = rig.ev.to_dict()
    assert snap["state"] == "grace" and snap["grace_ms_left"] == 30_000
    assert snap["grace_reason"] == "quota"
    restored = _restore(rig.ev)
    assert restored.to_dict() == snap
    decs = run_pair(rig.ev, restored, rig.rules, rig.t, 200, SCRIPT)
    assert LOCKED in {d.state for d in decs}


def test_round_trip_in_the_middle_of_locked() -> None:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(80)
    assert rig.ev.state is LOCKED
    restored = _restore(rig.ev)
    assert restored.state is LOCKED and restored.to_dict() == rig.ev.to_dict()
    decs = run_pair(rig.ev, restored, rig.rules, rig.t, 200, SCRIPT)
    assert {d.state for d in decs} >= {LOCKED}
    assert any(d.events for d in decs)  # the script causes new locked events


def test_round_trip_fresh_evaluator_and_json_friendliness() -> None:
    ev = Evaluator(UsageState(day_key=MON))
    data = ev.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["state"] == "allowed" and data["manual_lock"] is False
    assert Evaluator.from_dict(data).to_dict() == data


def test_from_dict_does_not_mutate_input_and_copies_state() -> None:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(10)
    data = rig.ev.to_dict()
    snapshot = copy.deepcopy(data)
    restored = Evaluator.from_dict(data)
    assert data == snapshot
    restored.usage.total_ms += 1
    assert data["usage"]["total_ms"] == snapshot["usage"]["total_ms"]


def _grace_snapshot() -> dict[str, Any]:
    rig = Rig(make_rules(), usage=used(90))
    rig.step(10)
    rig.ev.add_time("g", 5, rig.t, HCM)  # clears warned; grants make the dict richer
    data = rig.ev.to_dict()
    assert data["state"] == "grace"
    return data


def _mut(**changes: Any) -> Callable[[dict[str, Any]], Any]:
    def apply(data: dict[str, Any]) -> dict[str, Any]:
        data.update(changes)
        return data

    return apply


def _drop(key: str) -> Callable[[dict[str, Any]], Any]:
    def apply(data: dict[str, Any]) -> dict[str, Any]:
        del data[key]
        return data

    return apply


def _usage_mut(**changes: Any) -> Callable[[dict[str, Any]], Any]:
    def apply(data: dict[str, Any]) -> dict[str, Any]:
        data["usage"].update(changes)
        return data

    return apply


MUTATORS: list[Callable[[dict[str, Any]], Any]] = [
    lambda d: None,
    lambda d: [],
    lambda d: "state",
    _drop("state"),
    _drop("lock_reason"),
    _drop("manual_lock"),
    _drop("grace_ms_left"),
    _drop("grace_reason"),
    _drop("warned"),
    _drop("usage"),
    _mut(extra=1),
    _mut(state="paused"),
    _mut(state=3),
    _mut(state="locked", grace_ms_left=0, grace_reason=None, lock_reason=None),
    _mut(state="locked", grace_ms_left=0, grace_reason=None, lock_reason="clock_rollback"),
    _mut(state="locked", grace_ms_left=0, grace_reason=None, lock_reason="bogus"),
    _mut(state="allowed", lock_reason="quota"),
    _mut(state="warning", grace_ms_left=0, grace_reason=None, lock_reason="manual"),
    _mut(state="allowed"),  # still carries grace fields
    _mut(grace_ms_left=0),  # GRACE needs time left
    _mut(grace_ms_left=-5),
    _mut(grace_ms_left=1.5),
    _mut(grace_ms_left=True),
    _mut(grace_reason=None),
    _mut(grace_reason="manual"),
    _mut(manual_lock="yes"),
    _mut(manual_lock=1),
    _mut(warned="x"),
    _mut(warned=[["2026-11-30"]]),
    _mut(warned=[["2026-11-30", 7]]),
    _mut(warned=[["bad", 5]]),
    _mut(warned=[[20261130, 5]]),
    _mut(warned=[["2026-11-30", True]]),
    _mut(warned=[["2026-11-30", 5], ["2026-11-30", 5]]),
    _mut(usage=None),
    _mut(usage={}),
    _mut(usage="x"),
    _usage_mut(day_key="bad"),
    _usage_mut(total_ms=-1),
    _usage_mut(grants="no"),
]


@pytest.mark.parametrize("mutate", MUTATORS)
def test_from_dict_rejects_malformed_input(mutate: Callable[[dict[str, Any]], Any]) -> None:
    data = _grace_snapshot()
    with pytest.raises(ValueError):
        Evaluator.from_dict(mutate(data))


def test_the_unmutated_snapshot_is_valid() -> None:
    assert Evaluator.from_dict(_grace_snapshot()).state is GRACE