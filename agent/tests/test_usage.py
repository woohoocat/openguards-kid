"""Offline tests for agent.core.usage (pure state, explicit now_ms, no clock).

No Clock or FakeClock is needed: every method takes ``now_ms`` as a parameter.
Reference dates: 2026-11-30 is a Monday; US DST spring forward 2026-03-08,
fall back 2026-11-01.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from agent.core.usage import Grant, UsageState
from common.models import Category

HCM = "Asia/Ho_Chi_Minh"
NY = "America/New_York"
UTC = "UTC"

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS = timedelta(milliseconds=1)
MINUTE = 60_000
HOUR = 3_600_000
DAY_KEY = "2026-11-30"


def ms(y: int, mo: int, d: int, h: int = 0, mi: int = 0, tz: str = HCM) -> int:
    return (datetime(y, mo, d, h, mi, tzinfo=ZoneInfo(tz)) - _EPOCH) // _MS


def fresh() -> UsageState:
    return UsageState(day_key=DAY_KEY)


NOW = ms(2026, 11, 30, 12, 0)


# --------------------------------------------------------------------------- #
# Normal and group counting
# --------------------------------------------------------------------------- #


def test_new_state_is_empty() -> None:
    state = fresh()
    assert (state.total_ms, state.group_ms, state.grants) == (0, {}, [])
    assert state.total_sec() == 0
    assert state.group_sec("games") == 0
    assert state.pool_left_sec(NOW) == 0


def test_default_factories_are_not_shared_between_instances() -> None:
    a, b = fresh(), fresh()
    a.group_ms["games"] = 1
    a.grants.append(Grant("x", 1, 2))
    assert b.group_ms == {} and b.grants == []


def test_normal_counting_goes_to_total_and_uncategorized() -> None:
    state = fresh()
    counted = state.count(1500, base_blocked=False, category=None, now_ms=NOW)
    assert counted == 1500
    assert state.total_ms == 1500
    assert state.group_ms == {"uncategorized": 1500}


def test_group_counting_per_category() -> None:
    state = fresh()
    state.count(1000, base_blocked=False, category="games", now_ms=NOW)
    state.count(2500, base_blocked=False, category="games", now_ms=NOW)
    state.count(700, base_blocked=False, category="education", now_ms=NOW)
    state.count(300, base_blocked=False, category=None, now_ms=NOW)
    assert state.total_ms == 4500
    assert state.group_ms == {"games": 3500, "education": 700, "uncategorized": 300}
    assert state.group_sec("games") == 3
    assert state.group_sec("education") == 0
    assert state.group_sec("social") == 0


def test_category_enum_member_uses_its_value() -> None:
    state = fresh()
    state.count(2000, base_blocked=False, category=Category.GAMES, now_ms=NOW)
    state.count(1000, base_blocked=False, category="games", now_ms=NOW)
    assert state.group_ms == {"games": 3000}
    assert all(type(key) is str for key in state.group_ms)
    assert state.group_sec(Category.GAMES) == 3
    state.count(500, base_blocked=False, category=Category.UNCATEGORIZED, now_ms=NOW)
    assert state.group_ms["uncategorized"] == 500


def test_sec_accessors_floor() -> None:
    state = fresh()
    state.count(1999, base_blocked=False, category="games", now_ms=NOW)
    assert state.total_sec() == 1
    assert state.group_sec("games") == 1
    state.count(1, base_blocked=False, category="games", now_ms=NOW)
    assert state.total_sec() == 2


def test_zero_delta_counts_nothing_and_creates_no_group() -> None:
    state = fresh()
    assert state.count(0, base_blocked=False, category="games", now_ms=NOW) == 0
    assert state.count(0, base_blocked=True, category="games", now_ms=NOW) == 0
    assert state.total_ms == 0 and state.group_ms == {}


def test_negative_or_non_int_delta_is_rejected_without_side_effects() -> None:
    state = fresh()
    with pytest.raises(ValueError):
        state.count(-1, base_blocked=False, category=None, now_ms=NOW)
    for bad in (1.5, "10", True, None):
        with pytest.raises(TypeError):
            state.count(bad, base_blocked=False, category=None, now_ms=NOW)  # type: ignore[arg-type]
    assert state.to_dict() == fresh().to_dict()


def test_unknown_category_is_rejected_before_mutating() -> None:
    state = fresh()
    with pytest.raises(ValueError):
        state.count(1000, base_blocked=False, category="gamez", now_ms=NOW)
    assert state.total_ms == 0 and state.group_ms == {}
    with pytest.raises(ValueError):
        state.group_sec("gamez")


def test_3600_ticks_of_1000_ms_are_exactly_one_hour() -> None:
    state = fresh()
    for _ in range(3600):
        assert state.count(1000, base_blocked=False, category="games", now_ms=NOW) == 1000
    assert state.total_ms == 3_600_000
    assert state.group_ms["games"] == 3_600_000
    assert (state.total_sec(), state.group_sec("games")) == (3600, 3600)


def test_uneven_ticks_do_not_drift() -> None:
    state = fresh()
    for _ in range(10_000):
        state.count(333, base_blocked=False, category=None, now_ms=NOW)
    assert state.total_ms == 3_330_000
    assert state.total_sec() == 3330


# --------------------------------------------------------------------------- #
# roll_day / drop_expired_grants
# --------------------------------------------------------------------------- #


def test_roll_day_same_key_changes_nothing() -> None:
    state = fresh()
    state.count(5000, base_blocked=False, category="games", now_ms=NOW)
    state.grants.append(Grant("old", 1000, NOW - 1))
    before = state.to_dict()
    assert state.roll_day(DAY_KEY, NOW) is False
    assert state.to_dict() == before


def test_roll_day_new_key_resets_counters_and_drops_expired_grants() -> None:
    state = fresh()
    state.count(5000, base_blocked=False, category="games", now_ms=NOW)
    state.grants.append(Grant("expired", 9000, NOW))  # expires exactly now -> expired
    state.grants.append(Grant("drained", 0, NOW + HOUR))
    state.grants.append(Grant("live", 9000, NOW + HOUR))
    assert state.roll_day("2026-12-01", NOW) is True
    assert state.day_key == "2026-12-01"
    assert state.total_ms == 0
    assert state.group_ms == {}
    assert [g.command_id for g in state.grants] == ["live"]


def test_roll_day_rejects_malformed_key() -> None:
    state = fresh()
    for bad in ("", "2026-1-1", "20261201", "x", None):
        with pytest.raises(ValueError):
            state.roll_day(bad, NOW)  # type: ignore[arg-type]
    assert state.day_key == DAY_KEY


def test_drop_expired_grants_boundaries() -> None:
    state = fresh()
    state.grants.extend(
        [
            Grant("at_now", 1000, NOW),
            Grant("past", 1000, NOW - 1),
            Grant("zero_left", 0, NOW + 1),
            Grant("negative_left", -5, NOW + 1),
            Grant("ok", 1, NOW + 1),
        ]
    )
    state.drop_expired_grants(NOW)
    assert [g.command_id for g in state.grants] == ["ok"]


# --------------------------------------------------------------------------- #
# add_grant
# --------------------------------------------------------------------------- #


def test_add_grant_expires_at_local_midnight_in_ho_chi_minh() -> None:
    state = fresh()
    grant = state.add_grant("c1", 15, ms(2026, 11, 30, 12, 0), HCM)
    assert grant == Grant("c1", 15 * MINUTE, ms(2026, 12, 1, 0, 0, HCM))
    assert state.grants == [grant]
    # one millisecond before midnight: expires one millisecond later
    late = state.add_grant("c2", 1, ms(2026, 12, 1, 0, 0) - 1, HCM)
    assert late.expires_at_ms == ms(2026, 12, 1, 0, 0)
    # exactly at midnight: the NEXT midnight
    at_midnight = state.add_grant("c3", 1, ms(2026, 12, 1, 0, 0), HCM)
    assert at_midnight.expires_at_ms == ms(2026, 12, 2, 0, 0)


def test_add_grant_uses_the_policy_timezone_not_utc() -> None:
    state = fresh()
    now = ms(2026, 1, 17, 3, 0, UTC)  # 22:00 Friday in New York
    assert state.add_grant("ny", 10, now, NY).expires_at_ms == ms(2026, 1, 17, 5, 0, UTC)
    assert state.add_grant("utc", 10, now, UTC).expires_at_ms == ms(2026, 1, 18, 0, 0, UTC)


def test_add_grant_across_us_spring_forward() -> None:
    state = fresh()
    now = ms(2026, 3, 8, 0, 30, NY)  # 00:30 EST on the 23-hour day
    grant = state.add_grant("spring", 30, now, NY)
    assert grant.expires_at_ms == ms(2026, 3, 9, 4, 0, UTC)  # 00:00 EDT Monday
    assert grant.expires_at_ms - now == 22 * HOUR + HOUR // 2  # 22.5 real hours left
    later = state.add_grant("spring_noon", 30, ms(2026, 3, 8, 12, 0, NY), NY)  # 12:00 EDT
    assert later.expires_at_ms == grant.expires_at_ms


def test_add_grant_across_us_fall_back() -> None:
    state = fresh()
    now = ms(2026, 11, 1, 12, 0, NY)  # 12:00 EST on the 25-hour day
    grant = state.add_grant("fall", 30, now, NY)
    assert grant.expires_at_ms == ms(2026, 11, 2, 5, 0, UTC)  # 00:00 EST Monday
    assert grant.expires_at_ms - now == 12 * HOUR


def test_duplicate_command_id_returns_existing_grant_unchanged() -> None:
    state = fresh()
    first = state.add_grant("dup", 15, NOW, HCM)
    first.ms_left -= 1000  # already partially consumed
    again = state.add_grant("dup", 60, NOW + HOUR, HCM)
    assert again is first
    assert again == Grant("dup", 15 * MINUTE - 1000, ms(2026, 12, 1, 0, 0))
    assert len(state.grants) == 1


def test_duplicate_command_id_is_recognised_even_when_drained() -> None:
    state = fresh()
    state.add_grant("dup", 1, NOW, HCM)
    state.count(MINUTE, base_blocked=True, category=None, now_ms=NOW)
    assert state.grants[0].ms_left == 0
    assert state.add_grant("dup", 1, NOW, HCM).ms_left == 0
    assert len(state.grants) == 1


@pytest.mark.parametrize("minutes", [0, -1, 121, 1000])
def test_add_grant_minutes_out_of_range(minutes: int) -> None:
    state = fresh()
    with pytest.raises(ValueError):
        state.add_grant("c", minutes, NOW, HCM)
    assert state.grants == []


@pytest.mark.parametrize("minutes", [1.5, "15", True, None])
def test_add_grant_minutes_wrong_type(minutes: Any) -> None:
    with pytest.raises(TypeError):
        fresh().add_grant("c", minutes, NOW, HCM)


def test_add_grant_bounds_and_command_id_validation() -> None:
    state = fresh()
    assert state.add_grant("min", 1, NOW, HCM).ms_left == MINUTE
    assert state.add_grant("max", 120, NOW, HCM).ms_left == 120 * MINUTE
    for bad in ("", None, 5):
        with pytest.raises(ValueError):
            state.add_grant(bad, 5, NOW, HCM)  # type: ignore[arg-type]
    assert len(state.grants) == 2


# --------------------------------------------------------------------------- #
# pool
# --------------------------------------------------------------------------- #


def test_pool_left_sec_sums_non_expired_grants_and_floors_the_sum() -> None:
    state = fresh()
    state.grants.extend([Grant("a", 999, NOW + 1), Grant("b", 999, NOW + 1)])
    assert state.pool_left_sec(NOW) == 1  # floor(1998 ms), not floor(999)+floor(999)


def test_pool_ignores_expired_and_empty_grants() -> None:
    state = fresh()
    state.grants.extend(
        [
            Grant("expired_exactly_now", 5000, NOW),
            Grant("expired_before", 5000, NOW - HOUR),
            Grant("empty", 0, NOW + HOUR),
            Grant("live", 7000, NOW + 1),
        ]
    )
    assert state.pool_left_sec(NOW) == 7
    assert state.pool_left_sec(NOW + 1) == 0  # the live one expires at NOW + 1


def test_pool_left_sec_with_add_grant() -> None:
    state = fresh()
    state.add_grant("a", 10, NOW, HCM)
    state.add_grant("b", 5, NOW, HCM)
    assert state.pool_left_sec(NOW) == 15 * 60
    assert state.pool_left_sec(ms(2026, 12, 1, 0, 0)) == 0  # at midnight everything is gone


# --------------------------------------------------------------------------- #
# base_blocked drawing
# --------------------------------------------------------------------------- #


def test_base_blocked_draws_from_pool_and_not_from_total() -> None:
    state = fresh()
    state.add_grant("a", 1, NOW, HCM)  # 60 000 ms
    counted = state.count(10_000, base_blocked=True, category="games", now_ms=NOW)
    assert counted == 10_000
    assert state.total_ms == 0
    assert state.group_ms == {"games": 10_000}
    assert state.grants[0].ms_left == 50_000
    assert state.pool_left_sec(NOW) == 50


def test_base_allowed_does_not_touch_grants() -> None:
    state = fresh()
    state.add_grant("a", 1, NOW, HCM)
    state.count(10_000, base_blocked=False, category=None, now_ms=NOW)
    assert state.grants[0].ms_left == MINUTE
    assert state.total_ms == 10_000


def test_pool_drawing_across_two_grants_earliest_expiry_first() -> None:
    state = fresh()
    state.grants.extend(
        [
            Grant("later", 30_000, NOW + 2 * HOUR),
            Grant("earlier", 60_000, NOW + HOUR),
        ]
    )
    counted = state.count(70_000, base_blocked=True, category=None, now_ms=NOW)
    assert counted == 70_000
    by_id = {g.command_id: g.ms_left for g in state.grants}
    assert by_id == {"earlier": 0, "later": 20_000}  # "earlier" drained first
    assert state.pool_left_sec(NOW) == 20


def test_pool_ties_are_drawn_in_list_order() -> None:
    state = fresh()
    first = state.add_grant("first", 1, NOW, HCM)
    second = state.add_grant("second", 1, NOW, HCM)
    assert first.expires_at_ms == second.expires_at_ms
    state.count(90_000, base_blocked=True, category=None, now_ms=NOW)
    assert (first.ms_left, second.ms_left) == (0, 30_000)


def test_pool_drawing_spans_three_ticks_and_both_grants() -> None:
    state = fresh()
    state.grants.extend([Grant("a", 1500, NOW + 1), Grant("b", 1500, NOW + 2)])
    assert [state.count(1000, base_blocked=True, category=None, now_ms=NOW) for _ in range(4)] == [
        1000,
        1000,
        1000,
        0,
    ]
    assert state.pool_left_sec(NOW) == 0
    assert state.group_ms == {"uncategorized": 3000}
    assert state.total_ms == 0


def test_base_blocked_with_insufficient_pool_returns_less_than_delta() -> None:
    state = fresh()
    state.grants.append(Grant("a", 5000, NOW + HOUR))
    counted = state.count(8000, base_blocked=True, category="games", now_ms=NOW)
    assert counted == 5000
    assert state.total_ms == 0  # the shortfall is NOT charged to the quota
    assert state.group_ms == {"games": 5000}
    assert state.grants[0].ms_left == 0
    assert state.count(1000, base_blocked=True, category="games", now_ms=NOW) == 0
    assert state.group_ms == {"games": 5000}


def test_base_blocked_without_any_grant_counts_nothing() -> None:
    state = fresh()
    assert state.count(1000, base_blocked=True, category="games", now_ms=NOW) == 0
    assert state.total_ms == 0
    assert state.group_ms == {}


def test_expired_grants_are_ignored_when_drawing() -> None:
    state = fresh()
    state.grants.extend([Grant("at_now", 9000, NOW), Grant("past", 9000, NOW - 1)])
    assert state.count(1000, base_blocked=True, category=None, now_ms=NOW) == 0
    assert [g.ms_left for g in state.grants] == [9000, 9000]  # untouched
    assert state.group_ms == {}


def test_expired_grant_is_skipped_but_a_live_one_is_used() -> None:
    state = fresh()
    state.grants.extend([Grant("old", 9000, NOW - 1), Grant("live", 4000, NOW + HOUR)])
    assert state.count(6000, base_blocked=True, category=None, now_ms=NOW) == 4000
    assert [g.ms_left for g in state.grants] == [9000, 0]


def test_drained_grants_stay_until_dropped() -> None:
    state = fresh()
    state.add_grant("a", 1, NOW, HCM)
    state.count(MINUTE, base_blocked=True, category=None, now_ms=NOW)
    assert len(state.grants) == 1
    state.drop_expired_grants(NOW)
    assert state.grants == []


def test_mixed_sequence_allowed_then_blocked() -> None:
    state = fresh()
    state.add_grant("a", 1, NOW, HCM)
    state.count(2000, base_blocked=False, category="education", now_ms=NOW)
    state.count(3000, base_blocked=True, category="games", now_ms=NOW)
    state.count(1000, base_blocked=False, category="games", now_ms=NOW)
    assert state.total_ms == 3000
    assert state.group_ms == {"education": 2000, "games": 4000}
    assert state.grants[0].ms_left == MINUTE - 3000


# --------------------------------------------------------------------------- #
# to_dict / from_dict
# --------------------------------------------------------------------------- #


def populated() -> UsageState:
    state = fresh()
    state.count(4321, base_blocked=False, category="games", now_ms=NOW)
    state.count(100, base_blocked=False, category=None, now_ms=NOW)
    state.add_grant("g1", 15, NOW, HCM)
    state.add_grant("g2", 5, NOW, HCM)
    state.count(1000, base_blocked=True, category="social", now_ms=NOW)
    return state


def test_to_dict_is_json_friendly_and_exact() -> None:
    data = populated().to_dict()
    assert data == {
        "day_key": DAY_KEY,
        "total_ms": 4421,
        "group_ms": {"games": 4321, "uncategorized": 100, "social": 1000},
        "grants": [
            {"command_id": "g1", "ms_left": 15 * MINUTE - 1000, "expires_at_ms": ms(2026, 12, 1)},
            {"command_id": "g2", "ms_left": 5 * MINUTE, "expires_at_ms": ms(2026, 12, 1)},
        ],
    }
    assert json.loads(json.dumps(data)) == data


def test_round_trip_equality_and_independence() -> None:
    state = populated()
    data = state.to_dict()
    restored = UsageState.from_dict(data)
    assert restored == state
    assert restored.to_dict() == data
    assert UsageState.from_dict(json.loads(json.dumps(data))) == state
    restored.group_ms["games"] += 1
    restored.grants[0].ms_left = 0
    assert state.group_ms["games"] == 4321 and state.grants[0].ms_left > 0
    assert data["group_ms"]["games"] == 4321


def test_to_dict_is_a_snapshot_not_a_view() -> None:
    state = populated()
    data = state.to_dict()
    state.count(1000, base_blocked=False, category="games", now_ms=NOW)
    assert data["total_ms"] == 4421


def test_from_dict_does_not_mutate_its_input() -> None:
    data = populated().to_dict()
    snapshot = copy.deepcopy(data)
    UsageState.from_dict(data)
    assert data == snapshot


def test_from_dict_accepts_empty_state() -> None:
    assert UsageState.from_dict(fresh().to_dict()) == fresh()


def _without(key: str) -> dict[str, Any]:
    data = populated().to_dict()
    del data[key]
    return data


def _changed(path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    data = populated().to_dict()
    node: Any = data
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value
    return data


def _with_extra(**extra: Any) -> dict[str, Any]:
    return {**populated().to_dict(), **extra}


MALFORMED: list[Any] = [
    None,
    [],
    "x",
    {},
    _without("day_key"),
    _without("total_ms"),
    _without("group_ms"),
    _without("grants"),
    _with_extra(extra=1),
    _changed(("day_key",), "2026-1-1"),
    _changed(("day_key",), ""),
    _changed(("day_key",), 20261130),
    _changed(("total_ms",), -1),
    _changed(("total_ms",), 1.5),
    _changed(("total_ms",), "10"),
    _changed(("total_ms",), True),
    _changed(("total_ms",), None),
    _changed(("group_ms",), []),
    _changed(("group_ms",), {"gamez": 1}),
    _changed(("group_ms",), {"games": -1}),
    _changed(("group_ms",), {"games": 1.0}),
    _changed(("group_ms",), {"games": True}),
    _changed(("group_ms",), {1: 5}),
    _changed(("grants",), {}),
    _changed(("grants",), "abc"),
    _changed(("grants",), [1]),
    _changed(("grants",), [{"command_id": "a", "ms_left": 1}]),
    _changed(("grants",), [{"command_id": "a", "ms_left": 1, "expires_at_ms": 2, "x": 3}]),
    _changed(("grants", 0, "command_id"), ""),
    _changed(("grants", 0, "command_id"), 7),
    _changed(("grants", 0, "ms_left"), -1),
    _changed(("grants", 0, "ms_left"), 1.5),
    _changed(("grants", 0, "ms_left"), False),
    _changed(("grants", 0, "expires_at_ms"), -1),
    _changed(("grants", 0, "expires_at_ms"), "5"),
    _changed(("grants", 1, "command_id"), "g1"),  # duplicate command_id
]


@pytest.mark.parametrize("bad", MALFORMED)
def test_from_dict_rejects_malformed_input(bad: Any) -> None:
    with pytest.raises(ValueError):
        UsageState.from_dict(bad)