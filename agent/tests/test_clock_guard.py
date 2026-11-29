"""Offline tests for agent.core.clock and agent.core.clock_guard."""

from __future__ import annotations

import dataclasses
import json
import random

import pytest

from agent.core.clock import Clock, FakeClock, SystemClock
from agent.core.clock_guard import ClockCheck, ClockGuard

SEC = 1_000
MIN = 60 * SEC
HOUR = 60 * MIN
DAY = 24 * HOUR
W0 = 1_795_000_000_000
M0 = 50_000


def make(tolerance_ms: int = 5_000) -> tuple[FakeClock, ClockGuard]:
    clock = FakeClock(W0, M0)
    return clock, ClockGuard(clock, tolerance_ms=tolerance_ms)


def reboot(clock: FakeClock, wall_ms: int) -> None:
    """Simulate a reboot: monotonic restarts, wall is whatever the user left."""
    clock.set_mono(0)
    clock.set_wall(wall_ms)


# ---------------------------------------------------------------- clocks


def test_fake_clock_semantics() -> None:
    clock = FakeClock()
    assert (clock.wall_ms(), clock.mono_ms()) == (0, 0)
    clock.advance(1_500)
    assert (clock.wall_ms(), clock.mono_ms()) == (1_500, 1_500)
    clock.set_wall(10)
    assert (clock.wall_ms(), clock.mono_ms()) == (10, 1_500)
    clock.set_mono(7)
    assert (clock.wall_ms(), clock.mono_ms()) == (10, 7)


@pytest.mark.parametrize("bad", [-1, 1.5, True, "1"])
def test_fake_clock_rejects_bad_values(bad: object) -> None:
    clock = FakeClock()
    with pytest.raises((TypeError, ValueError)):
        clock.advance(bad)  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        clock.set_wall(bad)  # type: ignore[arg-type]
    with pytest.raises((TypeError, ValueError)):
        clock.set_mono(bad)  # type: ignore[arg-type]


def test_clocks_satisfy_protocol_and_system_clock_returns_ints() -> None:
    assert isinstance(FakeClock(), Clock)
    system = SystemClock()
    assert isinstance(system, Clock)
    first = system.mono_ms()
    assert isinstance(system.wall_ms(), int)
    assert isinstance(first, int)
    assert system.mono_ms() >= first


# ---------------------------------------------------------------- normal run


def test_check_result_is_frozen() -> None:
    _, guard = make()
    result = guard.check()
    assert isinstance(result, ClockCheck)
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.trusted_ms = 1  # type: ignore[misc]


def test_normal_run_follows_wall_clock() -> None:
    clock, guard = make()
    first = guard.check()
    assert first == ClockCheck(W0, False, False, 0)
    for _ in range(10):
        clock.advance(MIN)
        result = guard.check()
        assert result.trusted_ms == clock.wall_ms()
        assert result.rolled_back is False
        assert result.rollback_started is False
        assert result.drift_ms == 0


# ---------------------------------------------------------------- rollback


def test_rollback_three_hours_keeps_trusted_moving_and_starts_once() -> None:
    clock, guard = make()
    clock.advance(MIN)
    before = guard.check()
    assert before.trusted_ms == W0 + MIN

    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    first = guard.check()
    assert first.rolled_back is True
    assert first.rollback_started is True
    assert first.drift_ms == -3 * HOUR
    assert first.trusted_ms == W0 + MIN  # = expected, not the wall clock

    started = 0
    last = first.trusted_ms
    for _ in range(5):
        clock.advance(MIN)
        result = guard.check()
        started += int(result.rollback_started)
        assert result.rolled_back is True
        assert result.rollback_started is False
        assert result.drift_ms == -3 * HOUR
        assert result.trusted_ms == last + MIN
        last = result.trusted_ms
    assert started == 0  # the single start was the first check


def test_rollback_then_user_restores_clock() -> None:
    clock, guard = make()
    guard.check()
    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    assert guard.check().rollback_started is True
    clock.advance(5 * MIN)
    during = guard.check()
    assert during.rolled_back is True

    clock.set_wall(clock.wall_ms() + 3 * HOUR)  # user puts the clock back
    restored = guard.check()
    assert restored.rolled_back is False
    assert restored.rollback_started is False
    assert restored.drift_ms == 0
    assert restored.trusted_ms == clock.wall_ms() == W0 + 5 * MIN

    clock.advance(MIN)
    after = guard.check()
    assert after.rolled_back is False
    assert after.trusted_ms == W0 + 6 * MIN

    # A later rollback is a new episode and starts again.
    clock.set_wall(clock.wall_ms() - HOUR)
    again = guard.check()
    assert again.rolled_back is True
    assert again.rollback_started is True


def test_rollback_started_is_true_exactly_once_per_episode() -> None:
    clock, guard = make()
    guard.check()
    clock.set_wall(clock.wall_ms() - HOUR)
    flags = []
    for _ in range(20):
        clock.advance(10 * SEC)
        flags.append(guard.check().rollback_started)
    flags.append(guard.check().rollback_started)
    assert flags.count(True) == 1
    assert flags[0] is True


def test_partial_restore_stays_rolled_back_without_new_start() -> None:
    clock, guard = make()
    guard.check()
    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    guard.check()
    clock.set_wall(clock.wall_ms() + 2 * HOUR)  # still 1 h behind
    result = guard.check()
    assert result.rolled_back is True
    assert result.rollback_started is False
    assert result.drift_ms == -HOUR


# ---------------------------------------------------------------- forward jump


def test_forward_jump_of_one_day_is_accepted() -> None:
    clock, guard = make()
    guard.check()
    clock.advance(MIN)
    clock.set_wall(clock.wall_ms() + DAY)
    result = guard.check()
    assert result.rolled_back is False
    assert result.rollback_started is False
    assert result.drift_ms == DAY
    assert result.trusted_ms == clock.wall_ms() == W0 + MIN + DAY

    clock.advance(MIN)
    follow = guard.check()  # re-baselined: no drift any more
    assert follow.drift_ms == 0
    assert follow.trusted_ms == W0 + 2 * MIN + DAY


# ---------------------------------------------------------------- tolerance


@pytest.mark.parametrize(
    ("delta", "rolled_back"),
    [
        (-5_000, False),  # exactly on the tolerance: accepted
        (-5_001, True),  # one ms outside: rollback
        (5_000, False),
        (5_001, False),  # forward is always accepted
    ],
)
def test_tolerance_boundaries(delta: int, rolled_back: bool) -> None:
    clock, guard = make(tolerance_ms=5_000)
    clock.advance(MIN)
    base = guard.check()
    clock.set_wall(clock.wall_ms() + delta)
    result = guard.check()
    assert result.drift_ms == delta
    assert result.rolled_back is rolled_back
    assert result.rollback_started is rolled_back
    if rolled_back:
        assert result.trusted_ms == base.trusted_ms  # expected, wall ignored
    elif delta < 0:
        assert result.trusted_ms == base.trusted_ms  # never decreases
    else:
        assert result.trusted_ms == clock.wall_ms()


def test_inside_tolerance_rebaselines_reference() -> None:
    clock, guard = make()
    clock.advance(MIN)
    guard.check()
    clock.set_wall(clock.wall_ms() + 4_000)
    guard.check()
    clock.advance(MIN)
    result = guard.check()
    assert result.drift_ms == 0
    assert result.trusted_ms == clock.wall_ms()


def test_outside_tolerance_does_not_change_reference() -> None:
    clock, guard = make()
    ref_before = guard.snapshot()
    clock.set_wall(clock.wall_ms() - HOUR)
    guard.check()
    ref_after = guard.snapshot()
    assert ref_after["ref_wall_ms"] == ref_before["ref_wall_ms"]
    assert ref_after["ref_mono_ms"] == ref_before["ref_mono_ms"]


# ---------------------------------------------------------------- monotonic


def test_trusted_never_decreases_in_random_walk() -> None:
    rng = random.Random(20260101)
    clock, guard = make()
    last = guard.check().trusted_ms
    for _ in range(2_000):
        op = rng.choice(["advance", "advance", "wall", "wall_small", "mono_reset"])
        if op == "advance":
            clock.advance(rng.randint(0, 2 * MIN))
        elif op == "wall":
            clock.set_wall(max(0, clock.wall_ms() + rng.randint(-4 * HOUR, 4 * HOUR)))
        elif op == "wall_small":
            clock.set_wall(max(0, clock.wall_ms() + rng.randint(-6 * SEC, 6 * SEC)))
        else:
            clock.set_mono(rng.randint(0, M0))
        result = guard.check()
        assert result.trusted_ms >= last
        last = result.trusted_ms


def test_monotonic_clock_going_backwards_is_treated_as_reboot() -> None:
    clock, guard = make()
    clock.advance(MIN)
    before = guard.check()
    clock.set_mono(0)
    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    result = guard.check()
    assert result.rolled_back is True
    assert result.rollback_started is True
    assert result.trusted_ms == before.trusted_ms
    clock.advance(10 * MIN)
    assert guard.check().trusted_ms == before.trusted_ms + 10 * MIN


# ---------------------------------------------------------------- snapshot


def test_snapshot_is_json_friendly_ints() -> None:
    clock, guard = make()
    clock.advance(MIN)
    result = guard.check()
    snap = guard.snapshot()
    assert set(snap) == {"trusted_ms", "ref_wall_ms", "ref_mono_ms"}
    assert all(type(v) is int for v in snap.values())
    assert snap["trusted_ms"] == result.trusted_ms
    assert json.loads(json.dumps(snap)) == snap


def test_snapshot_restore_after_reboot_without_rollback() -> None:
    clock, guard = make()
    clock.advance(MIN)
    last = guard.check()
    snap = json.loads(json.dumps(guard.snapshot()))

    reboot(clock, last.trusted_ms + 2 * HOUR)  # machine was off for 2 h
    restored = ClockGuard(clock, snapshot=snap)
    result = restored.check()
    assert result.rolled_back is False
    assert result.rollback_started is False
    assert result.trusted_ms == clock.wall_ms()

    clock.advance(MIN)
    nxt = restored.check()
    assert nxt.drift_ms == 0
    assert nxt.trusted_ms == clock.wall_ms()


def test_snapshot_restore_after_reboot_with_rollback() -> None:
    clock, guard = make()
    clock.advance(MIN)
    last = guard.check()
    snap = json.loads(json.dumps(guard.snapshot()))

    reboot(clock, last.trusted_ms - 3 * HOUR)  # user set the clock back while off
    restored = ClockGuard(clock, snapshot=snap)
    first = restored.check()
    assert first.rolled_back is True
    assert first.rollback_started is True
    assert first.trusted_ms == last.trusted_ms
    assert first.drift_ms == -3 * HOUR

    clock.advance(10 * MIN)
    later = restored.check()
    assert later.rolled_back is True
    assert later.rollback_started is False
    assert later.trusted_ms == last.trusted_ms + 10 * MIN

    clock.set_wall(clock.wall_ms() + 3 * HOUR)  # user restores the clock
    fixed = restored.check()
    assert fixed.rolled_back is False
    assert fixed.trusted_ms == clock.wall_ms() == last.trusted_ms + 10 * MIN


def test_snapshot_restore_wall_slightly_behind_is_within_tolerance() -> None:
    clock, guard = make()
    clock.advance(MIN)
    last = guard.check()
    snap = guard.snapshot()
    reboot(clock, last.trusted_ms - 5_000)
    result = ClockGuard(clock, snapshot=snap).check()
    assert result.rolled_back is False
    assert result.trusted_ms == last.trusted_ms  # never decreases


def test_restored_guard_keeps_rollback_when_clock_only_partly_restored() -> None:
    clock, guard = make()
    last = guard.check()
    snap = guard.snapshot()
    reboot(clock, last.trusted_ms - 3 * HOUR)
    restored = ClockGuard(clock, snapshot=snap)
    restored.check()
    clock.advance(HOUR)
    clock.set_wall(last.trusted_ms)  # equals the snapshot value, 1 h of mono later
    result = restored.check()
    assert result.rolled_back is True
    assert result.rollback_started is False
    assert result.trusted_ms == last.trusted_ms + HOUR


def test_snapshot_before_any_check_round_trips() -> None:
    clock, guard = make()
    snap = guard.snapshot()
    assert snap["trusted_ms"] == W0
    reboot(clock, W0)
    assert ClockGuard(clock, snapshot=snap).snapshot()["trusted_ms"] == W0


@pytest.mark.parametrize(
    "snap",
    [
        {},
        {"trusted_ms": 1, "ref_wall_ms": 1},
        {"trusted_ms": 1.5, "ref_wall_ms": 1, "ref_mono_ms": 1},
        {"trusted_ms": True, "ref_wall_ms": 1, "ref_mono_ms": 1},
        {"trusted_ms": -1, "ref_wall_ms": 1, "ref_mono_ms": 1},
        {"trusted_ms": 1, "ref_wall_ms": "1", "ref_mono_ms": 1},
    ],
)
def test_invalid_snapshot_is_rejected(snap: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        ClockGuard(FakeClock(W0, 0), snapshot=snap)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [-1, 1.5, True])
def test_invalid_tolerance_is_rejected(bad: object) -> None:
    with pytest.raises(ValueError):
        ClockGuard(FakeClock(W0, 0), tolerance_ms=bad)  # type: ignore[arg-type]


# ---------------------------------------------------------------- quota use


def test_quota_style_ten_minutes_during_three_hour_rollback() -> None:
    clock, guard = make()
    guard.check()
    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    start = guard.check()
    assert start.rolled_back is True

    clock.advance(10 * MIN)
    end = guard.check()
    assert end.rolled_back is True
    assert end.trusted_ms - start.trusted_ms == 10 * MIN

    # Same result when sampled every minute instead of once.
    clock2, guard2 = make()
    guard2.check()
    clock2.set_wall(clock2.wall_ms() - 3 * HOUR)
    start2 = guard2.check()
    for _ in range(10):
        clock2.advance(MIN)
        end2 = guard2.check()
    assert end2.trusted_ms - start2.trusted_ms == 10 * MIN


# ---------------------------------------------------------------- staircase


def test_staircase_attack_cannot_stall_trusted_clock() -> None:
    """Setting the wall clock back by 4.9 s on every check must not freeze time."""
    clock, guard = make(tolerance_ms=5_000)
    trusted = guard.check().trusted_ms
    assert trusted == W0
    for step in range(1, 201):
        clock.advance(SEC)
        # After a check the reference is (trusted, mono), so this is where the
        # wall clock is expected; put it 4900 ms behind that.
        clock.set_wall(trusted + SEC - 4_900)
        result = guard.check()
        assert result.drift_ms == -4_900
        assert result.rolled_back is False
        assert result.rollback_started is False
        assert result.trusted_ms == trusted + SEC
        assert result.trusted_ms == W0 + step * SEC
        trusted = result.trusted_ms
    assert trusted - W0 == 200 * SEC


def test_staircase_at_exact_tolerance_is_also_not_a_stall() -> None:
    clock, guard = make(tolerance_ms=5_000)
    trusted = guard.check().trusted_ms
    for _ in range(50):
        clock.advance(SEC)
        clock.set_wall(trusted + SEC - 5_000)
        result = guard.check()
        assert result.rolled_back is False
        assert result.trusted_ms == trusted + SEC
        trusted = result.trusted_ms


def test_within_tolerance_rebaselines_reference_on_trusted_clock() -> None:
    clock, guard = make()
    clock.advance(MIN)
    last = guard.check()
    clock.set_wall(clock.wall_ms() - 4_000)  # behind, but inside tolerance
    result = guard.check()
    assert result.rolled_back is False
    assert result.trusted_ms == last.trusted_ms
    snap = guard.snapshot()
    assert snap["ref_wall_ms"] == result.trusted_ms  # not the lagging wall clock
    assert snap["ref_mono_ms"] == clock.mono_ms()

    clock.advance(MIN)  # wall is now 4 s behind the trusted clock + 1 min
    nxt = guard.check()
    assert nxt.trusted_ms == last.trusted_ms + MIN
    assert nxt.drift_ms == -4_000


def test_within_tolerance_forward_wall_still_wins() -> None:
    clock, guard = make()
    clock.advance(MIN)
    guard.check()
    clock.set_wall(clock.wall_ms() + 3_000)
    result = guard.check()
    assert result.trusted_ms == clock.wall_ms()
    assert guard.snapshot()["ref_wall_ms"] == result.trusted_ms


def test_staircase_then_real_rollback_is_still_detected() -> None:
    clock, guard = make()
    trusted = guard.check().trusted_ms
    for _ in range(10):
        clock.advance(SEC)
        clock.set_wall(trusted + SEC - 4_900)
        trusted = guard.check().trusted_ms
    clock.set_wall(clock.wall_ms() - 3 * HOUR)
    result = guard.check()
    assert result.rolled_back is True
    assert result.rollback_started is True
    assert result.trusted_ms == trusted