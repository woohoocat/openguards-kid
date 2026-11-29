"""Clock-rollback guard for the agent. Pure logic, no I/O.

The guard keeps a reference pair ``(wall0, mono0)``. Because the monotonic
clock cannot be changed by the user, ``expected = wall0 + (mono_now - mono0)``
is where the wall clock *should* be. The difference ``drift = wall_now -
expected`` reveals user clock changes.

Within tolerance the trusted clock is ``max(wall_now, expected, previous
trusted)`` and the reference is re-baselined to ``(trusted, mono_now)``. It is
never re-baselined to a wall reading that is behind the trusted clock, so
setting the clock back by just under the tolerance on every check cannot
stall the trusted clock.

Reading of CONTRACT section 4 / LockReason ``clock_rollback``: this module only
reports the rollback state; emitting the ``locked`` event is the caller's job.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent.core.clock import Clock

_KEY_TRUSTED = "trusted_ms"
_KEY_REF_WALL = "ref_wall_ms"
_KEY_REF_MONO = "ref_mono_ms"
_SNAPSHOT_KEYS = (_KEY_TRUSTED, _KEY_REF_WALL, _KEY_REF_MONO)


@dataclass(frozen=True)
class ClockCheck:
    """Result of one ``ClockGuard.check`` call."""

    trusted_ms: int  # never decreases within a run
    rolled_back: bool  # wall clock is behind the trusted clock by more than tolerance
    rollback_started: bool  # True only when rolled_back flips False -> True
    drift_ms: int  # wall - expected (negative = behind)


def _read_int(snapshot: dict[str, int], key: str) -> int:
    if key not in snapshot:
        raise ValueError(f"snapshot is missing key {key!r}")
    value = snapshot[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"snapshot key {key!r} must be an int")
    if value < 0:
        raise ValueError(f"snapshot key {key!r} must be >= 0")
    return value


class ClockGuard:
    """Detects wall-clock rollbacks and exposes a trusted, non-decreasing clock."""

    def __init__(
        self,
        clock: Clock,
        tolerance_ms: int = 5_000,
        snapshot: dict[str, int] | None = None,
    ) -> None:
        if (
            isinstance(tolerance_ms, bool)
            or not isinstance(tolerance_ms, int)
            or tolerance_ms < 0
        ):
            raise ValueError("tolerance_ms must be an int >= 0")
        self._clock = clock
        self._tolerance_ms = tolerance_ms
        self._rolled_back = False

        mono_now = clock.mono_ms()
        if snapshot is None:
            wall_now = clock.wall_ms()
            self._ref_wall_ms = wall_now
            self._ref_mono_ms = mono_now
            self._trusted_ms = wall_now
        else:
            # A restore may follow a reboot, so the stored monotonic reference
            # is meaningless. The trusted clock continues from the snapshot
            # value, counting monotonic time from this construction.
            trusted = _read_int(snapshot, _KEY_TRUSTED)
            _read_int(snapshot, _KEY_REF_WALL)
            _read_int(snapshot, _KEY_REF_MONO)
            self._ref_wall_ms = trusted
            self._ref_mono_ms = mono_now
            self._trusted_ms = trusted

    def check(self) -> ClockCheck:
        wall_now = self._clock.wall_ms()
        mono_now = self._clock.mono_ms()

        if mono_now < self._ref_mono_ms:
            # The monotonic clock went backwards: treat it as a reboot and
            # re-anchor on the trusted clock (same assumption as a restore).
            self._ref_wall_ms = self._trusted_ms
            self._ref_mono_ms = mono_now

        expected = self._ref_wall_ms + (mono_now - self._ref_mono_ms)
        drift = wall_now - expected

        if drift < -self._tolerance_ms:
            # Wall clock is behind: do not trust it, keep the reference.
            rolled_back = True
            if expected > self._trusted_ms:
                self._trusted_ms = expected
        elif drift > self._tolerance_ms:
            # Forward jump (NTP fix, resume from sleep): accept the wall clock
            # and re-baseline on it.
            rolled_back = False
            if wall_now > self._trusted_ms:
                self._trusted_ms = wall_now
            self._ref_wall_ms = wall_now
            self._ref_mono_ms = mono_now
        else:
            # Within tolerance: never fall behind what was already trusted or
            # what monotonic time says, and re-baseline on the trusted value.
            rolled_back = False
            self._trusted_ms = max(wall_now, expected, self._trusted_ms)
            self._ref_wall_ms = self._trusted_ms
            self._ref_mono_ms = mono_now

        started = rolled_back and not self._rolled_back
        self._rolled_back = rolled_back
        return ClockCheck(
            trusted_ms=self._trusted_ms,
            rolled_back=rolled_back,
            rollback_started=started,
            drift_ms=drift,
        )

    def snapshot(self) -> dict[str, int]:
        """Return JSON-friendly ints for persistence."""
        return {
            _KEY_TRUSTED: self._trusted_ms,
            _KEY_REF_WALL: self._ref_wall_ms,
            _KEY_REF_MONO: self._ref_mono_ms,
        }