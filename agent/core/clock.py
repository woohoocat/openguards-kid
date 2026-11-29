"""Clock abstraction for the agent.

All agent logic reads time through an injected ``Clock`` (CONTRACT section 1:
timestamps are int epoch milliseconds, UTC). Logic modules must never call
``time.time()`` or ``datetime.now()`` themselves.

Two readings are exposed:

* ``wall_ms``: epoch milliseconds UTC. The user can change it.
* ``mono_ms``: monotonic milliseconds. The user cannot change it, but it
  restarts from an arbitrary origin after a reboot.
"""

from __future__ import annotations

import time
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    """Source of wall-clock and monotonic time, both in integer milliseconds."""

    def wall_ms(self) -> int:
        """Epoch milliseconds, UTC. User-changeable."""
        ...

    def mono_ms(self) -> int:
        """Monotonic milliseconds. Not user-changeable."""
        ...


class SystemClock:
    """Real clock backed by the operating system."""

    def wall_ms(self) -> int:
        return time.time_ns() // 1_000_000

    def mono_ms(self) -> int:
        return time.monotonic_ns() // 1_000_000


def _require_ms(value: int, name: str) -> int:
    """Return ``value`` if it is a non-negative int (bool is rejected)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")
    return value


class FakeClock:
    """Deterministic clock for tests."""

    def __init__(self, wall_ms: int = 0, mono_ms: int = 0) -> None:
        self._wall = _require_ms(wall_ms, "wall_ms")
        self._mono = _require_ms(mono_ms, "mono_ms")

    def wall_ms(self) -> int:
        return self._wall

    def mono_ms(self) -> int:
        return self._mono

    def advance(self, ms: int) -> None:
        """Move both clocks forward by ``ms`` (time passing normally)."""
        delta = _require_ms(ms, "ms")
        self._wall += delta
        self._mono += delta

    def set_wall(self, wall_ms: int) -> None:
        """Set only the wall clock (the user changing the system clock)."""
        self._wall = _require_ms(wall_ms, "wall_ms")

    def set_mono(self, mono_ms: int) -> None:
        """Set only the monotonic clock (simulates a reboot)."""
        self._mono = _require_ms(mono_ms, "mono_ms")