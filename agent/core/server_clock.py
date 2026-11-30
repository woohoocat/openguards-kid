"""Server-clock estimator (AGENT_SPEC section 16, ServerClock).

Every HTTP response carries a ``Date`` header. ``ServerClock`` remembers the
server time of the latest valid header together with the local monotonic
reading at that moment, and extrapolates with monotonic deltas, so the user
changing the Windows clock has no effect on the estimate.

All time goes through the injected ``Clock``; nothing here reads the OS clock.
"""

from __future__ import annotations

import calendar
import threading
from email.utils import parsedate_to_datetime

from agent.core.clock import Clock

__all__ = ["ServerClock"]


class ServerClock:
    """Estimate of the server's epoch milliseconds, anchored on ``Date`` headers."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._server_ms: int | None = None
        self._mono_at = 0
        self._high = 0  # highest estimate handed out: now_ms() never decreases

    def observe(self, date_header: str | None) -> bool:
        """Parse an RFC 7231 ``Date`` header and re-anchor on it.

        Returns False, leaving the state unchanged, for None or anything that
        does not parse. A header without a zone ("-0000") is read as UTC.
        """
        if not isinstance(date_header, str) or not date_header.strip():
            return False
        try:
            parsed = parsedate_to_datetime(date_header)
            server_ms = calendar.timegm(parsed.utctimetuple()) * 1000
        except (TypeError, ValueError, IndexError, OverflowError):
            return False
        if server_ms < 0:
            return False
        with self._lock:
            self._server_ms = server_ms
            self._mono_at = self._clock.mono_ms()
        return True

    def now_ms(self) -> int | None:
        """``server_ms + (mono_now - mono_at)``; None before the first observation.

        Never decreases. If the monotonic clock goes backwards (reboot) the
        elapsed part is clamped at 0 until a newer header re-anchors it.
        """
        with self._lock:
            if self._server_ms is None:
                return None
            elapsed = max(0, self._clock.mono_ms() - self._mono_at)
            estimate = max(self._server_ms + elapsed, self._high)
            self._high = estimate
            return estimate

    def estimate(self, fallback_ms: int) -> int:
        """The server estimate if known, else ``fallback_ms``."""
        current = self.now_ms()
        return fallback_ms if current is None else current