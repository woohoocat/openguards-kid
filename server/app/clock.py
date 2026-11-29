"""Single time source for the server (CONTRACT §1: timestamps are UTC epoch milliseconds).

Every other module must do ``from app import clock`` and call ``clock.now_ms()``
(module attribute access) so tests can monkeypatch it.
"""

from __future__ import annotations

import time


def now_ms() -> int:
    """Return the current UTC Unix epoch time in integer milliseconds."""
    return time.time_ns() // 1_000_000