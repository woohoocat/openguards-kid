"""Pure usage and add_time grant state (AGENT_SPEC sections 4.1 and 4.3).

All durations are integer MILLISECONDS internally, so counting 1000 ms ticks never
drifts; the ``*_sec`` accessors floor. Nothing here reads a clock or does I/O:
``now_ms`` is always a parameter and only ``self`` is ever mutated.

A grant is a pool of milliseconds that expires at local midnight. Time counted while
the base limits (quota/schedule) are blocked is drawn from the pool, earliest
expiry first; time counted while the base is allowed only reduces the quota.
A fully drained grant stays in the list with ``ms_left == 0`` (so a replayed
command_id is still recognised) until ``drop_expired_grants`` / ``roll_day``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from agent.core import timecalc
from common.models import Category

__all__ = ["Grant", "UsageState"]

_CATEGORY_VALUES = frozenset(c.value for c in Category)
_DAY_KEY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_STATE_KEYS = frozenset({"day_key", "total_ms", "group_ms", "grants"})
_GRANT_KEYS = frozenset({"command_id", "ms_left", "expires_at_ms"})
_MIN_GRANT_MINUTES = 1
_MAX_GRANT_MINUTES = 120  # CONTRACT section 4: add_time minutes 1..120


def _category_key(category: str | Category | None) -> str:
    """Plain-string category key; ``None`` means uncategorized."""
    if category is None:
        return Category.UNCATEGORIZED.value
    if isinstance(category, Category):
        return category.value
    if isinstance(category, str) and category in _CATEGORY_VALUES:
        return category
    raise ValueError(f"unknown category: {category!r}")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _wire_int(name: str, value: object) -> int:
    if not _is_int(value) or value < 0:  # type: ignore[operator]
        raise ValueError(f"{name} must be a non-negative int")
    return value  # type: ignore[return-value]


def _wire_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _check_day_key(value: object) -> str:
    if not isinstance(value, str) or not _DAY_KEY_RE.fullmatch(value):
        raise ValueError("day_key must look like YYYY-MM-DD")
    return value


@dataclass
class Grant:
    command_id: str
    ms_left: int
    expires_at_ms: int


@dataclass
class UsageState:
    day_key: str
    total_ms: int = 0
    group_ms: dict[str, int] = field(default_factory=dict)  # Category value -> ms
    grants: list[Grant] = field(default_factory=list)

    # ----- read accessors ------------------------------------------------- #

    def total_sec(self) -> int:
        """Counted total, floored to whole seconds."""
        return self.total_ms // 1000

    def group_sec(self, category: str | Category | None) -> int:
        """Counted time of ``category`` in whole seconds (floor), 0 if absent."""
        return self.group_ms.get(_category_key(category), 0) // 1000

    def _live_grants(self, now_ms: int) -> list[Grant]:
        return [g for g in self.grants if g.expires_at_ms > now_ms and g.ms_left > 0]

    def pool_left_sec(self, now_ms: int) -> int:
        """Floor of the summed ``ms_left`` of non-expired grants, in seconds."""
        return sum(g.ms_left for g in self._live_grants(now_ms)) // 1000

    # ----- day rollover / grants ------------------------------------------ #

    def drop_expired_grants(self, now_ms: int) -> None:
        """Drop grants with ``expires_at_ms <= now_ms`` or ``ms_left <= 0``."""
        self.grants[:] = self._live_grants(now_ms)

    def roll_day(self, day_key: str, now_ms: int) -> bool:
        """Start a new day if ``day_key`` differs: reset total and groups, drop expired grants.

        Returns True if the day changed, False (and changes nothing) otherwise.
        """
        _check_day_key(day_key)
        if day_key == self.day_key:
            return False
        self.day_key = day_key
        self.total_ms = 0
        self.group_ms = {}
        self.drop_expired_grants(now_ms)
        return True

    def add_grant(self, command_id: str, minutes: int, now_ms: int, tz_name: str) -> Grant:
        """Add a grant of ``minutes`` expiring at the next local midnight in ``tz_name``.

        A repeated ``command_id`` returns the existing grant unchanged.
        """
        _wire_str("command_id", command_id)
        if not _is_int(minutes):
            raise TypeError("minutes must be an int")
        if not _MIN_GRANT_MINUTES <= minutes <= _MAX_GRANT_MINUTES:
            raise ValueError("minutes must be in 1..120")
        for existing in self.grants:
            if existing.command_id == command_id:
                return existing
        grant = Grant(
            command_id=command_id,
            ms_left=minutes * 60_000,
            expires_at_ms=timecalc.next_local_midnight_ms(now_ms, tz_name),
        )
        self.grants.append(grant)
        return grant

    # ----- counting ------------------------------------------------------- #

    def count(
        self,
        delta_ms: int,
        *,
        base_blocked: bool,
        category: str | Category | None,
        now_ms: int,
    ) -> int:
        """Count ``delta_ms`` of use and return the milliseconds actually counted.

        * ``base_blocked`` False: ``total_ms += delta_ms``; counted = ``delta_ms``.
        * ``base_blocked`` True: draw from non-expired grants, earliest
          ``expires_at_ms`` first (ties by list order); ``total_ms`` is untouched;
          counted = ``min(delta_ms, pool)`` and the rest is not counted.
        * ``group_ms[category or "uncategorized"]`` grows by the counted amount
          whenever it is > 0.
        """
        if not _is_int(delta_ms):
            raise TypeError("delta_ms must be an int")
        if delta_ms < 0:
            raise ValueError("delta_ms must be >= 0")
        key = _category_key(category)  # validate before mutating anything

        if not base_blocked:
            self.total_ms += delta_ms
            counted = delta_ms
        else:
            remaining = delta_ms
            for grant in sorted(self._live_grants(now_ms), key=lambda g: g.expires_at_ms):
                if remaining == 0:
                    break
                take = min(grant.ms_left, remaining)
                grant.ms_left -= take
                remaining -= take
            counted = delta_ms - remaining

        if counted > 0:
            self.group_ms[key] = self.group_ms.get(key, 0) + counted
        return counted

    # ----- persistence helpers -------------------------------------------- #

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly dict of ints and strings only."""
        return {
            "day_key": self.day_key,
            "total_ms": self.total_ms,
            "group_ms": dict(self.group_ms),
            "grants": [
                {
                    "command_id": g.command_id,
                    "ms_left": g.ms_left,
                    "expires_at_ms": g.expires_at_ms,
                }
                for g in self.grants
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UsageState:
        """Rebuild a state from ``to_dict`` output. Raises ``ValueError`` if malformed."""
        if not isinstance(data, Mapping) or set(data) != _STATE_KEYS:
            raise ValueError("usage state must be a mapping with exactly the expected keys")
        day_key = _check_day_key(data["day_key"])
        total_ms = _wire_int("total_ms", data["total_ms"])

        raw_groups = data["group_ms"]
        if not isinstance(raw_groups, Mapping):
            raise ValueError("group_ms must be a mapping")
        group_ms: dict[str, int] = {}
        for key, value in raw_groups.items():
            if not isinstance(key, str) or key not in _CATEGORY_VALUES:
                raise ValueError(f"unknown category in group_ms: {key!r}")
            group_ms[key] = _wire_int(f"group_ms[{key}]", value)

        raw_grants = data["grants"]
        if not isinstance(raw_grants, (list, tuple)):
            raise ValueError("grants must be a list")
        grants: list[Grant] = []
        seen: set[str] = set()
        for item in raw_grants:
            if not isinstance(item, Mapping) or set(item) != _GRANT_KEYS:
                raise ValueError("every grant must be a mapping with exactly the expected keys")
            command_id = _wire_str("command_id", item["command_id"])
            if command_id in seen:
                raise ValueError(f"duplicate grant command_id: {command_id!r}")
            seen.add(command_id)
            grants.append(
                Grant(
                    command_id=command_id,
                    ms_left=_wire_int("ms_left", item["ms_left"]),
                    expires_at_ms=_wire_int("expires_at_ms", item["expires_at_ms"]),
                )
            )
        return cls(day_key=day_key, total_ms=total_ms, group_ms=group_ms, grants=grants)