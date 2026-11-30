"""Pure enforcement state machine (AGENT_SPEC sections 4.1-4.4).

``Evaluator.tick`` is the whole engine: it receives the policy's ``TimeRules``, the
policy timezone and one ``Observation`` (trusted time, monotonic delta, activity)
and returns a ``Decision``. There is no I/O and no clock access: time only arrives
through ``Observation.trusted_ms`` / ``mono_delta_ms`` (the caller caps the delta,
see AGENT_SPEC section 4). All arithmetic is in integer milliseconds.

Tick order (see ``Evaluator.tick``): day rollover, base limits (quota and
schedule), counting (only when the state at the START of the tick is ALLOWED or
WARNING), effective remaining time (base + grant pool), transitions, ``locked``
events, group budgets.

Priority (AGENT_SPEC 4.3/7): manual lock > grants (pool) > base limits.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from agent.core import timecalc
from agent.core.usage import Grant, UsageState
from common.models import Category, EventType, LockReason, TimeRules

__all__ = [
    "Decision",
    "EngineState",
    "Evaluator",
    "Notice",
    "Observation",
    "PendingEvent",
]


class EngineState(StrEnum):
    ALLOWED = "allowed"
    WARNING = "warning"
    GRACE = "grace"
    LOCKED = "locked"


@dataclass(frozen=True)
class PendingEvent:
    """An event to emit; ``type`` is an EventType value. The caller adds ts and ids."""

    type: str
    subject: str | None
    duration_sec: int


@dataclass(frozen=True)
class Notice:
    """Tray notice. kind: warning (value=minutes) | grace (value=seconds) |
    locked (reason=LockReason value) | unlocked."""

    kind: str
    reason: str | None = None
    value: int | None = None


@dataclass(frozen=True)
class Observation:
    trusted_ms: int
    mono_delta_ms: int
    idle_sec: int
    session_active: bool
    workstation_locked: bool
    foreground_category: str | None


@dataclass(frozen=True)
class Decision:
    state: EngineState
    lock_reason: str | None  # LockReason value while LOCKED
    limit_reason: str | None  # "schedule" | "quota" | None: binding base limit while blocked
    effective_rem_sec: int
    grace_rem_sec: int
    pool_left_sec: int
    quota_used_sec: int
    quota_total_sec: int
    counted_ms: int
    group_blocked: frozenset[str]
    events: tuple[PendingEvent, ...]
    notices: tuple[Notice, ...]


_MANUAL = LockReason.MANUAL.value
_SCHEDULE = LockReason.SCHEDULE.value
_QUOTA = LockReason.QUOTA.value
_LOCK_REASONS = frozenset({_MANUAL, _SCHEDULE, _QUOTA})
_LIMIT_REASONS = frozenset({_SCHEDULE, _QUOTA})
_ALLOWED_WARN_MINUTES = frozenset({10, 5, 1})
_DAY_KEY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_STATE_KEYS = frozenset(
    {"state", "lock_reason", "manual_lock", "grace_ms_left", "grace_reason", "warned", "usage"}
)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_observation(obs: Observation) -> None:
    if not _is_int(obs.mono_delta_ms) or obs.mono_delta_ms < 0:
        raise ValueError("mono_delta_ms must be a non-negative int")
    if not _is_int(obs.idle_sec) or obs.idle_sec < 0:
        raise ValueError("idle_sec must be a non-negative int")


class Evaluator:
    """Holds the engine state between ticks; see the module docstring."""

    def __init__(self, usage: UsageState) -> None:
        if not isinstance(usage, UsageState):
            raise TypeError("usage must be a UsageState")
        self._usage = usage
        self._state = EngineState.ALLOWED
        self._lock_reason: str | None = None
        self._manual_lock = False
        self._grace_ms_left = 0
        self._grace_reason: str | None = None
        self._warned: set[tuple[str, int]] = set()

    # ----- accessors / commands ------------------------------------------- #

    @property
    def state(self) -> EngineState:
        return self._state

    @property
    def manual_lock(self) -> bool:
        return self._manual_lock

    @property
    def usage(self) -> UsageState:
        return self._usage

    def set_manual_lock(self, on: bool) -> None:
        """Set or clear the manual lock; the state changes on the next tick."""
        self._manual_lock = bool(on)

    def add_time(self, command_id: str, minutes: int, now_ms: int, tz_name: str) -> Grant:
        """Add a grant (``UsageState.add_grant``) and re-arm today's warnings.

        A repeated ``command_id`` returns the existing grant and re-arms nothing.
        """
        is_new = all(g.command_id != command_id for g in self._usage.grants)
        grant = self._usage.add_grant(command_id, minutes, now_ms, tz_name)
        if is_new:
            today = timecalc.day_key(now_ms, tz_name)
            self._warned = {w for w in self._warned if w[0] != today}
        return grant

    def purge_local(self) -> None:
        """Clear grants and warned; KEEP usage totals, group counters, manual_lock and state."""
        self._usage.grants.clear()
        self._warned.clear()

    # ----- the engine ----------------------------------------------------- #

    def tick(self, time_rules: TimeRules, tz_name: str, obs: Observation) -> Decision:
        _check_observation(obs)
        usage = self._usage
        now = obs.trusted_ms
        prev_state = self._state
        prev_reason = self._lock_reason

        # 1. Day rollover and housekeeping.
        today = timecalc.day_key(now, tz_name)
        usage.roll_day(today, now)
        self._warned = {w for w in self._warned if w[0] == today}
        usage.drop_expired_grants(now)

        # 2. Base limits.
        quota_total_sec = timecalc.daily_quota_sec(time_rules.daily_quota_min, now, tz_name)
        quota_total_ms = quota_total_sec * 1000
        sched_ms = timecalc.ms_until_schedule_block(time_rules.schedule, now, tz_name)

        def base_rem_ms() -> int:
            quota_rem_ms = quota_total_ms - usage.total_ms
            return quota_rem_ms if sched_ms is None else min(quota_rem_ms, sched_ms)

        base_blocked = base_rem_ms() <= 0

        # 3. Counting (state at the START of the tick decides).
        counted_ms = 0
        if (
            prev_state in (EngineState.ALLOWED, EngineState.WARNING)
            and obs.session_active
            and not obs.workstation_locked
            and obs.idle_sec < time_rules.idle_timeout_sec
            and obs.mono_delta_ms > 0
        ):
            counted_ms = usage.count(
                obs.mono_delta_ms,
                base_blocked=base_blocked,
                category=obs.foreground_category,
                now_ms=now,
            )
        base_remaining = base_rem_ms()
        base_blocked = base_remaining <= 0
        pool_ms = sum(g.ms_left for g in usage.grants if g.expires_at_ms > now and g.ms_left > 0)
        effective_rem_ms = max(base_remaining, 0) + pool_ms

        # 4. Binding base limit.
        limit_reason: str | None
        if not base_blocked:
            limit_reason = None
        elif sched_ms == 0:
            limit_reason = _SCHEDULE
        else:
            limit_reason = _QUOTA

        # 5. Transitions (first match wins).
        events: list[PendingEvent] = []
        notices: list[Notice] = []
        warn_list = tuple(time_rules.warn_before_min)
        new_state: EngineState
        new_reason: str | None = None
        grace_left = 0
        grace_reason: str | None = None

        if self._manual_lock:  # a.
            new_state = EngineState.LOCKED
            new_reason = _MANUAL
        elif effective_rem_ms > 0:  # b.
            if prev_state is EngineState.LOCKED:
                notices.append(Notice("unlocked"))
            threshold_ms = max(warn_list) * 60_000 if warn_list else None
            if threshold_ms is not None and effective_rem_ms <= threshold_ms:
                new_state = EngineState.WARNING
            else:
                new_state = EngineState.ALLOWED
            crossed = [
                m
                for m in warn_list
                if effective_rem_ms <= m * 60_000 and (today, m) not in self._warned
            ]
            if crossed:
                self._warned.update((today, m) for m in crossed)
                smallest = min(crossed)
                events.append(PendingEvent(EventType.QUOTA_WARNING.value, None, smallest * 60))
                notices.append(Notice("warning", value=smallest))
        else:  # c. effective_rem_ms <= 0 and no manual lock
            # effective_rem_ms <= 0 implies the base is blocked, so limit_reason is set.
            binding = limit_reason if limit_reason is not None else _QUOTA
            if prev_state is EngineState.LOCKED and prev_reason == _MANUAL:
                new_state, new_reason = EngineState.LOCKED, binding
            elif prev_state is EngineState.LOCKED:
                new_state, new_reason = EngineState.LOCKED, prev_reason
            elif prev_state is EngineState.GRACE:
                grace_left = self._grace_ms_left - obs.mono_delta_ms
                if grace_left <= 0:
                    new_state, new_reason = EngineState.LOCKED, self._grace_reason
                    grace_left = 0
                else:
                    new_state = EngineState.GRACE
                    grace_reason = self._grace_reason
            elif time_rules.grace_sec > 0:
                new_state = EngineState.GRACE
                grace_left = time_rules.grace_sec * 1000
                grace_reason = binding
                notices.append(Notice("grace", value=time_rules.grace_sec))
            else:
                new_state, new_reason = EngineState.LOCKED, binding

        # 6. One `locked` event per entry into LOCKED or per reason change while LOCKED.
        if new_state is EngineState.LOCKED and (
            prev_state is not EngineState.LOCKED or new_reason != prev_reason
        ):
            events.append(PendingEvent(EventType.LOCKED.value, new_reason, 0))
            notices.append(Notice("locked", reason=new_reason))

        self._state = new_state
        self._lock_reason = new_reason if new_state is EngineState.LOCKED else None
        self._grace_ms_left = grace_left if new_state is EngineState.GRACE else 0
        self._grace_reason = grace_reason if new_state is EngineState.GRACE else None

        # 7. Group budgets (absent category = unlimited).
        group_blocked = frozenset(
            Category(category).value
            for category, minutes in time_rules.group_budget_min.items()
            if usage.group_ms.get(Category(category).value, 0) >= minutes * 60_000
        )

        # 8. Decision.
        grace_rem_sec = -(-self._grace_ms_left // 1000) if new_state is EngineState.GRACE else 0
        return Decision(
            state=new_state,
            lock_reason=self._lock_reason,
            limit_reason=limit_reason,
            effective_rem_sec=max(effective_rem_ms // 1000, 0),
            grace_rem_sec=grace_rem_sec,
            pool_left_sec=pool_ms // 1000,
            quota_used_sec=usage.total_sec(),
            quota_total_sec=quota_total_sec,
            counted_ms=counted_ms,
            group_blocked=group_blocked,
            events=tuple(events),
            notices=tuple(notices),
        )

    # ----- persistence ---------------------------------------------------- #

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly snapshot (ints, strings, lists, dicts only)."""
        return {
            "state": self._state.value,
            "lock_reason": self._lock_reason,
            "manual_lock": self._manual_lock,
            "grace_ms_left": self._grace_ms_left,
            "grace_reason": self._grace_reason,
            "warned": [[day, minutes] for day, minutes in sorted(self._warned)],
            "usage": self._usage.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Evaluator:
        """Strict inverse of ``to_dict``. Raises ``ValueError`` on malformed input."""
        if not isinstance(data, Mapping) or set(data) != _STATE_KEYS:
            raise ValueError("evaluator state must be a mapping with exactly the expected keys")

        raw_state = data["state"]
        if not isinstance(raw_state, str):
            raise ValueError("state must be a string")
        try:
            state = EngineState(raw_state)
        except ValueError as exc:
            raise ValueError(f"unknown state: {raw_state!r}") from exc

        lock_reason = data["lock_reason"]
        if state is EngineState.LOCKED:
            if lock_reason not in _LOCK_REASONS:
                raise ValueError("a LOCKED state needs lock_reason manual, schedule or quota")
        elif lock_reason is not None:
            raise ValueError("lock_reason is only valid while LOCKED")

        manual_lock = data["manual_lock"]
        if not isinstance(manual_lock, bool):
            raise ValueError("manual_lock must be a bool")

        grace_ms_left = data["grace_ms_left"]
        if not _is_int(grace_ms_left) or grace_ms_left < 0:
            raise ValueError("grace_ms_left must be a non-negative int")
        grace_reason = data["grace_reason"]
        if state is EngineState.GRACE:
            if grace_ms_left <= 0 or grace_reason not in _LIMIT_REASONS:
                raise ValueError("GRACE needs grace_ms_left > 0 and grace_reason schedule/quota")
        elif grace_ms_left != 0 or grace_reason is not None:
            raise ValueError("grace fields are only valid while GRACE")

        raw_warned = data["warned"]
        if not isinstance(raw_warned, (list, tuple)):
            raise ValueError("warned must be a list")
        warned: set[tuple[str, int]] = set()
        for item in raw_warned:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise ValueError("warned entries must be [day_key, minutes] pairs")
            day, minutes = item
            if not isinstance(day, str) or not _DAY_KEY_RE.fullmatch(day):
                raise ValueError("warned day_key must look like YYYY-MM-DD")
            if not _is_int(minutes) or minutes not in _ALLOWED_WARN_MINUTES:
                raise ValueError("warned minutes must be 10, 5 or 1")
            if (day, minutes) in warned:
                raise ValueError("duplicate warned entry")
            warned.add((day, minutes))

        evaluator = cls(UsageState.from_dict(data["usage"]))
        evaluator._state = state
        evaluator._lock_reason = lock_reason
        evaluator._manual_lock = manual_lock
        evaluator._grace_ms_left = grace_ms_left
        evaluator._grace_reason = grace_reason
        evaluator._warned = warned
        return evaluator