"""Runtime: the single owner of the agent's mutable state.

Runtime owns the Evaluator, the ClockGuard, the CommandHandler, the held
policy and the Store. Other parts of the agent only call Runtime. It performs
no network and no OS calls. All time comes from the injected Clock (through
ClockGuard) and from ServerClock.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from agent.core.clock import Clock
from agent.core.clock_guard import ClockCheck, ClockGuard
from agent.core.commands import CommandHandler, HandledResult
from agent.core.evaluator import (
    Decision,
    EngineState,
    Evaluator,
    Notice,
    Observation,
    PendingEvent,
)
from agent.core.identity import Identity, Tokens
from agent.core.matching import classify_app
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.core.timecalc import day_key
from agent.core.usage import UsageState
from common import signing
from common.models import Category, EventType, LockReason, Policy

_log = logging.getLogger(__name__)

FLUSH_INTERVAL_MS = 10_000
MAX_TICK_DELTA_MS = 5_000
CONNECTED_WINDOW_MS = 180_000
PolicyOutcome = Literal["accepted", "unchanged", "rejected"]

_EPOCH_DAY = "1970-01-01"
_DEFAULT_TZ = "UTC"


@dataclass(frozen=True)
class Activity:
    idle_sec: int
    session_active: bool
    workstation_locked: bool
    foreground_exe: str | None
    foreground_sha256: str | None


@dataclass(frozen=True)
class TickResult:
    decision: Decision | None
    notices: tuple[Notice, ...]


@dataclass(frozen=True)
class HeartbeatInfo:
    policy_version: int
    quota_used_sec: int
    locked: bool
    command_results: tuple[dict[str, str], ...]


@dataclass(frozen=True)
class Connectivity:
    connected: bool
    policy_stale: bool
    needs_pairing: bool


def _ignored_result() -> HandledResult:
    return HandledResult(
        outcome="ignored", command_id=None, status=None, events=(), purge=False
    )


class Runtime:
    """Thread-safe owner of the agent's enforcement state (see module docstring)."""

    def __init__(
        self,
        store: Store,
        clock: Clock,
        server_clock: ServerClock,
        *,
        fingerprint_hash: str,
    ) -> None:
        self._lock = threading.RLock()
        with self._lock:
            self._store = store
            self._clock = clock
            self._server_clock = server_clock
            self._pending_notices: list[Notice] = []
            self._needs_pairing = False
            self._last_mono: int | None = None
            self._last_key: tuple[EngineState, str | None] | None = None
            self._last_persist_mono: int = clock.mono_ms()
            self._policy: Policy | None = None
            self._handler: CommandHandler | None = None
            self._identity: Identity | None = None
            self._evaluator = Evaluator(UsageState(day_key=_EPOCH_DAY))

            had_guard_snapshot = store.load_clock_guard() is not None
            self._guard = ClockGuard(clock, snapshot=store.load_clock_guard())

            identity = store.load_identity()
            if identity is not None and identity.fingerprint_hash == fingerprint_hash:
                self._identity = identity
                if store.load_tokens() is None:
                    self._needs_pairing = True
                loaded = store.load_policy(identity.server_public_key)
                if loaded is not None:
                    _raw, policy = loaded
                    self._policy = policy
                    store.set("timezone", policy.timezone)

            # First guard check: identity and policy exist now, so any rollback
            # detected at boot is recorded under the active policy.
            boot_check = self._check()

            if self._identity is not None:
                self._boot_enrolled(
                    self._identity,
                    trusted_ms=boot_check.trusted_ms,
                    persist_initial_guard=not had_guard_snapshot
                    and not boot_check.rollback_started,
                )

    # ------------------------------------------------------------------ boot

    def _boot_enrolled(
        self,
        identity: Identity,
        *,
        trusted_ms: int,
        persist_initial_guard: bool,
    ) -> None:
        fallback_day = day_key(trusted_ms, self._tz())
        state = self._store.load_engine_state()
        if state is not None:
            try:
                self._evaluator = Evaluator.from_dict(state)
            except ValueError:
                self._evaluator = Evaluator(UsageState(day_key=fallback_day))
        else:
            self._evaluator = Evaluator(UsageState(day_key=fallback_day))

        handler = CommandHandler(
            identity.server_public_key,
            identity.device_id,
            handled=self._store.handled_commands(),
        )
        handler.prune(trusted_ms)
        self._store.prune_handled(trusted_ms)
        self._handler = handler

        if persist_initial_guard and not self._revoked():
            self._store.save_clock_guard(self._guard.snapshot())

    # --------------------------------------------------------------- helpers

    def _enrolled(self) -> bool:
        return self._identity is not None

    def _revoked(self) -> bool:
        return self._enrolled() and self._store.get("revoked") == "1"

    def _active(self) -> bool:
        return self._enrolled() and not self._revoked()

    def _tz(self) -> str:
        if self._policy is not None:
            return self._policy.timezone
        return self._store.get("timezone") or _DEFAULT_TZ

    def _check(self) -> ClockCheck:
        """The ONLY place that calls ClockGuard.check()."""
        check = self._guard.check()
        if check.rollback_started and self._active():
            self._pending_notices.append(Notice(kind="clock_rollback"))
            self._record_rollback(check.trusted_ms)
        return check

    def _record_rollback(self, trusted_ms: int) -> None:
        policy = self._policy
        try:
            with self._store.transaction():
                if policy is not None:
                    self._store.enqueue_event(
                        ts=trusted_ms,
                        type=EventType.LOCKED.value,
                        subject=LockReason.CLOCK_ROLLBACK.value,
                        duration_sec=0,
                        policy_id=policy.policy_id,
                    )
                self._store.save_clock_guard(self._guard.snapshot())
        except Exception as exc:
            _log.error("Clock rollback persistence failed: %s", type(exc).__name__)
            raise

    def _enqueue(
        self, events: Iterable[PendingEvent], ts: int, policy_id: int
    ) -> int:
        accepted = 0
        for ev in events:
            if self._store.enqueue_event(
                ts=ts,
                type=ev.type,
                subject=ev.subject,
                duration_sec=ev.duration_sec,
                policy_id=policy_id,
            ):
                accepted += 1
        return accepted

    def _enqueue_held(self, events: Iterable[PendingEvent], ts: int) -> int:
        """Store events under the held policy; suppressed with no held policy."""
        policy = self._policy
        if policy is None:
            return 0
        return self._enqueue(events, ts, policy.policy_id)

    def _drain_notices(self) -> tuple[Notice, ...]:
        drained = tuple(self._pending_notices)
        self._pending_notices.clear()
        return drained

    def _restore_evaluator(self, snapshot: dict[str, Any]) -> None:
        self._evaluator = Evaluator.from_dict(snapshot)

    def _rebuild_handler(self, snapshot: dict[str, dict[str, Any]]) -> None:
        identity = self._identity
        if identity is None:
            return
        self._handler = CommandHandler(
            identity.server_public_key, identity.device_id, handled=snapshot
        )

    def _foreground_category(self, policy: Policy, activity: Activity) -> str | None:
        exe = activity.foreground_exe
        if exe is None:
            return None
        decision = classify_app(policy.apps, exe, activity.foreground_sha256)
        rule_id = decision.matched_rule_id
        if rule_id is not None:
            for rule in policy.apps.rules:
                if rule.rule_id == rule_id:
                    return str(rule.category)
        return Category.UNCATEGORIZED.value

    # ------------------------------------------------------------ properties

    @property
    def enrolled(self) -> bool:
        with self._lock:
            return self._enrolled()

    @property
    def revoked(self) -> bool:
        with self._lock:
            return self._revoked()

    @property
    def identity(self) -> Identity | None:
        with self._lock:
            return self._identity

    @property
    def policy(self) -> Policy | None:
        with self._lock:
            return self._policy if self._enrolled() else None

    @property
    def policy_version(self) -> int:
        with self._lock:
            policy = self._policy if self._enrolled() else None
            return policy.version if policy is not None else 0

    # ------------------------------------------------------------------ time

    def now_ms(self) -> int:
        with self._lock:
            return self._check().trusted_ms

    # ------------------------------------------------------------------ tick

    def tick(self, activity: Activity) -> TickResult:
        with self._lock:
            trusted_ms = self._check().trusted_ms

            mono = self._clock.mono_ms()
            if self._last_mono is None:
                delta = 0
            else:
                delta = min(max(mono - self._last_mono, 0), MAX_TICK_DELTA_MS)
            self._last_mono = mono

            policy = self._policy
            if not self._active() or policy is None:
                self._last_key = None
                if (
                    self._active()
                    and mono - self._last_persist_mono >= FLUSH_INTERVAL_MS
                ):
                    self._persist_guard_only(mono)
                return TickResult(None, self._drain_notices())

            snapshot = self._evaluator.to_dict()
            try:
                decision = self._evaluator.tick(
                    policy.time,
                    policy.timezone,
                    Observation(
                        trusted_ms=trusted_ms,
                        mono_delta_ms=delta,
                        idle_sec=activity.idle_sec,
                        session_active=activity.session_active,
                        workstation_locked=activity.workstation_locked,
                        foreground_category=self._foreground_category(
                            policy, activity
                        ),
                    ),
                )
                key = (decision.state, decision.lock_reason)
                due = (
                    bool(decision.events)
                    or key != self._last_key
                    or mono - self._last_persist_mono >= FLUSH_INTERVAL_MS
                )
                if due:
                    with self._store.transaction():
                        self._enqueue(decision.events, trusted_ms, policy.policy_id)
                        self._store.save_engine_state(self._evaluator.to_dict())
                        self._store.save_clock_guard(self._guard.snapshot())
            except Exception as exc:
                _log.error("Tick failed, evaluator restored: %s", type(exc).__name__)
                self._restore_evaluator(snapshot)
                raise

            self._last_key = key
            if due:
                self._last_persist_mono = mono
            return TickResult(decision, self._drain_notices() + decision.notices)

    def _persist_guard_only(self, mono: int) -> None:
        try:
            with self._store.transaction():
                self._store.save_clock_guard(self._guard.snapshot())
        except Exception as exc:
            _log.error("Guard persistence failed: %s", type(exc).__name__)
            raise
        self._last_persist_mono = mono

    # -------------------------------------------------------------- commands

    def handle_command(self, raw: object) -> HandledResult:
        with self._lock:
            handler = self._handler
            if not self._active() or handler is None:
                return _ignored_result()

            trusted_ms = self._check().trusted_ms
            command_time = self._server_clock.estimate(trusted_ms)
            evaluator_snapshot = self._evaluator.to_dict()
            handler_snapshot = handler.to_dict()

            try:
                result = handler.handle(
                    raw,
                    trusted_ms=command_time,
                    evaluator=self._evaluator,
                    tz_name=self._tz(),
                )
                if result.outcome == "ignored":
                    return result
                command_id = result.command_id
                status = result.status
                if command_id is None or status is None:
                    return result
                if result.outcome == "duplicate":
                    self._store.queue_result(command_id, status)
                    return result

                # "expired" / "applied"
                with self._store.transaction():
                    expires_at = int(handler.to_dict()[command_id]["expires_at"])
                    self._store.record_handled(command_id, status, expires_at)
                    self._store.queue_result(command_id, status)
                    if result.purge:
                        self._evaluator.purge_local()
                        self._store.save_engine_state(self._evaluator.to_dict())
                        self._store.purge_local_data(keep_result_for=command_id)
                    else:
                        self._enqueue_held(result.events, trusted_ms)
                        self._store.save_engine_state(self._evaluator.to_dict())
                    self._store.save_clock_guard(self._guard.snapshot())
            except Exception as exc:
                _log.error(
                    "Command handling failed, state restored: %s", type(exc).__name__
                )
                self._restore_evaluator(evaluator_snapshot)
                self._rebuild_handler(handler_snapshot)
                raise

            if result.purge:
                self._policy = None
                self._last_key = None
            self._last_persist_mono = self._clock.mono_ms()
            handler.prune(command_time)
            self._store.prune_handled(command_time)
            return result

    # ---------------------------------------------------------------- policy

    def accept_policy(self, raw: object) -> PolicyOutcome:
        with self._lock:
            identity = self._identity
            if not self._active() or identity is None:
                return "rejected"
            if not isinstance(raw, dict):
                return "rejected"
            try:
                if not signing.verify(raw, identity.server_public_key):
                    return "rejected"
                candidate = Policy.model_validate(raw)
            except Exception:
                return "rejected"
            if candidate.child_id != identity.child_id:
                return "rejected"

            held = self._policy.version if self._policy is not None else 0
            if candidate.version < held:
                return "rejected"
            if candidate.version == held:
                return "unchanged"

            with self._store.transaction():
                self._store.save_policy(raw)
                self._store.set("timezone", candidate.timezone)
            self._policy = candidate
            return "accepted"

    # ---------------------------------------------------------------- events

    def emit(self, events: Sequence[PendingEvent]) -> int:
        with self._lock:
            if not self._active() or self._policy is None or not events:
                return 0
            trusted_ms = self._check().trusted_ms
            with self._store.transaction():
                return self._enqueue_held(events, trusted_ms)

    # ------------------------------------------------------------- heartbeat

    def heartbeat_info(self) -> HeartbeatInfo:
        with self._lock:
            if not self._active():
                results = (
                    tuple(dict(item) for item in self._store.pending_results())
                    if self._enrolled()
                    else ()
                )
                return HeartbeatInfo(
                    policy_version=0,
                    quota_used_sec=0,
                    locked=False,
                    command_results=results,
                )
            trusted_ms = self._check().trusted_ms
            usage = self._evaluator.usage
            today = day_key(trusted_ms, self._tz())
            quota = usage.total_sec() if usage.day_key == today else 0
            return HeartbeatInfo(
                policy_version=self._policy.version if self._policy else 0,
                quota_used_sec=quota,
                locked=self._evaluator.state is EngineState.LOCKED,
                command_results=tuple(
                    dict(item) for item in self._store.pending_results()
                ),
            )

    def results_sent(self, command_ids: Iterable[str]) -> None:
        with self._lock:
            if not self._enrolled():
                return
            ids = list(command_ids)
            if ids:
                self._store.clear_results(ids)

    # ----------------------------------------------------------- event queue

    def next_batch(self) -> tuple[str, list[dict[str, Any]]] | None:
        with self._lock:
            if not self._active():
                return None
            return self._store.next_batch()

    def ack_batch(self, batch_id: str) -> int:
        with self._lock:
            if not self._enrolled():
                return 0
            return self._store.ack_batch(batch_id)

    def drop_batch(self, batch_id: str) -> int:
        with self._lock:
            if not self._enrolled():
                return 0
            return self._store.drop_batch(batch_id)

    def queue_size(self) -> int:
        with self._lock:
            if not self._enrolled():
                return 0
            return self._store.queue_size()

    # ---------------------------------------------------------------- tokens

    def load_tokens(self) -> Tokens | None:
        with self._lock:
            if not self._enrolled():
                return None
            return self._store.load_tokens()

    def save_tokens(self, tokens: Tokens) -> None:
        with self._lock:
            if not self._enrolled():
                return
            self._store.save_tokens(tokens)
            self._needs_pairing = False

    # ------------------------------------------------------------ connection

    def mark_sync_ok(self) -> None:
        with self._lock:
            if not self._enrolled():
                return
            self._store.mark_sync_ok(self._check().trusted_ms)

    def set_needs_pairing(self, on: bool) -> None:
        with self._lock:
            self._needs_pairing = bool(on)

    def connectivity(self) -> Connectivity:
        with self._lock:
            if not self._active():
                return Connectivity(
                    connected=False,
                    policy_stale=False,
                    needs_pairing=self._needs_pairing,
                )
            trusted_ms = self._check().trusted_ms
            policy = self._policy
            now_est = self._server_clock.estimate(trusted_ms)
            stale = policy is None or now_est >= policy.expires_at
            last_ok = self._store.last_sync_ok_at()
            connected = (
                not stale
                and not self._needs_pairing
                and last_ok is not None
                and (trusted_ms - last_ok) < CONNECTED_WINDOW_MS
            )
            return Connectivity(
                connected=connected,
                policy_stale=stale,
                needs_pairing=self._needs_pairing,
            )

    # ------------------------------------------------- revocation and flush

    def mark_revoked(self) -> None:
        with self._lock:
            if not self._enrolled() or self._revoked():
                return
            self._store.set("revoked", "1")
            self._pending_notices.append(Notice(kind="revoked"))

    def flush(self) -> None:
        with self._lock:
            if not self._active():
                return
            self._check()
            with self._store.transaction():
                self._store.save_engine_state(self._evaluator.to_dict())
                self._store.save_clock_guard(self._guard.snapshot())
            self._last_persist_mono = self._clock.mono_ms()

    # ------------------------------------------------------ child ack (local)

    def record_child_ack(self, notice_version: str) -> None:
        with self._lock:
            if not self._enrolled():
                return
            trusted_ms = self._check().trusted_ms
            self._store.set_json(
                "child_ack", {"ts": trusted_ms, "notice_version": notice_version}
            )

    def child_ack(self) -> dict[str, Any] | None:
        with self._lock:
            value = self._store.get_json("child_ack")
            return value if isinstance(value, dict) else None