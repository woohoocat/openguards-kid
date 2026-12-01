"""Reliable HTTP sync orchestrator coordinating Runtime and ApiClient.

Drives periodic and event-triggered heartbeats, signed policy fetches,
frozen event-batch flushing, post-purge policy recovery, and exponential
backoff without touching OS timers or network sockets directly.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass

from agent.core.api import (
    ApiClient,
    ApiError,
    BatchRejected,
    DeviceRevoked,
    InvalidToken,
    NotEnrolled,
    RateLimited,
    ServerUnavailable,
)
from agent.core.clock import Clock
from agent.core.runtime import PolicyOutcome, Runtime

__all__ = [
    "EARLY_FLUSH_THRESHOLD",
    "HEARTBEAT_INTERVAL_MS",
    "MAX_BACKOFF_MS",
    "POLL_INTERVAL_MS",
    "SyncStepResult",
    "SyncWorker",
]

_log = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_MS = 60_000
EARLY_FLUSH_THRESHOLD = 50
MAX_BACKOFF_MS = 60_000
POLL_INTERVAL_MS = 1_000

_INITIAL_BACKOFF_MS = 1_000


@dataclass(frozen=True)
class SyncStepResult:
    """Summary of work performed during a single ``SyncWorker.step()`` or ``sync_now()``."""

    did_heartbeat: bool = False
    did_policy_fetch: bool = False
    events_acked: int = 0
    events_dropped: int = 0
    commands_handled: int = 0
    error: str | None = None


class SyncWorker:
    """Coordinates Runtime state with ApiClient over deterministic sync steps."""

    def __init__(
        self,
        runtime: Runtime,
        api: ApiClient,
        clock: Clock,
        *,
        agent_version: str,
        on_revoked: Callable[[], None] | None = None,
        on_policy_updated: Callable[[], None] | None = None,
    ) -> None:
        if not isinstance(agent_version, str) or not agent_version:
            raise ValueError("agent_version must be a non-empty string")
        self._runtime = runtime
        self._api = api
        self._clock = clock
        self._agent_version = agent_version
        self._on_revoked = on_revoked
        self._on_policy_updated = on_policy_updated

        self._step_lock = threading.RLock()
        self._cond = threading.Condition(threading.Lock())
        self._thread: threading.Thread | None = None
        self._stopped = False

        self._sync_requested = False
        self._policy_fetch_requested = False
        self._last_heartbeat_mono: int | None = None

        self._backoff_ms = 0
        self._backoff_until_mono = 0
        self._revoked_notified = False

    # ------------------------------------------------------------------ state helpers

    @property
    def backoff_ms(self) -> int:
        with self._step_lock:
            return self._backoff_ms

    def _in_backoff(self, now_mono: int) -> bool:
        return self._backoff_ms > 0 and now_mono < self._backoff_until_mono

    def _reset_backoff(self) -> None:
        self._backoff_ms = 0
        self._backoff_until_mono = 0

    def _record_failure(self, *, retry_after_sec: int | None = None) -> None:
        now_mono = self._clock.mono_ms()
        if self._backoff_ms <= 0:
            next_backoff = _INITIAL_BACKOFF_MS
        else:
            next_backoff = min(self._backoff_ms * 2, MAX_BACKOFF_MS)

        if retry_after_sec is not None:
            delay_ms = min(max(retry_after_sec * 1_000, 0), MAX_BACKOFF_MS)
            self._backoff_ms = max(next_backoff, delay_ms) if delay_ms > 0 else next_backoff
        else:
            delay_ms = next_backoff
            self._backoff_ms = next_backoff

        self._backoff_until_mono = now_mono + delay_ms

    def _handle_revoked(self) -> None:
        self._runtime.mark_revoked()
        with self._cond:
            self._sync_requested = False
            self._policy_fetch_requested = False
        if not self._revoked_notified:
            self._revoked_notified = True
            if self._on_revoked is not None:
                self._on_revoked()

    def _handle_transport_or_auth_error(self, exc: Exception) -> str:
        if isinstance(exc, DeviceRevoked):
            _log.warning("Device revoked by server; stopping sync")
            self._handle_revoked()
        elif isinstance(exc, (NotEnrolled, InvalidToken)):
            _log.warning("Authentication invalid (%s); marking needs_pairing", type(exc).__name__)
            self._runtime.set_needs_pairing(True)
            self._record_failure()
        elif isinstance(exc, RateLimited):
            _log.warning("Server rate-limited request (%s)", type(exc).__name__)
            self._record_failure(retry_after_sec=exc.retry_after_sec)
        elif isinstance(exc, (ServerUnavailable, ApiError)):
            _log.warning("Sync request failed (%s)", type(exc).__name__)
            self._record_failure()
        else:
            raise exc
        return type(exc).__name__

    def _consume_triggers(self) -> tuple[bool, bool]:
        with self._cond:
            sync_req = self._sync_requested
            policy_req = self._policy_fetch_requested
            self._sync_requested = False
            self._policy_fetch_requested = False
            return sync_req, policy_req

    # ------------------------------------------------------------------ public triggers

    def trigger_sync(self) -> None:
        """Request an immediate full sync cycle on the next step or worker wakeup."""
        with self._cond:
            self._sync_requested = True
            self._cond.notify_all()

    def trigger_policy_fetch(self) -> None:
        """Request an immediate policy fetch (e.g. after a WS policy_changed push)."""
        with self._cond:
            self._policy_fetch_requested = True
            self._cond.notify_all()

    # ------------------------------------------------------------------ sync operations

    def fetch_policy(self) -> PolicyOutcome | None:
        """Fetch the latest signed policy from the server and pass it to Runtime."""
        with self._step_lock:
            if not self._runtime.enrolled or self._runtime.revoked:
                return None
            try:
                raw_policy = self._api.get_policy()
            except (DeviceRevoked, NotEnrolled, InvalidToken, RateLimited, ServerUnavailable, ApiError) as exc:
                self._handle_transport_or_auth_error(exc)
                return None

            self._runtime.mark_sync_ok()
            self._runtime.set_needs_pairing(False)
            self._reset_backoff()

            outcome = self._runtime.accept_policy(raw_policy)
            if outcome == "accepted":
                if self._on_policy_updated is not None:
                    self._on_policy_updated()
            elif outcome == "rejected":
                _log.warning("Fetched policy rejected by runtime verification")
            return outcome

    def flush_events(self) -> tuple[int, int]:
        """Flush frozen event batches until the queue is drained or a retriable error occurs.

        Returns ``(acked_events, dropped_events)``.
        """
        with self._step_lock:
            if not self._runtime.enrolled or self._runtime.revoked:
                return (0, 0)

            total_acked = 0
            total_dropped = 0
            while not self._runtime.revoked:
                batch = self._runtime.next_batch()
                if batch is None:
                    break
                batch_id, events = batch
                try:
                    self._api.post_events({"batch_id": batch_id, "events": events})
                except BatchRejected:
                    dropped = self._runtime.drop_batch(batch_id)
                    total_dropped += dropped
                    _log.warning(
                        "Event batch %s rejected (409/422); dropped %d events",
                        batch_id,
                        dropped,
                    )
                    continue
                except (
                    DeviceRevoked,
                    NotEnrolled,
                    InvalidToken,
                    RateLimited,
                    ServerUnavailable,
                    ApiError,
                ) as exc:
                    self._handle_transport_or_auth_error(exc)
                    break

                acked = self._runtime.ack_batch(batch_id)
                total_acked += acked
                self._runtime.mark_sync_ok()
                self._runtime.set_needs_pairing(False)
                self._reset_backoff()

            return (total_acked, total_dropped)

    def sync_now(self, *, force_policy_fetch: bool = False) -> SyncStepResult:
        """Execute one complete heartbeat -> policy check/fetch -> event flush cycle."""
        with self._step_lock:
            if not self._runtime.enrolled or self._runtime.revoked:
                return SyncStepResult()

            hb = self._runtime.heartbeat_info()
            try:
                reply = self._api.heartbeat(
                    policy_version=hb.policy_version,
                    quota_used_sec=hb.quota_used_sec,
                    locked=hb.locked,
                    agent_version=self._agent_version,
                    command_results=hb.command_results,
                )
            except (
                DeviceRevoked,
                NotEnrolled,
                InvalidToken,
                RateLimited,
                ServerUnavailable,
                ApiError,
            ) as exc:
                err = self._handle_transport_or_auth_error(exc)
                return SyncStepResult(error=err)

            if hb.command_results:
                self._runtime.results_sent(r["command_id"] for r in hb.command_results)
            self._runtime.mark_sync_ok()
            self._runtime.set_needs_pairing(False)
            self._reset_backoff()
            self._last_heartbeat_mono = self._clock.mono_ms()

            commands_handled = 0
            purged = False
            for raw_cmd in reply.commands:
                res = self._runtime.handle_command(raw_cmd)
                if res.outcome != "ignored":
                    commands_handled += 1
                if res.purge:
                    purged = True

            did_policy_fetch = False
            need_policy = (
                purged
                or force_policy_fetch
                or self._runtime.policy is None
                or reply.latest_policy_version > self._runtime.policy_version
            )
            if need_policy and not self._runtime.revoked:
                did_policy_fetch = True
                self.fetch_policy()

            acked = 0
            dropped = 0
            if not self._runtime.revoked and not self._in_backoff(self._clock.mono_ms()):
                acked, dropped = self.flush_events()

            return SyncStepResult(
                did_heartbeat=True,
                did_policy_fetch=did_policy_fetch,
                events_acked=acked,
                events_dropped=dropped,
                commands_handled=commands_handled,
            )

    def step(self) -> SyncStepResult:
        """Evaluate scheduling timers, backoff, and triggers for one deterministic tick."""
        with self._step_lock:
            if not self._runtime.enrolled or self._runtime.revoked:
                return SyncStepResult()

            now_mono = self._clock.mono_ms()
            if self._in_backoff(now_mono):
                return SyncStepResult()

            sync_req, policy_req = self._consume_triggers()
            heartbeat_due = (
                self._last_heartbeat_mono is None
                or sync_req
                or (now_mono - self._last_heartbeat_mono) >= HEARTBEAT_INTERVAL_MS
            )
            if heartbeat_due:
                return self.sync_now(force_policy_fetch=policy_req)

            did_policy_fetch = False
            if policy_req:
                did_policy_fetch = True
                self.fetch_policy()

            acked = 0
            dropped = 0
            if (
                not self._runtime.revoked
                and not self._in_backoff(self._clock.mono_ms())
                and self._runtime.queue_size() >= EARLY_FLUSH_THRESHOLD
            ):
                acked, dropped = self.flush_events()

            return SyncStepResult(
                did_heartbeat=False,
                did_policy_fetch=did_policy_fetch,
                events_acked=acked,
                events_dropped=dropped,
            )

    # ------------------------------------------------------------------ thread lifecycle

    def start(self) -> None:
        """Start the background sync loop thread (idempotent)."""
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stopped = False
            thread = threading.Thread(
                target=self._run_loop,
                name="ogk-sync-worker",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout_sec: float = 5.0) -> None:
        """Signal the background thread to exit and wait up to ``timeout_sec``."""
        with self._cond:
            self._stopped = True
            self._cond.notify_all()
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout_sec)
            with self._cond:
                if self._thread is thread and not thread.is_alive():
                    self._thread = None

    def _run_loop(self) -> None:
        wait_sec = POLL_INTERVAL_MS / 1_000.0
        while True:
            with self._cond:
                if self._stopped:
                    return
            try:
                self.step()
            except Exception as exc:
                _log.error("Unexpected error in sync loop: %s", type(exc).__name__)
            with self._cond:
                if self._stopped:
                    return
                if not self._sync_requested and not self._policy_fetch_requested:
                    self._cond.wait(timeout=wait_sec)