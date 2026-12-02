"""Agent composition root, enforcement loop runner, and CLI entrypoint (AGENT_SPEC §1, §4, §5, §11)."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import threading
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from pathlib import Path
from typing import Any

from agent.core.api import ApiClient
from agent.core.clock import Clock, SystemClock
from agent.core.evaluator import Decision, EngineState, Notice, PendingEvent
from agent.core.matching import classify_app
from agent.core.ports import ActivitySource, Enforcer, ForegroundApp, ProcInfo
from agent.core.runtime import Activity, Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.core.sync_worker import SyncWorker
from agent.core.ws_client import WsClient
from agent.service.win_service import OpenGuardKidsService, run_console, win32serviceutil
from agent.win.acl import (
    AGENT_DB_FILENAME,
    LOG_DIR_NAME,
    configure_service_logging,
    ensure_secure_data_dir,
)
from agent.win.activity import WindowsActivitySource, is_protected_process
from agent.win.dpapi import DpapiProtector
from agent.win.enforcer import WindowsEnforcer
from agent.win.machine import compute_fingerprint_hash
from agent.win.tls import build_pinned_http_client, build_pinned_ssl_context, load_agent_config
from common.models import Action, AppRules, Category, EventType

__all__ = [
    "APP_SCAN_INTERVAL_MS",
    "BLOCKED_APP_EVENT_THROTTLE_MS",
    "BLOCKED_APP_NOTICE_THROTTLE_MS",
    "DEFAULT_AGENT_VERSION",
    "ENGINE_TICK_INTERVAL_MS",
    "HASH_WAIT_TIMEOUT_SEC",
    "IGNORED_FOREGROUND_EXES",
    "LOCK_RETRY_INTERVAL_MS",
    "TRAY_LAUNCH_RETRY_INTERVAL_MS",
    "TRAY_LIVENESS_TIMEOUT_MS",
    "TRAY_MAX_LAUNCH_ATTEMPTS",
    "TRAY_RECOVERY_RETRY_INTERVAL_MS",
    "AgentServiceRunner",
    "build_production_runner",
    "main",
]

ENGINE_TICK_INTERVAL_MS = 1_000
APP_SCAN_INTERVAL_MS = 2_000
LOCK_RETRY_INTERVAL_MS = 5_000
HASH_WAIT_TIMEOUT_SEC = 2.0
BLOCKED_APP_EVENT_THROTTLE_MS = 60_000
BLOCKED_APP_NOTICE_THROTTLE_MS = 10_000
TRAY_LIVENESS_TIMEOUT_MS = 90_000
TRAY_LAUNCH_RETRY_INTERVAL_MS = 30_000
TRAY_MAX_LAUNCH_ATTEMPTS = 3
TRAY_RECOVERY_RETRY_INTERVAL_MS = 300_000
DEFAULT_AGENT_VERSION = "0.1.0"

IGNORED_FOREGROUND_EXES: frozenset[str] = frozenset(
    {
        "explorer.exe",
        "lockapp.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
    }
)

_CONFIG_FILENAME = "config.json"
_HASH_WORKERS = 2
logger = logging.getLogger("openguardkids.service.main")


def _norm_win_path(path: str) -> str:
    normalized = path.strip().replace("/", "\\").lower()
    if len(normalized) > 3 and normalized.endswith("\\"):
        normalized = normalized.rstrip("\\")
    return normalized


class _InlineExecutor:
    """Synchronous executor fallback when no custom ``ThreadPoolExecutor`` is injected."""

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Future[Any]:
        fut: Future[Any] = Future()
        try:
            fut.set_result(fn(*args, **kwargs))
        except BaseException as exc:
            fut.set_exception(exc)
        return fut

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        return None


class AgentServiceRunner:
    """Coordinates the 1 s evaluator tick, 2 s app blocker, lock enforcer, and sync workers."""

    def __init__(
        self,
        *,
        runtime: Runtime,
        clock: Clock,
        activity_source: ActivitySource,
        enforcer: Enforcer,
        store: Store | None = None,
        sync_worker: SyncWorker | None = None,
        ws_client: WsClient | None = None,
        ipc_server: Any | None = None,
        dns_host: Any | None = None,
        tray_launcher: Callable[[], bool] | None = None,
        on_apply_system_dns: Callable[[], None] | None = None,
        on_restore_system_dns: Callable[[], None] | None = None,
        on_stopped_no_tray: Callable[[], None] | None = None,
        hash_executor: Any | None = None,
        own_pids: Collection[int] | None = None,
        own_paths: Collection[str] = (),
        ignored_exes: Collection[str] = IGNORED_FOREGROUND_EXES,
        on_start_hooks: Sequence[Callable[[], None]] = (),
        on_stop_hooks: Sequence[Callable[[], None]] = (),
    ) -> None:
        self._runtime = runtime
        self._clock = clock
        self._activity_source = activity_source
        self._enforcer = enforcer
        self._store = store
        self._sync_worker = sync_worker
        self._ws_client = ws_client
        self._ipc_server = ipc_server
        self._dns_host = dns_host
        self._tray_launcher = tray_launcher
        self._on_apply_system_dns = on_apply_system_dns
        self._on_restore_system_dns = on_restore_system_dns
        self._on_stopped_no_tray = on_stopped_no_tray
        self._on_start_hooks = tuple(on_start_hooks)
        self._on_stop_hooks = tuple(on_stop_hooks)

        if hash_executor is not None:
            self._hash_executor = hash_executor
            self._owns_hash_executor = False
        else:
            self._hash_executor = ThreadPoolExecutor(
                max_workers=_HASH_WORKERS,
                thread_name_prefix="ogk-hash",
            )
            self._owns_hash_executor = True

        if own_pids is not None:
            self._own_pids = frozenset(own_pids)
        else:
            src_pids = getattr(activity_source, "own_pids", None)
            self._own_pids = frozenset(src_pids) if src_pids is not None else frozenset({os.getpid()})

        src_paths = getattr(activity_source, "own_paths", ())
        merged_paths = {_norm_win_path(p) for p in own_paths} | {_norm_win_path(p) for p in src_paths}
        if getattr(sys, "frozen", False) and sys.executable:
            merged_paths.add(_norm_win_path(sys.executable))
        self._own_paths = frozenset(merged_paths)

        own_exe_names = {os.path.basename(p).lower() for p in self._own_paths if p}
        self._ignored_exes = frozenset(e.lower() for e in ignored_exes) | own_exe_names

        self._step_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._stopped_event = threading.Event()
        self._stopped_event.set()
        self._loop_thread: threading.Thread | None = None

        # Foreground app session tracking state
        self._active_fg_exe: str | None = None
        self._session_counted_ms: int = 0

        # Periodic & throttle timers (monotonic ms)
        self._last_scan_mono: int | None = None
        self._last_lock_attempt_mono: int | None = None
        self._last_scan_exes: set[str] = set()
        self._blocked_event_mono: dict[str, int] = {}
        self._blocked_notice_mono: dict[str, int] = {}
        self._last_decision: Decision | None = None
        self._fast_sha_cache: dict[str, str | None] = {}
        self._stopped_no_tray: bool = False
        self._tray_inactive_since_mono_ms: int | None = None
        self._last_tray_activity_seen: float | None = None
        self._last_tray_launch_mono_ms: int | None = None
        self._tray_launch_attempts: int = 0
        self._stopped_no_tray_since_mono_ms: int | None = None

    @property
    def runtime(self) -> Runtime:
        return self._runtime

    @property
    def stopped_no_tray(self) -> bool:
        return self._stopped_no_tray

    def _restore_dns(self) -> None:
        if self._on_restore_system_dns is not None:
            try:
                self._on_restore_system_dns()
            except Exception as exc:
                logger.warning("on_restore_system_dns failed: %s", type(exc).__name__)
        if self._dns_host is None:
            return
        restore_fn = getattr(self._dns_host, "restore_system_dns", None)
        if callable(restore_fn):
            try:
                restore_fn()
                return
            except Exception as exc:
                logger.warning("dns_host.restore_system_dns failed: %s", type(exc).__name__)
        stop_fn = getattr(self._dns_host, "stop", None)
        if callable(stop_fn):
            try:
                stop_fn()
            except Exception as exc:
                logger.warning("dns_host.stop failed: %s", type(exc).__name__)

    def _resume_dns(self) -> None:
        if self._dns_host is not None:
            start_fn = getattr(self._dns_host, "start", None)
            if callable(start_fn):
                try:
                    start_fn()
                except Exception as exc:
                    logger.warning("dns_host.start failed: %s", type(exc).__name__)
        if self._on_apply_system_dns is not None:
            try:
                self._on_apply_system_dns()
            except Exception as exc:
                logger.warning("on_apply_system_dns failed: %s", type(exc).__name__)

    def _enter_stopped_no_tray(self, mono_now: int) -> None:
        if not self._stopped_no_tray:
            logger.warning(
                "Entering STOPPED_NO_TRAY after %d failed tray launch attempts",
                self._tray_launch_attempts,
            )
        self._stopped_no_tray = True
        self._stopped_no_tray_since_mono_ms = mono_now
        self._flush_foreground_session()
        self._restore_dns()
        if self._on_stopped_no_tray is not None:
            try:
                self._on_stopped_no_tray()
            except Exception as exc:
                logger.warning("on_stopped_no_tray failed: %s", type(exc).__name__)

    def check_tray_liveness(
        self,
        mono_now: int | None = None,
        *,
        session_active: bool | None = None,
    ) -> bool:
        """Evaluate tray IPC liveness; launch tray up to 3x/30s or enter STOPPED_NO_TRAY."""
        if self._ipc_server is None:
            return True

        now_ms = self._clock.mono_ms() if mono_now is None else int(mono_now)
        if session_active is None:
            try:
                session_active = bool(self._activity_source.session().active)
            except Exception:
                session_active = True

        last_ipc_activity = getattr(self._ipc_server, "last_tray_activity_monotonic", None)
        client_count = int(getattr(self._ipc_server, "client_count", 0))

        if last_ipc_activity is not None and last_ipc_activity != self._last_tray_activity_seen:
            self._last_tray_activity_seen = last_ipc_activity
            self._tray_inactive_since_mono_ms = None
            self._tray_launch_attempts = 0
            self._last_tray_launch_mono_ms = None
            if self._stopped_no_tray:
                self._stopped_no_tray = False
                self._stopped_no_tray_since_mono_ms = None
                self._resume_dns()
            return True

        if client_count > 0 and self._tray_inactive_since_mono_ms is None:
            self._tray_inactive_since_mono_ms = now_ms
            return True

        if not session_active:
            self._tray_inactive_since_mono_ms = None
            return not self._stopped_no_tray

        if self._stopped_no_tray:
            if (
                self._stopped_no_tray_since_mono_ms is not None
                and now_ms - self._stopped_no_tray_since_mono_ms >= TRAY_RECOVERY_RETRY_INTERVAL_MS
            ):
                self._stopped_no_tray = False
                self._stopped_no_tray_since_mono_ms = None
                self._tray_launch_attempts = 0
                self._last_tray_launch_mono_ms = None
                self._tray_inactive_since_mono_ms = now_ms - TRAY_LIVENESS_TIMEOUT_MS
            else:
                return False

        if self._tray_inactive_since_mono_ms is None:
            self._tray_inactive_since_mono_ms = now_ms
            return True

        if now_ms - self._tray_inactive_since_mono_ms < TRAY_LIVENESS_TIMEOUT_MS:
            return True

        if self._tray_launch_attempts < TRAY_MAX_LAUNCH_ATTEMPTS:
            if (
                self._last_tray_launch_mono_ms is None
                or now_ms - self._last_tray_launch_mono_ms >= TRAY_LAUNCH_RETRY_INTERVAL_MS
            ):
                self._tray_launch_attempts += 1
                self._last_tray_launch_mono_ms = now_ms
                if self._tray_launcher is not None:
                    try:
                        self._tray_launcher()
                    except Exception as exc:
                        logger.warning(
                            "Tray launch attempt %d failed: %s",
                            self._tray_launch_attempts,
                            type(exc).__name__,
                        )
            return True

        self._enter_stopped_no_tray(now_ms)
        return False

    def _is_ignored_exe(self, exe_name: str | None) -> bool:
        if not exe_name:
            return True
        return exe_name.lower() in self._ignored_exes

    def _emit_events(self, events: Sequence[PendingEvent]) -> None:
        if not events:
            return
        try:
            self._runtime.emit(events)
        except Exception as exc:
            logger.warning("Failed to emit events: %s", type(exc).__name__)

    def _send_notice(self, notice: Notice) -> None:
        try:
            self._enforcer.notify(notice)
        except Exception as exc:
            logger.warning("Failed to send notice: %s", type(exc).__name__)

    def _flush_foreground_session(self) -> None:
        if self._active_fg_exe is None:
            return
        duration_sec = max(0, self._session_counted_ms // 1000)
        exe = self._active_fg_exe
        self._active_fg_exe = None
        self._session_counted_ms = 0
        self._emit_events([PendingEvent(EventType.APP_STOP.value, exe, duration_sec)])

    def _update_foreground_session(
        self,
        *,
        tracked_exe: str | None,
        session_active: bool,
        workstation_locked: bool,
        idle_sec: int,
        idle_timeout_sec: int | None,
        decision: Decision | None,
    ) -> None:
        locked = decision is not None and decision.state is EngineState.LOCKED
        is_idle = idle_timeout_sec is not None and idle_sec >= idle_timeout_sec
        can_track = session_active and not workstation_locked and not is_idle and not locked

        if not can_track:
            self._flush_foreground_session()
            return

        if tracked_exe != self._active_fg_exe:
            self._flush_foreground_session()
            if tracked_exe is not None:
                self._active_fg_exe = tracked_exe
                self._session_counted_ms = 0
                self._emit_events([PendingEvent(EventType.APP_START.value, tracked_exe, 0)])
        elif self._active_fg_exe is not None and decision is not None and decision.counted_ms > 0:
            self._session_counted_ms += decision.counted_ms

    def _resolve_sha256_bounded(self, path: str | None) -> str | None:
        if not path:
            return None
        try:
            future: Future[str | None] = self._hash_executor.submit(
                self._activity_source.sha256_of, path
            )
            digest = future.result(timeout=HASH_WAIT_TIMEOUT_SEC)
            self._fast_sha_cache[path] = digest
            return digest
        except FuturesTimeoutError:
            logger.debug("sha256 lookup timed out after %.1fs", HASH_WAIT_TIMEOUT_SEC)
            return None
        except Exception as exc:
            logger.debug("sha256 lookup failed: %s", type(exc).__name__)
            return None

    def _is_group_budget_blocked(
        self,
        apps: AppRules,
        matched_rule_id: str | None,
        decision: Decision | None,
    ) -> bool:
        if matched_rule_id is None or decision is None or not decision.group_blocked:
            return False
        for rule in apps.rules:
            if rule.rule_id == matched_rule_id:
                cat = rule.category.value if isinstance(rule.category, Category) else str(rule.category)
                return cat in decision.group_blocked
        return False

    def _handle_blocked_proc(self, proc: ProcInfo, *, reason: str, mono_now: int) -> None:
        self._enforcer.kill(proc.pid)
        exe = proc.exe_name.lower()

        last_ev = self._blocked_event_mono.get(exe)
        if last_ev is None or mono_now - last_ev >= BLOCKED_APP_EVENT_THROTTLE_MS:
            self._blocked_event_mono[exe] = mono_now
            self._emit_events([PendingEvent(EventType.BLOCKED_APP.value, exe, 0)])

        last_notice = self._blocked_notice_mono.get(exe)
        if last_notice is None or mono_now - last_notice >= BLOCKED_APP_NOTICE_THROTTLE_MS:
            self._blocked_notice_mono[exe] = mono_now
            self._send_notice(Notice(kind="blocked_app", reason=reason))

    def scan_processes(self, mono_now: int | None = None) -> None:
        """Scan running processes and enforce app allow/block rules (AGENT_SPEC §5)."""
        if self._stopped_no_tray:
            return
        if not self._runtime.enrolled or self._runtime.revoked:
            return
        policy = self._runtime.policy
        if policy is None:
            return

        now_mono = self._clock.mono_ms() if mono_now is None else mono_now
        allowlist_mode = policy.apps.mode == "allowlist"

        try:
            procs = self._activity_source.processes()
        except Exception as exc:
            logger.warning("Process enumeration failed: %s", type(exc).__name__)
            return

        seen_exes: set[str] = set()
        for proc in procs:
            exe = proc.exe_name.lower()
            seen_exes.add(exe)

            if not allowlist_mode and not proc.user_is_child:
                continue

            if is_protected_process(
                proc,
                allowlist_mode=allowlist_mode,
                own_pids=self._own_pids,
                own_paths=self._own_paths,
            ):
                continue

            sha256 = self._resolve_sha256_bounded(proc.path)
            app_dec = classify_app(policy.apps, exe, sha256)

            if app_dec.action == Action.BLOCK:
                self._handle_blocked_proc(proc, reason=app_dec.matched_by, mono_now=now_mono)
            elif self._is_group_budget_blocked(
                policy.apps, app_dec.matched_rule_id, self._last_decision
            ):
                self._handle_blocked_proc(proc, reason="budget", mono_now=now_mono)

        self._last_scan_exes = seen_exes
        self._last_scan_mono = now_mono

    def step_once(self) -> Decision | None:
        """Execute one deterministic 1 s engine step (tick, notices, session, lock, app scan)."""
        with self._step_lock:
            mono_now = self._clock.mono_ms()

            try:
                sess = self._activity_source.session()
            except Exception as exc:
                logger.warning("Session probe failed: %s", type(exc).__name__)
                return None

            if not self.check_tray_liveness(mono_now, session_active=sess.active) or self._stopped_no_tray:
                return None

            try:
                idle = max(0, int(self._activity_source.idle_sec()))
            except Exception as exc:
                logger.warning("Idle probe failed: %s", type(exc).__name__)
                idle = 0

            fg: ForegroundApp | None = None
            try:
                fg = self._activity_source.foreground()
            except Exception as exc:
                logger.warning("Foreground probe failed: %s", type(exc).__name__)

            raw_fg_exe = fg.exe_name.lower() if fg is not None and fg.exe_name else None
            tracked_fg_exe = None if self._is_ignored_exe(raw_fg_exe) else raw_fg_exe
            fg_sha = self._fast_sha_cache.get(fg.path) if fg is not None and fg.path else None

            activity = Activity(
                idle_sec=idle,
                session_active=sess.active,
                workstation_locked=sess.workstation_locked,
                foreground_exe=tracked_fg_exe,
                foreground_sha256=fg_sha,
            )

            tick_res = self._runtime.tick(activity)
            decision = tick_res.decision
            self._last_decision = decision

            for notice in tick_res.notices:
                self._send_notice(notice)

            policy = self._runtime.policy
            idle_timeout_sec = policy.time.idle_timeout_sec if policy is not None else None
            self._update_foreground_session(
                tracked_exe=tracked_fg_exe,
                session_active=sess.active,
                workstation_locked=sess.workstation_locked,
                idle_sec=idle,
                idle_timeout_sec=idle_timeout_sec,
                decision=decision,
            )

            if (
                decision is not None
                and decision.state is EngineState.LOCKED
                and sess.active
                and not sess.workstation_locked
            ):
                if (
                    self._last_lock_attempt_mono is None
                    or mono_now - self._last_lock_attempt_mono >= LOCK_RETRY_INTERVAL_MS
                ):
                    self._last_lock_attempt_mono = mono_now
                    try:
                        self._enforcer.lock_workstation()
                    except Exception as exc:
                        logger.warning("lock_workstation failed: %s", type(exc).__name__)

            new_fg_unseen = (
                tracked_fg_exe is not None and tracked_fg_exe not in self._last_scan_exes
            )
            due_for_scan = (
                self._last_scan_mono is None
                or mono_now - self._last_scan_mono >= APP_SCAN_INTERVAL_MS
            )
            if due_for_scan or new_fg_unseen:
                self.scan_processes(mono_now=mono_now)

            return decision

    def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    self.step_once()
                except Exception as exc:
                    logger.error("Engine step error: %s", type(exc).__name__)
                if self._stop_event.wait(timeout=ENGINE_TICK_INTERVAL_MS / 1000.0):
                    break
        finally:
            self._stopped_event.set()

    def start(self) -> None:
        """Start sync/WS workers, optional hooks, and the 1 s engine loop thread."""
        with self._step_lock:
            if self._loop_thread is not None and self._loop_thread.is_alive():
                return
            self._stop_event.clear()
            self._stopped_event.clear()

            for hook in self._on_start_hooks:
                hook()

            if self._sync_worker is not None:
                self._sync_worker.start()
            if self._ws_client is not None:
                self._ws_client.start()

            self._loop_thread = threading.Thread(
                target=self._run_loop,
                name="ogk-engine",
                daemon=True,
            )
            self._loop_thread.start()

    def stop(self) -> None:
        """Stop the loop, flush active app sessions and runtime state, and close resources."""
        self._stop_event.set()
        loop_thread = self._loop_thread
        if loop_thread is not None and loop_thread.is_alive() and loop_thread is not threading.current_thread():
            loop_thread.join(timeout=5.0)

        with self._step_lock:
            self._flush_foreground_session()

            for hook in self._on_stop_hooks:
                try:
                    hook()
                except Exception as exc:
                    logger.warning("Stop hook failed: %s", type(exc).__name__)

            if self._ws_client is not None:
                try:
                    self._ws_client.stop()
                except Exception as exc:
                    logger.warning("WsClient stop failed: %s", type(exc).__name__)

            if self._sync_worker is not None:
                try:
                    self._sync_worker.stop()
                except Exception as exc:
                    logger.warning("SyncWorker stop failed: %s", type(exc).__name__)

            try:
                self._runtime.flush()
            except Exception as exc:
                logger.warning("Runtime flush failed: %s", type(exc).__name__)

            if self._owns_hash_executor:
                try:
                    self._hash_executor.shutdown(wait=False, cancel_futures=True)
                except Exception as exc:
                    logger.warning("Hash executor shutdown failed: %s", type(exc).__name__)

            if self._store is not None:
                try:
                    self._store.close()
                except Exception as exc:
                    logger.warning("Store close failed: %s", type(exc).__name__)

            self._stopped_event.set()

    def wait_stopped(self, timeout_sec: float | None = None) -> bool:
        """Block until the background engine loop has stopped."""
        return self._stopped_event.wait(timeout=timeout_sec)


def build_production_runner(
    data_dir: Path | None = None,
    *,
    agent_version: str = DEFAULT_AGENT_VERSION,
) -> AgentServiceRunner:
    """Construct a fully wired production ``AgentServiceRunner``."""
    resolved_dir = ensure_secure_data_dir(data_dir)
    configure_service_logging(resolved_dir / LOG_DIR_NAME)

    clock = SystemClock()
    server_clock = ServerClock(clock)
    fingerprint_hash = compute_fingerprint_hash()

    db_path = resolved_dir / AGENT_DB_FILENAME
    store = Store.open_or_reset(
        db_path,
        protector=DpapiProtector(),
        now_ms=clock.wall_ms(),
    )
    runtime = Runtime(
        store,
        clock,
        server_clock,
        fingerprint_hash=fingerprint_hash,
    )

    activity_source = WindowsActivitySource()
    enforcer = WindowsEnforcer()

    sync_worker: SyncWorker | None = None
    ws_client: WsClient | None = None
    http_client: Any = None

    config_path = resolved_dir / _CONFIG_FILENAME
    if config_path.is_file():
        config = load_agent_config(config_path)
        ssl_ctx = build_pinned_ssl_context(config.ca_file, config.pins)
        http_client = build_pinned_http_client(config, ssl_context=ssl_ctx)
        api_client = ApiClient(
            http_client,
            runtime,
            server_clock,
            runtime.now_ms,
        )
        sync_worker = SyncWorker(
            runtime,
            api_client,
            clock,
            agent_version=agent_version,
        )
        ws_client = WsClient(
            runtime,
            api_client,
            sync_worker,
            ssl_context=ssl_ctx,
        )

    def _close_http() -> None:
        if http_client is not None:
            http_client.close()

    return AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity_source,
        enforcer=enforcer,
        store=store,
        sync_worker=sync_worker,
        ws_client=ws_client,
        on_stop_hooks=(_close_http,) if http_client is not None else (),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ``python -m agent.service.main [--console]`` or Windows SCM."""
    parser = argparse.ArgumentParser(prog="openguardkids-service", add_help=True)
    parser.add_argument(
        "--console",
        action="store_true",
        help="Run the agent engine in foreground console mode instead of Windows SCM.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Override the OpenGuardKids data directory (default: %%ProgramData%%\\OpenGuardKids).",
    )
    parser.add_argument(
        "--agent-version",
        default=DEFAULT_AGENT_VERSION,
        help="Agent version string reported in heartbeats.",
    )
    args, remaining = parser.parse_known_args(list(argv) if argv is not None else None)

    if args.console:
        runner = build_production_runner(
            data_dir=args.data_dir,
            agent_version=args.agent_version,
        )
        return run_console(runner)

    if win32serviceutil is None:
        print(
            "Windows Service Control Manager (pywin32) is unavailable on this platform. "
            "Use --console for foreground execution.",
            file=sys.stderr,
        )
        return 2

    OpenGuardKidsService.runner_factory = lambda: build_production_runner(
        data_dir=args.data_dir,
        agent_version=args.agent_version,
    )
    win32serviceutil.HandleCommandLine(
        OpenGuardKidsService,
        argv=[sys.argv[0], *remaining],
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())