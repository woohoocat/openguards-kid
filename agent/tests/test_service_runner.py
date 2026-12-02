"""Unit tests for the service composition root and enforcement loop (agent/service/main.py)."""

from __future__ import annotations

import hashlib
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

import agent.service as service_pkg
from agent.core.clock import FakeClock
from agent.core.evaluator import EngineState, Notice
from agent.core.identity import Identity, Tokens
from agent.core.ports import ForegroundApp, NullProtector, ProcInfo, SessionInfo
from agent.core.runtime import Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
import importlib
main_mod = importlib.import_module("agent.service.main")
from agent.service.main import (
    APP_SCAN_INTERVAL_MS,
    BLOCKED_APP_EVENT_THROTTLE_MS,
    BLOCKED_APP_NOTICE_THROTTLE_MS,
    HASH_WAIT_TIMEOUT_SEC,
    LOCK_RETRY_INTERVAL_MS,
    AgentServiceRunner,
    main,
)
from common.models import EventType
from common.signing import generate_keypair, sign

DEVICE_ID = "11111111-1111-4111-8111-111111111111"
CHILD_ID = "22222222-2222-4222-8222-222222222222"
FINGERPRINT_HASH = hashlib.sha256(b"test-machine-guid").hexdigest().lower()
ALL_ALLOWED_SCHEDULE = ["1" * 48 for _ in range(7)]


class FakeActivitySource:
    """Deterministic in-memory ``ActivitySource`` fake."""

    def __init__(
        self,
        *,
        idle: int = 0,
        session: SessionInfo | None = None,
        foreground: ForegroundApp | None = None,
        processes: list[ProcInfo] | None = None,
        hashes: dict[str, str | None] | None = None,
    ) -> None:
        self.idle = idle
        self.current_session = session or SessionInfo(active=True, workstation_locked=False)
        self.current_foreground = foreground
        self.current_processes: list[ProcInfo] = list(processes or [])
        self.hashes: dict[str, str | None] = dict(hashes or {})
        self.process_scan_count = 0

    def idle_sec(self) -> int:
        return self.idle

    def session(self) -> SessionInfo:
        return self.current_session

    def foreground(self) -> ForegroundApp | None:
        return self.current_foreground

    def processes(self) -> list[ProcInfo]:
        self.process_scan_count += 1
        return list(self.current_processes)

    def sha256_of(self, path: str) -> str | None:
        return self.hashes.get(path)


class FakeEnforcer:
    """Deterministic in-memory ``Enforcer`` fake."""

    def __init__(self) -> None:
        self.lock_calls = 0
        self.killed_pids: list[int] = []
        self.notices: list[Notice] = []

    def lock_workstation(self) -> bool:
        self.lock_calls += 1
        return True

    def kill(self, pid: int) -> bool:
        self.killed_pids.append(pid)
        return True

    def notify(self, notice: Notice) -> None:
        self.notices.append(notice)


class FakeBackgroundWorker:
    """Test double for ``SyncWorker`` and ``WsClient``."""

    def __init__(self) -> None:
        self.started = 0
        self.stopped = 0

    def start(self) -> None:
        self.started += 1

    def stop(self, timeout_sec: float = 5.0) -> None:
        self.stopped += 1


def _build_signed_policy(
    priv_key_b64u: str,
    *,
    policy_id: int = 100,
    version: int = 1,
    issued_at: int = 1_700_000_000_000,
    expires_at: int = 1_702_592_000_000,
    weekday_quota_min: int = 60,
    weekend_quota_min: int = 60,
    schedule: list[str] | None = None,
    warn_before_min: list[int] | None = None,
    grace_sec: int = 0,
    idle_timeout_sec: int = 300,
    apps_mode: str = "blocklist",
    app_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "policy_id": policy_id,
        "version": version,
        "child_id": CHILD_ID,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "timezone": "UTC",
        "time": {
            "daily_quota_min": {"weekday": weekday_quota_min, "weekend": weekend_quota_min},
            "schedule": schedule if schedule is not None else list(ALL_ALLOWED_SCHEDULE),
            "group_budget_min": {},
            "warn_before_min": warn_before_min if warn_before_min is not None else [10, 5, 1],
            "grace_sec": grace_sec,
            "idle_timeout_sec": idle_timeout_sec,
        },
        "apps": {
            "mode": apps_mode,
            "rules": app_rules if app_rules is not None else [],
        },
        "web": {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": "allow",
            },
            "domains": [],
            "safesearch": True,
            "doh_block": [],
        },
        "always_allow": [],
    }
    return sign(body, priv_key_b64u)


def _setup_enrolled_runtime(
    *,
    wall_ms: int = 1_700_000_000_000,
    mono_ms: int = 10_000,
    policy_overrides: dict[str, Any] | None = None,
) -> tuple[FakeClock, Store, Runtime, str]:
    clock = FakeClock(wall_ms=wall_ms, mono_ms=mono_ms)
    store = Store(":memory:", protector=NullProtector())
    priv_key, pub_key = generate_keypair()

    identity = Identity(
        device_id=DEVICE_ID,
        child_id=CHILD_ID,
        server_url="https://parent.example.local",
        server_public_key=pub_key,
        fingerprint_hash=FINGERPRINT_HASH,
    )
    tokens = Tokens(
        access_token="access-token-1",
        access_expires_at=wall_ms + 900_000,
        refresh_token="refresh-token-1",
        refresh_expires_at=wall_ms + 86_400_000,
    )
    store.save_enrollment(identity, tokens)

    server_clock = ServerClock(clock)
    runtime = Runtime(store, clock, server_clock, fingerprint_hash=FINGERPRINT_HASH)
    policy_raw = _build_signed_policy(
        priv_key,
        issued_at=wall_ms - 60_000,
        expires_at=wall_ms + 86_400_000,
        **(policy_overrides or {}),
    )
    outcome = runtime.accept_policy(policy_raw)
    assert outcome is not None and "accept" in str(outcome).lower()
    return clock, store, runtime, priv_key


def _drained_events(store: Store) -> list[dict[str, Any]]:
    batch = store.next_batch(limit=500)
    if batch is None:
        return []
    _batch_id, events = batch
    return events


# --------------------------------------------------------------------------- #
# 1. 1-Second Engine Tick, Throttled Workstation Lock & Notice Forwarding
# --------------------------------------------------------------------------- #


def test_engine_tick_throttles_workstation_lock_and_forwards_notices() -> None:
    clock, store, runtime, _ = _setup_enrolled_runtime(
        policy_overrides={
            "weekday_quota_min": 0,
            "weekend_quota_min": 0,
            "grace_sec": 0,
            "warn_before_min": [],
        }
    )
    activity = FakeActivitySource(
        idle=0,
        session=SessionInfo(active=True, workstation_locked=False),
    )
    enforcer = FakeEnforcer()
    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        own_pids={99999},
    )

    try:
        # t = 10_000 ms -> enters LOCKED(quota), emits Notice("locked", reason="quota") and calls lock_workstation().
        dec1 = runner.step_once()
        assert dec1 is not None
        assert dec1.state is EngineState.LOCKED
        assert dec1.lock_reason == "quota"
        assert enforcer.lock_calls == 1
        assert any(n.kind == "locked" and n.reason == "quota" for n in enforcer.notices)

        # Within LOCK_RETRY_INTERVAL_MS (1 s, 2 s, 3 s, 4 s later): must NOT re-invoke lock_workstation().
        for _ in range(4):
            clock.advance(1_000)
            runner.step_once()
        assert enforcer.lock_calls == 1

        # At +5 000 ms (t = 15_000 ms): retry interval elapsed -> invokes lock_workstation() a second time.
        clock.advance(1_000)
        runner.step_once()
        assert enforcer.lock_calls == 2

        # Once the workstation is locked, lock_workstation() must NOT be called even past retry interval.
        activity.current_session = SessionInfo(active=True, workstation_locked=True)
        clock.advance(LOCK_RETRY_INTERVAL_MS + 1_000)
        runner.step_once()
        assert enforcer.lock_calls == 2
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# 2. Foreground App Session Tracking (app_start / app_stop)
# --------------------------------------------------------------------------- #


def test_foreground_session_tracking_start_accumulate_and_stop_triggers() -> None:
    clock, store, runtime, _ = _setup_enrolled_runtime(
        policy_overrides={
            "weekday_quota_min": 60,
            "weekend_quota_min": 60,
            "idle_timeout_sec": 300,
        }
    )
    activity = FakeActivitySource(
        idle=0,
        session=SessionInfo(active=True, workstation_locked=False),
        foreground=ForegroundApp(exe_name="chrome.exe", pid=1001, path=r"C:\Apps\chrome.exe"),
    )
    enforcer = FakeEnforcer()
    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        own_pids={99999},
    )

    try:
        # Step 1: chrome.exe becomes active foreground -> app_start(chrome.exe, 0)
        runner.step_once()

        # Accumulate 3 seconds of counted foreground usage on chrome.exe
        for _ in range(3):
            clock.advance(1_000)
            runner.step_once()

        # Switch foreground to code.exe -> app_stop(chrome.exe, 3) + app_start(code.exe, 0)
        activity.current_foreground = ForegroundApp(
            exe_name="code.exe", pid=1002, path=r"C:\Apps\code.exe"
        )
        clock.advance(1_000)
        runner.step_once()

        # Accumulate 2 more seconds on code.exe, then reach idle_timeout_sec (300 s) -> app_stop(code.exe, 2)
        for _ in range(2):
            clock.advance(1_000)
            runner.step_once()

        activity.idle = 300
        clock.advance(1_000)
        runner.step_once()

        # Resume active session with notepad.exe, accumulate 4 s, then lock workstation -> app_stop(notepad.exe, 4)
        activity.idle = 0
        activity.current_foreground = ForegroundApp(
            exe_name="notepad.exe", pid=1003, path=r"C:\Apps\notepad.exe"
        )
        clock.advance(1_000)
        runner.step_once()
        for _ in range(4):
            clock.advance(1_000)
            runner.step_once()

        activity.current_session = SessionInfo(active=True, workstation_locked=True)
        clock.advance(1_000)
        runner.step_once()

        # Unlock and open python.exe for 2 s, then trigger manual lock -> app_stop(python.exe, 2)
        activity.current_session = SessionInfo(active=True, workstation_locked=False)
        activity.current_foreground = ForegroundApp(
            exe_name="python.exe", pid=1004, path=r"C:\Apps\python.exe"
        )
        clock.advance(1_000)
        runner.step_once()
        for _ in range(2):
            clock.advance(1_000)
            runner.step_once()

        runtime._evaluator.set_manual_lock(True)
        clock.advance(1_000)
        runner.step_once()

        events = _drained_events(store)
        app_events = [(e["type"], e["subject"], e["duration_sec"]) for e in events if e["type"] in ("app_start", "app_stop")]
        assert app_events == [
            (EventType.APP_START.value, "chrome.exe", 0),
            (EventType.APP_STOP.value, "chrome.exe", 3),
            (EventType.APP_START.value, "code.exe", 0),
            (EventType.APP_STOP.value, "code.exe", 2),
            (EventType.APP_START.value, "notepad.exe", 0),
            (EventType.APP_STOP.value, "notepad.exe", 4),
            (EventType.APP_START.value, "python.exe", 0),
            (EventType.APP_STOP.value, "python.exe", 2),
        ]
    finally:
        store.close()


def test_foreground_session_ignores_shell_and_agent_exes() -> None:
    clock, store, runtime, _ = _setup_enrolled_runtime()
    activity = FakeActivitySource()
    enforcer = FakeEnforcer()
    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        own_pids={99999},
        own_paths=[r"C:\Program Files\OpenGuardKids\OpenGuardKids-Tray.exe"],
    )

    try:
        ignored_candidates = [
            "explorer.exe",
            "LockApp.exe",
            "SearchHost.exe",
            "ShellExperienceHost.exe",
            "openguardkids-tray.exe",
        ]
        for idx, exe in enumerate(ignored_candidates, start=2000):
            activity.current_foreground = ForegroundApp(exe_name=exe, pid=idx, path=rf"C:\Dummy\{exe}")
            clock.advance(1_000)
            runner.step_once()

        events = _drained_events(store)
        assert [e for e in events if e["type"] in ("app_start", "app_stop")] == []
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# 3. 2-Second Process Scan, Async SHA-256 Timeout Fallback & Throttling
# --------------------------------------------------------------------------- #


def test_process_scan_cadence_kills_blocked_only_and_throttles_events_and_notices() -> None:
    blocked_rule = {
        "rule_id": "r-block-game",
        "name": "badgame.exe",
        "sha256": None,
        "category": "games",
        "action": "block",
        "source": "parent",
    }
    clock, store, runtime, _ = _setup_enrolled_runtime(
        policy_overrides={"apps_mode": "blocklist", "app_rules": [blocked_rule]}
    )

    procs = [
        ProcInfo(pid=101, exe_name="explorer.exe", path=r"C:\Windows\explorer.exe", user_is_child=True),
        ProcInfo(pid=102, exe_name="badgame.exe", path=r"C:\Windows\System32\badgame.exe", user_is_child=True),
        ProcInfo(pid=103, exe_name="badgame.exe", path=r"C:\Users\Kid\badgame.exe", user_is_child=False),
        ProcInfo(pid=104, exe_name="badgame.exe", path=r"C:\Users\Kid\badgame.exe", user_is_child=True),
        ProcInfo(pid=105, exe_name="allowed.exe", path=r"C:\Users\Kid\allowed.exe", user_is_child=True),
    ]
    activity = FakeActivitySource(
        foreground=None,
        processes=procs,
        hashes={r"C:\Users\Kid\badgame.exe": "a" * 64, r"C:\Users\Kid\allowed.exe": "b" * 64},
    )
    enforcer = FakeEnforcer()
    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        own_pids={99999},
    )

    try:
        # t = 10_000 ms: initial scan runs -> only PID 104 (unprotected child process) is killed.
        runner.step_once()
        assert activity.process_scan_count == 1
        assert enforcer.killed_pids == [104]

        # t = 11_000 ms (+1 s): not due for 2 s scan yet -> no new scan.
        clock.advance(1_000)
        runner.step_once()
        assert activity.process_scan_count == 1
        assert enforcer.killed_pids == [104]

        # t = 12_000 ms (+2 s): due for scan -> PID 104 killed again, but event (60 s) & notice (10 s) throttled.
        clock.advance(1_000)
        runner.step_once()
        assert activity.process_scan_count == 2
        assert enforcer.killed_pids == [104, 104]

        blocked_notices = [n for n in enforcer.notices if n.kind == "blocked_app"]
        assert len(blocked_notices) == 1

        # Advance past notice throttle (10 000 ms) but within event throttle (60 000 ms) -> new notice, still 1 event.
        clock.advance(BLOCKED_APP_NOTICE_THROTTLE_MS)
        runner.step_once()
        blocked_notices = [n for n in enforcer.notices if n.kind == "blocked_app"]
        assert len(blocked_notices) == 2

        events_before_60s = [e for e in _drained_events(store) if e["type"] == EventType.BLOCKED_APP.value]
        assert len(events_before_60s) == 1

        # Advance past event throttle (60 000 ms from first block) -> second blocked_app event emitted.
        clock.advance(BLOCKED_APP_EVENT_THROTTLE_MS)
        runner.step_once()
        events_after_60s = [e for e in _drained_events(store) if e["type"] == EventType.BLOCKED_APP.value]
        assert len(events_after_60s) == 1  # +1 newly queued event after the earlier batch drain
        assert events_after_60s[0]["subject"] == "badgame.exe"
    finally:
        store.close()


def test_process_scan_falls_back_to_name_only_when_sha256_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(main_mod, "HASH_WAIT_TIMEOUT_SEC", 0.05)

    # Rule blocks impostor.exe by name (with a different sha256 configured, or block rule by name).
    blocked_rule = {
        "rule_id": "r-name-block",
        "name": "slowhash.exe",
        "sha256": None,
        "category": "games",
        "action": "block",
        "source": "parent",
    }
    clock, store, runtime, _ = _setup_enrolled_runtime(
        policy_overrides={"apps_mode": "blocklist", "app_rules": [blocked_rule]}
    )

    class _SlowHashExecutor:
        def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Future[Any]:
            # Never resolves before the 0.05 s timeout
            return Future()

    activity = FakeActivitySource(
        processes=[
            ProcInfo(
                pid=555,
                exe_name="slowhash.exe",
                path=r"C:\Users\Kid\slowhash.exe",
                user_is_child=True,
            )
        ]
    )
    enforcer = FakeEnforcer()
    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        hash_executor=_SlowHashExecutor(),
        own_pids={99999},
    )

    try:
        started = time.monotonic()
        runner.scan_processes(mono_now=clock.mono_ms())
        elapsed = time.monotonic() - started

        assert elapsed < 0.5
        assert enforcer.killed_pids == [555]
    finally:
        store.close()


# --------------------------------------------------------------------------- #
# 4. Clean Shutdown & CLI --console Entrypoint
# --------------------------------------------------------------------------- #


def test_stop_flushes_foreground_session_stops_workers_and_closes_store() -> None:
    clock, store, runtime, _ = _setup_enrolled_runtime()
    activity = FakeActivitySource(
        idle=0,
        session=SessionInfo(active=True, workstation_locked=False),
        foreground=ForegroundApp(exe_name="vlc.exe", pid=3001, path=r"C:\Apps\vlc.exe"),
    )
    enforcer = FakeEnforcer()
    sync_worker = FakeBackgroundWorker()
    ws_client = FakeBackgroundWorker()
    close_spy = MagicMock(wraps=store.close)
    store.close = close_spy  # type: ignore[method-assign]

    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        store=store,
        sync_worker=sync_worker,  # type: ignore[arg-type]
        ws_client=ws_client,  # type: ignore[arg-type]
        hash_executor=ThreadPoolExecutor(max_workers=1),
        own_pids={99999},
    )

    # Track vlc.exe for 2 counted seconds, then call stop() before closing store.
    runner.step_once()
    clock.advance(1_000)
    runner.step_once()
    clock.advance(1_000)
    runner.step_once()

    # Capture events right inside a stop hook before store.close() executes.
    captured_events: list[dict[str, Any]] = []
    runner._on_stop_hooks = (lambda: captured_events.extend(_drained_events(store)),)

    runner.stop()

    assert ws_client.stopped == 1
    assert sync_worker.stopped == 1
    close_spy.assert_called_once()
    assert [(e["type"], e["subject"], e["duration_sec"]) for e in captured_events] == [
        (EventType.APP_START.value, "vlc.exe", 0),
        (EventType.APP_STOP.value, "vlc.exe", 2),
    ]


def test_main_console_invokes_run_console_and_returns_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert hasattr(service_pkg, "AgentServiceRunner")
    assert hasattr(service_pkg, "main")

    fake_runner = MagicMock()
    built_args: list[tuple[Path | None, str]] = []

    def fake_build_runner(
        data_dir: Path | None = None, *, agent_version: str = "0.1.0"
    ) -> Any:
        built_args.append((data_dir, agent_version))
        return fake_runner

    console_calls: list[Any] = []

    def fake_run_console(runner: Any) -> int:
        console_calls.append(runner)
        return 0

    monkeypatch.setattr(main_mod, "build_production_runner", fake_build_runner)
    monkeypatch.setattr(main_mod, "run_console", fake_run_console)

    rc = main(["--console", "--data-dir", str(tmp_path), "--agent-version", "1.2.3"])
    assert rc == 0
    assert built_args == [(tmp_path, "1.2.3")]
    assert console_calls == [fake_runner]