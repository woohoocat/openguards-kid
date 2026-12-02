"""Offline, deterministic cross-module E2E tests for AI-5 (`agent/tests/test_ai5_e2e.py`).

Exercises interactions across:
- ``agent.service.main`` (``AgentServiceRunner`` tray watchdog, ``STOPPED_NO_TRAY``,
  DNS restore/apply hooks, and enforcer gating)
- ``agent.win.ipc`` (``IpcServer``, ``IpcClient``, ``InMemoryTransport``,
  ``LoopbackSocketTransport``, multi-client broadcasts, and reconnects)
- ``agent.win.tray`` (``TrayController`` / ``TrayState``)
- ``agent.tray.app`` (``TrayApp`` / ``HeadlessTrayUiBackend`` Vietnamese UI &
  ``CONTRACT.md`` §7S5 child-page host boundary)
"""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

from agent.core.clock import FakeClock
from agent.core.evaluator import Notice
from agent.core.identity import Identity, Tokens
from agent.core.ports import ForegroundApp, NullProtector, ProcInfo, SessionInfo
from agent.core.runtime import Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.service.main import (
    BLOCKED_APP_EVENT_THROTTLE_MS,
    BLOCKED_APP_NOTICE_THROTTLE_MS,
    TRAY_LAUNCH_RETRY_INTERVAL_MS,
    TRAY_LIVENESS_TIMEOUT_MS,
    TRAY_MAX_LAUNCH_ATTEMPTS,
    TRAY_RECOVERY_RETRY_INTERVAL_MS,
    AgentServiceRunner,
)
from agent.tray.app import HeadlessTrayUiBackend, TrayApp
from agent.win.ipc import (
    InMemoryTransport,
    IpcClient,
    IpcServer,
    LoopbackSocketTransport,
    NoticeAckPayload,
    StatusSnapshot,
    TimeRequestPayload,
)
from agent.win.tray import TrayController
from common.signing import generate_keypair, sign


def _wait_until(predicate: Any, timeout_sec: float = 2.0, step_sec: float = 0.01) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(step_sec)
    assert predicate()


# ---------------------------------------------------------------------------
# Fakes & Helpers
# ---------------------------------------------------------------------------


_TEST_DEVICE_ID = "11111111-1111-4111-8111-111111111111"
_TEST_CHILD_ID = "33333333-3333-4333-8333-333333333333"


def _make_signed_policy(
    priv_b64u: str,
    *,
    version: int = 1,
    blocked_exe: str = "blocked_game.exe",
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "policy_id": 1,
        "version": version,
        "child_id": _TEST_CHILD_ID,
        "issued_at": 1_795_000_000_000,
        "expires_at": 1_798_000_000_000,
        "timezone": "Asia/Ho_Chi_Minh",
        "time": {
            "daily_quota_min": {"weekday": 120, "weekend": 180},
            "schedule": ["1" * 48 for _ in range(7)],
            "group_budget_min": {},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 300,
            "idle_timeout_sec": 300,
        },
        "apps": {
            "mode": "blocklist",
            "rules": [
                {
                    "rule_id": "rule-block-game",
                    "name": blocked_exe,
                    "sha256": None,
                    "category": "games",
                    "action": "block",
                    "source": "parent",
                }
            ],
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
    return sign(body, priv_b64u)


def _make_enrolled_runtime(clock: FakeClock) -> Runtime:
    priv_b64u, pub_b64u = generate_keypair()
    store = Store(":memory:", protector=NullProtector())
    store.save_enrollment(
        Identity(
            device_id=_TEST_DEVICE_ID,
            child_id=_TEST_CHILD_ID,
            server_url="https://parent.openguard.vn",
            server_public_key=pub_b64u,
            fingerprint_hash="e" * 64,
        ),
        Tokens(
            access_token="access-token-ai5",
            access_expires_at=2_000_000_000_000,
            refresh_token="refresh-token-ai5",
            refresh_expires_at=2_100_000_000_000,
        ),
    )
    runtime = Runtime(
        store,
        clock,
        ServerClock(clock),
        fingerprint_hash="e" * 64,
    )
    outcome = runtime.accept_policy(_make_signed_policy(priv_b64u))
    assert outcome == "accepted"
    return runtime


class _FakeActivitySource:
    def __init__(self, *, session_active: bool = True, workstation_locked: bool = False) -> None:
        self.session_active = session_active
        self.workstation_locked = workstation_locked
        self.idle: int = 0
        self.fg: ForegroundApp | None = None
        self.procs: list[ProcInfo] = []

    def idle_sec(self) -> int:
        return self.idle

    def session(self) -> SessionInfo:
        return SessionInfo(active=self.session_active, workstation_locked=self.workstation_locked)

    def foreground(self) -> ForegroundApp | None:
        return self.fg

    def processes(self) -> list[ProcInfo]:
        return list(self.procs)

    def sha256_of(self, path: str) -> str | None:
        del path
        return None


class _FakeEnforcer:
    def __init__(self) -> None:
        self.locked_count: int = 0
        self.killed_pids: list[int] = []
        self.notices: list[Notice] = []

    def lock_workstation(self) -> bool:
        self.locked_count += 1
        return True

    def kill(self, pid: int) -> bool:
        self.killed_pids.append(pid)
        return True

    def notify(self, notice: Notice) -> None:
        self.notices.append(notice)


class _FakeDnsHost:
    def __init__(self) -> None:
        self.started: bool = True
        self.restore_calls: int = 0
        self.stop_calls: int = 0
        self.start_calls: int = 0

    def restore_system_dns(self) -> None:
        self.restore_calls += 1
        self.started = False

    def stop(self) -> None:
        self.stop_calls += 1
        self.started = False

    def start(self) -> None:
        self.start_calls += 1
        self.started = True


# ---------------------------------------------------------------------------
# 1. Multi-client / Reconnect IPC & Tray State Consistency
# ---------------------------------------------------------------------------


def test_multi_client_broadcast_and_reconnect_preserve_state_and_clean_shutdown() -> None:
    transport = InMemoryTransport()
    initial_status = StatusSnapshot(
        state="allowed",
        effective_rem_sec=2400,
        quota_used_sec=1200,
        quota_total_sec=3600,
        connected=True,
        policy_version=4,
    )
    server = IpcServer(
        listener_factory=transport.listener,
        on_get_status=lambda: initial_status,
    )
    server.start()

    c1 = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        pid=6101,
        session_id=1,
        exe_name="OpenGuardTray.exe",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
    )
    c2 = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        pid=6102,
        session_id=2,
        exe_name="OpenGuardTray.exe",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
    )

    baseline_threads = threading.active_count()

    try:
        c1.start()
        c2.start()
        _wait_until(lambda: server.client_count == 2)
        _wait_until(lambda: c1.state.status == initial_status and c2.state.status == initial_status)

        # Broadcast updated status & notice to both connected tray controllers
        updated_status = StatusSnapshot(
            state="warning",
            reason="quota",
            effective_rem_sec=300,
            quota_used_sec=3300,
            quota_total_sec=3600,
            connected=True,
            policy_version=5,
        )
        assert server.publish_status(updated_status) == 2
        _wait_until(lambda: c1.state.status == updated_status and c2.state.status == updated_status)

        assert (
            server.broadcast_notice(
                Notice(kind="warning", reason="quota", value=300),
                notice_id="warn-5m",
            )
            == 2
        )
        _wait_until(lambda: len(c1.state.notices) == 1 and len(c2.state.notices) == 1)

        # Disconnect c1 cleanly, verify server tracks remaining client, then reconnect c1
        c1.stop(timeout_sec=2.0)
        assert c1.running is False
        assert c1.connected is False
        _wait_until(lambda: server.client_count == 1)

        c1.start()
        _wait_until(lambda: server.client_count == 2)
        _wait_until(lambda: c1.state.status == initial_status)

        # Clean shutdown of both controllers and server leaves no leaked worker threads
        c1.stop(timeout_sec=2.0)
        c2.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        assert server.client_count == 0
        _wait_until(lambda: threading.active_count() <= baseline_threads)
    finally:
        c1.stop(timeout_sec=1.0)
        c2.stop(timeout_sec=1.0)
        server.stop(timeout_sec=1.0)
        transport.close()


# ---------------------------------------------------------------------------
# 2. Tray UI & Child Page Security Boundary (CONTRACT.md §7S5)
# ---------------------------------------------------------------------------


def test_tray_app_vietnamese_ui_roundtrips_and_child_page_host_security() -> None:
    transport = LoopbackSocketTransport()
    time_requests: list[TimeRequestPayload] = []
    notice_acks: list[NoticeAckPayload] = []
    req_event = threading.Event()
    ack_event = threading.Event()

    ticket_payload: dict[str, Any] = {
        "url": "https://CHILD.OpenGuard.VN:8443/api/v1/child-view/open?ticket=valid-1",
        "expires_at": 1_795_000_060_000,
    }

    server = IpcServer(
        listener_factory=transport.listener,
        on_request_time=lambda r: (time_requests.append(r), req_event.set(), "req-ai5-1")[-1],
        on_ack_notice=lambda a: (notice_acks.append(a), ack_event.set(), None)[-1],
        on_open_child_page=lambda: dict(ticket_payload),
    )
    server.start()

    ui_backend = HeadlessTrayUiBackend()
    launched_urls: list[str] = []

    app = TrayApp(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        ui_backend=ui_backend,
        browser_opener=launched_urls.append,
        server_url="https://child.openguard.vn:8443",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
    )

    try:
        app.start()
        _wait_until(lambda: app.controller.state.status is not None)

        # Status & notice translation into Vietnamese UI strings
        server.publish_status(
            StatusSnapshot(
                state="locked",
                reason="schedule",
                connected=True,
                policy_version=2,
            )
        )
        _wait_until(lambda: "Đã hết thời gian hoặc đang bị khóa" in ui_backend.status_text)
        assert "Ngoài khung giờ cho phép" in ui_backend.status_text

        server.broadcast_notice(
            Notice(kind="blocked_domain", reason="games"),
            notice_id="dom-ai5-1",
            source="parent",
            subject="play.example.com",
        )
        _wait_until(lambda: len(ui_backend.notifications) == 1)
        assert ui_backend.notifications[0].title == "Trang web bị chặn"
        assert "play.example.com" in ui_backend.notifications[0].message

        # Outbound request_time and ack_notice round-trip
        app.request_more_time(minutes=15, reason="làm bài tập toán")
        assert req_event.wait(timeout=2.0)
        assert time_requests == [
            TimeRequestPayload(
                kind="more_time",
                subject=None,
                minutes=15,
                reason="làm bài tập toán",
            )
        ]

        app.acknowledge_notice("dom-ai5-1", dismiss=False)
        assert ack_event.wait(timeout=2.0)
        assert notice_acks == [
            NoticeAckPayload(notice_id="dom-ai5-1", action="acked", notice_version=None)
        ]

        # CONTRACT.md §7S5: matching normalized host succeeds
        app.open_child_page()
        _wait_until(lambda: len(launched_urls) == 1)
        assert launched_urls == [ticket_payload["url"]]

        # CONTRACT.md §7S5: mismatched host is rejected without invoking browser_opener
        ticket_payload["url"] = "https://attacker.openguard.vn/api/v1/child-view/open?ticket=bad"
        app.open_child_page()
        _wait_until(lambda: app.controller.state.last_error == "child_page_host_mismatch")
        assert len(launched_urls) == 1

        # CONTRACT.md §7S5: non-http(s) scheme is rejected without invoking browser_opener
        ticket_payload["url"] = "file:///C:/Windows/System32/calc.exe"
        app.open_child_page()
        _wait_until(lambda: app.controller.state.last_error == "invalid_child_page_url")
        assert len(launched_urls) == 1
    finally:
        app.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


# ---------------------------------------------------------------------------
# 3. Service Runner Coordination & Watchdog Gating
# ---------------------------------------------------------------------------


def test_service_runner_tray_watchdog_dns_restoration_and_enforcer_gating() -> None:
    clock = FakeClock(wall_ms=1_795_000_000_000, mono_ms=2_000)
    runtime = _make_enrolled_runtime(clock)
    activity = _FakeActivitySource(session_active=True)
    activity.procs = [
        ProcInfo(
            pid=8801,
            exe_name="blocked_game.exe",
            path=r"C:\Games\blocked_game.exe",
            user_is_child=True,
        )
    ]
    enforcer = _FakeEnforcer()
    dns_host = _FakeDnsHost()

    transport = InMemoryTransport()
    ipc_server = IpcServer(listener_factory=transport.listener)
    ipc_server.start()

    launch_times: list[int] = []
    dns_restores: list[int] = []
    dns_applies: list[int] = []

    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        ipc_server=ipc_server,
        dns_host=dns_host,
        tray_launcher=lambda: (launch_times.append(clock.mono_ms()), True)[-1],
        on_apply_system_dns=lambda: dns_applies.append(clock.mono_ms()),
        on_restore_system_dns=lambda: dns_restores.append(clock.mono_ms()),
    )

    tray_app: TrayApp | None = None
    try:
        # Initial step while tray has not timed out: enforcer blocks disallowed process
        runner.step_once()
        assert runner.stopped_no_tray is False
        assert 8801 in enforcer.killed_pids
        enforcer.killed_pids.clear()

        # Advance 90 s -> attempt 1; +30 s -> attempt 2; +30 s -> attempt 3
        clock.set_mono(2_000 + TRAY_LIVENESS_TIMEOUT_MS)
        runner.step_once()
        clock.set_mono(92_000 + TRAY_LAUNCH_RETRY_INTERVAL_MS)
        runner.step_once()
        clock.set_mono(122_000 + TRAY_LAUNCH_RETRY_INTERVAL_MS)
        runner.step_once()
        assert len(launch_times) == TRAY_MAX_LAUNCH_ATTEMPTS
        assert runner.stopped_no_tray is False

        # Next tick after 3 failed attempts enters STOPPED_NO_TRAY and restores DNS
        clock.set_mono(153_000)
        runner.step_once()
        assert runner.stopped_no_tray is True
        assert dns_restores == [153_000]
        assert dns_host.restore_calls == 1
        assert dns_host.started is False

        # While STOPPED_NO_TRAY, enforcer kill/lock actions are gated
        enforcer.killed_pids.clear()
        enforcer.locked_count = 0
        runner.scan_processes(mono_now=154_000)
        assert enforcer.killed_pids == []
        assert enforcer.locked_count == 0

        # Real TrayApp connects over IPC after recovery window -> clears STOPPED_NO_TRAY & re-applies DNS
        tray_app = TrayApp(
            client_factory=lambda: IpcClient(connect_fn=transport.connect),
            ui_backend=HeadlessTrayUiBackend(),
            server_url="https://parent.openguard.vn",
            ping_interval_sec=10.0,
            recv_timeout_sec=0.05,
        )
        tray_app.start()
        _wait_until(lambda: ipc_server.last_tray_activity_monotonic is not None)

        clock.set_mono(153_000 + TRAY_RECOVERY_RETRY_INTERVAL_MS)
        runner.step_once()
        assert runner.stopped_no_tray is False
        assert dns_host.started is True
        assert dns_host.start_calls == 1
        assert dns_applies == [153_000 + TRAY_RECOVERY_RETRY_INTERVAL_MS]
        assert 8801 in enforcer.killed_pids
    finally:
        if tray_app is not None:
            tray_app.stop(timeout_sec=2.0)
        ipc_server.stop(timeout_sec=2.0)
        transport.close()


# ---------------------------------------------------------------------------
# 4. Process Blocking & Event/Notice Throttling Across Runner Boundary
# ---------------------------------------------------------------------------


def test_scan_processes_blocks_only_child_disallowed_apps_and_throttles_events_and_notices() -> None:
    clock = FakeClock(wall_ms=1_795_000_000_000, mono_ms=5_000)
    runtime = _make_enrolled_runtime(clock)
    activity = _FakeActivitySource(session_active=True)
    activity.procs = [
        ProcInfo(
            pid=9101,
            exe_name="blocked_game.exe",
            path=r"C:\Games\blocked_game.exe",
            user_is_child=True,
        ),
        ProcInfo(
            pid=9102,
            exe_name="notepad.exe",
            path=r"C:\Windows\System32\notepad.exe",
            user_is_child=True,
        ),
        ProcInfo(
            pid=9103,
            exe_name="blocked_game.exe",
            path=r"C:\Games\blocked_game.exe",
            user_is_child=False,
        ),
    ]
    enforcer = _FakeEnforcer()
    ipc_server = IpcServer(listener_factory=InMemoryTransport().listener)
    baseline_threads = threading.active_count()

    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        ipc_server=ipc_server,
    )

    try:
        # First scan kills child blocked_game.exe (9101), spares allowed (9102) and non-child (9103),
        # and emits 1 blocked_app event + 1 blocked_app notice.
        runner.scan_processes(mono_now=5_000)
        assert enforcer.killed_pids == [9101]
        assert len(enforcer.notices) == 1
        assert enforcer.notices[0].kind == "blocked_app"
        assert runtime.queue_size() == 1

        # Within notice throttle window (10 s) and event throttle window (60 s):
        # kills again, but suppresses duplicate notice and event.
        runner.scan_processes(mono_now=5_000 + BLOCKED_APP_NOTICE_THROTTLE_MS - 1)
        assert enforcer.killed_pids == [9101, 9101]
        assert len(enforcer.notices) == 1
        assert runtime.queue_size() == 1

        # Past notice throttle (10 s) but still inside event throttle (60 s):
        # emits a second notice while keeping event count at 1.
        runner.scan_processes(mono_now=5_000 + BLOCKED_APP_NOTICE_THROTTLE_MS)
        assert enforcer.killed_pids == [9101, 9101, 9101]
        assert len(enforcer.notices) == 2
        assert runtime.queue_size() == 1

        # Past event throttle (60 s): emits second blocked_app event and third notice.
        runner.scan_processes(mono_now=5_000 + BLOCKED_APP_EVENT_THROTTLE_MS)
        assert len(enforcer.notices) == 3
        assert runtime.queue_size() == 2

        batch = runtime.next_batch()
        assert batch is not None
        assert [ev["subject"] for ev in batch[1]] == ["blocked_game.exe", "blocked_game.exe"]
        assert all(ev["type"] == "blocked_app" for ev in batch[1])
    finally:
        runner.stop()
        runner.wait_stopped(timeout_sec=2.0)

    _wait_until(lambda: threading.active_count() <= baseline_threads)