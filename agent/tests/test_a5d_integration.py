"""End-to-end integration tests for the AI-4 IPC & System Tray slice (`A5d`).

Covers:
1. Full ``IpcServer`` <-> ``IpcClient`` <-> ``TrayController`` <-> ``TrayApp``
   flow over in-memory and loopback transports (handshake liveness, Vietnamese
   status/notice formatting, child requests, notice acknowledgements, and
   ``CONTRACT.md`` §7S5 child-page host validation).
2. Watchdog & service coordination boundaries in ``AgentServiceRunner``
   (90 s timeout, up to 3 launch attempts every 30 s, ``STOPPED_NO_TRAY``
   transition, DNS restoration/re-apply callbacks, and enforcer gating).
"""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

from agent.core.clock import FakeClock
from agent.core.evaluator import Notice
from agent.core.ports import ForegroundApp, NullProtector, ProcInfo, SessionInfo
from agent.core.runtime import Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.service.main import (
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
    TrayHello,
)


def _wait_until(predicate: Any, timeout_sec: float = 2.0, step_sec: float = 0.01) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(step_sec)
    assert predicate()


# ---------------------------------------------------------------------------
# Fakes for Service / Watchdog Boundary Tests (No Signed Policy Needed)
# ---------------------------------------------------------------------------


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


def _make_unenrolled_runtime(clock: FakeClock) -> Runtime:
    store = Store(":memory:", protector=NullProtector())
    return Runtime(
        store,
        clock,
        ServerClock(clock),
        fingerprint_hash="a" * 64,
    )


# ---------------------------------------------------------------------------
# 1. End-to-End IPC <-> TrayController <-> TrayApp Flow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport_kind", ["memory", "loopback"])
def test_e2e_ipc_server_to_tray_app_lifecycle_and_roundtrips(transport_kind: str) -> None:
    transport: InMemoryTransport | LoopbackSocketTransport
    if transport_kind == "memory":
        transport = InMemoryTransport()
    else:
        transport = LoopbackSocketTransport()

    hellos: list[TrayHello] = []
    requests_received: list[TimeRequestPayload] = []
    acks_received: list[NoticeAckPayload] = []
    hello_ev = threading.Event()
    req_ev = threading.Event()
    ack_ev = threading.Event()

    current_status = StatusSnapshot(
        state="allowed",
        effective_rem_sec=3600,
        quota_used_sec=600,
        quota_total_sec=4200,
        connected=True,
        policy_version=3,
    )
    child_ticket = {
        "url": "https://Parent.OpenGuard.VN:8443/api/v1/child-view/open?ticket=t-123",
        "expires_at": 1_795_000_120_000,
    }

    server = IpcServer(
        listener_factory=transport.listener,
        on_hello=lambda h: (hellos.append(h), hello_ev.set(), None)[-1],
        on_get_status=lambda: current_status,
        on_request_time=lambda r: (requests_received.append(r), req_ev.set(), "req-e2e-1")[-1],
        on_ack_notice=lambda a: (acks_received.append(a), ack_ev.set(), None)[-1],
        on_open_child_page=lambda: dict(child_ticket),
    )
    server.start()

    ui_backend = HeadlessTrayUiBackend()
    opened_urls: list[str] = []

    tray_app = TrayApp(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        ui_backend=ui_backend,
        browser_opener=opened_urls.append,
        server_url="https://parent.openguard.vn:8443",
        pid=5150,
        session_id=1,
        exe_name="OpenGuardTray.exe",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
    )

    try:
        assert server.client_count == 0
        assert server.last_tray_activity_monotonic is None

        tray_app.start()
        assert hello_ev.wait(timeout=2.0)
        assert server.client_count == 1
        assert server.last_tray_activity_monotonic is not None
        assert hellos == [TrayHello(pid=5150, session_id=1, exe_name="openguardtray.exe")]

        # Initial status snapshot received and rendered in Vietnamese UI
        _wait_until(lambda: tray_app.controller.state.status == current_status)
        assert "Đang hoạt động bình thường" in ui_backend.status_text
        assert "1 giờ 0 phút" in ui_backend.status_text

        # Service pushes updated grace status -> UI tooltip/status update
        grace_status = StatusSnapshot(
            state="grace",
            reason="quota",
            grace_rem_sec=90,
            connected=True,
            policy_version=3,
        )
        assert server.publish_status(grace_status) == 1
        _wait_until(lambda: tray_app.controller.state.status == grace_status)
        assert "Sắp khóa máy" in ui_backend.status_text

        # Service broadcasts blocked_domain notice -> Vietnamese toast displayed
        assert (
            server.broadcast_notice(
                Notice(kind="blocked_domain", reason="social"),
                notice_id="dom-e2e-1",
                source="parent",
                subject="video.example.com",
            )
            == 1
        )
        _wait_until(lambda: len(ui_backend.notifications) == 1)
        assert ui_backend.notifications[0].title == "Trang web bị chặn"
        assert "video.example.com" in ui_backend.notifications[0].message

        # Child requests more time & dismisses the notice -> round-trips to server
        tray_app.request_more_time(minutes=20, reason="hoàn thành bài tập")
        assert req_ev.wait(timeout=2.0)
        assert requests_received == [
            TimeRequestPayload(
                kind="more_time",
                subject=None,
                minutes=20,
                reason="hoàn thành bài tập",
            )
        ]

        tray_app.acknowledge_notice("dom-e2e-1", dismiss=True)
        assert ack_ev.wait(timeout=2.0)
        assert acks_received == [
            NoticeAckPayload(notice_id="dom-e2e-1", action="dismissed", notice_version=None)
        ]
        assert tray_app.controller.state.notices == ()

        # CONTRACT.md §7S5: matching host opens browser; mismatched host & bad scheme are blocked
        tray_app.open_child_page()
        _wait_until(lambda: len(opened_urls) == 1)
        assert opened_urls == [child_ticket["url"]]

        child_ticket["url"] = "https://evil.attacker.vn/api/v1/child-view/open?ticket=bad"
        tray_app.open_child_page()
        _wait_until(lambda: tray_app.controller.state.last_error == "child_page_host_mismatch")
        assert len(opened_urls) == 1

        child_ticket["url"] = "javascript:alert(document.domain)"
        tray_app.open_child_page()
        _wait_until(lambda: tray_app.controller.state.last_error == "invalid_child_page_url")
        assert len(opened_urls) == 1
    finally:
        tray_app.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


# ---------------------------------------------------------------------------
# 2. Watchdog & Service Coordination Boundaries (Real IpcServer + Runner)
# ---------------------------------------------------------------------------


def test_service_runner_watchdog_coordinates_real_ipc_server_and_stopped_no_tray() -> None:
    clock = FakeClock(wall_ms=1_795_000_000_000, mono_ms=1_000)
    runtime = _make_unenrolled_runtime(clock)
    activity = _FakeActivitySource(session_active=True)
    enforcer = _FakeEnforcer()
    dns_host = _FakeDnsHost()

    transport = InMemoryTransport()
    ipc_server = IpcServer(listener_factory=transport.listener)
    ipc_server.start()

    launches: list[int] = []
    dns_restored: list[int] = []
    dns_applied: list[int] = []
    stopped_events: list[int] = []

    runner = AgentServiceRunner(
        runtime=runtime,
        clock=clock,
        activity_source=activity,
        enforcer=enforcer,
        ipc_server=ipc_server,
        dns_host=dns_host,
        tray_launcher=lambda: (launches.append(clock.mono_ms()), True)[-1],
        on_apply_system_dns=lambda: dns_applied.append(clock.mono_ms()),
        on_restore_system_dns=lambda: dns_restored.append(clock.mono_ms()),
        on_stopped_no_tray=lambda: stopped_events.append(clock.mono_ms()),
    )

    tray_app: TrayApp | None = None
    try:
        # 1. Start inactivity clock at 1_000 ms with no tray connected
        runner.step_once()
        assert runner.stopped_no_tray is False
        assert launches == []

        # 2. Advance 90 s -> attempt #1, then +30 s -> attempt #2, +30 s -> attempt #3
        clock.set_mono(1_000 + TRAY_LIVENESS_TIMEOUT_MS)
        runner.step_once()
        assert len(launches) == 1

        clock.set_mono(91_000 + TRAY_LAUNCH_RETRY_INTERVAL_MS)
        runner.step_once()
        assert len(launches) == 2

        clock.set_mono(121_000 + TRAY_LAUNCH_RETRY_INTERVAL_MS)
        runner.step_once()
        assert len(launches) == TRAY_MAX_LAUNCH_ATTEMPTS

        # 3. Exhausted attempts -> transitions to STOPPED_NO_TRAY and restores DNS
        clock.set_mono(152_000)
        runner.step_once()
        assert runner.stopped_no_tray is True
        assert dns_restored == [152_000]
        assert dns_host.restore_calls == 1
        assert dns_host.started is False
        assert stopped_events == [152_000]

        # 4. After recovery backoff, a real TrayApp connects via IPC -> clears STOPPED_NO_TRAY & resumes DNS
        tray_app = TrayApp(
            client_factory=lambda: IpcClient(connect_fn=transport.connect),
            ui_backend=HeadlessTrayUiBackend(),
            server_url="https://parent.openguard.vn",
            ping_interval_sec=10.0,
            recv_timeout_sec=0.05,
        )
        tray_app.start()
        _wait_until(lambda: ipc_server.last_tray_activity_monotonic is not None)

        clock.set_mono(152_000 + TRAY_RECOVERY_RETRY_INTERVAL_MS)
        runner.step_once()
        assert runner.stopped_no_tray is False
        assert dns_host.started is True
        assert dns_host.start_calls == 1
        assert len(dns_applied) == 1
    finally:
        if tray_app is not None:
            tray_app.stop(timeout_sec=2.0)
        ipc_server.stop(timeout_sec=2.0)
        transport.close()