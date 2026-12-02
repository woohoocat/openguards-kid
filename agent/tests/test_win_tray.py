"""Unit tests for ``agent.win.tray`` and ``agent.win`` re-exports."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

import agent.win as win_pkg
from agent.core.evaluator import Notice
from agent.win.ipc import (
    InMemoryTransport,
    IpcClient,
    IpcMessage,
    IpcServer,
    IpcTransportError,
    LoopbackSocketTransport,
    NoticeAckPayload,
    StatusSnapshot,
    TimeRequestPayload,
    TrayHello,
)
from agent.win.tray import (
    DEFAULT_TRAY_PING_INTERVAL_SEC,
    DEFAULT_TRAY_RECV_TIMEOUT_SEC,
    MAX_ACTIVE_NOTICES,
    TrayController,
    TrayNoticeItem,
    TrayState,
)


def _wait_until(predicate: Any, timeout_sec: float = 2.0, step_sec: float = 0.01) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(step_sec)
    assert predicate()


# ---------------------------------------------------------------------------
# 1. Re-exports, TrayState & Incoming status / notice Dispatch
# ---------------------------------------------------------------------------


def test_agent_win_reexports_tray_symbols() -> None:
    assert win_pkg.TrayController is TrayController
    assert win_pkg.TrayNoticeItem is TrayNoticeItem
    assert win_pkg.TrayState is TrayState
    assert win_pkg.DEFAULT_TRAY_PING_INTERVAL_SEC == DEFAULT_TRAY_PING_INTERVAL_SEC
    assert win_pkg.DEFAULT_TRAY_RECV_TIMEOUT_SEC == DEFAULT_TRAY_RECV_TIMEOUT_SEC
    assert win_pkg.MAX_ACTIVE_NOTICES == MAX_ACTIVE_NOTICES


def test_incoming_status_and_notice_update_state_and_fire_callbacks() -> None:
    transport = InMemoryTransport()
    server = IpcServer(listener_factory=transport.listener)
    server.start()

    statuses: list[StatusSnapshot] = []
    notices: list[TrayNoticeItem] = []
    states: list[TrayState] = []

    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        server_url="https://parent.example.edu.vn",
        pid=4401,
        session_id=1,
        exe_name="OpenGuardTray.exe",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
        on_status_changed=statuses.append,
        on_notice=notices.append,
        on_state_changed=states.append,
    )

    try:
        controller.start()
        assert controller.running is True
        assert controller.connected is True

        # Wait for initial status from hello handshake
        _wait_until(lambda: controller.state.status is not None)
        assert len(statuses) >= 1

        pushed_status = StatusSnapshot(
            state="warning",
            reason="quota",
            effective_rem_sec=300,
            grace_rem_sec=60,
            pool_left_sec=0,
            quota_used_sec=5100,
            quota_total_sec=5400,
            connected=True,
            policy_stale=False,
            policy_version=9,
        )
        server.publish_status(pushed_status)
        _wait_until(lambda: controller.state.status == pushed_status)
        assert statuses[-1] == pushed_status

        server.broadcast_notice(
            Notice(kind="blocked_domain", reason="social"),
            notice_id="dom-1",
            source="parent",
            subject="social.example.com",
            ts=1_795_000_111_000,
        )
        _wait_until(lambda: len(controller.state.notices) == 1)
        item = controller.state.notices[0]
        assert item == TrayNoticeItem(
            notice=Notice(kind="blocked_domain", reason="social", value=None),
            notice_id="dom-1",
            source="parent",
            subject="social.example.com",
            ts=1_795_000_111_000,
        )
        assert notices[-1] == item
        assert states[-1] == controller.state
    finally:
        controller.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


def test_callback_exceptions_do_not_crash_or_drop_subsequent_updates() -> None:
    transport = InMemoryTransport()
    server = IpcServer(listener_factory=transport.listener)
    server.start()

    status_calls: list[str] = []
    notice_calls: list[str] = []
    state_calls: list[bool] = []

    def flaky_on_status(snap: StatusSnapshot) -> None:
        status_calls.append(snap.state)
        if len(status_calls) == 1:
            raise RuntimeError("boom in on_status_changed")

    def flaky_on_notice(item: TrayNoticeItem) -> None:
        notice_calls.append(item.notice.kind)
        if len(notice_calls) == 1:
            raise RuntimeError("boom in on_notice")

    def flaky_on_state(st: TrayState) -> None:
        state_calls.append(st.connected)
        raise RuntimeError("boom in on_state_changed")

    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
        on_status_changed=flaky_on_status,
        on_notice=flaky_on_notice,
        on_state_changed=flaky_on_state,
    )

    try:
        controller.start()
        _wait_until(lambda: len(status_calls) >= 1)

        server.publish_status(StatusSnapshot(state="grace", reason="quota"))
        _wait_until(
            lambda: controller.state.status is not None
            and controller.state.status.state == "grace"
        )
        assert "grace" in status_calls

        server.broadcast_notice(Notice(kind="warning", reason="quota", value=60), notice_id="w-1")
        server.broadcast_notice(Notice(kind="locked", reason="quota"), notice_id="l-1")
        _wait_until(lambda: len(controller.state.notices) == 2)
        assert notice_calls == ["warning", "locked"]
        assert controller.running is True
    finally:
        controller.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


def test_notice_deduplication_and_max_active_cap() -> None:
    controller = TrayController()
    controller.handle_incoming_message(
        IpcMessage(
            type="notice",
            payload={"id": "dup-1", "kind": "warning", "reason": "quota", "value": 300},
        )
    )
    controller.handle_incoming_message(
        IpcMessage(
            type="notice",
            payload={"id": "dup-1", "kind": "warning", "reason": "quota", "value": 60},
        )
    )
    assert len(controller.state.notices) == 1
    assert controller.state.notices[0].notice.value == 60

    for idx in range(MAX_ACTIVE_NOTICES + 10):
        controller.handle_incoming_message(
            IpcMessage(
                type="notice",
                payload={"id": f"n-{idx}", "kind": "blocked_app"},
            )
        )
    assert len(controller.state.notices) == MAX_ACTIVE_NOTICES
    assert controller.state.notices[-1].notice_id == f"n-{MAX_ACTIVE_NOTICES + 9}"


# ---------------------------------------------------------------------------
# 2. Outbound request_time, ack_notice & Clean Lifecycle (start / stop)
# ---------------------------------------------------------------------------


def test_outbound_request_time_ack_notice_and_lifecycle() -> None:
    transport = LoopbackSocketTransport()
    seen_hellos: list[TrayHello] = []
    seen_requests: list[TimeRequestPayload] = []
    seen_acks: list[NoticeAckPayload] = []
    hello_ev = threading.Event()
    req_ev = threading.Event()
    ack_ev = threading.Event()

    def on_hello(h: TrayHello) -> None:
        seen_hellos.append(h)
        hello_ev.set()

    def on_request_time(req: TimeRequestPayload) -> str:
        seen_requests.append(req)
        req_ev.set()
        return "req-999"

    def on_ack_notice(ack: NoticeAckPayload) -> None:
        seen_acks.append(ack)
        ack_ev.set()

    server = IpcServer(
        listener_factory=transport.listener,
        on_hello=on_hello,
        on_request_time=on_request_time,
        on_ack_notice=on_ack_notice,
    )
    server.start()

    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        pid=7788,
        session_id=2,
        exe_name="Tray.EXE",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
    )

    try:
        controller.start()
        assert hello_ev.wait(timeout=2.0)
        assert seen_hellos == [TrayHello(pid=7788, session_id=2, exe_name="tray.exe")]

        # Seed a notice in controller state, then acknowledge it
        server.broadcast_notice(
            Notice(kind="blocked_app", reason="games"),
            notice_id="app-42",
        )
        _wait_until(lambda: len(controller.state.notices) == 1)

        controller.request_time(minutes=15, reason="need extra time for assignment")
        assert req_ev.wait(timeout=2.0)
        assert seen_requests == [
            TimeRequestPayload(
                kind="more_time",
                subject=None,
                minutes=15,
                reason="need extra time for assignment",
            )
        ]

        controller.ack_notice("app-42", action="dismiss", notice_version="v1")
        assert ack_ev.wait(timeout=2.0)
        assert seen_acks == [
            NoticeAckPayload(
                notice_id="app-42",
                action="dismissed",
                notice_version="v1",
            )
        ]
        # Acknowledged notice is removed from active tray notices
        assert controller.state.notices == ()

        # Stop is idempotent and does not hang
        controller.stop(timeout_sec=2.0)
        assert controller.running is False
        assert controller.connected is False
        controller.stop(timeout_sec=0.5)
    finally:
        controller.stop(timeout_sec=1.0)
        server.stop(timeout_sec=2.0)
        transport.close()


def test_start_failure_records_error_and_leaves_controller_stopped() -> None:
    def failing_connect(timeout_sec: float) -> Any:
        del timeout_sec
        raise IpcTransportError("pipe unavailable")

    errors: list[str] = []
    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=failing_connect, auto_reconnect=False),
        on_error=errors.append,
    )

    with pytest.raises(IpcTransportError):
        controller.start()

    assert controller.running is False
    assert controller.connected is False
    assert controller.state.last_error == "IpcTransportError"
    assert errors == ["IpcTransportError"]


# ---------------------------------------------------------------------------
# 3. Child Page Host Verification (CONTRACT.md §7S5)
# ---------------------------------------------------------------------------


def test_open_child_page_allows_matching_normalized_host() -> None:
    transport = InMemoryTransport()
    ticket_url = "https://OGK.Example.EDU.VN:8443/api/v1/child-view/open?ticket=abc.def"
    expires_at = 1_795_000_060_000

    server = IpcServer(
        listener_factory=transport.listener,
        on_open_child_page=lambda: {"url": ticket_url, "expires_at": expires_at},
    )
    server.start()

    opened_pages: list[dict[str, Any]] = []
    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        server_url="https://ogk.example.edu.vn:8443",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
        on_child_page=opened_pages.append,
    )

    try:
        assert controller.allowed_host == "ogk.example.edu.vn"
        controller.start()
        controller.open_child_page()

        _wait_until(lambda: len(opened_pages) == 1)
        assert opened_pages[0]["url"] == ticket_url
        assert opened_pages[0]["expires_at"] == expires_at
        assert controller.state.last_child_page == opened_pages[0]
        assert controller.state.last_error is None
    finally:
        controller.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


@pytest.mark.parametrize(
    ("bad_url", "expected_error"),
    [
        ("https://evil.example.com/api/v1/child-view/open?ticket=1", "child_page_host_mismatch"),
        ("https://sub.ogk.example.edu.vn/api/v1/child-view/open?ticket=1", "child_page_host_mismatch"),
        ("javascript:alert(1)", "invalid_child_page_url"),
        ("file:///C:/Windows/System32/cmd.exe", "invalid_child_page_url"),
        ("ftp://ogk.example.edu.vn/file", "invalid_child_page_url"),
        ("", "invalid_child_page_url"),
        (None, "invalid_child_page_url"),
    ],
)
def test_open_child_page_rejects_mismatched_host_or_disallowed_scheme(
    bad_url: Any,
    expected_error: str,
) -> None:
    transport = InMemoryTransport()
    server = IpcServer(
        listener_factory=transport.listener,
        on_open_child_page=lambda: {"url": bad_url, "expires_at": 1_795_000_060_000},
    )
    server.start()

    opened_pages: list[dict[str, Any]] = []
    errors: list[str] = []
    controller = TrayController(
        client_factory=lambda: IpcClient(connect_fn=transport.connect),
        allowed_host="OGK.Example.Edu.VN.",
        ping_interval_sec=10.0,
        recv_timeout_sec=0.05,
        on_child_page=opened_pages.append,
        on_error=errors.append,
    )

    try:
        assert controller.allowed_host == "ogk.example.edu.vn"
        controller.start()
        controller.open_child_page()

        _wait_until(lambda: controller.state.last_error == expected_error)
        assert opened_pages == []
        assert controller.state.last_child_page is None
        assert expected_error in errors
    finally:
        controller.stop(timeout_sec=2.0)
        server.stop(timeout_sec=2.0)
        transport.close()


def test_open_child_page_refuses_when_allowed_host_not_configured() -> None:
    errors: list[str] = []
    controller = TrayController(on_error=errors.append)

    with pytest.raises(ValueError, match="missing_allowed_host"):
        controller.open_child_page()

    assert controller.state.last_error == "missing_allowed_host"
    assert errors == ["missing_allowed_host"]