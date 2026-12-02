"""Unit and transport tests for ``agent.win.ipc`` and ``agent.win`` re-exports."""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

import agent.win as win_pkg
from agent.core.evaluator import Notice
from agent.win.ipc import (
    IPC_PROTOCOL_VERSION,
    MAX_IPC_FRAME_BYTES,
    PIPE_NAME,
    InMemoryTransport,
    IpcClient,
    IpcMessage,
    IpcProtocolError,
    IpcServer,
    IpcTransportError,
    LoopbackSocketTransport,
    NoticeAckPayload,
    StatusSnapshot,
    TimeRequestPayload,
    TrayHello,
    create_in_memory_pair,
    decode_ipc_message,
    encode_ipc_message,
    make_ack_notice_message,
    make_hello_message,
    make_notice_message,
    make_request_time_message,
    make_status_message,
    notice_from_dict,
    notice_to_dict,
)


def _wait_until(predicate: Any, timeout_sec: float = 2.0, step_sec: float = 0.01) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(step_sec)
    assert predicate()


# ---------------------------------------------------------------------------
# 1. Re-exports & Message Encoding, Decoding, and Framing Errors
# ---------------------------------------------------------------------------


def test_agent_win_reexports_public_ipc_symbols() -> None:
    assert win_pkg.PIPE_NAME == PIPE_NAME == r"\\.\pipe\OpenGuardKids"
    assert win_pkg.IPC_PROTOCOL_VERSION == IPC_PROTOCOL_VERSION == 1
    assert win_pkg.IpcServer is IpcServer
    assert win_pkg.IpcClient is IpcClient
    assert win_pkg.IpcProtocolError is IpcProtocolError
    assert win_pkg.IpcTransportError is IpcTransportError
    assert win_pkg.InMemoryTransport is InMemoryTransport
    assert win_pkg.LoopbackSocketTransport is LoopbackSocketTransport
    assert win_pkg.StatusSnapshot is StatusSnapshot
    assert win_pkg.TrayHello is TrayHello
    assert win_pkg.TimeRequestPayload is TimeRequestPayload
    assert win_pkg.NoticeAckPayload is NoticeAckPayload
    assert win_pkg.encode_ipc_message is encode_ipc_message
    assert win_pkg.decode_ipc_message is decode_ipc_message
    assert win_pkg.create_in_memory_pair is create_in_memory_pair


def test_roundtrip_hello_status_notice_request_time_ack_notice() -> None:
    hello_msg = make_hello_message(pid=4321, session_id=1, exe_name="TrayApp.EXE")
    hello_wire = encode_ipc_message(hello_msg)
    assert hello_wire.endswith(b"\n")
    decoded_hello = decode_ipc_message(hello_wire)
    assert decoded_hello.v == 1
    assert decoded_hello.type == "hello"
    assert decoded_hello.payload == {
        "pid": 4321,
        "session_id": 1,
        "exe_name": "trayapp.exe",
    }

    snap = StatusSnapshot(
        state="warning",
        reason="quota",
        effective_rem_sec=300,
        grace_rem_sec=60,
        pool_left_sec=0,
        quota_used_sec=5100,
        quota_total_sec=5400,
        connected=True,
        policy_stale=False,
        policy_version=12,
        needs_pairing=False,
        revoked=False,
        notices=({"kind": "warning", "reason": "quota", "value": 300},),
    )
    status_wire = encode_ipc_message(make_status_message(snap))
    decoded_status = decode_ipc_message(status_wire)
    assert decoded_status.type == "status"
    rebuilt_snap = StatusSnapshot.from_mapping(decoded_status.payload)
    assert rebuilt_snap == snap

    notice = Notice(kind="blocked_domain", reason="social", value=None)
    notice_wire = encode_ipc_message(
        make_notice_message(
            notice,
            notice_id="n-101",
            source="parent",
            subject="example.com",
            ts=1_795_000_123_000,
        )
    )
    decoded_notice = decode_ipc_message(notice_wire)
    assert decoded_notice.type == "notice"
    assert decoded_notice.payload["id"] == "n-101"
    assert decoded_notice.payload["source"] == "parent"
    assert decoded_notice.payload["subject"] == "example.com"
    assert decoded_notice.payload["ts"] == 1_795_000_123_000
    assert notice_from_dict(decoded_notice.payload) == notice

    req_wire = encode_ipc_message(
        make_request_time_message(
            minutes=15,
            reason="finishing homework",
            kind="more_time",
        )
    )
    decoded_req = decode_ipc_message(req_wire)
    assert decoded_req.type == "request_time"
    assert decoded_req.payload == {
        "kind": "more_time",
        "minutes": 15,
        "reason": "finishing homework",
    }

    ack_wire = encode_ipc_message(
        make_ack_notice_message(
            notice_id="n-101",
            action="dismissed",
            notice_version="v1",
        )
    )
    decoded_ack = decode_ipc_message(ack_wire)
    assert decoded_ack.type == "ack_notice"
    assert decoded_ack.payload == {
        "action": "dismissed",
        "notice_id": "n-101",
        "notice_version": "v1",
    }


@pytest.mark.parametrize(
    "bad_frame",
    [
        b"",
        b"\n",
        b"not-json\n",
        b"\xff\xfe\n",
        b"[1, 2, 3]\n",
        b'"just a string"\n',
        b"42\n",
        b'{"v": 2, "type": "ping"}\n',
        b'{"v": true, "type": "ping"}\n',
        b'{"type": "ping"}\n',
        b'{"v": 1, "type": "unknown_msg"}\n',
        b'{"v": 1}\n',
        b'{"v": 1, "type": "hello"}\n',
        b'{"v": 1, "type": "hello", "pid": -1}\n',
        b'{"v": 1, "type": "hello", "pid": true}\n',
        b'{"v": 1, "type": "status"}\n',
        b'{"v": 1, "type": "notice"}\n',
        b'{"v": 1, "type": "notice", "kind": "warning", "value": "five"}\n',
        b'{"v": 1, "type": "request_time", "minutes": 0}\n',
        b'{"v": 1, "type": "ack_notice", "action": "invalid_action"}\n',
        b'{"v": 1, "type": "ping"}\n{"v": 1, "type": "ping"}\n',
    ],
)
def test_decode_ipc_message_raises_protocol_error_on_malformed_frames(
    bad_frame: bytes,
) -> None:
    with pytest.raises(IpcProtocolError):
        decode_ipc_message(bad_frame)


def test_frame_size_limit_enforced_on_encode_and_decode() -> None:
    oversized = IpcMessage(
        type="request_time",
        payload={"kind": "more_time", "reason": "x" * MAX_IPC_FRAME_BYTES},
    )
    with pytest.raises(IpcProtocolError):
        encode_ipc_message(oversized)

    raw_oversized = (
        b'{"v":1,"type":"request_time","reason":"'
        + (b"a" * MAX_IPC_FRAME_BYTES)
        + b'"}\n'
    )
    with pytest.raises(IpcProtocolError):
        decode_ipc_message(raw_oversized)


def test_notice_to_dict_helper() -> None:
    d = notice_to_dict(
        Notice(kind="warning", reason="quota", value=60),
        notice_id="w-1",
        source="system",
        ts=123456,
    )
    assert d == {
        "kind": "warning",
        "reason": "quota",
        "reason_code": "quota",
        "value": 60,
        "id": "w-1",
        "source": "system",
        "ts": 123456,
    }


# ---------------------------------------------------------------------------
# 2. Handshake, Status & Notice Broadcast (In-Memory & Loopback Transports)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("transport_kind", ["memory", "loopback"])
def test_handshake_status_publish_and_notice_broadcast(transport_kind: str) -> None:
    transport: InMemoryTransport | LoopbackSocketTransport
    if transport_kind == "memory":
        transport = InMemoryTransport()
    else:
        transport = LoopbackSocketTransport()

    seen_hellos: list[TrayHello] = []
    hello_event = threading.Event()

    def on_hello(hello: TrayHello) -> None:
        seen_hellos.append(hello)
        hello_event.set()

    server = IpcServer(
        listener_factory=transport.listener,
        on_hello=on_hello,
    )
    server.start()

    received_statuses: list[StatusSnapshot] = []
    received_notices: list[tuple[Notice, dict[str, Any]]] = []

    client = IpcClient(
        connect_fn=transport.connect,
        on_status=received_statuses.append,
        on_notice=lambda n, meta: received_notices.append((n, meta)),
    )

    try:
        assert server.client_count == 0
        assert server.last_tray_activity_monotonic is None

        client.connect()
        assert client.connected is True
        _wait_until(lambda: server.client_count == 1)

        client.send_hello(pid=2222, session_id=1, exe_name="OpenGuardTray.exe")
        assert hello_event.wait(timeout=2.0)
        assert seen_hellos == [
            TrayHello(pid=2222, session_id=1, exe_name="openguardtray.exe")
        ]
        assert server.last_tray_activity_monotonic is not None

        # Handshake yields welcome + initial status snapshot
        m1 = client.recv_message(timeout_sec=2.0)
        m2 = client.recv_message(timeout_sec=2.0)
        assert m1 is not None and m1.type == "welcome"
        assert m2 is not None and m2.type == "status"
        assert len(received_statuses) == 1

        # Publish updated status from service -> tray
        updated = StatusSnapshot(
            state="grace",
            reason="quota",
            effective_rem_sec=0,
            grace_rem_sec=45,
            pool_left_sec=0,
            quota_used_sec=5400,
            quota_total_sec=5400,
            connected=True,
            policy_version=7,
        )
        delivered_status_count = server.publish_status(updated)
        assert delivered_status_count == 1

        m3 = client.recv_message(timeout_sec=2.0)
        assert m3 is not None and m3.type == "status"
        assert client.latest_status == updated
        assert received_statuses[-1] == updated

        # Broadcast notice from service -> tray
        pushed_notice = Notice(kind="blocked_app", reason="games", value=None)
        delivered_notice_count = server.broadcast_notice(
            pushed_notice,
            notice_id="blk-9",
            source="parent",
            subject="game.exe",
            ts=1_795_000_555_000,
        )
        assert delivered_notice_count == 1

        m4 = client.recv_message(timeout_sec=2.0)
        assert m4 is not None and m4.type == "notice"
        assert len(received_notices) == 1
        got_notice, got_meta = received_notices[0]
        assert got_notice == pushed_notice
        assert got_meta["id"] == "blk-9"
        assert got_meta["source"] == "parent"
        assert got_meta["subject"] == "game.exe"
    finally:
        client.close()
        server.stop(timeout_sec=2.0)
        transport.close()


def test_broadcast_reaches_multiple_connected_tray_clients() -> None:
    transport = InMemoryTransport()
    server = IpcServer(listener_factory=transport.listener)
    server.start()

    c1 = IpcClient(connect_fn=transport.connect, auto_hello=True, hello_pid=1001)
    c2 = IpcClient(connect_fn=transport.connect, auto_hello=True, hello_pid=1002)
    try:
        c1.connect()
        c2.connect()
        _wait_until(lambda: len(server.connected_hellos()) == 2)

        # Drain welcome + initial status on both clients
        for c in (c1, c2):
            assert c.recv_message(timeout_sec=2.0) is not None
            assert c.recv_message(timeout_sec=2.0) is not None

        delivered = server.broadcast_notice(
            Notice(kind="locked", reason="schedule"),
            notice_id="lock-1",
        )
        assert delivered == 2

        n1 = c1.recv_message(timeout_sec=2.0)
        n2 = c2.recv_message(timeout_sec=2.0)
        assert n1 is not None and n1.type == "notice" and n1.payload["id"] == "lock-1"
        assert n2 is not None and n2.type == "notice" and n2.payload["id"] == "lock-1"
    finally:
        c1.close()
        c2.close()
        server.stop(timeout_sec=2.0)
        transport.close()


def test_server_rejects_commands_before_hello_when_required() -> None:
    transport = InMemoryTransport()
    server = IpcServer(listener_factory=transport.listener, require_hello=True)
    server.start()

    client = IpcClient(connect_fn=transport.connect, auto_hello=False)
    try:
        client.connect()
        client.ping()
        reply = client.recv_message(timeout_sec=2.0)
        assert reply is not None
        assert reply.type == "error"
        assert reply.payload["code"] == "handshake_required"
    finally:
        client.close()
        server.stop(timeout_sec=2.0)
        transport.close()


# ---------------------------------------------------------------------------
# 3. Child Requests (request_time, ack_notice), Reconnect & Clean Disconnects
# ---------------------------------------------------------------------------


def test_request_time_and_ack_notice_trigger_server_callbacks() -> None:
    transport = LoopbackSocketTransport()
    received_requests: list[TimeRequestPayload] = []
    received_acks: list[NoticeAckPayload] = []
    req_event = threading.Event()
    ack_event = threading.Event()

    def handle_request_time(req: TimeRequestPayload) -> str:
        received_requests.append(req)
        req_event.set()
        return "req-uuid-001"

    def handle_ack_notice(ack: NoticeAckPayload) -> None:
        received_acks.append(ack)
        ack_event.set()

    server = IpcServer(
        listener_factory=transport.listener,
        on_request_time=handle_request_time,
        on_ack_notice=handle_ack_notice,
    )
    server.start()

    client = IpcClient(connect_fn=transport.connect, auto_hello=True, hello_pid=3333)
    try:
        client.connect()
        # Drain welcome + initial status
        assert client.recv_message(timeout_sec=2.0) is not None
        assert client.recv_message(timeout_sec=2.0) is not None

        client.request_time(minutes=20, reason="need 20 more minutes")
        assert req_event.wait(timeout=2.0)
        assert received_requests == [
            TimeRequestPayload(
                kind="more_time",
                subject=None,
                minutes=20,
                reason="need 20 more minutes",
            )
        ]
        ack_reply_1 = client.recv_message(timeout_sec=2.0)
        assert ack_reply_1 is not None
        assert ack_reply_1.type == "ack_reply"
        assert ack_reply_1.payload["request_id"] == "req-uuid-001"

        client.ack_notice(
            notice_id="notice-77",
            action="acked",
            notice_version="2026-12",
        )
        assert ack_event.wait(timeout=2.0)
        assert received_acks == [
            NoticeAckPayload(
                notice_id="notice-77",
                action="acked",
                notice_version="2026-12",
            )
        ]
        ack_reply_2 = client.recv_message(timeout_sec=2.0)
        assert ack_reply_2 is not None
        assert ack_reply_2.type == "ack_reply"
        assert ack_reply_2.payload["notice_id"] == "notice-77"
        assert ack_reply_2.payload["action"] == "acked"
    finally:
        client.close()
        server.stop(timeout_sec=2.0)
        transport.close()


def test_client_disconnect_and_server_stop_clean_up_without_hanging() -> None:
    transport = LoopbackSocketTransport()
    server = IpcServer(listener_factory=transport.listener)
    server.start()

    c1 = IpcClient(connect_fn=transport.connect, auto_hello=True, hello_pid=4101)
    c2 = IpcClient(connect_fn=transport.connect, auto_hello=True, hello_pid=4102)
    try:
        c1.connect()
        c2.connect()
        _wait_until(lambda: server.client_count == 2)

        # Client 1 disconnects cleanly -> server drops it from active clients
        c1.close()
        assert c1.connected is False
        _wait_until(lambda: server.client_count == 1)

        # Server stops while client 2 is still connected -> neither side hangs
        server.stop(timeout_sec=2.0)
        assert server.client_count == 0

        drained: list[Any] = []
        while True:
            msg = c2.recv_message(timeout_sec=1.0)
            if msg is None:
                break
            drained.append(msg)
    finally:
        c1.close()
        c2.close()
        server.stop(timeout_sec=1.0)
        transport.close()


def test_client_auto_reconnect_recovers_after_transient_connect_failures() -> None:
    transport = InMemoryTransport()
    server = IpcServer(listener_factory=transport.listener)
    server.start()

    attempts = 0

    def flaky_connect(timeout_sec: float) -> Any:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise IpcTransportError("service not ready yet")
        return transport.connect(timeout_sec)

    client = IpcClient(
        connect_fn=flaky_connect,
        auto_reconnect=True,
        reconnect_initial_sec=0.01,
        reconnect_max_sec=0.05,
        auto_hello=True,
        hello_pid=5555,
    )
    try:
        client.connect()
        assert attempts == 3
        assert client.connected is True
        _wait_until(lambda: len(server.connected_hellos()) == 1)

        welcome = client.recv_message(timeout_sec=2.0)
        assert welcome is not None and welcome.type == "welcome"
    finally:
        client.close()
        server.stop(timeout_sec=2.0)
        transport.close()