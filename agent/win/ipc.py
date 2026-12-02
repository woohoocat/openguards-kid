"""Windows Named Pipe and injectable stream IPC transport for OpenGuard Kids.

Connects the LocalSystem service/engine (server) with the user-session System
Tray process (client) using newline-delimited UTF-8 JSON (protocol version 1)
over ``\\\\.\\pipe\\OpenGuardKids`` or injectable stream/loopback transports.
"""

from __future__ import annotations

import itertools
import json
import logging
import os
import queue
import socket
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from agent.core.evaluator import Notice

_log = logging.getLogger(__name__)

PIPE_NAME = r"\\.\pipe\OpenGuardKids"
IPC_PROTOCOL_VERSION = 1
MAX_IPC_FRAME_BYTES = 65_536

DEFAULT_CONNECT_TIMEOUT_SEC = 2.0
DEFAULT_RECONNECT_INITIAL_SEC = 0.25
DEFAULT_RECONNECT_MAX_SEC = 5.0

TRAY_MESSAGE_TYPES: frozenset[str] = frozenset(
    {
        "hello",
        "ping",
        "get_status",
        "request_time",
        "send_request",
        "get_requests",
        "open_child_page",
        "ack_notice",
        "child_ack",
    }
)

SERVICE_MESSAGE_TYPES: frozenset[str] = frozenset(
    {
        "welcome",
        "status",
        "notice",
        "requests",
        "child_page",
        "ack_reply",
        "error",
    }
)

ALL_MESSAGE_TYPES: frozenset[str] = TRAY_MESSAGE_TYPES | SERVICE_MESSAGE_TYPES


class IpcProtocolError(ValueError):
    """Raised when an IPC frame is malformed JSON, oversized, or invalid schema."""


class IpcTransportError(OSError):
    """Raised when the underlying IPC stream or named pipe fails."""


@dataclass(frozen=True)
class IpcMessage:
    """Structured IPC message envelope (newline-delimited UTF-8 JSON, v=1)."""

    type: str
    payload: dict[str, Any] = field(default_factory=dict)
    v: int = IPC_PROTOCOL_VERSION

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"v": self.v, "type": self.type}
        for k, val in self.payload.items():
            if k not in ("v", "type"):
                out[k] = val
        return out


@dataclass(frozen=True)
class TrayHello:
    """Handshake payload sent by the tray client upon connecting."""

    pid: int
    session_id: int | None = None
    exe_name: str | None = None


@dataclass(frozen=True)
class TimeRequestPayload:
    """Child request payload from the tray (extra time or site/app unblock)."""

    kind: str = "more_time"
    subject: str | None = None
    minutes: int | None = None
    reason: str | None = None


@dataclass(frozen=True)
class NoticeAckPayload:
    """User acknowledgement or dismissal of a notice / child disclosure."""

    notice_id: str | None = None
    action: Literal["acked", "dismissed"] = "acked"
    notice_version: str | None = None


@dataclass(frozen=True)
class StatusSnapshot:
    """Current enforcement and connectivity status broadcast to tray clients."""

    state: str
    reason: str | None = None
    effective_rem_sec: int = 0
    grace_rem_sec: int = 0
    pool_left_sec: int = 0
    quota_used_sec: int = 0
    quota_total_sec: int = 0
    connected: bool = False
    policy_stale: bool = False
    policy_version: int = 0
    needs_pairing: bool = False
    revoked: bool = False
    notices: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reason": self.reason,
            "effective_rem_sec": self.effective_rem_sec,
            "grace_rem_sec": self.grace_rem_sec,
            "pool_left_sec": self.pool_left_sec,
            "quota_used_sec": self.quota_used_sec,
            "quota_total_sec": self.quota_total_sec,
            "connected": self.connected,
            "policy_stale": self.policy_stale,
            "policy_version": self.policy_version,
            "needs_pairing": self.needs_pairing,
            "revoked": self.revoked,
            "notices": list(self.notices),
        }

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> StatusSnapshot:
        raw_notices = data.get("notices") or ()
        notices_tuple = tuple(
            dict(item) for item in raw_notices if isinstance(item, Mapping)
        )
        return cls(
            state=str(data.get("state", "allowed")),
            reason=str(data["reason"]) if data.get("reason") is not None else None,
            effective_rem_sec=int(data.get("effective_rem_sec", 0)),
            grace_rem_sec=int(data.get("grace_rem_sec", 0)),
            pool_left_sec=int(data.get("pool_left_sec", 0)),
            quota_used_sec=int(data.get("quota_used_sec", 0)),
            quota_total_sec=int(data.get("quota_total_sec", 0)),
            connected=bool(data.get("connected", False)),
            policy_stale=bool(data.get("policy_stale", False)),
            policy_version=int(data.get("policy_version", 0)),
            needs_pairing=bool(data.get("needs_pairing", False)),
            revoked=bool(data.get("revoked", False)),
            notices=notices_tuple,
        )


def notice_to_dict(
    notice: Notice,
    *,
    notice_id: str | None = None,
    source: str | None = None,
    subject: str | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    """Serialize a core ``Notice`` into an IPC wire dictionary."""
    data: dict[str, Any] = {
        "kind": notice.kind,
        "reason": notice.reason,
        "reason_code": notice.reason,
        "value": notice.value,
    }
    if notice_id is not None:
        data["id"] = notice_id
    if source is not None:
        data["source"] = source
    if subject is not None:
        data["subject"] = subject
    if ts is not None:
        data["ts"] = ts
    return data


def notice_from_dict(data: Mapping[str, Any]) -> Notice:
    """Reconstruct a core ``Notice`` from an IPC notice dictionary."""
    kind = data.get("kind")
    if not isinstance(kind, str) or not kind:
        raise IpcProtocolError("notice message missing valid 'kind'")
    raw_reason = data.get("reason") if "reason" in data else data.get("reason_code")
    if raw_reason is not None and not isinstance(raw_reason, str):
        raise IpcProtocolError("notice 'reason' must be a string or null")
    raw_value = data.get("value")
    if raw_value is not None and (
        isinstance(raw_value, bool) or not isinstance(raw_value, int)
    ):
        raise IpcProtocolError("notice 'value' must be an int or null")
    return Notice(kind=kind, reason=raw_reason, value=raw_value)


def make_hello_message(
    pid: int | None = None,
    *,
    session_id: int | None = None,
    exe_name: str | None = None,
) -> IpcMessage:
    payload: dict[str, Any] = {"pid": os.getpid() if pid is None else int(pid)}
    if session_id is not None:
        payload["session_id"] = int(session_id)
    if exe_name is not None:
        payload["exe_name"] = str(exe_name).lower()
    return IpcMessage(type="hello", payload=payload)


def make_status_message(status: StatusSnapshot | Mapping[str, Any]) -> IpcMessage:
    if isinstance(status, StatusSnapshot):
        payload = status.to_dict()
    elif isinstance(status, Mapping):
        payload = {k: v for k, v in status.items() if k not in ("v", "type")}
    else:
        raise IpcProtocolError("status must be a StatusSnapshot or mapping")
    return IpcMessage(type="status", payload=payload)


def make_notice_message(
    notice: Notice,
    *,
    notice_id: str | None = None,
    source: str | None = None,
    subject: str | None = None,
    ts: int | None = None,
) -> IpcMessage:
    return IpcMessage(
        type="notice",
        payload=notice_to_dict(
            notice,
            notice_id=notice_id,
            source=source,
            subject=subject,
            ts=ts,
        ),
    )


def make_request_time_message(
    *,
    minutes: int | None = None,
    reason: str | None = None,
    kind: str = "more_time",
    subject: str | None = None,
) -> IpcMessage:
    payload: dict[str, Any] = {"kind": kind}
    if subject is not None:
        payload["subject"] = subject
    if minutes is not None:
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes <= 0:
            raise IpcProtocolError("minutes must be a positive integer")
        payload["minutes"] = minutes
    if reason is not None:
        payload["reason"] = str(reason)
    return IpcMessage(type="request_time", payload=payload)


def make_ack_notice_message(
    *,
    notice_id: str | None = None,
    action: Literal["acked", "dismissed"] = "acked",
    notice_version: str | None = None,
) -> IpcMessage:
    if action not in ("acked", "dismissed"):
        raise IpcProtocolError("ack action must be 'acked' or 'dismissed'")
    payload: dict[str, Any] = {"action": action}
    if notice_id is not None:
        payload["notice_id"] = str(notice_id)
    if notice_version is not None:
        payload["notice_version"] = str(notice_version)
    return IpcMessage(type="ack_notice", payload=payload)


def encode_ipc_message(
    message: IpcMessage | Mapping[str, Any],
    *,
    max_bytes: int = MAX_IPC_FRAME_BYTES,
) -> bytes:
    """Encode an IPC message into a single newline-delimited UTF-8 JSON frame."""
    if isinstance(message, IpcMessage):
        raw_obj: dict[str, Any] = message.to_dict()
    elif isinstance(message, Mapping):
        raw_obj = dict(message)
        raw_obj.setdefault("v", IPC_PROTOCOL_VERSION)
    else:
        raise IpcProtocolError("message must be an IpcMessage or mapping")

    _validate_envelope(raw_obj)
    try:
        wire = (
            json.dumps(
                raw_obj,
                ensure_ascii=False,
                separators=(",", ":"),
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise IpcProtocolError(f"failed to encode IPC JSON: {type(exc).__name__}") from exc

    if len(wire) > max_bytes:
        raise IpcProtocolError(
            f"IPC frame exceeds maximum size ({len(wire)} > {max_bytes} bytes)"
        )
    return wire


def decode_ipc_message(
    frame: bytes | bytearray | memoryview | str,
    *,
    max_bytes: int = MAX_IPC_FRAME_BYTES,
) -> IpcMessage:
    """Decode and validate a single newline-delimited UTF-8 JSON IPC frame."""
    if isinstance(frame, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(frame)
        if len(raw_bytes) > max_bytes:
            raise IpcProtocolError(
                f"IPC frame exceeds maximum size ({len(raw_bytes)} > {max_bytes} bytes)"
            )
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IpcProtocolError("IPC frame is not valid UTF-8") from exc
    elif isinstance(frame, str):
        encoded_len = len(frame.encode("utf-8"))
        if encoded_len > max_bytes:
            raise IpcProtocolError(
                f"IPC frame exceeds maximum size ({encoded_len} > {max_bytes} bytes)"
            )
        text = frame
    else:
        raise IpcProtocolError("IPC frame must be bytes or str")

    stripped = text.rstrip("\r\n")
    if not stripped or "\n" in stripped or "\r" in stripped:
        raise IpcProtocolError("IPC frame must contain exactly one JSON line")

    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise IpcProtocolError("malformed JSON in IPC frame") from exc

    if not isinstance(parsed, dict):
        raise IpcProtocolError("IPC frame JSON root must be an object")

    _validate_envelope(parsed)
    version = parsed["v"]
    msg_type = parsed["type"]
    payload = {k: v for k, v in parsed.items() if k not in ("v", "type")}
    return IpcMessage(type=msg_type, payload=payload, v=version)


def _validate_envelope(obj: Mapping[str, Any]) -> None:
    version = obj.get("v")
    if isinstance(version, bool) or version != IPC_PROTOCOL_VERSION:
        raise IpcProtocolError(
            f"unsupported IPC protocol version: {version!r} (expected {IPC_PROTOCOL_VERSION})"
        )
    msg_type = obj.get("type")
    if not isinstance(msg_type, str) or msg_type not in ALL_MESSAGE_TYPES:
        raise IpcProtocolError(f"unknown or missing IPC message type: {msg_type!r}")

    if msg_type == "hello":
        pid = obj.get("pid")
        if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
            raise IpcProtocolError("hello message requires non-negative integer 'pid'")
        session_id = obj.get("session_id")
        if session_id is not None and (
            isinstance(session_id, bool)
            or not isinstance(session_id, int)
            or session_id < 0
        ):
            raise IpcProtocolError("hello 'session_id' must be a non-negative integer")
        exe_name = obj.get("exe_name")
        if exe_name is not None and not isinstance(exe_name, str):
            raise IpcProtocolError("hello 'exe_name' must be a string")
    elif msg_type == "notice":
        notice_from_dict(obj)
    elif msg_type == "status":
        state = obj.get("state")
        if not isinstance(state, str) or not state:
            raise IpcProtocolError("status message requires non-empty string 'state'")
    elif msg_type in ("request_time", "send_request"):
        kind = obj.get("kind", "more_time")
        if not isinstance(kind, str) or not kind:
            raise IpcProtocolError(f"{msg_type} requires non-empty string 'kind'")
        minutes = obj.get("minutes")
        if minutes is not None and (
            isinstance(minutes, bool) or not isinstance(minutes, int) or minutes <= 0
        ):
            raise IpcProtocolError(f"{msg_type} 'minutes' must be a positive integer")
        subject = obj.get("subject")
        if subject is not None and not isinstance(subject, str):
            raise IpcProtocolError(f"{msg_type} 'subject' must be a string or null")
        reason = obj.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise IpcProtocolError(f"{msg_type} 'reason' must be a string or null")
    elif msg_type == "ack_notice":
        action = obj.get("action", "acked")
        if action not in ("acked", "dismissed"):
            raise IpcProtocolError("ack_notice 'action' must be 'acked' or 'dismissed'")
        notice_id = obj.get("notice_id")
        if notice_id is not None and not isinstance(notice_id, str):
            raise IpcProtocolError("ack_notice 'notice_id' must be a string or null")
        notice_version = obj.get("notice_version")
        if notice_version is not None and not isinstance(notice_version, str):
            raise IpcProtocolError(
                "ack_notice 'notice_version' must be a string or null"
            )
    elif msg_type == "child_ack":
        notice_version = obj.get("notice_version")
        if not isinstance(notice_version, str) or not notice_version:
            raise IpcProtocolError("child_ack requires non-empty 'notice_version'")


# ---------------------------------------------------------------------------
# Injectable Transport Layer (Named Pipe, Socket/Loopback, In-Memory Queue)
# ---------------------------------------------------------------------------


@runtime_checkable
class IpcConnection(Protocol):
    """Bidirectional frame/line-oriented IPC connection."""

    def send_frame(self, data: bytes) -> None: ...

    def recv_frame(self, timeout_sec: float | None = None) -> bytes | None: ...

    def close(self) -> None: ...


@runtime_checkable
class IpcListener(Protocol):
    """Server-side listener accepting incoming ``IpcConnection`` instances."""

    def accept(self, timeout_sec: float | None = None) -> IpcConnection | None: ...

    def close(self) -> None: ...


class InMemoryConnection:
    """Thread-safe in-memory bidirectional connection for unit/integration tests."""

    def __init__(
        self,
        inbox: queue.Queue[bytes | None],
        outbox: queue.Queue[bytes | None],
        *,
        peer_name: str = "in-memory",
    ) -> None:
        self._inbox = inbox
        self._outbox = outbox
        self._peer_name = peer_name
        self._closed = threading.Event()
        self._close_lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    def send_frame(self, data: bytes) -> None:
        if self._closed.is_set():
            raise IpcTransportError("IPC connection is closed")
        self._outbox.put(bytes(data))

    def recv_frame(self, timeout_sec: float | None = None) -> bytes | None:
        if self._closed.is_set() and self._inbox.empty():
            return None
        try:
            if timeout_sec is None:
                item = self._inbox.get()
            else:
                item = self._inbox.get(timeout=max(timeout_sec, 0.0))
        except queue.Empty as exc:
            raise TimeoutError("timed out waiting for IPC frame") from exc
        if item is None:
            self._closed.set()
            return None
        return item

    def close(self) -> None:
        with self._close_lock:
            if self._closed.is_set():
                return
            self._closed.set()
            self._outbox.put(None)
            self._inbox.put(None)


def create_in_memory_pair() -> tuple[InMemoryConnection, InMemoryConnection]:
    """Create a connected pair of ``(client_conn, server_conn)`` in memory."""
    c2s: queue.Queue[bytes | None] = queue.Queue()
    s2c: queue.Queue[bytes | None] = queue.Queue()
    client = InMemoryConnection(inbox=s2c, outbox=c2s, peer_name="client")
    server = InMemoryConnection(inbox=c2s, outbox=s2c, peer_name="server")
    return client, server


class InMemoryTransport:
    """In-memory IPC endpoint pairing an ``IpcListener`` with client ``connect()``."""

    def __init__(self) -> None:
        self._accept_queue: queue.Queue[InMemoryConnection | None] = queue.Queue()
        self._closed = threading.Event()

    def listener(self) -> InMemoryListener:
        return InMemoryListener(self)

    def connect(self, timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC) -> InMemoryConnection:
        del timeout_sec
        if self._closed.is_set():
            raise IpcTransportError("IPC endpoint is closed")
        client_conn, server_conn = create_in_memory_pair()
        self._accept_queue.put(server_conn)
        return client_conn

    def _accept(self, timeout_sec: float | None = None) -> InMemoryConnection | None:
        if self._closed.is_set() and self._accept_queue.empty():
            return None
        try:
            if timeout_sec is None:
                conn = self._accept_queue.get()
            else:
                conn = self._accept_queue.get(timeout=max(timeout_sec, 0.0))
        except queue.Empty as exc:
            raise TimeoutError("timed out waiting for incoming IPC client") from exc
        if conn is None:
            return None
        return conn

    def close(self) -> None:
        if not self._closed.is_set():
            self._closed.set()
            self._accept_queue.put(None)


class InMemoryListener:
    """Listener adapter backed by ``InMemoryTransport``."""

    def __init__(self, transport: InMemoryTransport) -> None:
        self._transport = transport

    def accept(self, timeout_sec: float | None = None) -> IpcConnection | None:
        return self._transport._accept(timeout_sec=timeout_sec)

    def close(self) -> None:
        self._transport.close()


class SocketConnection:
    """Line-delimited connection over a Python ``socket.socket`` (AF_INET/AF_UNIX)."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._closed = threading.Event()

    def send_frame(self, data: bytes) -> None:
        if self._closed.is_set():
            raise IpcTransportError("socket connection is closed")
        with self._send_lock:
            try:
                self._sock.sendall(data)
            except OSError as exc:
                self.close()
                raise IpcTransportError(
                    f"socket send failed: {type(exc).__name__}"
                ) from exc

    def recv_frame(self, timeout_sec: float | None = None) -> bytes | None:
        with self._recv_lock:
            self._sock.settimeout(timeout_sec)
            while True:
                nl = self._buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._buf[: nl + 1])
                    del self._buf[: nl + 1]
                    return line
                if len(self._buf) > MAX_IPC_FRAME_BYTES:
                    self.close()
                    raise IpcProtocolError("IPC line exceeded MAX_IPC_FRAME_BYTES")
                if self._closed.is_set():
                    return None
                try:
                    chunk = self._sock.recv(4096)
                except TimeoutError:
                    raise
                except socket.timeout as exc:
                    raise TimeoutError("timed out reading IPC socket") from exc
                except OSError as exc:
                    self.close()
                    if self._closed.is_set():
                        return None
                    raise IpcTransportError(
                        f"socket recv failed: {type(exc).__name__}"
                    ) from exc
                if not chunk:
                    self.close()
                    if self._buf:
                        rem = bytes(self._buf)
                        self._buf.clear()
                        return rem
                    return None
                self._buf.extend(chunk)

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


class LoopbackSocketTransport:
    """Cross-platform TCP loopback transport (127.0.0.1:0) for deterministic tests."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(16)
        self._addr: tuple[str, int] = self._sock.getsockname()
        self._closed = threading.Event()

    @property
    def address(self) -> tuple[str, int]:
        return self._addr

    def listener(self) -> LoopbackSocketListener:
        return LoopbackSocketListener(self)

    def connect(self, timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC) -> SocketConnection:
        if self._closed.is_set():
            raise IpcTransportError("loopback listener is closed")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_sec)
        try:
            sock.connect(self._addr)
        except OSError as exc:
            sock.close()
            raise IpcTransportError(
                f"loopback connect failed: {type(exc).__name__}"
            ) from exc
        return SocketConnection(sock)

    def accept(self, timeout_sec: float | None = None) -> SocketConnection | None:
        if self._closed.is_set():
            return None
        self._sock.settimeout(timeout_sec)
        try:
            client_sock, _ = self._sock.accept()
        except TimeoutError:
            raise
        except socket.timeout as exc:
            raise TimeoutError("timed out accepting loopback socket") from exc
        except OSError:
            return None
        return SocketConnection(client_sock)

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        try:
            self._sock.close()
        except OSError:
            pass


class LoopbackSocketListener:
    """Listener adapter backed by ``LoopbackSocketTransport``."""

    def __init__(self, transport: LoopbackSocketTransport) -> None:
        self._transport = transport

    def accept(self, timeout_sec: float | None = None) -> IpcConnection | None:
        return self._transport.accept(timeout_sec=timeout_sec)

    def close(self) -> None:
        self._transport.close()


# ---------------------------------------------------------------------------
# Windows Named Pipe Backend (when pywin32 is available on Windows)
# ---------------------------------------------------------------------------


def _build_pipe_security_attributes() -> Any:
    """Build SECURITY_ATTRIBUTES granting SYSTEM full control and Interactive Users R/W."""
    import pywintypes  # type: ignore[import-not-found]
    import win32security  # type: ignore[import-not-found]

    sd = win32security.SECURITY_DESCRIPTOR()
    dacl = win32security.ACL()

    system_sid = win32security.ConvertStringSidToSid("S-1-5-18")
    admins_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
    interactive_sid = win32security.ConvertStringSidToSid("S-1-5-4")

    # GENERIC_ALL = 0x10000000; GENERIC_READ | GENERIC_WRITE = 0xC0000000
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, 0x10000000, system_sid)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, 0x10000000, admins_sid)
    dacl.AddAccessAllowedAce(win32security.ACL_REVISION, 0xC0000000, interactive_sid)

    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


class Win32PipeConnection:
    """Line-delimited UTF-8 connection wrapping a pywin32 named pipe handle."""

    def __init__(self, handle: Any) -> None:
        import win32file  # type: ignore[import-not-found]

        self._win32file = win32file
        self._handle = handle
        self._buf = bytearray()
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()
        self._closed = threading.Event()

    def send_frame(self, data: bytes) -> None:
        if self._closed.is_set():
            raise IpcTransportError("named pipe is closed")
        with self._send_lock:
            try:
                self._win32file.WriteFile(self._handle, data)
            except Exception as exc:
                self.close()
                raise IpcTransportError(
                    f"named pipe write failed: {type(exc).__name__}"
                ) from exc

    def recv_frame(self, timeout_sec: float | None = None) -> bytes | None:
        import win32pipe  # type: ignore[import-not-found]

        deadline = None if timeout_sec is None else time.monotonic() + max(timeout_sec, 0.0)
        with self._recv_lock:
            while True:
                nl = self._buf.find(b"\n")
                if nl != -1:
                    line = bytes(self._buf[: nl + 1])
                    del self._buf[: nl + 1]
                    return line
                if len(self._buf) > MAX_IPC_FRAME_BYTES:
                    self.close()
                    raise IpcProtocolError("IPC line exceeded MAX_IPC_FRAME_BYTES")
                if self._closed.is_set():
                    return None

                if deadline is not None:
                    while True:
                        try:
                            _, avail, _ = win32pipe.PeekNamedPipe(self._handle, 0)
                        except Exception:
                            self.close()
                            return None
                        if avail > 0:
                            break
                        if time.monotonic() >= deadline:
                            raise TimeoutError("timed out waiting for named pipe data")
                        if self._closed.is_set():
                            return None
                        time.sleep(0.01)

                try:
                    _, chunk = self._win32file.ReadFile(self._handle, 4096)
                except Exception:
                    self.close()
                    return None
                if not chunk:
                    self.close()
                    return None
                self._buf.extend(chunk)

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        try:
            self._win32file.CloseHandle(self._handle)
        except Exception:
            pass


class Win32NamedPipeListener:
    """Server listener creating instances of ``\\\\.\\pipe\\OpenGuardKids``."""

    def __init__(self, pipe_name: str = PIPE_NAME) -> None:
        import win32file  # type: ignore[import-not-found]
        import win32pipe  # type: ignore[import-not-found]

        self._win32file = win32file
        self._win32pipe = win32pipe
        self._pipe_name = pipe_name
        self._closed = threading.Event()
        self._sa = _build_pipe_security_attributes()

    def _create_instance(self) -> Any:
        return self._win32pipe.CreateNamedPipe(
            self._pipe_name,
            self._win32pipe.PIPE_ACCESS_DUPLEX,
            (
                self._win32pipe.PIPE_TYPE_BYTE
                | self._win32pipe.PIPE_READMODE_BYTE
                | self._win32pipe.PIPE_WAIT
            ),
            self._win32pipe.PIPE_UNLIMITED_INSTANCES,
            MAX_IPC_FRAME_BYTES,
            MAX_IPC_FRAME_BYTES,
            0,
            self._sa,
        )

    def accept(self, timeout_sec: float | None = None) -> IpcConnection | None:
        del timeout_sec
        if self._closed.is_set():
            return None
        try:
            handle = self._create_instance()
            self._win32pipe.ConnectNamedPipe(handle, None)
        except Exception:
            return None
        if self._closed.is_set():
            try:
                self._win32file.CloseHandle(handle)
            except Exception:
                pass
            return None
        return Win32PipeConnection(handle)

    def close(self) -> None:
        self._closed.set()


def connect_win32_named_pipe(
    pipe_name: str = PIPE_NAME,
    timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC,
) -> Win32PipeConnection:
    """Connect as a tray client to ``\\\\.\\pipe\\OpenGuardKids``."""
    import win32file  # type: ignore[import-not-found]
    import win32pipe  # type: ignore[import-not-found]

    timeout_ms = max(int(timeout_sec * 1000), 1)
    try:
        win32pipe.WaitNamedPipe(pipe_name, timeout_ms)
        handle = win32file.CreateFile(
            pipe_name,
            win32file.GENERIC_READ | win32file.GENERIC_WRITE,
            0,
            None,
            win32file.OPEN_EXISTING,
            0,
            None,
        )
    except Exception as exc:
        raise IpcTransportError(
            f"failed to connect to named pipe: {type(exc).__name__}"
        ) from exc
    return Win32PipeConnection(handle)


# ---------------------------------------------------------------------------
# Connected Client Session State
# ---------------------------------------------------------------------------


@dataclass
class ConnectedTrayClient:
    """Tracks an active tray client session on ``IpcServer``."""

    client_id: int
    conn: IpcConnection
    hello: TrayHello | None = None
    last_seen_monotonic: float = field(default_factory=time.monotonic)


# ---------------------------------------------------------------------------
# IPC Server (hosted inside the Windows Service / Engine process)
# ---------------------------------------------------------------------------


class IpcServer:
    """Multi-client IPC server hosted by the OpenGuardKids service process."""

    def __init__(
        self,
        *,
        listener_factory: Callable[[], IpcListener] | None = None,
        pipe_name: str = PIPE_NAME,
        require_hello: bool = True,
        on_hello: Callable[[TrayHello], None] | None = None,
        on_request_time: Callable[[TimeRequestPayload], Mapping[str, Any] | str | None]
        | None = None,
        on_ack_notice: Callable[[NoticeAckPayload], None] | None = None,
        on_get_status: Callable[[], StatusSnapshot | Mapping[str, Any]] | None = None,
        on_get_requests: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
        on_open_child_page: Callable[[], Mapping[str, Any]] | None = None,
    ) -> None:
        self._listener_factory = listener_factory or (
            lambda: Win32NamedPipeListener(pipe_name)
        )
        self._require_hello = require_hello
        self._on_hello = on_hello
        self._on_request_time = on_request_time
        self._on_ack_notice = on_ack_notice
        self._on_get_status = on_get_status
        self._on_get_requests = on_get_requests
        self._on_open_child_page = on_open_child_page

        self._lock = threading.RLock()
        self._listener: IpcListener | None = None
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._clients: dict[int, ConnectedTrayClient] = {}
        self._client_seq = itertools.count(1)
        self._stop_event = threading.Event()
        self._started = False

        self._latest_status: dict[str, Any] = StatusSnapshot(state="allowed").to_dict()
        self._last_tray_activity_mono: float | None = None

    @property
    def client_count(self) -> int:
        with self._lock:
            return len(self._clients)

    @property
    def last_tray_activity_monotonic(self) -> float | None:
        with self._lock:
            return self._last_tray_activity_mono

    def connected_hellos(self) -> list[TrayHello]:
        with self._lock:
            return [
                c.hello for c in self._clients.values() if c.hello is not None
            ]

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._stop_event.clear()
            self._listener = self._listener_factory()
            self._started = True
            self._accept_thread = threading.Thread(
                target=self._accept_loop,
                name="ogk-ipc-accept",
                daemon=True,
            )
            self._accept_thread.start()

    def stop(self, timeout_sec: float = 2.0) -> None:
        with self._lock:
            if not self._started:
                return
            self._started = False
            self._stop_event.set()
            listener = self._listener
            self._listener = None
            clients = list(self._clients.values())
            self._clients.clear()
            threads = list(self._client_threads)
            self._client_threads.clear()
            accept_thread = self._accept_thread
            self._accept_thread = None

        if listener is not None:
            try:
                listener.close()
            except Exception:
                pass

        for client in clients:
            try:
                client.conn.close()
            except Exception:
                pass

        deadline = time.monotonic() + max(timeout_sec, 0.0)
        if accept_thread is not None and accept_thread.is_alive():
            rem = max(deadline - time.monotonic(), 0.0)
            accept_thread.join(timeout=rem)

        for thread in threads:
            if thread.is_alive():
                rem = max(deadline - time.monotonic(), 0.0)
                thread.join(timeout=rem)

    def publish_status(self, status: StatusSnapshot | Mapping[str, Any]) -> int:
        """Cache and broadcast a ``status`` snapshot to all connected tray clients."""
        msg = make_status_message(status)
        wire = encode_ipc_message(msg)
        with self._lock:
            self._latest_status = dict(msg.payload)
        return self._broadcast_wire(wire)

    def broadcast_notice(
        self,
        notice: Notice,
        *,
        notice_id: str | None = None,
        source: str | None = None,
        subject: str | None = None,
        ts: int | None = None,
    ) -> int:
        """Push a ``notice`` frame to all connected tray clients."""
        msg = make_notice_message(
            notice,
            notice_id=notice_id,
            source=source,
            subject=subject,
            ts=ts,
        )
        wire = encode_ipc_message(msg)
        return self._broadcast_wire(wire)

    def _broadcast_wire(self, wire: bytes) -> int:
        with self._lock:
            clients = list(self._clients.values())

        delivered = 0
        dead_ids: list[int] = []
        for client in clients:
            if self._require_hello and client.hello is None:
                continue
            try:
                client.conn.send_frame(wire)
                delivered += 1
            except Exception:
                dead_ids.append(client.client_id)

        for cid in dead_ids:
            self._drop_client(cid)
        return delivered

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            listener = self._listener
            if listener is None:
                return
            try:
                conn = listener.accept(timeout_sec=0.2)
            except TimeoutError:
                continue
            except Exception as exc:
                if not self._stop_event.is_set():
                    _log.warning("IPC accept error: %s", type(exc).__name__)
                return

            if conn is None:
                if self._stop_event.is_set():
                    return
                continue

            client_id = next(self._client_seq)
            session = ConnectedTrayClient(client_id=client_id, conn=conn)
            thread = threading.Thread(
                target=self._client_loop,
                args=(session,),
                name=f"ogk-ipc-client-{client_id}",
                daemon=True,
            )
            with self._lock:
                if self._stop_event.is_set():
                    conn.close()
                    return
                self._clients[client_id] = session
                self._client_threads.append(thread)
            thread.start()

    def _drop_client(self, client_id: int) -> None:
        with self._lock:
            session = self._clients.pop(client_id, None)
        if session is not None:
            try:
                session.conn.close()
            except Exception:
                pass

    def _send_to_client(self, session: ConnectedTrayClient, msg: IpcMessage) -> bool:
        try:
            session.conn.send_frame(encode_ipc_message(msg))
            return True
        except Exception:
            self._drop_client(session.client_id)
            return False

    def _client_loop(self, session: ConnectedTrayClient) -> None:
        try:
            while not self._stop_event.is_set():
                try:
                    raw_frame = session.conn.recv_frame(timeout_sec=0.25)
                except TimeoutError:
                    continue
                except IpcProtocolError as exc:
                    _log.warning("IPC frame protocol error: %s", type(exc).__name__)
                    self._send_to_client(
                        session,
                        IpcMessage(
                            type="error",
                            payload={"code": "protocol_error", "message": str(exc)},
                        ),
                    )
                    break
                except Exception:
                    break

                if raw_frame is None:
                    break

                try:
                    msg = decode_ipc_message(raw_frame)
                except IpcProtocolError as exc:
                    _log.warning("IPC decode error: %s", type(exc).__name__)
                    self._send_to_client(
                        session,
                        IpcMessage(
                            type="error",
                            payload={"code": "protocol_error", "message": str(exc)},
                        ),
                    )
                    break

                now_mono = time.monotonic()
                session.last_seen_monotonic = now_mono
                with self._lock:
                    self._last_tray_activity_mono = now_mono

                if not self._handle_client_message(session, msg):
                    break
        finally:
            self._drop_client(session.client_id)

    def _handle_client_message(
        self, session: ConnectedTrayClient, msg: IpcMessage
    ) -> bool:
        if msg.type == "hello":
            hello = TrayHello(
                pid=int(msg.payload["pid"]),
                session_id=(
                    int(msg.payload["session_id"])
                    if msg.payload.get("session_id") is not None
                    else None
                ),
                exe_name=(
                    str(msg.payload["exe_name"])
                    if msg.payload.get("exe_name") is not None
                    else None
                ),
            )
            session.hello = hello
            if self._on_hello is not None:
                try:
                    self._on_hello(hello)
                except Exception as exc:
                    _log.error("IPC on_hello callback failed: %s", type(exc).__name__)

            self._send_to_client(
                session,
                IpcMessage(
                    type="welcome",
                    payload={"client_id": session.client_id, "v": IPC_PROTOCOL_VERSION},
                ),
            )
            status_payload = self._current_status_payload()
            self._send_to_client(session, make_status_message(status_payload))
            return True

        if self._require_hello and session.hello is None:
            self._send_to_client(
                session,
                IpcMessage(
                    type="error",
                    payload={
                        "code": "handshake_required",
                        "message": "hello must be sent before other messages",
                    },
                ),
            )
            return False

        if msg.type == "ping":
            status_payload = self._current_status_payload()
            self._send_to_client(session, make_status_message(status_payload))
            return True

        if msg.type == "get_status":
            status_payload = self._current_status_payload()
            self._send_to_client(session, make_status_message(status_payload))
            return True

        if msg.type in ("request_time", "send_request"):
            req = TimeRequestPayload(
                kind=str(msg.payload.get("kind", "more_time")),
                subject=(
                    str(msg.payload["subject"])
                    if msg.payload.get("subject") is not None
                    else None
                ),
                minutes=(
                    int(msg.payload["minutes"])
                    if msg.payload.get("minutes") is not None
                    else None
                ),
                reason=(
                    str(msg.payload["reason"])
                    if msg.payload.get("reason") is not None
                    else None
                ),
            )
            reply_payload: dict[str, Any] = {"ok": True, "kind": req.kind}
            if self._on_request_time is not None:
                try:
                    res = self._on_request_time(req)
                    if isinstance(res, str):
                        reply_payload["request_id"] = res
                    elif isinstance(res, Mapping):
                        reply_payload.update(res)
                except Exception as exc:
                    _log.error(
                        "IPC on_request_time callback failed: %s", type(exc).__name__
                    )
                    self._send_to_client(
                        session,
                        IpcMessage(
                            type="error",
                            payload={
                                "code": "request_failed",
                                "message": type(exc).__name__,
                            },
                        ),
                    )
                    return True
            self._send_to_client(
                session, IpcMessage(type="ack_reply", payload=reply_payload)
            )
            return True

        if msg.type in ("ack_notice", "child_ack"):
            ack_payload = NoticeAckPayload(
                notice_id=(
                    str(msg.payload["notice_id"])
                    if msg.payload.get("notice_id") is not None
                    else None
                ),
                action=(
                    "dismissed"
                    if msg.payload.get("action") == "dismissed"
                    else "acked"
                ),
                notice_version=(
                    str(msg.payload["notice_version"])
                    if msg.payload.get("notice_version") is not None
                    else None
                ),
            )
            if self._on_ack_notice is not None:
                try:
                    self._on_ack_notice(ack_payload)
                except Exception as exc:
                    _log.error(
                        "IPC on_ack_notice callback failed: %s", type(exc).__name__
                    )
            self._send_to_client(
                session,
                IpcMessage(
                    type="ack_reply",
                    payload={
                        "ok": True,
                        "action": ack_payload.action,
                        "notice_id": ack_payload.notice_id,
                    },
                ),
            )
            return True

        if msg.type == "get_requests":
            items: list[dict[str, Any]] = []
            if self._on_get_requests is not None:
                try:
                    items = [dict(r) for r in self._on_get_requests()]
                except Exception as exc:
                    _log.error(
                        "IPC on_get_requests callback failed: %s", type(exc).__name__
                    )
            self._send_to_client(
                session, IpcMessage(type="requests", payload={"items": items})
            )
            return True

        if msg.type == "open_child_page":
            if self._on_open_child_page is None:
                self._send_to_client(
                    session,
                    IpcMessage(
                        type="error",
                        payload={"code": "offline", "message": "child page unavailable"},
                    ),
                )
                return True
            try:
                page_info = dict(self._on_open_child_page())
            except Exception as exc:
                self._send_to_client(
                    session,
                    IpcMessage(
                        type="error",
                        payload={"code": "offline", "message": type(exc).__name__},
                    ),
                )
                return True
            self._send_to_client(
                session, IpcMessage(type="child_page", payload=page_info)
            )
            return True

        return True

    def _current_status_payload(self) -> dict[str, Any]:
        if self._on_get_status is not None:
            try:
                latest = self._on_get_status()
                msg = make_status_message(latest)
                with self._lock:
                    self._latest_status = dict(msg.payload)
                return dict(msg.payload)
            except Exception as exc:
                _log.error("IPC on_get_status callback failed: %s", type(exc).__name__)
        with self._lock:
            return dict(self._latest_status)


# ---------------------------------------------------------------------------
# IPC Client (hosted inside the user-session System Tray process)
# ---------------------------------------------------------------------------


class IpcClient:
    """Tray-side IPC client with handshake, push receiver, and auto-reconnect."""

    def __init__(
        self,
        *,
        connect_fn: Callable[[float], IpcConnection] | None = None,
        pipe_name: str = PIPE_NAME,
        connect_timeout_sec: float = DEFAULT_CONNECT_TIMEOUT_SEC,
        auto_reconnect: bool = False,
        reconnect_initial_sec: float = DEFAULT_RECONNECT_INITIAL_SEC,
        reconnect_max_sec: float = DEFAULT_RECONNECT_MAX_SEC,
        auto_hello: bool = False,
        hello_pid: int | None = None,
        hello_session_id: int | None = None,
        hello_exe_name: str | None = None,
        on_status: Callable[[StatusSnapshot], None] | None = None,
        on_notice: Callable[[Notice, dict[str, Any]], None] | None = None,
    ) -> None:
        self._connect_fn = connect_fn or (
            lambda timeout: connect_win32_named_pipe(pipe_name, timeout_sec=timeout)
        )
        self._connect_timeout_sec = connect_timeout_sec
        self._auto_reconnect = auto_reconnect
        self._reconnect_initial_sec = max(reconnect_initial_sec, 0.01)
        self._reconnect_max_sec = max(reconnect_max_sec, self._reconnect_initial_sec)
        self._auto_hello = auto_hello
        self._hello_pid = os.getpid() if hello_pid is None else hello_pid
        self._hello_session_id = hello_session_id
        self._hello_exe_name = hello_exe_name
        self._on_status = on_status
        self._on_notice = on_notice

        self._lock = threading.RLock()
        self._conn: IpcConnection | None = None
        self._closed = threading.Event()
        self._backoff_sec = self._reconnect_initial_sec
        self._latest_status: StatusSnapshot | None = None

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._conn is not None and not self._closed.is_set()

    @property
    def latest_status(self) -> StatusSnapshot | None:
        with self._lock:
            return self._latest_status

    def connect(self) -> None:
        """Open a connection to the service IPC endpoint (with optional backoff retry)."""
        self._closed.clear()
        backoff = self._reconnect_initial_sec

        while not self._closed.is_set():
            with self._lock:
                if self._conn is not None:
                    return
            try:
                conn = self._connect_fn(self._connect_timeout_sec)
            except Exception as exc:
                if not self._auto_reconnect or self._closed.is_set():
                    raise IpcTransportError(
                        f"IPC connect failed: {type(exc).__name__}"
                    ) from exc
                self._closed.wait(timeout=backoff)
                backoff = min(backoff * 2.0, self._reconnect_max_sec)
                continue

            with self._lock:
                if self._closed.is_set():
                    conn.close()
                    raise IpcTransportError("IPC client closed during connect")
                self._conn = conn
                self._backoff_sec = self._reconnect_initial_sec

            if self._auto_hello:
                self.send_hello(
                    pid=self._hello_pid,
                    session_id=self._hello_session_id,
                    exe_name=self._hello_exe_name,
                )
            return

    def close(self) -> None:
        """Close the client connection and prevent further reconnect attempts."""
        self._closed.set()
        with self._lock:
            conn = self._conn
            self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def send_message(self, message: IpcMessage | Mapping[str, Any]) -> None:
        """Encode and send a single IPC message frame."""
        wire = encode_ipc_message(message)
        conn = self._ensure_connected()
        try:
            conn.send_frame(wire)
        except Exception as exc:
            self._drop_connection(conn)
            if self._auto_reconnect and not self._closed.is_set():
                conn = self._ensure_connected()
                conn.send_frame(wire)
                return
            raise IpcTransportError(
                f"IPC send failed: {type(exc).__name__}"
            ) from exc

    def send_hello(
        self,
        pid: int | None = None,
        *,
        session_id: int | None = None,
        exe_name: str | None = None,
    ) -> None:
        """Send the ``hello`` handshake frame to the service."""
        effective_pid = self._hello_pid if pid is None else pid
        effective_sid = self._hello_session_id if session_id is None else session_id
        effective_exe = self._hello_exe_name if exe_name is None else exe_name
        self.send_message(
            make_hello_message(
                pid=effective_pid,
                session_id=effective_sid,
                exe_name=effective_exe,
            )
        )

    def ping(self) -> None:
        """Send a ``ping`` keepalive frame."""
        self.send_message(IpcMessage(type="ping"))

    def request_status(self) -> None:
        """Request an immediate ``status`` snapshot from the service."""
        self.send_message(IpcMessage(type="get_status"))

    def request_time(
        self,
        *,
        minutes: int | None = None,
        reason: str | None = None,
        kind: str = "more_time",
        subject: str | None = None,
    ) -> None:
        """Send a ``request_time`` message from the child tray."""
        self.send_message(
            make_request_time_message(
                minutes=minutes,
                reason=reason,
                kind=kind,
                subject=subject,
            )
        )

    def ack_notice(
        self,
        *,
        notice_id: str | None = None,
        action: Literal["acked", "dismissed"] = "acked",
        notice_version: str | None = None,
    ) -> None:
        """Send an ``ack_notice`` acknowledgement/dismissal to the service."""
        self.send_message(
            make_ack_notice_message(
                notice_id=notice_id,
                action=action,
                notice_version=notice_version,
            )
        )

    def recv_message(self, timeout_sec: float | None = None) -> IpcMessage | None:
        """Receive and decode the next IPC message from the service.

        Returns ``None`` on clean EOF when ``auto_reconnect`` is disabled.
        Raises ``TimeoutError`` if ``timeout_sec`` elapses with no message.
        """
        deadline = (
            None if timeout_sec is None else time.monotonic() + max(timeout_sec, 0.0)
        )

        while not self._closed.is_set():
            conn = self._ensure_connected()
            rem = (
                None
                if deadline is None
                else max(deadline - time.monotonic(), 0.0)
            )
            try:
                raw_frame = conn.recv_frame(timeout_sec=rem)
            except TimeoutError:
                raise
            except Exception as exc:
                self._drop_connection(conn)
                if self._auto_reconnect and not self._closed.is_set():
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("timed out reconnecting IPC client") from exc
                    continue
                raise IpcTransportError(
                    f"IPC receive failed: {type(exc).__name__}"
                ) from exc

            if raw_frame is None:
                self._drop_connection(conn)
                if self._auto_reconnect and not self._closed.is_set():
                    if deadline is not None and time.monotonic() >= deadline:
                        raise TimeoutError("timed out reconnecting IPC client")
                    continue
                return None

            msg = decode_ipc_message(raw_frame)
            self._dispatch_incoming(msg)
            return msg

        return None

    def _ensure_connected(self) -> IpcConnection:
        with self._lock:
            if self._closed.is_set():
                raise IpcTransportError("IPC client is closed")
            if self._conn is not None:
                return self._conn
        self.connect()
        with self._lock:
            if self._conn is None:
                raise IpcTransportError("IPC client not connected")
            return self._conn

    def _drop_connection(self, conn: IpcConnection) -> None:
        with self._lock:
            if self._conn is conn:
                self._conn = None
        try:
            conn.close()
        except Exception:
            pass

    def _dispatch_incoming(self, msg: IpcMessage) -> None:
        if msg.type == "status":
            snap = StatusSnapshot.from_mapping(msg.payload)
            with self._lock:
                self._latest_status = snap
            if self._on_status is not None:
                self._on_status(snap)
        elif msg.type == "notice":
            notice = notice_from_dict(msg.payload)
            if self._on_notice is not None:
                self._on_notice(notice, dict(msg.payload))


__all__ = [
    "ALL_MESSAGE_TYPES",
    "DEFAULT_CONNECT_TIMEOUT_SEC",
    "DEFAULT_RECONNECT_INITIAL_SEC",
    "DEFAULT_RECONNECT_MAX_SEC",
    "IPC_PROTOCOL_VERSION",
    "InMemoryConnection",
    "InMemoryListener",
    "InMemoryTransport",
    "IpcClient",
    "IpcConnection",
    "IpcListener",
    "IpcMessage",
    "IpcProtocolError",
    "IpcServer",
    "IpcTransportError",
    "LoopbackSocketListener",
    "LoopbackSocketTransport",
    "MAX_IPC_FRAME_BYTES",
    "NoticeAckPayload",
    "PIPE_NAME",
    "SERVICE_MESSAGE_TYPES",
    "SocketConnection",
    "StatusSnapshot",
    "TRAY_MESSAGE_TYPES",
    "TimeRequestPayload",
    "TrayHello",
    "Win32NamedPipeListener",
    "Win32PipeConnection",
    "connect_win32_named_pipe",
    "create_in_memory_pair",
    "decode_ipc_message",
    "encode_ipc_message",
    "make_ack_notice_message",
    "make_hello_message",
    "make_notice_message",
    "make_request_time_message",
    "make_status_message",
    "notice_from_dict",
    "notice_to_dict",
]