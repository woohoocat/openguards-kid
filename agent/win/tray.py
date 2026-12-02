"""User-session System Tray controller and view-model for OpenGuard Kids.

Communicates with the LocalSystem service over ``agent.win.ipc.IpcClient`` using
newline-delimited UTF-8 JSON (protocol v1), maintains deterministic tray state,
and exposes injectable callbacks so desktop UI and headless tests share one
controller without requiring a live Windows notification icon.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Literal
from urllib.parse import urlparse

from agent.core.evaluator import Notice
from agent.win.ipc import (
    DEFAULT_CONNECT_TIMEOUT_SEC,
    DEFAULT_RECONNECT_INITIAL_SEC,
    DEFAULT_RECONNECT_MAX_SEC,
    PIPE_NAME,
    IpcClient,
    IpcMessage,
    IpcProtocolError,
    IpcTransportError,
    StatusSnapshot,
    notice_from_dict,
)

_log = logging.getLogger(__name__)

DEFAULT_TRAY_PING_INTERVAL_SEC = 15.0
DEFAULT_TRAY_RECV_TIMEOUT_SEC = 0.25
MAX_ACTIVE_NOTICES = 50


@dataclass(frozen=True)
class TrayNoticeItem:
    """View-model record for an active/pending notice received from the service."""

    notice: Notice
    notice_id: str | None = None
    source: str | None = None
    subject: str | None = None
    ts: int | None = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> TrayNoticeItem:
        notice = notice_from_dict(payload)
        raw_id = payload.get("id") if "id" in payload else payload.get("notice_id")
        raw_source = payload.get("source")
        raw_subject = payload.get("subject")
        raw_ts = payload.get("ts")
        return cls(
            notice=notice,
            notice_id=str(raw_id) if raw_id is not None else None,
            source=str(raw_source) if raw_source is not None else None,
            subject=str(raw_subject) if raw_subject is not None else None,
            ts=int(raw_ts) if isinstance(raw_ts, int) and not isinstance(raw_ts, bool) else None,
        )


@dataclass(frozen=True)
class TrayState:
    """Immutable snapshot of the System Tray controller state."""

    running: bool = False
    connected: bool = False
    status: StatusSnapshot | None = None
    notices: tuple[TrayNoticeItem, ...] = field(default_factory=tuple)
    last_error: str | None = None
    last_ack_reply: dict[str, Any] | None = None
    last_requests: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    last_child_page: dict[str, Any] | None = None


def _normalize_ack_action(action: str) -> Literal["acked", "dismissed"]:
    normalized = action.strip().lower()
    if normalized in ("ack", "acked"):
        return "acked"
    if normalized in ("dismiss", "dismissed"):
        return "dismissed"
    raise ValueError(f"unsupported notice ack action: {action!r}")


def _extract_allowed_host(
    server_url: str | None = None,
    allowed_host: str | None = None,
) -> str | None:
    if allowed_host is not None:
        raw = allowed_host.strip().lower().rstrip(".")
        if not raw:
            raise ValueError("allowed_host must not be empty")
        if "://" in raw:
            parsed = urlparse(raw)
            if not parsed.hostname:
                raise ValueError("invalid allowed_host URL")
            return parsed.hostname.lower().rstrip(".")
        return raw
    if server_url is not None:
        parsed = urlparse(server_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("server_url must be a valid http(s) URL")
        return parsed.hostname.lower().rstrip(".")
    return None


def _validate_child_page_url(url: object, expected_host: str | None) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("invalid_child_page_url")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("invalid_child_page_url")
    host = parsed.hostname.lower().rstrip(".")
    if expected_host is not None and host != expected_host:
        raise ValueError("child_page_host_mismatch")
    return url.strip()


class TrayController:
    """Headless-safe System Tray client/controller backed by ``IpcClient``."""

    def __init__(
        self,
        *,
        ipc_client: IpcClient | None = None,
        client_factory: Callable[[], IpcClient] | None = None,
        pipe_name: str = PIPE_NAME,
        server_url: str | None = None,
        allowed_host: str | None = None,
        pid: int | None = None,
        session_id: int | None = None,
        exe_name: str | None = None,
        ping_interval_sec: float = DEFAULT_TRAY_PING_INTERVAL_SEC,
        recv_timeout_sec: float = DEFAULT_TRAY_RECV_TIMEOUT_SEC,
        auto_reconnect: bool = True,
        on_status_changed: Callable[[StatusSnapshot], None] | None = None,
        on_notice: Callable[[TrayNoticeItem], None] | None = None,
        on_state_changed: Callable[[TrayState], None] | None = None,
        on_child_page: Callable[[dict[str, Any]], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        if ipc_client is not None and client_factory is not None:
            raise ValueError("specify at most one of ipc_client or client_factory")
        if server_url is not None and allowed_host is not None:
            raise ValueError("specify at most one of server_url or allowed_host")

        self._allowed_host = _extract_allowed_host(
            server_url=server_url,
            allowed_host=allowed_host,
        )
        self._pid = os.getpid() if pid is None else int(pid)
        self._session_id = session_id
        self._exe_name = exe_name
        self._ping_interval_sec = max(float(ping_interval_sec), 0.05)
        self._recv_timeout_sec = max(float(recv_timeout_sec), 0.01)

        if ipc_client is not None:
            self._client_factory: Callable[[], IpcClient] = lambda: ipc_client
        elif client_factory is not None:
            self._client_factory = client_factory
        else:
            self._client_factory = lambda: IpcClient(
                pipe_name=pipe_name,
                connect_timeout_sec=DEFAULT_CONNECT_TIMEOUT_SEC,
                auto_reconnect=auto_reconnect,
                reconnect_initial_sec=DEFAULT_RECONNECT_INITIAL_SEC,
                reconnect_max_sec=DEFAULT_RECONNECT_MAX_SEC,
                auto_hello=False,
                hello_pid=self._pid,
                hello_session_id=self._session_id,
                hello_exe_name=self._exe_name,
            )

        self._on_status_changed = on_status_changed
        self._on_notice = on_notice
        self._on_state_changed = on_state_changed
        self._on_child_page = on_child_page
        self._on_error = on_error

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._client: IpcClient | None = None
        self._worker_thread: threading.Thread | None = None
        self._state = TrayState()
        self._last_ping_mono: float = 0.0

    @property
    def state(self) -> TrayState:
        """Return the latest immutable ``TrayState`` snapshot."""
        with self._lock:
            return self._state

    @property
    def running(self) -> bool:
        with self._lock:
            return self._state.running

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._state.connected

    @property
    def allowed_host(self) -> str | None:
        return self._allowed_host

    def start(self) -> None:
        """Connect to the service IPC endpoint, send ``hello``, and start receiving."""
        with self._lock:
            if self._state.running:
                return
            self._stop_event.clear()
            client = self._client_factory()
            self._client = client

        try:
            client.connect()
            client.send_hello(
                pid=self._pid,
                session_id=self._session_id,
                exe_name=self._exe_name,
            )
        except Exception as exc:
            err_name = type(exc).__name__
            _log.warning("Tray IPC startup failed: %s", err_name)
            try:
                client.close()
            except Exception:
                pass
            with self._lock:
                self._client = None
                self._state = replace(
                    self._state,
                    running=False,
                    connected=False,
                    last_error=err_name,
                )
                snapshot = self._state
            self._fire_error(err_name)
            self._fire_state_changed(snapshot)
            raise

        with self._lock:
            self._last_ping_mono = time.monotonic()
            self._state = replace(
                self._state,
                running=True,
                connected=True,
                last_error=None,
            )
            snapshot = self._state
            thread = threading.Thread(
                target=self._run_loop,
                args=(client,),
                name="ogk-tray-ipc",
                daemon=True,
            )
            self._worker_thread = thread

        self._fire_state_changed(snapshot)
        thread.start()

    def stop(self, timeout_sec: float = 2.0) -> None:
        """Stop the background receive loop and close the IPC client cleanly."""
        with self._lock:
            was_running = self._state.running
            self._stop_event.set()
            client = self._client
            self._client = None
            thread = self._worker_thread
            self._worker_thread = None
            self._state = replace(
                self._state,
                running=False,
                connected=False,
            )
            snapshot = self._state

        if client is not None:
            try:
                client.close()
            except Exception:
                pass

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=max(timeout_sec, 0.0))

        if was_running:
            self._fire_state_changed(snapshot)

    def send_hello(self) -> None:
        """Explicitly re-send the ``hello`` handshake frame."""
        client = self._require_client()
        try:
            client.send_hello(
                pid=self._pid,
                session_id=self._session_id,
                exe_name=self._exe_name,
            )
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def ping(self) -> None:
        """Send a ``ping`` liveness heartbeat to the service."""
        client = self._require_client()
        try:
            client.ping()
            with self._lock:
                self._last_ping_mono = time.monotonic()
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def request_status(self) -> None:
        """Request an immediate ``status`` snapshot from the service."""
        client = self._require_client()
        try:
            client.request_status()
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def request_time(
        self,
        minutes: int | None = None,
        reason: str | None = None,
        *,
        kind: str = "more_time",
        subject: str | None = None,
    ) -> None:
        """Send a child request for extra time or site/app unblock."""
        client = self._require_client()
        try:
            client.request_time(
                minutes=minutes,
                reason=reason,
                kind=kind,
                subject=subject,
            )
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def ack_notice(
        self,
        notice_id: str | None = None,
        *,
        action: str = "ack",
        notice_version: str | None = None,
    ) -> None:
        """Acknowledge or dismiss a notice and remove it from active tray notices."""
        wire_action = _normalize_ack_action(action)
        client = self._require_client()
        try:
            client.ack_notice(
                notice_id=notice_id,
                action=wire_action,
                notice_version=notice_version,
            )
        except Exception as exc:
            self._record_transport_error(exc)
            raise

        state_changed = False
        with self._lock:
            self._state = replace(self._state, connected=True, last_error=None)
            if notice_id is not None:
                filtered = tuple(
                    item for item in self._state.notices if item.notice_id != notice_id
                )
                if len(filtered) != len(self._state.notices):
                    self._state = replace(self._state, notices=filtered)
            snapshot = self._state
            state_changed = True

        if state_changed:
            self._fire_state_changed(snapshot)

    def clear_notices(self) -> None:
        """Clear all locally cached notices from the tray view-model."""
        with self._lock:
            if not self._state.notices:
                return
            self._state = replace(self._state, notices=())
            snapshot = self._state
        self._fire_state_changed(snapshot)

    def send_child_ack(self, notice_version: str) -> None:
        """Send local child disclosure acknowledgement (recorded locally by service)."""
        if not notice_version:
            raise ValueError("notice_version must be non-empty")
        client = self._require_client()
        try:
            client.send_message(
                IpcMessage(
                    type="child_ack",
                    payload={"notice_version": str(notice_version)},
                )
            )
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def request_requests_list(self) -> None:
        """Ask the service for the child's recent request rows."""
        client = self._require_client()
        try:
            client.send_message(IpcMessage(type="get_requests"))
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def open_child_page(self) -> None:
        """Ask the service for a one-time child-view ticket URL."""
        if self._allowed_host is None:
            err_code = "missing_allowed_host"
            with self._lock:
                self._state = replace(self._state, last_error=err_code)
                snapshot = self._state
            self._fire_error(err_code)
            self._fire_state_changed(snapshot)
            raise ValueError(err_code)

        client = self._require_client()
        try:
            client.send_message(IpcMessage(type="open_child_page"))
            self._mark_connected()
        except Exception as exc:
            self._record_transport_error(exc)
            raise

    def handle_incoming_message(self, msg: IpcMessage) -> None:
        """Process a single decoded ``IpcMessage`` from the service deterministically."""
        status_to_notify: StatusSnapshot | None = None
        notice_to_notify: TrayNoticeItem | None = None
        page_to_notify: dict[str, Any] | None = None
        error_to_notify: str | None = None
        state_snapshot: TrayState | None = None

        with self._lock:
            if msg.type == "welcome":
                self._state = replace(
                    self._state,
                    connected=True,
                    last_error=None,
                )
                state_snapshot = self._state

            elif msg.type == "status":
                snap = StatusSnapshot.from_mapping(msg.payload)
                self._state = replace(
                    self._state,
                    connected=True,
                    status=snap,
                    last_error=None,
                )
                status_to_notify = snap
                state_snapshot = self._state

            elif msg.type == "notice":
                item = TrayNoticeItem.from_payload(msg.payload)
                updated_notices = self._merge_notice(self._state.notices, item)
                self._state = replace(
                    self._state,
                    connected=True,
                    notices=updated_notices,
                    last_error=None,
                )
                notice_to_notify = item
                state_snapshot = self._state

            elif msg.type == "ack_reply":
                self._state = replace(
                    self._state,
                    connected=True,
                    last_ack_reply=dict(msg.payload),
                    last_error=None,
                )
                state_snapshot = self._state

            elif msg.type == "requests":
                raw_items = msg.payload.get("items") or ()
                items_tuple = tuple(
                    dict(entry) for entry in raw_items if isinstance(entry, Mapping)
                )
                self._state = replace(
                    self._state,
                    connected=True,
                    last_requests=items_tuple,
                    last_error=None,
                )
                state_snapshot = self._state

            elif msg.type == "child_page":
                page_dict = dict(msg.payload)
                try:
                    page_dict["url"] = _validate_child_page_url(
                        page_dict.get("url"),
                        self._allowed_host,
                    )
                except ValueError as exc:
                    err_code = str(exc) or "invalid_child_page_url"
                    _log.warning("Rejected child_page ticket URL: %s", err_code)
                    self._state = replace(
                        self._state,
                        connected=True,
                        last_error=err_code,
                    )
                    error_to_notify = err_code
                    state_snapshot = self._state
                else:
                    self._state = replace(
                        self._state,
                        connected=True,
                        last_child_page=page_dict,
                        last_error=None,
                    )
                    page_to_notify = page_dict
                    state_snapshot = self._state

            elif msg.type == "error":
                err_code = str(msg.payload.get("code") or "ipc_error")
                self._state = replace(
                    self._state,
                    connected=True,
                    last_error=err_code,
                )
                error_to_notify = err_code
                state_snapshot = self._state

        if status_to_notify is not None:
            self._fire_status_changed(status_to_notify)
        if notice_to_notify is not None:
            self._fire_notice(notice_to_notify)
        if page_to_notify is not None:
            self._fire_child_page(page_to_notify)
        if error_to_notify is not None:
            self._fire_error(error_to_notify)
        if state_snapshot is not None:
            self._fire_state_changed(state_snapshot)

    @staticmethod
    def _merge_notice(
        existing: tuple[TrayNoticeItem, ...], incoming: TrayNoticeItem
    ) -> tuple[TrayNoticeItem, ...]:
        if incoming.notice_id is not None:
            kept = [n for n in existing if n.notice_id != incoming.notice_id]
        else:
            kept = list(existing)
        kept.append(incoming)
        if len(kept) > MAX_ACTIVE_NOTICES:
            kept = kept[-MAX_ACTIVE_NOTICES:]
        return tuple(kept)

    def _require_client(self) -> IpcClient:
        with self._lock:
            if self._client is None:
                raise IpcTransportError("tray IPC client is not started")
            return self._client

    def _mark_connected(self) -> None:
        with self._lock:
            if self._state.connected and self._state.last_error is None:
                return
            self._state = replace(self._state, connected=True, last_error=None)
            snapshot = self._state
        self._fire_state_changed(snapshot)

    def _record_transport_error(self, exc: Exception) -> None:
        err_name = type(exc).__name__
        _log.warning("Tray IPC transport error: %s", err_name)
        with self._lock:
            self._state = replace(
                self._state,
                connected=False,
                last_error=err_name,
            )
            snapshot = self._state
        self._fire_error(err_name)
        self._fire_state_changed(snapshot)

    def _run_loop(self, client: IpcClient) -> None:
        while not self._stop_event.is_set():
            now_mono = time.monotonic()
            with self._lock:
                ping_due = (now_mono - self._last_ping_mono) >= self._ping_interval_sec
            if ping_due:
                try:
                    client.ping()
                    with self._lock:
                        self._last_ping_mono = time.monotonic()
                except Exception as exc:
                    if self._stop_event.is_set():
                        break
                    self._record_transport_error(exc)
                    self._stop_event.wait(timeout=self._recv_timeout_sec)
                    continue

            try:
                msg = client.recv_message(timeout_sec=self._recv_timeout_sec)
            except TimeoutError:
                continue
            except IpcProtocolError as exc:
                if self._stop_event.is_set():
                    break
                self._record_transport_error(exc)
                self._stop_event.wait(timeout=self._recv_timeout_sec)
                continue
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                self._record_transport_error(exc)
                self._stop_event.wait(timeout=self._recv_timeout_sec)
                continue

            if msg is None:
                if self._stop_event.is_set():
                    break
                with self._lock:
                    if self._state.connected:
                        self._state = replace(self._state, connected=False)
                        snapshot = self._state
                    else:
                        snapshot = None
                if snapshot is not None:
                    self._fire_state_changed(snapshot)
                break

            if not self._state.connected:
                try:
                    client.send_hello(
                        pid=self._pid,
                        session_id=self._session_id,
                        exe_name=self._exe_name,
                    )
                except Exception:
                    pass

            self.handle_incoming_message(msg)

    def _fire_status_changed(self, status: StatusSnapshot) -> None:
        if self._on_status_changed is None:
            return
        try:
            self._on_status_changed(status)
        except Exception as exc:
            _log.error("Tray on_status_changed callback failed: %s", type(exc).__name__)

    def _fire_notice(self, item: TrayNoticeItem) -> None:
        if self._on_notice is None:
            return
        try:
            self._on_notice(item)
        except Exception as exc:
            _log.error("Tray on_notice callback failed: %s", type(exc).__name__)

    def _fire_state_changed(self, state: TrayState) -> None:
        if self._on_state_changed is None:
            return
        try:
            self._on_state_changed(state)
        except Exception as exc:
            _log.error("Tray on_state_changed callback failed: %s", type(exc).__name__)

    def _fire_child_page(self, page: dict[str, Any]) -> None:
        if self._on_child_page is None:
            return
        try:
            self._on_child_page(page)
        except Exception as exc:
            _log.error("Tray on_child_page callback failed: %s", type(exc).__name__)

    def _fire_error(self, error_code: str) -> None:
        if self._on_error is None:
            return
        try:
            self._on_error(error_code)
        except Exception as exc:
            _log.error("Tray on_error callback failed: %s", type(exc).__name__)


__all__ = [
    "DEFAULT_TRAY_PING_INTERVAL_SEC",
    "DEFAULT_TRAY_RECV_TIMEOUT_SEC",
    "MAX_ACTIVE_NOTICES",
    "TrayController",
    "TrayNoticeItem",
    "TrayState",
]