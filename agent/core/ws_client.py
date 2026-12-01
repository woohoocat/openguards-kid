"""Best-effort WebSocket push listener using ``websockets.sync.client``.

Receives real-time ``command`` and ``policy_changed`` notifications from the
server, applies commands immediately via ``Runtime``, sends best-effort
``ack`` frames over the active WebSocket, and wakes ``SyncWorker`` for policy
fetches or post-purge recovery.
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
from collections.abc import Callable
from typing import Any

from websockets.exceptions import ConnectionClosed, WebSocketException
from websockets.sync.client import connect as _ws_connect

from agent.core.api import (
    ApiClient,
    ApiError,
    DeviceRevoked,
    InvalidToken,
    NotEnrolled,
    ServerUnavailable,
)
from agent.core.runtime import Runtime
from agent.core.sync_worker import SyncWorker

__all__ = [
    "WS_INITIAL_BACKOFF_MS",
    "WS_MAX_BACKOFF_MS",
    "WsClient",
]

_log = logging.getLogger(__name__)

WS_INITIAL_BACKOFF_MS = 1_000
WS_MAX_BACKOFF_MS = 30_000

_ACK_OUTCOMES = frozenset({"applied", "expired", "duplicate"})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class WsClient:
    """Best-effort WebSocket client for server-to-agent push notifications."""

    def __init__(
        self,
        runtime: Runtime,
        api: ApiClient,
        sync_worker: SyncWorker,
        *,
        ssl_context: ssl.SSLContext | None = None,
        connect_fn: Callable[..., Any] | None = None,
        on_revoked: Callable[[], None] | None = None,
    ) -> None:
        self._runtime = runtime
        self._api = api
        self._sync_worker = sync_worker
        self._ssl_context = ssl_context
        self._connect_fn = connect_fn if connect_fn is not None else _ws_connect
        self._on_revoked = on_revoked

        self._state_lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

        self._active_conn: Any | None = None
        self._connected = False
        self._backoff_ms = 0
        self._revoked_notified = False

    # ------------------------------------------------------------------ state

    @property
    def backoff_ms(self) -> int:
        with self._state_lock:
            return self._backoff_ms

    def is_connected(self) -> bool:
        with self._state_lock:
            return self._connected

    def wake(self) -> None:
        """Wake the background loop early (e.g., after pairing or token refresh)."""
        self._wake_event.set()

    def _advance_backoff(self) -> int:
        with self._state_lock:
            if self._backoff_ms <= 0:
                self._backoff_ms = WS_INITIAL_BACKOFF_MS
            else:
                self._backoff_ms = min(self._backoff_ms * 2, WS_MAX_BACKOFF_MS)
            return self._backoff_ms

    def _reset_backoff(self) -> None:
        with self._state_lock:
            self._backoff_ms = 0

    def _notify_revoked_once(self) -> None:
        self._runtime.mark_revoked()
        should_call = False
        with self._state_lock:
            if not self._revoked_notified:
                self._revoked_notified = True
                should_call = True
        if should_call and self._on_revoked is not None:
            self._on_revoked()

    def _can_connect(self) -> bool:
        if not self._runtime.enrolled or self._runtime.revoked:
            return False
        if self._runtime.connectivity().needs_pairing:
            return False
        return True

    # ------------------------------------------------------------------ message handling

    def handle_message(self, raw_text: str | bytes, conn: Any | None = None) -> str | None:
        """Parse and handle a single incoming WebSocket frame.

        Returns the JSON ack string if an ack frame was produced, else ``None``.
        """
        if isinstance(raw_text, bytes):
            try:
                raw_text = raw_text.decode("utf-8")
            except UnicodeDecodeError:
                _log.warning("Ignoring non-UTF-8 WebSocket frame")
                return None

        if not isinstance(raw_text, str):
            _log.warning("Ignoring unexpected WebSocket frame type")
            return None

        try:
            payload = json.loads(raw_text)
        except ValueError:
            _log.warning("Ignoring malformed JSON WebSocket frame")
            return None

        if not isinstance(payload, dict):
            _log.warning("Ignoring non-object JSON WebSocket frame")
            return None

        msg_type = payload.get("type")
        if msg_type == "command":
            raw_command = payload.get("command")
            result = self._runtime.handle_command(raw_command)
            if result.purge:
                self._sync_worker.trigger_policy_fetch()

            if (
                result.outcome in _ACK_OUTCOMES
                and result.command_id is not None
                and result.status is not None
            ):
                ack_text = json.dumps(
                    {
                        "type": "ack",
                        "command_id": result.command_id,
                        "status": result.status,
                    },
                    separators=(",", ":"),
                )
                target_conn = conn if conn is not None else self._active_conn
                if target_conn is not None:
                    target_conn.send(ack_text)
                return ack_text
            return None

        if msg_type == "policy_changed":
            version = payload.get("version")
            if _is_int(version) and (
                self._runtime.policy is None or version > self._runtime.policy_version
            ):
                self._sync_worker.trigger_policy_fetch()
            return None

        return None

    # ------------------------------------------------------------------ session execution

    def run_session(self) -> bool:
        """Run a single WebSocket connection session until closed or stopped.

        Returns ``True`` if a connection was established and ran cleanly, or
        ``False`` if skipped or aborted due to auth/transport failure.
        """
        if self._stop_event.is_set() or not self._can_connect():
            return False

        try:
            url = self._api.ws_url()
            headers = self._api.ws_headers()
        except DeviceRevoked:
            _log.warning("Device revoked while preparing WebSocket headers")
            self._notify_revoked_once()
            self._stop_event.set()
            return False
        except (NotEnrolled, InvalidToken) as exc:
            _log.warning("WebSocket auth unavailable (%s); marking needs_pairing", type(exc).__name__)
            self._runtime.set_needs_pairing(True)
            self._advance_backoff()
            return False
        except (ServerUnavailable, ApiError, ValueError) as exc:
            _log.warning("WebSocket setup failed (%s)", type(exc).__name__)
            self._advance_backoff()
            return False

        try:
            ctx = self._connect_fn(
                url,
                additional_headers=headers,
                ssl=self._ssl_context,
            )
            with ctx as conn:
                with self._state_lock:
                    self._active_conn = conn
                    self._connected = True
                self._reset_backoff()

                if self._stop_event.is_set():
                    self._close_conn_quietly(conn)
                    return True

                while not self._stop_event.is_set():
                    try:
                        frame = conn.recv()
                    except ConnectionClosed:
                        break
                    self.handle_message(frame, conn=conn)
                return True
        except DeviceRevoked:
            _log.warning("Device revoked during WebSocket session")
            self._notify_revoked_once()
            self._stop_event.set()
            return False
        except (WebSocketException, OSError) as exc:
            if not self._stop_event.is_set():
                _log.warning("WebSocket connection error (%s)", type(exc).__name__)
                self._advance_backoff()
            return False
        finally:
            with self._state_lock:
                self._active_conn = None
                self._connected = False

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> None:
        """Start the background WebSocket listener thread (idempotent)."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._wake_event.clear()
            thread = threading.Thread(
                target=self._run_loop,
                name="ogk-ws-client",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout_sec: float = 5.0) -> None:
        """Stop the background listener, close any open socket, and join the thread."""
        self._stop_event.set()
        self._wake_event.set()
        with self._state_lock:
            conn = self._active_conn
            thread = self._thread
        if conn is not None:
            self._close_conn_quietly(conn)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout_sec)
            with self._state_lock:
                if self._thread is thread and not thread.is_alive():
                    self._thread = None

    @staticmethod
    def _close_conn_quietly(conn: Any) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def _wait_interruptible(self, delay_ms: int) -> None:
        if delay_ms <= 0 or self._stop_event.is_set():
            return
        self._wake_event.clear()
        self._wake_event.wait(timeout=delay_ms / 1_000.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._runtime.revoked:
                return

            if not self._can_connect():
                self._wait_interruptible(WS_INITIAL_BACKOFF_MS)
                continue

            self.run_session()

            if self._stop_event.is_set() or self._runtime.revoked:
                return

            delay_ms = self.backoff_ms
            if delay_ms <= 0:
                delay_ms = WS_INITIAL_BACKOFF_MS
            self._wait_interruptible(delay_ms)