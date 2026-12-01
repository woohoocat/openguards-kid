"""Unit tests for agent.core.ws_client.WsClient."""

from __future__ import annotations

import json
import ssl
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any

import httpx
from websockets.exceptions import ConnectionClosed, WebSocketException

from agent.core.api import ApiClient
from agent.core.clock import FakeClock
from agent.core.evaluator import EngineState
from agent.core.identity import Identity, Tokens
from agent.core.ports import NullProtector
from agent.core.runtime import Activity, Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.core.sync_worker import SyncWorker
from agent.core.ws_client import (
    WS_INITIAL_BACKOFF_MS,
    WS_MAX_BACKOFF_MS,
    WsClient,
)
from common.models import (
    Action,
    Category,
    CommandStatus,
    CommandType,
    LockReason,
)
from common.signing import generate_keypair, sign

# ---------------------------------------------------------------------------
# Deterministic fixtures & helpers
# ---------------------------------------------------------------------------

BASE_WALL_MS = 1_750_000_000_000
BASE_MONO_MS = 100_000
FINGERPRINT = "a" * 64
DEVICE_ID = "11111111-1111-4111-8111-111111111111"
OTHER_DEVICE_ID = "22222222-2222-4222-8222-222222222222"
CHILD_ID = "33333333-3333-4333-8333-333333333333"
PARENT_ID = "55555555-5555-4555-8555-555555555555"
AGENT_VERSION = "0.1.0-test"


def _uuid4() -> str:
    return str(uuid.uuid4())


def _make_identity(public_key: str) -> Identity:
    return Identity(
        device_id=DEVICE_ID,
        child_id=CHILD_ID,
        server_url="https://parent.example.test",
        server_public_key=public_key,
        fingerprint_hash=FINGERPRINT,
    )


def _make_tokens(
    now_ms: int = BASE_WALL_MS,
    *,
    access_expires_in_ms: int = 900_000,
    refresh_expires_in_ms: int = 30 * 86_400_000,
) -> Tokens:
    return Tokens(
        access_token="access.token.ws",
        access_expires_at=now_ms + access_expires_in_ms,
        refresh_token="refresh_token_opaque_ws",
        refresh_expires_at=now_ms + refresh_expires_in_ms,
    )


def _make_policy(
    private_key: str,
    *,
    policy_id: int = 101,
    version: int = 1,
    child_id: str = CHILD_ID,
    issued_at: int = BASE_WALL_MS - 60_000,
    expires_at: int = BASE_WALL_MS + 30 * 86_400_000,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "policy_id": policy_id,
        "version": version,
        "child_id": child_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "timezone": "UTC",
        "time": {
            "daily_quota_min": {"weekday": 60, "weekend": 60},
            "schedule": ["1" * 48 for _ in range(7)],
            "group_budget_min": {},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 0,
            "idle_timeout_sec": 300,
        },
        "apps": {"mode": "blocklist", "rules": []},
        "web": {
            "category_actions": {
                Category.EDUCATION.value: Action.ALLOW.value,
                Category.ENTERTAINMENT.value: Action.ALLOW.value,
                Category.SOCIAL.value: Action.BLOCK.value,
                Category.GAMES.value: Action.BLOCK.value,
                Category.INAPPROPRIATE.value: Action.BLOCK.value,
                Category.UNCATEGORIZED.value: Action.ALLOW.value,
            },
            "domains": [],
            "safesearch": True,
            "doh_block": ["dns.google"],
        },
        "always_allow": [],
    }
    return sign(body, private_key)


def _make_command(
    private_key: str,
    cmd_type: CommandType | str,
    *,
    command_id: str | None = None,
    device_id: str = DEVICE_ID,
    params: dict[str, int] | None = None,
    issued_at: int = BASE_WALL_MS,
    expires_at: int = BASE_WALL_MS + 600_000,
    issued_by: str = PARENT_ID,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "command_id": command_id or _uuid4(),
        "device_id": device_id,
        "type": cmd_type.value if isinstance(cmd_type, CommandType) else cmd_type,
        "params": params if params is not None else {},
        "issued_at": issued_at,
        "expires_at": expires_at,
        "issued_by": issued_by,
    }
    return sign(body, private_key)


def _active_activity() -> Activity:
    return Activity(
        idle_sec=0,
        session_active=True,
        workstation_locked=False,
        foreground_exe="notepad.exe",
        foreground_sha256=None,
    )


class FakeWsConnection:
    """In-memory WebSocket connection supporting deterministic or blocking recv()."""

    def __init__(
        self,
        incoming: list[str | bytes] | None = None,
        *,
        block_when_empty: bool = False,
        on_enter: threading.Event | None = None,
    ) -> None:
        self._incoming: deque[str | bytes] = deque(incoming or [])
        self._block_when_empty = block_when_empty
        self._on_enter = on_enter
        self.sent: list[str] = []
        self.closed = False
        self._cond = threading.Condition()
        self.sent_evt = threading.Event()

    def __enter__(self) -> FakeWsConnection:
        if self._on_enter is not None:
            self._on_enter.set()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def push_incoming(self, frame: str | bytes) -> None:
        with self._cond:
            self._incoming.append(frame)
            self._cond.notify_all()

    def recv(self) -> str | bytes:
        with self._cond:
            while not self._incoming and not self.closed:
                if not self._block_when_empty:
                    raise ConnectionClosed(None, None)
                self._cond.wait()
            if self.closed:
                raise ConnectionClosed(None, None)
            return self._incoming.popleft()

    def send(self, data: str) -> None:
        if self.closed:
            raise ConnectionClosed(None, None)
        self.sent.append(data)
        self.sent_evt.set()

    def close(self) -> None:
        with self._cond:
            self.closed = True
            self._cond.notify_all()


@dataclass
class ConnectAttempt:
    url: str
    headers: dict[str, str]
    ssl_context: ssl.SSLContext | None


class FakeWsConnector:
    """Programmable fake connect_fn recording attempts and yielding scripted sessions."""

    def __init__(self) -> None:
        self.attempts: list[ConnectAttempt] = []
        self._outcomes: deque[Any] = deque()

    def enqueue(self, *items: Any) -> None:
        self._outcomes.extend(items)

    def __call__(
        self,
        uri: str,
        *,
        additional_headers: dict[str, str] | None = None,
        ssl: ssl.SSLContext | None = None,
    ) -> Any:
        self.attempts.append(
            ConnectAttempt(
                url=uri,
                headers=dict(additional_headers or {}),
                ssl_context=ssl,
            )
        )
        if not self._outcomes:
            return FakeWsConnection([])
        outcome = self._outcomes.popleft()
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class MockHttpServer:
    """In-memory HTTP server backing httpx.MockTransport for ApiClient & SyncWorker."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self._routes: dict[tuple[str, str], deque[Any]] = {}
        self._defaults: dict[tuple[str, str], Any] = {}

    def set_default(self, method: str, path: str, handler: Any) -> None:
        self._defaults[(method.upper(), path)] = handler

    def enqueue(self, method: str, path: str, *items: Any) -> None:
        self._routes.setdefault((method.upper(), path), deque()).extend(items)

    def count(self, method: str, path: str) -> int:
        m = method.upper()
        return sum(1 for req_m, req_p, _ in self.requests if req_m == m and req_p == path)

    def handle(self, request: httpx.Request) -> httpx.Response:
        raw = request.content.decode("utf-8") if request.content else ""
        body = json.loads(raw) if raw else None
        self.requests.append((request.method.upper(), request.url.path, body))

        key = (request.method.upper(), request.url.path)
        q = self._routes.get(key)
        item = q.popleft() if q else self._defaults.get(key)
        if item is None:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "unmocked"}})
        if callable(item):
            item = item(body)
        status, payload = item
        return httpx.Response(status, json=payload)


class WsHarness:
    """Deterministic harness wiring Runtime, ApiClient, SyncWorker, and WsClient."""

    def __init__(
        self,
        *,
        enroll: bool = True,
        with_policy: bool = True,
        tokens: Tokens | None = None,
    ) -> None:
        self.priv_key, self.pub_key = generate_keypair()
        self.clock = FakeClock(wall_ms=BASE_WALL_MS, mono_ms=BASE_MONO_MS)
        self.server_clock = ServerClock(self.clock)
        self.store = Store(":memory:", protector=NullProtector())

        if enroll:
            self.store.save_enrollment(
                _make_identity(self.pub_key),
                tokens if tokens is not None else _make_tokens(BASE_WALL_MS),
            )
            if with_policy:
                self.store.save_policy(_make_policy(self.priv_key, policy_id=101, version=1))

        self.runtime = Runtime(
            self.store,
            self.clock,
            self.server_clock,
            fingerprint_hash=FINGERPRINT,
        )
        self.http_server = MockHttpServer()
        self.http_server.set_default(
            "POST",
            "/api/v1/heartbeat",
            lambda _b: (200, {"latest_policy_version": self.runtime.policy_version, "commands": []}),
        )
        self.http = httpx.Client(
            base_url="https://parent.example.test",
            transport=httpx.MockTransport(self.http_server.handle),
        )
        self.api = ApiClient(
            self.http,
            self.runtime,
            self.server_clock,
            self.runtime.now_ms,
        )
        self.sync_worker = SyncWorker(
            self.runtime,
            self.api,
            self.clock,
            agent_version=AGENT_VERSION,
        )
        self.connector = FakeWsConnector()
        self.revoked_calls = 0
        self.ws = WsClient(
            self.runtime,
            self.api,
            self.sync_worker,
            connect_fn=self.connector,
            on_revoked=self._on_revoked,
        )

    def _on_revoked(self) -> None:
        self.revoked_calls += 1


# ===========================================================================
# 1. Enrollment, Needs-Pairing & Revocation Guards
# ===========================================================================


def test_guards_skip_connection_when_unenrolled_revoked_or_needs_pairing() -> None:
    # 1. Unenrolled
    unenrolled = WsHarness(enroll=False)
    assert unenrolled.ws.run_session() is False
    assert unenrolled.connector.attempts == []

    # 2. Revoked
    revoked_h = WsHarness()
    revoked_h.runtime.mark_revoked()
    assert revoked_h.ws.run_session() is False
    assert revoked_h.connector.attempts == []

    # 3. Needs pairing
    pairing_h = WsHarness()
    pairing_h.runtime.set_needs_pairing(True)
    assert pairing_h.ws.run_session() is False
    assert pairing_h.connector.attempts == []


def test_device_revoked_during_ws_headers_marks_revoked_and_notifies_once() -> None:
    expired_tokens = _make_tokens(BASE_WALL_MS, access_expires_in_ms=-1_000)
    h = WsHarness(tokens=expired_tokens)
    h.http_server.enqueue(
        "POST",
        "/api/v1/token/refresh",
        (401, {"error": {"code": "device_revoked", "message": "revoked"}}),
    )

    assert h.ws.run_session() is False
    assert h.runtime.revoked is True
    assert h.revoked_calls == 1
    assert h.connector.attempts == []

    # Subsequent session attempts do not connect or re-fire on_revoked
    assert h.ws.run_session() is False
    assert h.revoked_calls == 1


def test_invalid_token_or_not_enrolled_sets_needs_pairing_without_revoking() -> None:
    # Case A: InvalidToken from /token/refresh when ws_headers refreshes expired access token
    expired_tokens = _make_tokens(BASE_WALL_MS, access_expires_in_ms=-1_000)
    h1 = WsHarness(tokens=expired_tokens)
    h1.http_server.enqueue(
        "POST",
        "/api/v1/token/refresh",
        (401, {"error": {"code": "invalid_token", "message": "refresh expired"}}),
    )

    assert h1.ws.run_session() is False
    assert h1.runtime.revoked is False
    assert h1.revoked_calls == 0
    assert h1.runtime.connectivity().needs_pairing is True
    assert h1.runtime.policy_version == 1
    assert h1.ws.backoff_ms == WS_INITIAL_BACKOFF_MS
    assert h1.connector.attempts == []

    # Case B: Missing tokens in store -> NotEnrolled -> sets needs_pairing without wiping policy
    h2 = WsHarness()
    h2.store.delete("tokens")
    assert h2.ws.run_session() is False
    assert h2.runtime.revoked is False
    assert h2.runtime.connectivity().needs_pairing is True
    assert h2.runtime.policy_version == 1
    assert h2.ws.backoff_ms == WS_INITIAL_BACKOFF_MS
    assert h2.connector.attempts == []


# ===========================================================================
# 2. Command Push & WebSocket Acknowledgement
# ===========================================================================


def test_command_push_applies_acks_and_preserves_pending_results_for_heartbeat() -> None:
    h = WsHarness()
    rt = h.runtime

    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 15})
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)

    conn = FakeWsConnection(
        [
            json.dumps({"type": "command", "command": add_cmd}),
            json.dumps({"type": "command", "command": lock_cmd}),
        ]
    )
    h.connector.enqueue(conn)

    assert h.ws.run_session() is True
    assert len(h.connector.attempts) == 1
    assert h.connector.attempts[0].url == "wss://parent.example.test/api/v1/ws"
    assert h.connector.attempts[0].headers == {"Authorization": "Bearer access.token.ws"}

    # Both commands were applied and acknowledged over WebSocket
    assert len(conn.sent) == 2
    acks = [json.loads(frame) for frame in conn.sent]
    assert acks == [
        {
            "type": "ack",
            "command_id": add_cmd["command_id"],
            "status": CommandStatus.APPLIED.value,
        },
        {
            "type": "ack",
            "command_id": lock_cmd["command_id"],
            "status": CommandStatus.APPLIED.value,
        },
    ]

    # Runtime state updated immediately
    tick = rt.tick(_active_activity())
    assert tick.decision is not None
    assert tick.decision.state is EngineState.LOCKED
    assert tick.decision.lock_reason == LockReason.MANUAL.value
    assert tick.decision.pool_left_sec == 900

    # pending_results remains in Store for reliable HTTP heartbeat delivery (AGENT_SPEC §3)
    assert {r["command_id"]: r["status"] for r in rt.heartbeat_info().command_results} == {
        add_cmd["command_id"]: CommandStatus.APPLIED.value,
        lock_cmd["command_id"]: CommandStatus.APPLIED.value,
    }


def test_expired_and_duplicate_commands_send_appropriate_ws_acks() -> None:
    h = WsHarness()
    rt = h.runtime

    # 1. Expired command -> ack with status "expired"
    expired_cmd = _make_command(
        h.priv_key,
        CommandType.LOCK_NOW,
        issued_at=BASE_WALL_MS - 20_000,
        expires_at=BASE_WALL_MS - 1,
    )
    # 2. Valid add_time delivered twice -> applied once, second delivery re-sends ack without doubling pool
    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 10})

    conn = FakeWsConnection(
        [
            json.dumps({"type": "command", "command": expired_cmd}),
            json.dumps({"type": "command", "command": add_cmd}),
            json.dumps({"type": "command", "command": add_cmd}),
        ]
    )
    h.connector.enqueue(conn)

    assert h.ws.run_session() is True
    acks = [json.loads(frame) for frame in conn.sent]
    assert acks == [
        {
            "type": "ack",
            "command_id": expired_cmd["command_id"],
            "status": CommandStatus.EXPIRED.value,
        },
        {
            "type": "ack",
            "command_id": add_cmd["command_id"],
            "status": CommandStatus.APPLIED.value,
        },
        {
            "type": "ack",
            "command_id": add_cmd["command_id"],
            "status": CommandStatus.APPLIED.value,
        },
    ]

    # Pool is 600s (10 min), not 1200s
    tick = rt.tick(_active_activity())
    assert tick.decision is not None
    assert tick.decision.state is EngineState.ALLOWED
    assert tick.decision.pool_left_sec == 600


def test_forged_or_foreign_device_command_silently_ignored_without_ack() -> None:
    h = WsHarness()
    other_priv, _ = generate_keypair()

    forged_cmd = _make_command(other_priv, CommandType.LOCK_NOW)
    foreign_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW, device_id=OTHER_DEVICE_ID)

    conn = FakeWsConnection(
        [
            json.dumps({"type": "command", "command": forged_cmd}),
            json.dumps({"type": "command", "command": foreign_cmd}),
        ]
    )
    h.connector.enqueue(conn)

    assert h.ws.run_session() is True
    assert conn.sent == []
    assert h.runtime.heartbeat_info().locked is False
    assert h.runtime.heartbeat_info().command_results == ()


# ===========================================================================
# 3. Purge Command & policy_changed Push
# ===========================================================================


def test_purge_command_over_ws_purges_acks_and_triggers_policy_fetch() -> None:
    h = WsHarness()
    # Run initial heartbeat so next sync_worker.step() won't do a scheduled heartbeat
    h.sync_worker.step()
    assert h.http_server.count("POST", "/api/v1/heartbeat") == 1

    purge_cmd = _make_command(h.priv_key, CommandType.PURGE_DATA)
    fresh_policy = _make_policy(h.priv_key, policy_id=202, version=1)
    h.http_server.enqueue("GET", "/api/v1/policy", (200, fresh_policy))

    conn = FakeWsConnection([json.dumps({"type": "command", "command": purge_cmd})])
    h.connector.enqueue(conn)

    assert h.ws.run_session() is True
    assert h.runtime.policy is None
    assert [json.loads(f) for f in conn.sent] == [
        {
            "type": "ack",
            "command_id": purge_cmd["command_id"],
            "status": CommandStatus.APPLIED.value,
        }
    ]

    # SyncWorker picks up the triggered policy fetch immediately without waiting 60s
    h.clock.advance(1_000)
    step_res = h.sync_worker.step()
    assert step_res.did_heartbeat is False
    assert step_res.did_policy_fetch is True
    assert h.runtime.policy is not None and h.runtime.policy.policy_id == 202


def test_policy_changed_triggers_fetch_only_when_version_is_newer() -> None:
    h = WsHarness()
    # Complete initial heartbeat so step() only acts on explicit triggers
    h.sync_worker.step()
    assert h.runtime.policy_version == 1

    # 1. version <= held (version 1 and version 0) -> no policy fetch triggered
    h.ws.handle_message(json.dumps({"type": "policy_changed", "version": 1}))
    h.ws.handle_message(json.dumps({"type": "policy_changed", "version": 0}))
    h.clock.advance(1_000)
    res_noop = h.sync_worker.step()
    assert res_noop.did_policy_fetch is False
    assert h.http_server.count("GET", "/api/v1/policy") == 0

    # 2. version > held (version 2) -> triggers GET /api/v1/policy
    v2_policy = _make_policy(h.priv_key, policy_id=102, version=2)
    h.http_server.enqueue("GET", "/api/v1/policy", (200, v2_policy))
    h.ws.handle_message(json.dumps({"type": "policy_changed", "version": 2}))

    h.clock.advance(1_000)
    res_fetch = h.sync_worker.step()
    assert res_fetch.did_policy_fetch is True
    assert h.runtime.policy_version == 2


# ===========================================================================
# 4. Malformed Frames & Unknown Message Types
# ===========================================================================


def test_malformed_frames_and_unknown_types_are_ignored_safely() -> None:
    h = WsHarness()
    valid_unlock = _make_command(h.priv_key, CommandType.UNLOCK)

    conn = FakeWsConnection(
        [
            "not valid json {{{",
            b"\xff\xfe invalid utf-8",
            json.dumps(["a", "json", "list"]),
            json.dumps("a json string"),
            json.dumps(42),
            json.dumps({"type": "unknown_future_event", "data": 123}),
            json.dumps({"no_type_field": True}),
            # Valid message after malformed ones still executes cleanly
            json.dumps({"type": "command", "command": valid_unlock}),
        ]
    )
    h.connector.enqueue(conn)

    assert h.ws.run_session() is True
    assert len(conn.sent) == 1
    assert json.loads(conn.sent[0]) == {
        "type": "ack",
        "command_id": valid_unlock["command_id"],
        "status": CommandStatus.APPLIED.value,
    }


# ===========================================================================
# 5. Reconnect Exponential Backoff & Clean Shutdown
# ===========================================================================


def test_reconnect_exponential_backoff_and_reset_on_clean_session() -> None:
    h = WsHarness()
    assert h.ws.backoff_ms == 0

    expected_backoffs = [1_000, 2_000, 4_000, 8_000, 16_000, WS_MAX_BACKOFF_MS, WS_MAX_BACKOFF_MS]
    for expected in expected_backoffs:
        h.connector.enqueue(WebSocketException("handshake rejected 403"))
        assert h.ws.run_session() is False
        assert h.ws.backoff_ms == expected

    # A subsequent successful session resets backoff back to 0
    h.connector.enqueue(FakeWsConnection([]))
    assert h.ws.run_session() is True
    assert h.ws.backoff_ms == 0
    assert h.ws.is_connected() is False


def test_stop_closes_active_socket_and_terminates_thread_cleanly() -> None:
    h = WsHarness()
    connected_evt = threading.Event()
    blocking_conn = FakeWsConnection(block_when_empty=True, on_enter=connected_evt)
    h.connector.enqueue(blocking_conn)

    h.ws.start()
    assert connected_evt.wait(timeout=2.0) is True
    assert h.ws.is_connected() is True

    # Push a live command while the background thread is blocked in recv()
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    blocking_conn.push_incoming(json.dumps({"type": "command", "command": lock_cmd}))
    assert blocking_conn.sent_evt.wait(timeout=2.0) is True

    # stop() closes the socket immediately and joins the thread cleanly
    h.ws.stop(timeout_sec=2.0)
    assert blocking_conn.closed is True
    assert h.ws.is_connected() is False
    assert h.ws._thread is None  # noqa: SLF001
    assert len(blocking_conn.sent) == 1