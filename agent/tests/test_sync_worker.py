"""Unit tests for agent.core.sync_worker.SyncWorker."""

from __future__ import annotations

import copy
import json
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any

import httpx

from agent.core.api import ApiClient
from agent.core.clock import FakeClock
from agent.core.evaluator import EngineState, PendingEvent
from agent.core.identity import Identity, Tokens
from agent.core.ports import NullProtector
from agent.core.runtime import Activity, Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import MAX_BATCH_EVENTS, Store
from agent.core.sync_worker import (
    EARLY_FLUSH_THRESHOLD,
    HEARTBEAT_INTERVAL_MS,
    MAX_BACKOFF_MS,
    SyncWorker,
)
from common.models import (
    Action,
    Category,
    CommandStatus,
    CommandType,
    EventType,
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
        access_token="access.token.initial",
        access_expires_at=now_ms + access_expires_in_ms,
        refresh_token="refresh_token_opaque_value",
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
    weekday_min: int = 60,
    weekend_min: int = 60,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "policy_id": policy_id,
        "version": version,
        "child_id": child_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "timezone": "UTC",
        "time": {
            "daily_quota_min": {
                "weekday": weekday_min,
                "weekend": weekend_min,
            },
            "schedule": ["1" * 48 for _ in range(7)],
            "group_budget_min": {},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 0,
            "idle_timeout_sec": 300,
        },
        "apps": {
            "mode": "blocklist",
            "rules": [],
        },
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


def _active_activity(exe: str = "notepad.exe") -> Activity:
    return Activity(
        idle_sec=0,
        session_active=True,
        workstation_locked=False,
        foreground_exe=exe,
        foreground_sha256=None,
    )


@dataclass
class RecordedRequest:
    method: str
    path: str
    json_body: Any
    headers: dict[str, str]


class MockServer:
    """Programmable in-memory HTTP server backing httpx.MockTransport."""

    def __init__(self) -> None:
        self.requests: list[RecordedRequest] = []
        self._routes: dict[tuple[str, str], deque[Any]] = {}
        self._defaults: dict[tuple[str, str], Any] = {}

    def set_default(self, method: str, path: str, handler: Any) -> None:
        self._defaults[(method.upper(), path)] = handler

    def enqueue(self, method: str, path: str, *items: Any) -> None:
        q = self._routes.setdefault((method.upper(), path), deque())
        q.extend(items)

    def count(self, method: str, path: str) -> int:
        m = method.upper()
        return sum(1 for r in self.requests if r.method == m and r.path == path)

    def handle(self, request: httpx.Request) -> httpx.Response:
        raw = request.content.decode("utf-8") if request.content else ""
        body = json.loads(raw) if raw else None
        recorded = RecordedRequest(
            method=request.method,
            path=request.url.path,
            json_body=body,
            headers=dict(request.headers),
        )
        self.requests.append(recorded)

        key = (request.method.upper(), request.url.path)
        q = self._routes.get(key)
        item = q.popleft() if q else self._defaults.get(key)
        if item is None:
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "unmocked"}})

        if callable(item):
            item = item(recorded)
        if isinstance(item, Exception):
            raise item
        if isinstance(item, httpx.Response):
            return item
        status, payload = item
        return httpx.Response(status, json=payload)


class SyncHarness:
    """Deterministic harness pairing Runtime, ApiClient, MockServer, and SyncWorker."""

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
        self.server = MockServer()
        self.server.set_default(
            "POST",
            "/api/v1/heartbeat",
            lambda _req: (200, {"latest_policy_version": self.runtime.policy_version, "commands": []}),
        )
        self.server.set_default(
            "POST",
            "/api/v1/events",
            lambda req: (
                200,
                {"accepted": len((req.json_body or {}).get("events", [])), "duplicate": False},
            ),
        )

        self.http = httpx.Client(
            base_url="https://parent.example.test",
            transport=httpx.MockTransport(self.server.handle),
        )
        self.api = ApiClient(
            self.http,
            self.runtime,
            self.server_clock,
            self.runtime.now_ms,
        )

        self.revoked_calls = 0
        self.policy_updated_calls = 0
        self.worker = SyncWorker(
            self.runtime,
            self.api,
            self.clock,
            agent_version=AGENT_VERSION,
            on_revoked=self._on_revoked,
            on_policy_updated=self._on_policy_updated,
        )

    def _on_revoked(self) -> None:
        self.revoked_calls += 1

    def _on_policy_updated(self) -> None:
        self.policy_updated_calls += 1


# ===========================================================================
# 1. Unenrolled & Revoked Guards
# ===========================================================================


def test_unenrolled_and_revoked_perform_zero_http_calls() -> None:
    # Unenrolled runtime -> step() and sync_now() do nothing
    unenrolled = SyncHarness(enroll=False)
    r1 = unenrolled.worker.step()
    r2 = unenrolled.worker.sync_now()
    assert r1.did_heartbeat is False
    assert r2.did_heartbeat is False
    assert unenrolled.server.requests == []

    # Revoked runtime -> step(), sync_now(), fetch_policy(), flush_events() do nothing
    revoked_h = SyncHarness(enroll=True, with_policy=True)
    revoked_h.runtime.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)])
    revoked_h.runtime.mark_revoked()
    revoked_h.worker.trigger_sync()
    revoked_h.worker.trigger_policy_fetch()

    assert revoked_h.worker.step().did_heartbeat is False
    assert revoked_h.worker.sync_now().did_heartbeat is False
    assert revoked_h.worker.fetch_policy() is None
    assert revoked_h.worker.flush_events() == (0, 0)
    assert revoked_h.server.requests == []


# ===========================================================================
# 2. Heartbeat & Command Execution Cycle
# ===========================================================================


def test_heartbeat_payload_and_success_state_updates() -> None:
    h = SyncHarness()
    rt = h.runtime

    # Count 6s of usage and queue one command result via an applied command
    rt.tick(_active_activity())
    h.clock.advance(5_000)
    rt.tick(_active_activity())
    h.clock.advance(1_000)
    rt.tick(_active_activity())

    unlock_cmd = _make_command(h.priv_key, CommandType.UNLOCK)
    assert rt.handle_command(unlock_cmd).outcome == "applied"
    assert len(rt.heartbeat_info().command_results) == 1

    # Simulate prior pairing flag and failure backoff to verify reset on 200 OK
    rt.set_needs_pairing(True)
    h.server.enqueue("POST", "/api/v1/heartbeat", (503, {"error": {"code": "down", "message": "down"}}))
    err_step = h.worker.step()
    assert err_step.error == "ServerUnavailable"
    assert h.worker.backoff_ms == 1_000

    # Advance past backoff and run successful heartbeat
    h.clock.advance(1_000)
    ok_step = h.worker.step()
    assert ok_step.did_heartbeat is True
    assert ok_step.error is None

    # Verify concrete heartbeat JSON payload
    hb_reqs = [r for r in h.server.requests if r.path == "/api/v1/heartbeat"]
    assert len(hb_reqs) == 2
    payload = hb_reqs[-1].json_body
    assert payload == {
        "policy_version": 1,
        "quota_used_sec": 6,
        "locked": False,
        "agent_version": AGENT_VERSION,
        "command_results": [
            {"command_id": unlock_cmd["command_id"], "status": CommandStatus.APPLIED.value}
        ],
    }

    # Verify post-heartbeat state resets
    assert rt.heartbeat_info().command_results == ()
    assert rt.connectivity().connected is True
    assert rt.connectivity().needs_pairing is False
    assert h.worker.backoff_ms == 0


def test_heartbeat_commands_standard_purge_and_forged() -> None:
    h = SyncHarness()
    rt = h.runtime
    other_priv, _ = generate_keypair()

    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 10})
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    forged_cmd = _make_command(other_priv, CommandType.UNLOCK)

    h.server.enqueue(
        "POST",
        "/api/v1/heartbeat",
        (
            200,
            {
                "latest_policy_version": 1,
                "commands": [forged_cmd, add_cmd, lock_cmd],
            },
        ),
    )

    step1 = h.worker.sync_now()
    assert step1.did_heartbeat is True
    # Only the 2 valid commands are counted as handled; forged command is silently ignored
    assert step1.commands_handled == 2
    rt.tick(Activity(idle_sec=0, session_active=True, workstation_locked=False, foreground_exe=None, foreground_sha256=None))
    assert rt.heartbeat_info().locked is True
    assert {r["command_id"]: r["status"] for r in rt.heartbeat_info().command_results} == {
        add_cmd["command_id"]: CommandStatus.APPLIED.value,
        lock_cmd["command_id"]: CommandStatus.APPLIED.value,
    }
    assert forged_cmd["command_id"] not in h.store.handled_commands()

    # Next heartbeat delivers the 2 command results and receives unlock + purge_data
    unlock_cmd = _make_command(h.priv_key, CommandType.UNLOCK)
    purge_cmd = _make_command(h.priv_key, CommandType.PURGE_DATA)
    refreshed_policy = _make_policy(h.priv_key, policy_id=202, version=1)

    h.server.enqueue(
        "POST",
        "/api/v1/heartbeat",
        (
            200,
            {
                "latest_policy_version": 1,
                "commands": [unlock_cmd, purge_cmd],
            },
        ),
    )
    h.server.enqueue("GET", "/api/v1/policy", (200, refreshed_policy))

    step2 = h.worker.sync_now()
    assert step2.did_heartbeat is True
    assert step2.commands_handled == 2
    assert step2.did_policy_fetch is True
    assert h.policy_updated_calls == 1
    assert rt.policy is not None and rt.policy.policy_id == 202
    rt.tick(Activity(idle_sec=0, session_active=True, workstation_locked=False, foreground_exe=None, foreground_sha256=None))
    assert rt.heartbeat_info().locked is False

    # Previous command results were cleared; unlock + purge results remain queued
    # Previous command results and unlock_cmd were cleared by purge_data;
    # only purge_cmd's own result remains queued (AGENT_SPEC §3).
    assert {r["command_id"]: r["status"] for r in rt.heartbeat_info().command_results} == {
        purge_cmd["command_id"]: CommandStatus.APPLIED.value,
    }
    assert unlock_cmd["command_id"] in h.store.handled_commands()


# ===========================================================================
# 3. Policy Fetching & Verification
# ===========================================================================


def test_policy_fetched_when_version_increases_or_policy_missing() -> None:
    # Case A: newer latest_policy_version in heartbeat triggers GET /policy
    h = SyncHarness()
    v2_policy = _make_policy(h.priv_key, policy_id=102, version=2)
    h.server.enqueue("POST", "/api/v1/heartbeat", (200, {"latest_policy_version": 2, "commands": []}))
    h.server.enqueue("GET", "/api/v1/policy", (200, v2_policy))

    res = h.worker.sync_now()
    assert res.did_policy_fetch is True
    assert h.runtime.policy_version == 2
    assert h.policy_updated_calls == 1

    # Case B: enrolled device with no held policy fetches policy even if version == 1
    h_empty = SyncHarness(enroll=True, with_policy=False)
    v1_policy = _make_policy(h_empty.priv_key, policy_id=101, version=1)
    h_empty.server.enqueue(
        "POST", "/api/v1/heartbeat", (200, {"latest_policy_version": 1, "commands": []})
    )
    h_empty.server.enqueue("GET", "/api/v1/policy", (200, v1_policy))

    res_empty = h_empty.worker.sync_now()
    assert res_empty.did_policy_fetch is True
    assert h_empty.runtime.policy_version == 1
    assert h_empty.policy_updated_calls == 1


def test_trigger_policy_fetch_runs_immediately_without_waiting_for_heartbeat() -> None:
    h = SyncHarness()
    # Initial heartbeat at t = BASE_MONO_MS
    h.worker.step()
    assert h.server.count("POST", "/api/v1/heartbeat") == 1

    # Advance only 5s (< HEARTBEAT_INTERVAL_MS = 60_000 ms) and simulate WS policy_changed
    h.clock.advance(5_000)
    v2_policy = _make_policy(h.priv_key, policy_id=102, version=2)
    h.server.enqueue("GET", "/api/v1/policy", (200, v2_policy))
    h.worker.trigger_policy_fetch()

    step_res = h.worker.step()
    assert step_res.did_heartbeat is False
    assert step_res.did_policy_fetch is True
    assert h.server.count("POST", "/api/v1/heartbeat") == 1
    assert h.server.count("GET", "/api/v1/policy") == 1
    assert h.runtime.policy_version == 2
    assert h.policy_updated_calls == 1


def test_rejected_policy_does_not_clobber_held_policy() -> None:
    h = SyncHarness()
    other_priv, _ = generate_keypair()

    # 1. Bad signature -> rejected, held v1 policy stays intact
    bad_sig_v2 = _make_policy(other_priv, policy_id=102, version=2)
    h.server.enqueue("GET", "/api/v1/policy", (200, bad_sig_v2))
    assert h.worker.fetch_policy() == "rejected"
    assert h.runtime.policy_version == 1
    assert h.runtime.policy is not None and h.runtime.policy.policy_id == 101
    assert h.policy_updated_calls == 0

    # 2. Tampered field -> rejected
    tampered_v2 = copy.deepcopy(_make_policy(h.priv_key, policy_id=102, version=2))
    tampered_v2["always_allow"] = ["evil.example.test"]
    h.server.enqueue("GET", "/api/v1/policy", (200, tampered_v2))
    assert h.worker.fetch_policy() == "rejected"
    assert h.runtime.policy_version == 1
    assert h.policy_updated_calls == 0

    # 3. Upgrade to v3, then attempt downgrade to v2 -> rejected
    v3_policy = _make_policy(h.priv_key, policy_id=103, version=3)
    h.server.enqueue("GET", "/api/v1/policy", (200, v3_policy))
    assert h.worker.fetch_policy() == "accepted"
    assert h.runtime.policy_version == 3
    assert h.policy_updated_calls == 1

    downgrade_v2 = _make_policy(h.priv_key, policy_id=102, version=2)
    h.server.enqueue("GET", "/api/v1/policy", (200, downgrade_v2))
    assert h.worker.fetch_policy() == "rejected"
    assert h.runtime.policy_version == 3
    assert h.policy_updated_calls == 1


# ===========================================================================
# 4. Event Batch Flushing & Early Flush Threshold
# ===========================================================================


def test_event_flushing_batches_up_to_500_and_handles_duplicates_and_rejections() -> None:
    h = SyncHarness()
    rt = h.runtime

    # Enqueue 650 events -> splits into batch 1 (500) and batch 2 (150)
    events = [
        PendingEvent(EventType.DOMAIN_QUERY.value, f"site{i}.example.com", 0)
        for i in range(650)
    ]
    assert rt.emit(events) == 650
    assert rt.queue_size() == 650

    # First batch returns 200 duplicate=False; second batch returns 200 duplicate=True
    h.server.enqueue(
        "POST",
        "/api/v1/events",
        (200, {"accepted": 500, "duplicate": False}),
        (200, {"accepted": 150, "duplicate": True}),
    )

    acked, dropped = h.worker.flush_events()
    assert acked == 650
    assert dropped == 0
    assert rt.queue_size() == 0

    event_posts = [r for r in h.server.requests if r.path == "/api/v1/events"]
    assert len(event_posts) == 2
    assert len(event_posts[0].json_body["events"]) == MAX_BATCH_EVENTS
    assert len(event_posts[1].json_body["events"]) == 150

    # BatchRejected (409 batch_conflict and 422 validation_error) drops batch and continues
    rt.emit([PendingEvent(EventType.APP_START.value, "first.exe", 0)])
    # Freeze first batch so second event goes into a second batch
    first_batch = rt.next_batch()
    assert first_batch is not None
    rt.emit([PendingEvent(EventType.APP_START.value, "second.exe", 0)])

    h.server.enqueue(
        "POST",
        "/api/v1/events",
        (409, {"error": {"code": "batch_conflict", "message": "conflict"}}),
        (200, {"accepted": 1, "duplicate": False}),
    )
    acked2, dropped2 = h.worker.flush_events()
    assert dropped2 == 1
    assert acked2 == 1
    assert rt.queue_size() == 0

    # Also test 422 BatchRejected
    rt.emit([PendingEvent(EventType.APP_START.value, "bad.exe", 0)])
    h.server.enqueue(
        "POST",
        "/api/v1/events",
        (422, {"error": {"code": "unknown_policy_id", "message": "bad policy"}}),
    )
    acked3, dropped3 = h.worker.flush_events()
    assert acked3 == 0
    assert dropped3 == 1
    assert rt.queue_size() == 0


def test_early_flush_triggers_at_threshold_before_heartbeat_interval() -> None:
    h = SyncHarness()
    rt = h.runtime

    # Initial heartbeat at t = BASE_MONO_MS
    h.worker.step()
    assert h.server.count("POST", "/api/v1/heartbeat") == 1

    # Emit 49 events (< EARLY_FLUSH_THRESHOLD = 50) and advance 5s -> no flush yet
    h.clock.advance(5_000)
    rt.emit(
        [PendingEvent(EventType.DOMAIN_QUERY.value, f"a{i}.example.com", 0) for i in range(EARLY_FLUSH_THRESHOLD - 1)]
    )
    s1 = h.worker.step()
    assert s1.did_heartbeat is False
    assert s1.events_acked == 0
    assert rt.queue_size() == EARLY_FLUSH_THRESHOLD - 1

    # Emit 1 more event (total = 50 == EARLY_FLUSH_THRESHOLD) -> flushes early without heartbeat
    rt.emit([PendingEvent(EventType.DOMAIN_QUERY.value, "threshold.example.com", 0)])
    s2 = h.worker.step()
    assert s2.did_heartbeat is False
    assert s2.events_acked == EARLY_FLUSH_THRESHOLD
    assert rt.queue_size() == 0
    assert h.server.count("POST", "/api/v1/heartbeat") == 1
    assert h.server.count("POST", "/api/v1/events") == 1


# ===========================================================================
# 5. Token Expiry (InvalidToken) vs Revocation (DeviceRevoked)
# ===========================================================================


def test_invalid_token_sets_needs_pairing_without_revoking_or_wiping_policy() -> None:
    # Expired access token forces refresh; /token/refresh returns 401 invalid_token
    expired_tokens = _make_tokens(BASE_WALL_MS, access_expires_in_ms=-1_000)
    h = SyncHarness(tokens=expired_tokens)
    rt = h.runtime

    rt.emit([PendingEvent(EventType.APP_START.value, "keep.exe", 0)])
    h.server.enqueue(
        "POST",
        "/api/v1/token/refresh",
        (401, {"error": {"code": "invalid_token", "message": "refresh expired"}}),
    )

    res = h.worker.step()
    assert res.error == "InvalidToken"
    assert rt.revoked is False
    assert h.revoked_calls == 0
    assert rt.connectivity().needs_pairing is True
    assert rt.connectivity().connected is False
    assert rt.policy_version == 1
    assert rt.queue_size() == 1
    assert h.worker.backoff_ms == 1_000

    # Fail-closed local enforcement continues uninterrupted
    rt.tick(_active_activity())
    h.clock.advance(3_000)
    tick_res = rt.tick(_active_activity())
    assert tick_res.decision is not None
    assert tick_res.decision.state is EngineState.ALLOWED
    assert tick_res.decision.quota_used_sec == 3


def test_device_revoked_from_any_endpoint_marks_revoked_and_halts_sync() -> None:
    # Case A: 401 device_revoked from heartbeat
    h1 = SyncHarness()
    h1.server.enqueue(
        "POST",
        "/api/v1/heartbeat",
        (401, {"error": {"code": "device_revoked", "message": "revoked"}}),
    )
    res1 = h1.worker.step()
    assert res1.error == "DeviceRevoked"
    assert h1.runtime.revoked is True
    assert h1.revoked_calls == 1

    # Subsequent steps do nothing and do not invoke on_revoked again
    h1.clock.advance(HEARTBEAT_INTERVAL_MS * 2)
    h1.worker.step()
    assert h1.server.count("POST", "/api/v1/heartbeat") == 1
    assert h1.revoked_calls == 1

    # Case B: 401 device_revoked from /token/refresh
    h2 = SyncHarness(tokens=_make_tokens(BASE_WALL_MS, access_expires_in_ms=-1_000))
    h2.server.enqueue(
        "POST",
        "/api/v1/token/refresh",
        (401, {"error": {"code": "device_revoked", "message": "revoked"}}),
    )
    res2 = h2.worker.step()
    assert res2.error == "DeviceRevoked"
    assert h2.runtime.revoked is True
    assert h2.revoked_calls == 1

    # Case C: 401 device_revoked from POST /events
    h3 = SyncHarness()
    h3.runtime.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)])
    h3.server.enqueue(
        "POST",
        "/api/v1/events",
        (401, {"error": {"code": "device_revoked", "message": "revoked"}}),
    )
    acked, dropped = h3.worker.flush_events()
    assert (acked, dropped) == (0, 0)
    assert h3.runtime.revoked is True
    assert h3.revoked_calls == 1

    # Case D: 401 device_revoked from GET /policy
    h4 = SyncHarness()
    h4.server.enqueue(
        "GET",
        "/api/v1/policy",
        (401, {"error": {"code": "device_revoked", "message": "revoked"}}),
    )
    assert h4.worker.fetch_policy() is None
    assert h4.runtime.revoked is True
    assert h4.revoked_calls == 1


# ===========================================================================
# 6. Offline / Rate-Limit Backoff & Scheduling
# ===========================================================================


def test_exponential_backoff_retry_after_and_reset_on_recovery() -> None:
    h = SyncHarness()
    rt = h.runtime

    # Queue an event and a command result to ensure offline errors preserve local state
    rt.emit([PendingEvent(EventType.APP_START.value, "offline.exe", 0)])
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    rt.handle_command(lock_cmd)

    # 1st failure (transport error) -> backoff = 1_000 ms
    h.server.enqueue("POST", "/api/v1/heartbeat", httpx.ConnectError("offline"))
    r1 = h.worker.step()
    assert r1.error == "ServerUnavailable"
    assert h.worker.backoff_ms == 1_000

    # Calling step() before backoff elapses makes zero network requests
    h.clock.advance(999)
    assert h.worker.step().did_heartbeat is False
    assert h.server.count("POST", "/api/v1/heartbeat") == 1

    # Advance 1 ms -> 2nd failure (HTTP 500) -> backoff doubles to 2_000 ms
    h.clock.advance(1)
    h.server.enqueue("POST", "/api/v1/heartbeat", (500, {"error": {"code": "err", "message": "boom"}}))
    r2 = h.worker.step()
    assert r2.error == "ServerUnavailable"
    assert h.worker.backoff_ms == 2_000

    # Advance 2_000 ms -> 3rd failure (HTTP 429 with Retry-After: 45) -> honors 45_000 ms
    h.clock.advance(2_000)
    h.server.enqueue(
        "POST",
        "/api/v1/heartbeat",
        httpx.Response(
            429,
            headers={"Retry-After": "45"},
            json={"error": {"code": "rate_limited", "message": "slow down"}},
        ),
    )
    r3 = h.worker.step()
    assert r3.error == "RateLimited"
    assert h.worker.backoff_ms == 45_000

    # Advance 45_000 ms -> 4th failure -> capped at MAX_BACKOFF_MS (60_000 ms)
    h.clock.advance(45_000)
    h.server.enqueue("POST", "/api/v1/heartbeat", (502, {"error": {"code": "bad_gw", "message": "gw"}}))
    r4 = h.worker.step()
    assert r4.error == "ServerUnavailable"
    assert h.worker.backoff_ms == MAX_BACKOFF_MS

    # Queued events and command results are still preserved
    assert rt.queue_size() == 1
    assert len(rt.heartbeat_info().command_results) == 1

    # Advance MAX_BACKOFF_MS -> default 200 OK succeeds, resets backoff to 0, flushes event & result
    h.clock.advance(MAX_BACKOFF_MS)
    r5 = h.worker.step()
    assert r5.did_heartbeat is True
    assert r5.events_acked == 1
    assert h.worker.backoff_ms == 0
    assert rt.queue_size() == 0
    assert rt.heartbeat_info().command_results == ()


def test_nominal_60s_heartbeat_cadence() -> None:
    h = SyncHarness()

    # Initial step triggers immediate first heartbeat
    s0 = h.worker.step()
    assert s0.did_heartbeat is True
    assert h.server.count("POST", "/api/v1/heartbeat") == 1

    # 59_999 ms later -> not yet due
    h.clock.advance(HEARTBEAT_INTERVAL_MS - 1)
    s1 = h.worker.step()
    assert s1.did_heartbeat is False
    assert h.server.count("POST", "/api/v1/heartbeat") == 1

    # +1 ms (total 60_000 ms) -> heartbeat triggers
    h.clock.advance(1)
    s2 = h.worker.step()
    assert s2.did_heartbeat is True
    assert h.server.count("POST", "/api/v1/heartbeat") == 2

    # trigger_sync() forces an out-of-cadence heartbeat
    h.clock.advance(10_000)
    h.worker.trigger_sync()
    s3 = h.worker.step()
    assert s3.did_heartbeat is True
    assert h.server.count("POST", "/api/v1/heartbeat") == 3