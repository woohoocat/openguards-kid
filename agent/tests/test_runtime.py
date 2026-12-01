"""Unit tests for agent.core.runtime.Runtime."""

from __future__ import annotations

import copy
import json
import uuid
from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Any

import pytest

from agent.core.clock import FakeClock
from agent.core.evaluator import EngineState, PendingEvent
from agent.core.identity import Identity, Tokens
from agent.core.ports import NullProtector
from agent.core.runtime import (
    CONNECTED_WINDOW_MS,
    FLUSH_INTERVAL_MS,
    MAX_TICK_DELTA_MS,
    Activity,
    Runtime,
)
from agent.core.server_clock import ServerClock
from agent.core.store import Store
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

BASE_WALL_MS = 1_750_000_000_000  # Fixed UTC epoch ms
BASE_MONO_MS = 100_000
FINGERPRINT = "a" * 64
OTHER_FINGERPRINT = "b" * 64
DEVICE_ID = "11111111-1111-4111-8111-111111111111"
OTHER_DEVICE_ID = "22222222-2222-4222-8222-222222222222"
CHILD_ID = "33333333-3333-4333-8333-333333333333"
OTHER_CHILD_ID = "44444444-4444-4444-8444-444444444444"
PARENT_ID = "55555555-5555-4555-8555-555555555555"


def _uuid4() -> str:
    return str(uuid.uuid4())


def _http_date(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    return format_datetime(dt, usegmt=True)


def _make_identity(
    public_key: str,
    *,
    device_id: str = DEVICE_ID,
    child_id: str = CHILD_ID,
    fingerprint_hash: str = FINGERPRINT,
) -> Identity:
    return Identity(
        device_id=device_id,
        child_id=child_id,
        server_url="https://parent.example.test",
        server_public_key=public_key,
        fingerprint_hash=fingerprint_hash,
    )


def _make_tokens(now_ms: int = BASE_WALL_MS) -> Tokens:
    return Tokens(
        access_token="access.token.value",
        access_expires_at=now_ms + 900_000,
        refresh_token="refresh_token_opaque_value",
        refresh_expires_at=now_ms + 30 * 86_400_000,
    )


def _make_policy(
    private_key: str,
    *,
    policy_id: int = 101,
    version: int = 1,
    child_id: str = CHILD_ID,
    issued_at: int = BASE_WALL_MS - 60_000,
    expires_at: int = BASE_WALL_MS + 30 * 86_400_000,
    tz: str = "UTC",
    weekday_min: int = 60,
    weekend_min: int = 60,
    schedule: list[str] | None = None,
    group_budget_min: dict[str, int] | None = None,
    warn_before_min: list[int] | None = None,
    grace_sec: int = 0,
    idle_timeout_sec: int = 300,
    app_mode: str = "blocklist",
    app_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "policy_id": policy_id,
        "version": version,
        "child_id": child_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "timezone": tz,
        "time": {
            "daily_quota_min": {
                "weekday": weekday_min,
                "weekend": weekend_min,
            },
            "schedule": schedule if schedule is not None else ["1" * 48 for _ in range(7)],
            "group_budget_min": group_budget_min if group_budget_min is not None else {},
            "warn_before_min": warn_before_min if warn_before_min is not None else [10, 5, 1],
            "grace_sec": grace_sec,
            "idle_timeout_sec": idle_timeout_sec,
        },
        "apps": {
            "mode": app_mode,
            "rules": app_rules if app_rules is not None else [],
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


def _active_activity(
    exe: str | None = "notepad.exe",
    sha256: str | None = None,
    *,
    idle_sec: int = 0,
    session_active: bool = True,
    workstation_locked: bool = False,
) -> Activity:
    return Activity(
        idle_sec=idle_sec,
        session_active=session_active,
        workstation_locked=workstation_locked,
        foreground_exe=exe,
        foreground_sha256=sha256,
    )


class Harness:
    """In-memory deterministic test harness for Runtime."""

    def __init__(
        self,
        *,
        enroll: bool = True,
        with_policy: bool = True,
        policy_kwargs: dict[str, Any] | None = None,
        fingerprint_hash: str = FINGERPRINT,
    ) -> None:
        self.priv_key, self.pub_key = generate_keypair()
        self.clock = FakeClock(wall_ms=BASE_WALL_MS, mono_ms=BASE_MONO_MS)
        self.server_clock = ServerClock(self.clock)
        self.store = Store(":memory:", protector=NullProtector())

        if enroll:
            self.store.save_enrollment(
                _make_identity(self.pub_key, fingerprint_hash=FINGERPRINT),
                _make_tokens(BASE_WALL_MS),
            )
            if with_policy:
                raw_policy = _make_policy(self.priv_key, **(policy_kwargs or {}))
                self.store.save_policy(raw_policy)

        self.runtime = Runtime(
            self.store,
            self.clock,
            self.server_clock,
            fingerprint_hash=fingerprint_hash,
        )

    def new_runtime(self, *, fingerprint_hash: str = FINGERPRINT) -> Runtime:
        self.runtime = Runtime(
            self.store,
            self.clock,
            self.server_clock,
            fingerprint_hash=fingerprint_hash,
        )
        return self.runtime

    def step(
        self,
        ms: int,
        activity: Activity | None = None,
        *,
        advance_wall: bool = True,
    ):
        self.clock.advance(ms)
        if not advance_wall:
            self.clock.set_wall(self.clock.wall_ms() - ms)
        return self.runtime.tick(activity or _active_activity())


# ===========================================================================
# 1. Boot & Identity States
# ===========================================================================


def test_unenrolled_boot_suppresses_enforcement_and_events() -> None:
    h = Harness(enroll=False)
    rt = h.runtime

    assert rt.enrolled is False
    assert rt.revoked is False
    assert rt.identity is None
    assert rt.policy is None
    assert rt.policy_version == 0

    res = rt.tick(_active_activity())
    assert res.decision is None
    assert res.notices == ()

    assert rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)]) == 0
    assert rt.queue_size() == 0
    assert rt.next_batch() is None

    cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    handled = rt.handle_command(cmd)
    assert handled.outcome == "ignored"
    assert h.store.handled_commands() == {}
    assert h.store.pending_results() == []


def test_machine_guid_mismatch_treats_as_unenrolled_without_wiping_store() -> None:
    h = Harness(enroll=True, with_policy=True, fingerprint_hash=OTHER_FINGERPRINT)
    rt = h.runtime

    assert rt.enrolled is False
    assert rt.identity is None
    assert rt.policy is None
    assert rt.policy_version == 0

    res = rt.tick(_active_activity())
    assert res.decision is None
    assert res.notices == ()

    # Existing store contents must NOT be wiped on fingerprint mismatch.
    stored_id = h.store.load_identity()
    assert stored_id is not None
    assert stored_id.fingerprint_hash == FINGERPRINT
    assert h.store.load_tokens() is not None
    assert h.store.load_policy(h.pub_key) is not None


def test_missing_or_corrupt_tokens_sets_needs_pairing_and_keeps_enforcing() -> None:
    # Case A: tokens deleted from store
    h = Harness(enroll=True, with_policy=True)
    h.store.delete("tokens")
    rt = h.new_runtime()

    assert rt.enrolled is True
    assert rt.policy is not None
    conn = rt.connectivity()
    assert conn.needs_pairing is True
    assert conn.connected is False

    # Enforcement still runs on cached policy
    rt.tick(_active_activity())
    res = h.step(2_000)
    assert res.decision is not None
    assert res.decision.quota_used_sec == 2
    assert h.store.load_identity() is not None
    assert h.store.load_policy(h.pub_key) is not None

    # Saving fresh tokens clears needs_pairing
    rt.save_tokens(_make_tokens(rt.now_ms()))
    assert rt.connectivity().needs_pairing is False

    # Case B: undecodable/corrupt tokens blob in store
    h.store.set("tokens", "not-valid-base64-or-json!!!")
    rt2 = h.new_runtime()
    assert rt2.enrolled is True
    assert rt2.connectivity().needs_pairing is True
    assert rt2.policy is not None
    assert h.store.load_engine_state() is not None


def test_restart_discards_tampered_cached_policy() -> None:
    h = Harness(enroll=True, with_policy=True)
    # Tamper with stored policy body_json directly in SQLite
    raw = json.loads(h.store._conn.execute("SELECT body_json FROM policy WHERE id = 1").fetchone()[0])  # type: ignore[attr-defined]
    raw["time"]["daily_quota_min"]["weekday"] = 1440
    h.store._conn.execute("UPDATE policy SET body_json = ? WHERE id = 1", (json.dumps(raw),))  # type: ignore[attr-defined]

    rt = h.new_runtime()
    assert rt.enrolled is True
    assert rt.policy is None
    assert rt.policy_version == 0

    res = rt.tick(_active_activity())
    assert res.decision is None
    assert rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)]) == 0


def test_restart_restores_clock_guard_and_evaluator_state() -> None:
    # 15 min quota, warn at 10 min (600 s remaining)
    h = Harness(
        enroll=True,
        with_policy=True,
        policy_kwargs={"weekday_min": 15, "warn_before_min": [10]},
    )
    rt = h.runtime

    # Baseline tick + 5 minutes of active usage (300 s -> 600 s left -> triggers 10-min warning)
    rt.tick(_active_activity())
    for _ in range(60):
        h.step(5_000)

    # Grant 5 minutes via add_time command
    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 5})
    assert rt.handle_command(add_cmd).outcome == "applied"

    # Engage manual lock
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    assert rt.handle_command(lock_cmd).outcome == "applied"
    tick_before = rt.tick(_active_activity())
    assert tick_before.decision is not None
    assert tick_before.decision.state is EngineState.LOCKED
    assert tick_before.decision.lock_reason == LockReason.MANUAL.value

    # Drain all events before restart
    batch = rt.next_batch()
    assert batch is not None
    rt.ack_batch(batch[0])
    assert rt.queue_size() == 0

    # Restart Runtime on the same Store
    rt2 = h.new_runtime()
    assert rt2.enrolled is True
    assert rt2.policy_version == 1

    # Manual lock, usage totals, and grant pool must survive restart
    hb = rt2.heartbeat_info()
    assert hb.locked is True
    assert hb.quota_used_sec == 300

    # Unlock manual lock -> returns to ALLOWED with 600s base + 300s grant = 900s effective
    unlock_cmd = _make_command(h.priv_key, CommandType.UNLOCK)
    assert rt2.handle_command(unlock_cmd).outcome == "applied"
    tick_after = rt2.tick(_active_activity())
    assert tick_after.decision is not None
    assert tick_after.decision.state is EngineState.ALLOWED
    assert tick_after.decision.quota_used_sec == 300
    assert tick_after.decision.pool_left_sec == 300

    # Because 10-min warning was already persisted in warned state (and add_time cleared it,
    # then 900s > 600s), advancing 300s reaches 600s remaining and triggers warning once.
    for _ in range(60):
        h.step(5_000)
    # Restart again after warning is recorded in warned set
    rt3 = h.new_runtime()
    tick_restarted = h.step(1_000)
    assert tick_restarted.decision is not None
    assert not any(ev.type == EventType.QUOTA_WARNING.value for ev in tick_restarted.decision.events)


# ===========================================================================
# 2. Tick Execution & Clock Rollback
# ===========================================================================


def test_mono_delta_capped_at_max_tick_delta_ms() -> None:
    h = Harness()
    rt = h.runtime

    # First tick establishes mono baseline (delta = 0)
    first = rt.tick(_active_activity())
    assert first.decision is not None
    assert first.decision.counted_ms == 0
    assert first.decision.quota_used_sec == 0

    # Simulate sleep/resume jump of 60 seconds -> capped at MAX_TICK_DELTA_MS (5000 ms)
    jumped = h.step(60_000)
    assert jumped.decision is not None
    assert jumped.decision.counted_ms == MAX_TICK_DELTA_MS
    assert jumped.decision.quota_used_sec == MAX_TICK_DELTA_MS // 1000

    # Idle, inactive session, or workstation locked do not count usage
    idle_res = h.step(2_000, _active_activity(idle_sec=300))
    assert idle_res.decision is not None
    assert idle_res.decision.counted_ms == 0

    inactive_res = h.step(2_000, _active_activity(session_active=False))
    assert inactive_res.decision is not None
    assert inactive_res.decision.counted_ms == 0

    locked_ws_res = h.step(2_000, _active_activity(workstation_locked=True))
    assert locked_ws_res.decision is not None
    assert locked_ws_res.decision.counted_ms == 0


def test_foreground_app_classification_routes_group_usage() -> None:
    sha_edu = "c" * 64
    rules = [
        {
            "rule_id": "rule-sha",
            "name": "custom_browser.exe",
            "sha256": sha_edu,
            "category": Category.EDUCATION.value,
            "action": Action.ALLOW.value,
            "source": "parent",
        },
        {
            "rule_id": "rule-name",
            "name": "minecraft.exe",
            "sha256": None,
            "category": Category.GAMES.value,
            "action": Action.ALLOW.value,
            "source": "parent",
        },
    ]
    h = Harness(policy_kwargs={"app_rules": rules})
    rt = h.runtime

    rt.tick(_active_activity())

    # Match by sha256 -> education
    h.step(3_000, _active_activity("custom_browser.exe", sha_edu))
    # Match by name -> games
    h.step(4_000, _active_activity("minecraft.exe", None))
    # Unmatched executable -> uncategorized
    h.step(2_000, _active_activity("unknown_tool.exe", None))

    usage = rt._evaluator.usage  # noqa: SLF001
    assert usage.total_sec() == 9
    assert usage.group_sec(Category.EDUCATION) == 3
    assert usage.group_sec(Category.GAMES) == 4
    assert usage.group_sec(Category.UNCATEGORIZED) == 2


def test_clock_rollback_emits_single_event_and_notice_without_locking_evaluator() -> None:
    h = Harness()
    rt = h.runtime

    rt.tick(_active_activity())

    # Roll wall clock back by 1 hour (beyond 5000 ms tolerance)
    h.clock.advance(1_000)
    h.clock.set_wall(BASE_WALL_MS - 3_600_000)

    res1 = rt.tick(_active_activity())
    assert res1.decision is not None
    assert res1.decision.state is EngineState.ALLOWED
    assert any(n.kind == "clock_rollback" for n in res1.notices)

    batch = rt.next_batch()
    assert batch is not None
    _, events = batch
    rollback_events = [
        e for e in events if e["type"] == EventType.LOCKED.value and e["subject"] == LockReason.CLOCK_ROLLBACK.value
    ]
    assert len(rollback_events) == 1
    assert rollback_events[0]["duration_sec"] == 0
    rt.ack_batch(batch[0])

    # Subsequent ticks while wall remains rolled back must NOT emit duplicate events or notices
    res2 = h.step(1_000, advance_wall=False)
    assert res2.decision is not None
    assert res2.decision.state is EngineState.ALLOWED
    assert not any(n.kind == "clock_rollback" for n in res2.notices)
    assert rt.queue_size() == 0


def test_persistence_flush_triggers_on_state_change_events_and_interval() -> None:
    h = Harness(
        policy_kwargs={
            "weekday_min": 15,
            "weekend_min": 15,
            "schedule": ["1" * 48] * 7,
            "warn_before_min": [10],
        }
    )
    rt = h.runtime

    # Initial tick: state changes from None -> ALLOWED, so engine_state is persisted
    rt.tick(_active_activity())
    last_flush_mono = h.clock.mono_ms()
    initial_state = h.store.load_engine_state()
    assert initial_state is not None
    assert initial_state["usage"]["total_ms"] == 0

    # Advance 4s (< FLUSH_INTERVAL_MS = 10_000 ms), no state change, no events -> NOT flushed yet
    h.step(4_000)
    assert h.clock.mono_ms() - last_flush_mono < 10_000
    mid_state = h.store.load_engine_state()
    assert mid_state is not None
    assert mid_state["usage"]["total_ms"] == 0

    # Advance another 6s (total 10s == FLUSH_INTERVAL_MS) -> periodic flush writes usage
    h.step(3_000)
    h.step(3_000)
    flushed_state = h.store.load_engine_state()
    assert flushed_state is not None
    assert flushed_state["usage"]["total_ms"] == 10_000

    # Advance 1s (not at interval), then trigger immediate flush via event emission (warning at 600s)
    # Current usage = 10s; need 290s more to hit 300s used (600s remaining out of 900s).
    for _ in range(57):
        h.step(5_000)
    # Now at 295s used; let's ensure we are within 2s of last flush and cross 300s
    h.step(3_000)  # 298s used
    before_warn = h.store.load_engine_state()
    assert before_warn is not None
    # Cross 300s -> emits quota_warning -> flushes immediately regardless of FLUSH_INTERVAL_MS
    warn_res = h.step(2_000)
    assert warn_res.decision is not None
    assert any(ev.type == EventType.QUOTA_WARNING.value for ev in warn_res.decision.events)
    after_warn = h.store.load_engine_state()
    assert after_warn is not None
    assert after_warn["usage"]["total_ms"] == 300_000


# ===========================================================================
# 3. Command Handling & Atomicity
# ===========================================================================


def test_invalid_forged_or_foreign_commands_are_silently_ignored() -> None:
    h = Harness()
    rt = h.runtime
    other_priv, _ = generate_keypair()

    # 1. Forged signature (signed with wrong key)
    forged = _make_command(other_priv, CommandType.LOCK_NOW)
    assert rt.handle_command(forged).outcome == "ignored"

    # 2. Tampered payload after valid signature
    tampered = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 10})
    tampered["params"] = {"minutes": 120}
    assert rt.handle_command(tampered).outcome == "ignored"

    # 3. Invalid schema (minutes out of 1..120 range)
    bad_schema = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 500})
    assert rt.handle_command(bad_schema).outcome == "ignored"

    # 4. Non-dict raw payload
    assert rt.handle_command("not-a-dict").outcome == "ignored"

    # 5. Foreign device_id
    foreign = _make_command(h.priv_key, CommandType.LOCK_NOW, device_id=OTHER_DEVICE_ID)
    assert rt.handle_command(foreign).outcome == "ignored"

    # Zero DB writes across handled_commands, pending_results, and events
    assert h.store.handled_commands() == {}
    assert h.store.pending_results() == []
    assert rt.queue_size() == 0
    assert rt.heartbeat_info().locked is False


def test_duplicate_command_does_not_reapply_and_requeues_result() -> None:
    h = Harness()
    rt = h.runtime

    cmd_id = _uuid4()
    cmd = _make_command(
        h.priv_key,
        CommandType.ADD_TIME,
        command_id=cmd_id,
        params={"minutes": 10},
    )

    first = rt.handle_command(cmd)
    assert first.outcome == "applied"
    assert first.status == CommandStatus.APPLIED.value
    assert len(h.store.pending_results()) == 1

    # Simulate heartbeat clearing pending results
    rt.results_sent([cmd_id])
    assert h.store.pending_results() == []

    # Re-deliver same command_id -> outcome="duplicate", pool stays 600s (not 1200s), result re-queued
    dup = rt.handle_command(cmd)
    assert dup.outcome == "duplicate"
    assert dup.command_id == cmd_id
    assert dup.status == CommandStatus.APPLIED.value
    assert h.store.pending_results() == [{"command_id": cmd_id, "status": CommandStatus.APPLIED.value}]

    tick = rt.tick(_active_activity())
    assert tick.decision is not None
    assert tick.decision.pool_left_sec == 600


def test_expired_command_uses_server_clock_estimate_or_guard_fallback() -> None:
    h = Harness()
    rt = h.runtime

    # Without ServerClock observation, fallback is ClockGuard trusted_ms (BASE_WALL_MS)
    expired_local = _make_command(
        h.priv_key,
        CommandType.LOCK_NOW,
        issued_at=BASE_WALL_MS - 10_000,
        expires_at=BASE_WALL_MS,  # expires_at <= trusted_ms -> expired
    )
    res1 = rt.handle_command(expired_local)
    assert res1.outcome == "expired"
    assert res1.status == CommandStatus.EXPIRED.value
    assert rt.heartbeat_info().locked is False

    # Now observe a ServerClock Date header 30s ahead of local wall clock
    server_now = BASE_WALL_MS + 30_000
    assert h.server_clock.observe(_http_date(server_now)) is True

    # Command expires at BASE_WALL_MS + 15_000: valid by local ClockGuard, EXPIRED by ServerClock!
    expired_by_server = _make_command(
        h.priv_key,
        CommandType.LOCK_NOW,
        issued_at=BASE_WALL_MS,
        expires_at=BASE_WALL_MS + 15_000,
    )
    res2 = rt.handle_command(expired_by_server)
    assert res2.outcome == "expired"
    assert res2.status == CommandStatus.EXPIRED.value
    assert rt.heartbeat_info().locked is False
    assert {r["command_id"]: r["status"] for r in h.store.pending_results()} == {
        expired_local["command_id"]: CommandStatus.EXPIRED.value,
        expired_by_server["command_id"]: CommandStatus.EXPIRED.value,
    }


def test_lock_unlock_add_time_atomic_persistence_and_events() -> None:
    h = Harness(policy_kwargs={"weekday_min": 1})  # 60s quota
    rt = h.runtime

    # 1. lock_now -> updates engine_state, handled_commands, pending_results; next tick emits locked(manual)
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    lock_res = rt.handle_command(lock_cmd)
    assert lock_res.outcome == "applied"
    assert lock_cmd["command_id"] in h.store.handled_commands()
    assert h.store.load_engine_state()["manual_lock"] is True  # type: ignore[index]

    t1 = rt.tick(_active_activity())
    assert t1.decision is not None
    assert t1.decision.state is EngineState.LOCKED
    assert t1.decision.lock_reason == LockReason.MANUAL.value
    assert any(
        e.type == EventType.LOCKED.value and e.subject == LockReason.MANUAL.value
        for e in t1.decision.events
    )

    # 2. add_time -> records override_granted event immediately and adds bonus pool
    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 5})
    add_res = rt.handle_command(add_cmd)
    assert add_res.outcome == "applied"
    assert len(add_res.events) == 1
    assert add_res.events[0].type == EventType.OVERRIDE_GRANTED.value
    assert add_res.events[0].subject == "add_time"
    assert add_res.events[0].duration_sec == 300

    # Manual lock still beats add_time pool until unlocked
    t2 = h.step(1_000)
    assert t2.decision is not None
    assert t2.decision.state is EngineState.LOCKED
    assert t2.decision.lock_reason == LockReason.MANUAL.value

    # 3. unlock -> clears manual_lock and allows enforcement with bonus pool
    unlock_cmd = _make_command(h.priv_key, CommandType.UNLOCK)
    unlock_res = rt.handle_command(unlock_cmd)
    assert unlock_res.outcome == "applied"

    t3 = h.step(1_000)
    assert t3.decision is not None
    assert t3.decision.state is EngineState.ALLOWED
    assert t3.decision.pool_left_sec == 300

    # Verify events persisted in queue
    batch = rt.next_batch()
    assert batch is not None
    event_types = [e["type"] for e in batch[1]]
    assert EventType.LOCKED.value in event_types
    assert EventType.OVERRIDE_GRANTED.value in event_types


def test_command_transaction_failure_rolls_back_in_memory_state(monkeypatch: pytest.MonkeyPatch) -> None:
    h = Harness()
    rt = h.runtime

    cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("simulated sqlite failure")

    monkeypatch.setattr(h.store, "save_engine_state", boom)

    with pytest.raises(RuntimeError, match="simulated sqlite failure"):
        rt.handle_command(cmd)

    # Both Evaluator and CommandHandler must be restored to pre-command state
    assert rt.heartbeat_info().locked is False
    assert rt._handler is not None and not rt._handler.is_handled(cmd["command_id"])  # noqa: SLF001


def test_purge_data_clears_policy_events_grants_but_preserves_usage_and_manual_lock() -> None:
    h = Harness(policy_kwargs={"weekday_min": 15, "warn_before_min": [10]})
    rt = h.runtime

    # Count 300s of usage (triggers 10-min warning), add a grant, queue an earlier command result, and lock
    rt.tick(_active_activity())
    for _ in range(60):
        h.step(5_000)

    add_cmd = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 10})
    assert rt.handle_command(add_cmd).outcome == "applied"
    lock_cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    assert rt.handle_command(lock_cmd).outcome == "applied"
    rt.tick(_active_activity())

    assert rt.queue_size() > 0
    assert len(h.store.pending_results()) == 2

    # Execute purge_data
    purge_cmd = _make_command(h.priv_key, CommandType.PURGE_DATA)
    purge_res = rt.handle_command(purge_cmd)
    assert purge_res.outcome == "applied"
    assert purge_res.purge is True

    # Policy is cleared; events queue is emptied; only purge_data's result remains in pending_results
    assert rt.policy is None
    assert rt.policy_version == 0
    assert h.store.load_policy(h.pub_key) is None
    assert rt.queue_size() == 0
    assert h.store.pending_results() == [
        {"command_id": purge_cmd["command_id"], "status": CommandStatus.APPLIED.value}
    ]

    # Today's usage total and manual_lock survive purge; grants and warned are cleared
    assert rt._evaluator.usage.total_sec() == 300  # noqa: SLF001
    assert rt._evaluator.usage.pool_left_sec(rt.now_ms()) == 0  # noqa: SLF001
    assert rt._evaluator.manual_lock is True  # noqa: SLF001

    # Events and tick enforcement are suppressed while no policy is held
    assert rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)]) == 0
    suppressed_tick = h.step(1_000)
    assert suppressed_tick.decision is None

    # Accepting a fresh policy (even version 1 after purge) resumes enforcement and event emission
    new_policy = _make_policy(h.priv_key, policy_id=202, version=1)
    assert rt.accept_policy(new_policy) == "accepted"
    assert rt.policy_version == 1
    assert rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)]) == 1


# ===========================================================================
# 4. Policy Acceptance & Connectivity
# ===========================================================================


def test_accept_policy_validation_and_version_ordering() -> None:
    h = Harness(policy_kwargs={"policy_id": 100, "version": 5})
    rt = h.runtime
    other_priv, _ = generate_keypair()

    # Bad signature -> rejected
    bad_sig = _make_policy(other_priv, policy_id=101, version=6)
    assert rt.accept_policy(bad_sig) == "rejected"
    assert rt.policy_version == 5

    # Tampered field -> rejected
    tampered = copy.deepcopy(_make_policy(h.priv_key, policy_id=101, version=6))
    tampered["always_allow"] = ["evil.example.test"]
    assert rt.accept_policy(tampered) == "rejected"
    assert rt.policy_version == 5

    # Wrong child_id -> rejected
    wrong_child = _make_policy(h.priv_key, policy_id=101, version=6, child_id=OTHER_CHILD_ID)
    assert rt.accept_policy(wrong_child) == "rejected"
    assert rt.policy_version == 5

    # Lower version -> rejected
    lower_ver = _make_policy(h.priv_key, policy_id=99, version=4)
    assert rt.accept_policy(lower_ver) == "rejected"
    assert rt.policy_version == 5

    # Equal version -> unchanged
    same_ver = _make_policy(h.priv_key, policy_id=100, version=5)
    assert rt.accept_policy(same_ver) == "unchanged"
    assert rt.policy_version == 5

    # Higher version -> accepted and persisted
    newer_ver = _make_policy(h.priv_key, policy_id=102, version=6)
    assert rt.accept_policy(newer_ver) == "accepted"
    assert rt.policy_version == 6
    assert rt.policy is not None and rt.policy.policy_id == 102


def test_connectivity_transitions_and_fail_closed_policy_expiry() -> None:
    policy_ttl_ms = 600_000  # 10 minutes
    h = Harness(
        policy_kwargs={
            "issued_at": BASE_WALL_MS,
            "expires_at": BASE_WALL_MS + policy_ttl_ms,
            "weekday_min": 5,
        }
    )
    rt = h.runtime

    # Initially never synced -> connected=False, policy_stale=False
    c0 = rt.connectivity()
    assert c0.connected is False
    assert c0.policy_stale is False
    assert c0.needs_pairing is False

    # Mark sync ok -> connected=True
    rt.mark_sync_ok()
    c1 = rt.connectivity()
    assert c1.connected is True
    assert c1.policy_stale is False

    # Advance just under CONNECTED_WINDOW_MS (179_999 ms) -> still connected
    h.clock.advance(CONNECTED_WINDOW_MS - 1)
    assert rt.connectivity().connected is True

    # Cross CONNECTED_WINDOW_MS (180_000 ms) -> disconnected, policy still fresh
    h.clock.advance(1)
    c2 = rt.connectivity()
    assert c2.connected is False
    assert c2.policy_stale is False

    # Re-sync, then advance past policy.expires_at -> policy_stale=True and connected=False
    rt.mark_sync_ok()
    assert rt.connectivity().connected is True
    h.clock.advance(policy_ttl_ms)
    c3 = rt.connectivity()
    assert c3.policy_stale is True
    assert c3.connected is False

    # Fail-closed: enforcement continues even after policy expires
    rt.tick(_active_activity())
    res = h.step(3_000)
    assert res.decision is not None
    assert res.decision.quota_used_sec == 3

    # needs_pairing forces connected=False even after sync
    rt.set_needs_pairing(True)
    assert rt.connectivity().connected is False
    assert rt.connectivity().needs_pairing is True


# ===========================================================================
# 5. Heartbeat, Batching, Revocation & Local Child Ack
# ===========================================================================


def test_heartbeat_info_concrete_values_and_results_sent() -> None:
    # Unenrolled runtime still returns concrete ints/bools (never None)
    unenrolled = Harness(enroll=False).runtime
    hb_unenrolled = unenrolled.heartbeat_info()
    assert hb_unenrolled.policy_version == 0
    assert hb_unenrolled.quota_used_sec == 0
    assert hb_unenrolled.locked is False
    assert hb_unenrolled.command_results == ()

    # Enrolled runtime with usage, command results, and lock
    h = Harness(policy_kwargs={"version": 3, "weekday_min": 1})
    rt = h.runtime

    rt.tick(_active_activity())
    h.step(5_000)
    h.step(5_000)

    c1 = _make_command(h.priv_key, CommandType.ADD_TIME, params={"minutes": 5})
    c2 = _make_command(h.priv_key, CommandType.LOCK_NOW)
    rt.handle_command(c1)
    rt.handle_command(c2)
    rt.tick(_active_activity())

    hb = rt.heartbeat_info()
    assert hb.policy_version == 3
    assert hb.quota_used_sec == 10
    assert hb.locked is True
    assert {r["command_id"]: r["status"] for r in hb.command_results} == {
        c1["command_id"]: CommandStatus.APPLIED.value,
        c2["command_id"]: CommandStatus.APPLIED.value,
    }

    # Clear one acknowledged command result
    rt.results_sent([c1["command_id"]])
    hb2 = rt.heartbeat_info()
    assert hb2.command_results == (
        {"command_id": c2["command_id"], "status": CommandStatus.APPLIED.value},
    )


def test_event_queue_batch_delegation() -> None:
    h = Harness()
    rt = h.runtime

    count = rt.emit(
        [
            PendingEvent(EventType.APP_START.value, "calc.exe", 0),
            PendingEvent(EventType.APP_STOP.value, "calc.exe", 12),
        ]
    )
    assert count == 2
    assert rt.queue_size() == 2

    batch = rt.next_batch()
    assert batch is not None
    batch_id, events = batch
    assert len(events) == 2
    assert events[0]["type"] == EventType.APP_START.value
    assert events[0]["subject"] == "calc.exe"
    assert events[0]["policy_id"] == 101
    assert events[1]["duration_sec"] == 12

    # Ack removes frozen rows
    assert rt.ack_batch(batch_id) == 2
    assert rt.queue_size() == 0
    assert rt.next_batch() is None

    # Drop removes rejected batch rows
    rt.emit([PendingEvent(EventType.DOMAIN_QUERY.value, "example.com", 0)])
    batch2 = rt.next_batch()
    assert batch2 is not None
    assert rt.drop_batch(batch2[0]) == 1
    assert rt.queue_size() == 0


def test_mark_revoked_immediately_stops_enforcement_commands_and_collection() -> None:
    h = Harness()
    rt = h.runtime

    rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)])
    assert rt.queue_size() == 1

    rt.mark_revoked()
    assert rt.revoked is True
    assert rt.connectivity().connected is False

    # Next tick yields decision=None and surfaces the "revoked" notice
    res = rt.tick(_active_activity())
    assert res.decision is None
    assert any(n.kind == "revoked" for n in res.notices)

    # Further event emission, batch retrieval, and command handling are blocked
    assert rt.emit([PendingEvent(EventType.APP_START.value, "app2.exe", 0)]) == 0
    assert rt.next_batch() is None
    cmd = _make_command(h.priv_key, CommandType.LOCK_NOW)
    assert rt.handle_command(cmd).outcome == "ignored"


def test_child_ack_is_local_only_and_survives_purge() -> None:
    h = Harness()
    rt = h.runtime

    assert rt.child_ack() is None

    rt.record_child_ack("notice-v1")
    ack = rt.child_ack()
    assert ack == {"ts": BASE_WALL_MS, "notice_version": "notice-v1"}

    # Survives purge_data
    purge_cmd = _make_command(h.priv_key, CommandType.PURGE_DATA)
    assert rt.handle_command(purge_cmd).outcome == "applied"
    assert rt.child_ack() == {"ts": BASE_WALL_MS, "notice_version": "notice-v1"}

    # Never included in heartbeat_info or event batches
    rt.accept_policy(_make_policy(h.priv_key, policy_id=202, version=1))
    rt.emit([PendingEvent(EventType.APP_START.value, "app.exe", 0)])
    hb = rt.heartbeat_info()
    assert "child_ack" not in str(hb)
    batch = rt.next_batch()
    assert batch is not None
    assert all("child_ack" not in json.dumps(ev) for ev in batch[1])