"""End-to-end integration tests: real agent core against real in-process FastAPI app."""

from __future__ import annotations

import copy
import hashlib
import inspect
import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

# Ensure ``server/`` is importable as ``tests.helpers`` / ``app.*`` regardless of cwd.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_SERVER_DIR = _REPO_ROOT / "server"
if str(_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVER_DIR))

from server.tests.helpers import (  # noqa: E402
    create_child,
    csrf_headers,
    make_client,
    register_login,
)

from agent.core.api import ApiClient  # noqa: E402
from agent.core.clock import FakeClock  # noqa: E402
from agent.core.evaluator import EngineState, PendingEvent  # noqa: E402
from agent.core.identity import Identity  # noqa: E402
from agent.core.ports import NullProtector  # noqa: E402
from agent.core.runtime import Activity, Runtime  # noqa: E402
from agent.core.server_clock import ServerClock  # noqa: E402
from agent.core.store import Store  # noqa: E402
from agent.core.sync_worker import SyncWorker  # noqa: E402
from common.models import CommandStatus, CommandType, EventType, LockReason  # noqa: E402

PARENT_EMAIL = "parent-e2e@example.com"
PARENT_PASSWORD = "correct-horse-battery-e2e"
MACHINE_GUID = "12345678-1234-4123-8123-123456789abc"
FINGERPRINT_HASH = hashlib.sha256(MACHINE_GUID.encode("utf-8")).hexdigest()
AGENT_VERSION = "0.1.0-e2e"
REISSUE_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000


def _active_activity(exe: str = "notepad.exe") -> Activity:
    return Activity(
        idle_sec=0,
        session_active=True,
        workstation_locked=False,
        foreground_exe=exe,
        foreground_sha256=None,
    )


class E2EEnv:
    """In-process FastAPI server + real agent core stack."""

    def __init__(
        self,
        client: TestClient,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self.parent = client
        self.agent_http = client
        self.app = client.app
        self.monkeypatch = monkeypatch

        self.csrf = register_login(self.parent, PARENT_EMAIL, PARENT_PASSWORD)
        self.child_id = create_child(self.parent, self.csrf, "An")

        self.store = Store(":memory:", protector=NullProtector())
        self.clock = FakeClock(wall_ms=0, mono_ms=100_000)
        self.server_clock = ServerClock(self.clock)

        self.runtime: Runtime | None = None
        self.api: ApiClient | None = None
        self.worker: SyncWorker | None = None
        self.revoked_events = 0
        self.policy_updates = 0

    def close(self) -> None:
        if self.worker is not None:
            self.worker.stop(timeout_sec=2.0)
            self.worker = None
        self.store.close()

    def create_pairing_code(self) -> str:
        resp = self.parent.post(
            f"/api/v1/children/{self.child_id}/pairing-codes",
            headers=csrf_headers(self.csrf),
        )
        assert resp.status_code == 201, resp.text
        return str(resp.json()["code"])

    def enroll_agent(
        self,
        device_name: str = "Kids-PC",
        *,
        open_schedule_24_7: bool = True,
    ) -> Runtime:
        if open_schedule_24_7:
            p1 = self.get_parent_policy()
            p_open = copy.deepcopy(p1)
            p_open["time"]["schedule"] = ["1" * 48 for _ in range(7)]
            self.put_parent_policy(p_open)

        code = self.create_pairing_code()
        bootstrap_api = ApiClient(
            self.agent_http,
            self.store,
            self.server_clock,
            self.clock.wall_ms,
        )
        enrolled = bootstrap_api.enroll(code, FINGERPRINT_HASH, device_name)

        # Sync FakeClock directly to the server's policy issued_at timestamp.
        self.clock.set_wall(int(enrolled.policy["issued_at"]))

        identity = Identity(
            device_id=enrolled.device_id,
            child_id=enrolled.child_id,
            server_url="http://testserver",
            server_public_key=enrolled.server_public_key,
            fingerprint_hash=FINGERPRINT_HASH,
        )
        self.store.save_enrollment(identity, enrolled.tokens)
        self.store.save_policy(enrolled.policy)

        self.runtime = Runtime(
            self.store,
            self.clock,
            self.server_clock,
            fingerprint_hash=FINGERPRINT_HASH,
        )
        self.api = ApiClient(
            self.agent_http,
            self.runtime,
            self.server_clock,
            self.runtime.now_ms,
        )
        self.worker = SyncWorker(
            self.runtime,
            self.api,
            self.clock,
            agent_version=AGENT_VERSION,
            on_revoked=self._on_revoked,
            on_policy_updated=self._on_policy_updated,
        )
        return self.runtime

    def _on_revoked(self) -> None:
        self.revoked_events += 1

    def _on_policy_updated(self) -> None:
        self.policy_updates += 1

    def get_parent_policy(self) -> dict[str, Any]:
        resp = self.parent.get(
            f"/api/v1/children/{self.child_id}/policy",
            headers=csrf_headers(self.csrf),
        )
        assert resp.status_code == 200, resp.text
        return dict(resp.json())

    def put_parent_policy(self, policy_dict: dict[str, Any]) -> dict[str, Any]:
        body = {
            "time": policy_dict["time"],
            "apps": policy_dict["apps"],
            "web": policy_dict["web"],
            "always_allow": policy_dict["always_allow"],
        }
        resp = self.parent.put(
            f"/api/v1/children/{self.child_id}/policy",
            json=body,
            headers=csrf_headers(self.csrf),
        )
        assert resp.status_code == 201, resp.text
        return dict(resp.json())

    def advance_both_clocks(self, ms: int) -> None:
        """Advance FakeClock and patch server clock helpers deterministically."""
        self.clock.advance(ms)
        target_ms = self.clock.wall_ms()

        def fake_server_now() -> int:
            return target_ms

        for mod_name, mod in list(sys.modules.items()):
            if not mod_name.startswith("app.") or mod is None:
                continue
            for attr_name, fn in inspect.getmembers(mod, inspect.isfunction):
                if getattr(fn, "__module__", "") != mod_name:
                    continue
                if "now" in attr_name and len(inspect.signature(fn).parameters) == 0:
                    self.monkeypatch.setattr(mod, attr_name, fake_server_now)


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "e2e.db"
    with make_client(db_path=db_file) as client:
        harness = E2EEnv(client, monkeypatch)
        try:
            yield harness
        finally:
            harness.close()


# ===========================================================================
# 1. Full Enrollment & Initial Policy Hydration
# ===========================================================================


def test_full_enrollment_and_initial_policy_hydration(env: E2EEnv) -> None:
    rt = env.enroll_agent("LivingRoom-PC")

    assert rt.enrolled is True
    assert rt.revoked is False
    assert rt.identity is not None
    assert rt.identity.child_id == env.child_id
    assert rt.identity.fingerprint_hash == FINGERPRINT_HASH
    assert rt.policy is not None
    assert rt.policy_version >= 1

    hb = rt.heartbeat_info()
    assert hb.policy_version == rt.policy_version
    assert hb.quota_used_sec == 0
    assert hb.locked is False
    assert hb.command_results == ()

    # Enforcement and usage counting start immediately
    t0 = rt.tick(_active_activity())
    assert t0.decision is not None
    assert t0.decision.state is EngineState.ALLOWED

    env.clock.advance(4_000)
    t1 = rt.tick(_active_activity())
    assert t1.decision is not None
    assert t1.decision.quota_used_sec == 4
    assert rt.heartbeat_info().quota_used_sec == 4


# ===========================================================================
# 2. Quota Exhaustion, Grace Period, Locking & Event Batch Round-Trip
# ===========================================================================


def test_quota_exhaustion_grace_locking_and_event_batch_round_trip(env: E2EEnv) -> None:
    rt = env.enroll_agent()
    assert env.worker is not None

    # Set daily quota = 1 min (60s), grace = 5s, warn at 1 min
    current = env.get_parent_policy()
    updated = copy.deepcopy(current)
    updated["time"]["daily_quota_min"] = {"weekday": 1, "weekend": 1}
    updated["time"]["grace_sec"] = 5
    updated["time"]["warn_before_min"] = [1]
    updated["time"]["schedule"] = ["1" * 48 for _ in range(7)]
    env.put_parent_policy(updated)

    sync1 = env.worker.sync_now()
    assert sync1.did_policy_fetch is True
    assert rt.policy_version == updated["version"] + 1

    # Tick through 60s daily quota (12 x 5s ticks) -> crosses 1-min warning and enters GRACE
    rt.tick(_active_activity())
    for _ in range(12):
        env.clock.advance(5_000)
        res = rt.tick(_active_activity())
    assert res.decision is not None
    assert res.decision.state is EngineState.GRACE
    assert res.decision.quota_used_sec == 60

    # Tick through 5s grace period -> transitions to LOCKED(quota)
    env.clock.advance(5_000)
    locked_res = rt.tick(_active_activity())
    assert locked_res.decision is not None
    assert locked_res.decision.state is EngineState.LOCKED
    assert locked_res.decision.lock_reason == LockReason.QUOTA.value

    # Flush heartbeat + EventBatch (quota_warning + locked) to the real server
    assert rt.queue_size() >= 2
    sync2 = env.worker.sync_now()
    assert sync2.did_heartbeat is True
    assert sync2.events_acked >= 2
    assert rt.queue_size() == 0

    # Verify persisted heartbeat state & ingested events on reports summary
    summary_resp = env.parent.get(
        f"/api/v1/children/{env.child_id}/reports/summary",
        headers=csrf_headers(env.csrf),
    )
    assert summary_resp.status_code == 200, summary_resp.text
    summary = summary_resp.json()
    devices = summary["devices"]
    assert len(devices) == 1
    assert devices[0]["device_name"] == "Kids-PC"
    assert devices[0]["agent_version"] == AGENT_VERSION


# ===========================================================================
# 3. Parent Commands (add_time, lock_now, unlock) via Heartbeat & Live WS
# ===========================================================================


def test_parent_commands_via_live_websocket_and_heartbeat(env: E2EEnv) -> None:
    rt = env.enroll_agent()
    assert env.worker is not None and env.api is not None and rt.identity is not None
    device_id = rt.identity.device_id

    # Exhaust a 1-minute quota with 0s grace so device enters LOCKED(quota)
    policy_cur = env.get_parent_policy()
    policy_next = copy.deepcopy(policy_cur)
    policy_next["time"]["daily_quota_min"] = {"weekday": 1, "weekend": 1}
    policy_next["time"]["grace_sec"] = 0
    policy_next["time"]["schedule"] = ["1" * 48 for _ in range(7)]
    env.put_parent_policy(policy_next)
    env.worker.sync_now()

    rt.tick(_active_activity())
    for _ in range(12):
        env.clock.advance(5_000)
        tick_res = rt.tick(_active_activity())
    assert tick_res.decision is not None
    assert tick_res.decision.state is EngineState.LOCKED
    assert tick_res.decision.lock_reason == LockReason.QUOTA.value

    # Open live WebSocket connection against the real FastAPI /api/v1/ws endpoint
    with env.agent_http.websocket_connect("/api/v1/ws", headers=env.api.ws_headers()) as ws:
        # Parent sends add_time (10 min) -> pushed over WS, applied, and acked
        add_resp = env.parent.post(
            f"/api/v1/devices/{device_id}/commands",
            json={"type": CommandType.ADD_TIME.value, "params": {"minutes": 10}},
            headers=csrf_headers(env.csrf),
        )
        assert add_resp.status_code == 201, add_resp.text
        add_cmd_id = add_resp.json()["command_id"]

        msg = ws.receive_json()
        assert msg["type"] == "command"
        handled = rt.handle_command(msg["command"])
        assert handled.outcome == "applied"
        assert handled.command_id == add_cmd_id
        ws.send_json(
            {
                "type": "ack",
                "command_id": handled.command_id,
                "status": handled.status,
            }
        )

    # Next tick transitions back from LOCKED(quota) to ALLOWED with 600s bonus pool
    env.clock.advance(1_000)
    resumed = rt.tick(_active_activity())
    assert resumed.decision is not None
    assert resumed.decision.state is EngineState.WARNING
    assert resumed.decision.pool_left_sec == 600

    # Flush override_granted event and confirm command status on server is "applied"
    env.worker.sync_now()
    cmds_resp = env.parent.get(
        f"/api/v1/devices/{device_id}/commands",
        headers=csrf_headers(env.csrf),
    )
    assert cmds_resp.status_code == 200
    by_id = {c["command_id"]: c for c in cmds_resp.json()}
    assert by_id[add_cmd_id]["status"] == CommandStatus.APPLIED.value

    # Parent issues lock_now -> delivered on heartbeat -> immediate LOCKED(manual) without grace
    lock_resp = env.parent.post(
        f"/api/v1/devices/{device_id}/commands",
        json={"type": CommandType.LOCK_NOW.value, "params": {}},
        headers=csrf_headers(env.csrf),
    )
    assert lock_resp.status_code == 201
    env.worker.sync_now()

    env.clock.advance(1_000)
    manual_locked = rt.tick(_active_activity())
    assert manual_locked.decision is not None
    assert manual_locked.decision.state is EngineState.LOCKED
    assert manual_locked.decision.lock_reason == LockReason.MANUAL.value

    # Parent issues unlock -> delivered on heartbeat -> returns to ALLOWED
    unlock_resp = env.parent.post(
        f"/api/v1/devices/{device_id}/commands",
        json={"type": CommandType.UNLOCK.value, "params": {}},
        headers=csrf_headers(env.csrf),
    )
    assert unlock_resp.status_code == 201
    env.worker.sync_now()

    env.clock.advance(1_000)
    unlocked = rt.tick(_active_activity())
    assert unlocked.decision is not None
    assert unlocked.decision.state is EngineState.WARNING


# ===========================================================================
# 4. Policy Update & Automatic Re-Issue
# ===========================================================================


def test_policy_update_and_automatic_reissue_under_7_days(env: E2EEnv) -> None:
    rt = env.enroll_agent()
    assert env.worker is not None

    # 1. Parent updates policy -> next version
    p_cur = env.get_parent_policy()
    p_next = copy.deepcopy(p_cur)
    p_next["time"]["daily_quota_min"] = {"weekday": 45, "weekend": 90}
    p_next["time"]["schedule"] = ["1" * 48 for _ in range(7)]
    env.put_parent_policy(p_next)

    sync_next = env.worker.sync_now()
    assert sync_next.did_policy_fetch is True
    expected_v = p_cur["version"] + 1
    assert rt.policy_version == expected_v
    assert env.policy_updates == 1

    tick_next = rt.tick(_active_activity())
    assert tick_next.decision is not None
    assert tick_next.decision.quota_total_sec in (45 * 60, 90 * 60)

    # 2. Advance 24 days so remaining TTL on the 30-day policy is 6 days (< REISSUE_THRESHOLD_MS)
    twenty_four_days_ms = 24 * 24 * 60 * 60 * 1000
    assert (30 * 24 * 60 * 60 * 1000 - twenty_four_days_ms) < REISSUE_THRESHOLD_MS
    env.advance_both_clocks(twenty_four_days_ms)

    # Heartbeat triggers server automatic re-issue, and SyncWorker fetches & accepts it
    sync_reissue = env.worker.sync_now()
    assert sync_reissue.did_heartbeat is True
    assert sync_reissue.did_policy_fetch is True
    assert rt.policy_version == expected_v + 1
    assert env.policy_updates == 2

    # Re-authenticate parent since the 12h session cookie expired after advancing 24 days
    login_resp = env.parent.post(
        "/api/v1/auth/login",
        json={"email": PARENT_EMAIL, "password": PARENT_PASSWORD},
    )
    assert login_resp.status_code == 200, login_resp.text
    fresh_csrf = str(login_resp.json()["csrf_token"])

    # Verify policy history on server shows newest version created by "system"
    hist_resp = env.parent.get(
        f"/api/v1/children/{env.child_id}/policy/history",
        headers=csrf_headers(fresh_csrf),
    )
    assert hist_resp.status_code == 200
    history = hist_resp.json()
    assert history[0]["version"] == expected_v + 1
    assert history[0]["created_by"] == "system"


# ===========================================================================
# 5. Purge Data & Policy Recovery
# ===========================================================================


def test_purge_data_wipes_local_events_preserves_usage_and_recovers_policy(env: E2EEnv) -> None:
    rt = env.enroll_agent()
    assert env.worker is not None and rt.identity is not None
    device_id = rt.identity.device_id
    held_version = rt.policy_version

    # Count 10s of usage and emit an unsent event
    rt.tick(_active_activity())
    env.clock.advance(5_000)
    rt.tick(_active_activity())
    env.clock.advance(5_000)
    rt.tick(_active_activity())
    assert rt.heartbeat_info().quota_used_sec == 10

    rt.emit([PendingEvent(EventType.APP_START.value, "calc.exe", 0)])
    assert rt.queue_size() == 1

    # Parent triggers child data purge
    purge_resp = env.parent.post(
        f"/api/v1/children/{env.child_id}/purge",
        json={"password": PARENT_PASSWORD},
        headers=csrf_headers(env.csrf),
    )
    assert purge_resp.status_code == 200, purge_resp.text

    # Heartbeat receives purge_data -> wipes local queue & policy, keeps today's 10s usage,
    # and immediately re-fetches active policy in the SAME sync_now() cycle
    sync1 = env.worker.sync_now()
    assert sync1.did_heartbeat is True
    assert sync1.commands_handled == 1
    assert sync1.did_policy_fetch is True
    assert rt.policy is not None
    assert rt.policy_version == held_version
    assert rt.queue_size() == 0
    assert rt.heartbeat_info().quota_used_sec == 10

    # purge_data command result is queued and delivered on the next heartbeat
    pending = rt.heartbeat_info().command_results
    assert len(pending) == 1
    purge_cmd_id = pending[0]["command_id"]
    assert pending[0]["status"] == CommandStatus.APPLIED.value

    sync2 = env.worker.sync_now()
    assert sync2.did_heartbeat is True
    assert rt.heartbeat_info().command_results == ()

    # Verify server marked purge_data command as "applied"
    cmds_resp = env.parent.get(
        f"/api/v1/devices/{device_id}/commands",
        headers=csrf_headers(env.csrf),
    )
    assert cmds_resp.status_code == 200
    by_id = {c["command_id"]: c for c in cmds_resp.json()}
    assert by_id[purge_cmd_id]["status"] == CommandStatus.APPLIED.value


# ===========================================================================
# 6. Token Refresh & Device Revocation
# ===========================================================================


def test_transparent_token_refresh_and_device_revocation(env: E2EEnv) -> None:
    rt = env.enroll_agent()
    assert env.worker is not None and rt.identity is not None
    device_id = rt.identity.device_id

    initial_tokens = rt.load_tokens()
    assert initial_tokens is not None
    initial_access = initial_tokens.access_token
    initial_refresh = initial_tokens.refresh_token

    # Advance FakeClock past access_expires_at so ApiClient refreshes the access token
    env.clock.advance(initial_tokens.access_expires_at - env.clock.wall_ms() + 1_000)

    # SyncWorker triggers ApiClient transparent refresh (keeping non-rotated refresh_token)
    sync_refreshed = env.worker.sync_now()
    assert sync_refreshed.did_heartbeat is True
    assert sync_refreshed.error is None

    refreshed_tokens = rt.load_tokens()
    assert refreshed_tokens is not None
    assert refreshed_tokens.refresh_token == initial_refresh
    assert refreshed_tokens.access_expires_at > initial_tokens.access_expires_at
    assert refreshed_tokens.access_token != initial_access

    # Parent revokes the device
    del_resp = env.parent.delete(
        f"/api/v1/devices/{device_id}",
        headers=csrf_headers(env.csrf),
    )
    assert del_resp.status_code == 204, del_resp.text

    # Next sync receives 401 device_revoked -> marks Runtime revoked, fires on_revoked once,
    # and halts further enforcement and event collection
    sync_revoked = env.worker.sync_now()
    assert sync_revoked.error == "DeviceRevoked"
    assert rt.revoked is True
    assert env.revoked_events == 1

    tick_after = rt.tick(_active_activity())
    assert tick_after.decision is None
    assert rt.emit([PendingEvent(EventType.APP_START.value, "stopped.exe", 0)]) == 0
    assert rt.queue_size() == 0

    # Subsequent sync calls do nothing and do not re-fire on_revoked
    noop = env.worker.sync_now()
    assert noop.did_heartbeat is False
    assert env.revoked_events == 1