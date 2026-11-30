"""Tests for the automatic policy re-issue from the heartbeat (CONTRACT 7S2, 7S6).

Time is controlled by monkeypatching ``app.clock.now_ms``. Because the access token
lives 15 minutes, the refresh token 30 days (sliding) and the parent session 12 hours,
``Env.travel_to`` moves the clock in steps of at most 10 days, calling
POST /token/refresh at every step, and ``Env.parent_login`` logs the parent in again
before every parent call.

The ``policy_changed`` push is checked by spying on ``push_policy_changed`` and on
``ConnectionManager.send_to_device`` (with a positive control through a parent PUT),
not by opening a real WebSocket.
"""

from __future__ import annotations

import copy
import sqlite3
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from sqlalchemy import event, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import tests.helpers as helpers
from app import clock
from app.models.tables import AuditLog, Device, PolicyRow
from app.routers import policy as policy_router
from app.services.policy_service import REISSUE_THRESHOLD_MS
from app.services.ws_manager import ConnectionManager
from common.signing import verify
from tests.helpers import bearer, create_child, csrf_headers, enroll_device, register_login

BASE_MS = 1_795_000_000_000
DAY_MS = 24 * 60 * 60 * 1000
POLICY_TTL_MS = 30 * DAY_MS
SEVEN_DAYS_MS = 7 * DAY_MS
_STEP_MS = 10 * DAY_MS  # intermediate refresh step, well below the 30-day refresh lifetime

EMAIL = "p@example.com"
PASSWORD = "correct-horse-battery"
PARENT_DOMAIN = "parent-block.com"
API = "/api/v1"


class Env:
    """One registered parent, one child and one enrolled device on a controllable clock."""

    def __init__(
        self,
        client: TestClient,
        engine: Engine,
        state: dict[str, int],
        csrf: str,
        enrolled: dict[str, Any],
    ) -> None:
        self.client = client
        self.engine = engine
        self.state = state
        self.csrf = csrf
        self.enrolled = enrolled
        self.child_id = str(enrolled["child_id"])
        self.device_id = str(enrolled["device_id"])
        self.public_key = str(enrolled["server_public_key"])
        self.initial_policy: dict[str, Any] = dict(enrolled["policy"])
        self.headers: dict[str, str] = bearer(enrolled)

    @property
    def now(self) -> int:
        return self.state["now"]

    def _refresh_access(self) -> None:
        r = self.client.post(
            f"{API}/token/refresh", json={"refresh_token": self.enrolled["refresh_token"]}
        )
        assert r.status_code == 200, r.text
        self.headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

    def travel_to(self, target_ms: int) -> None:
        """Move the clock forward, refreshing the device tokens at every intermediate step."""
        assert target_ms >= self.now
        while target_ms - self.now > _STEP_MS:
            self.state["now"] += _STEP_MS
            self._refresh_access()
        self.state["now"] = target_ms
        self._refresh_access()

    def parent_login(self) -> None:
        """Log the parent in again (the 12 h session may have expired)."""
        r = self.client.post(f"{API}/auth/login", json={"email": EMAIL, "password": PASSWORD})
        assert r.status_code == 200, r.text
        self.csrf = str(r.json()["csrf_token"])

    def heartbeat(self, policy_version: int) -> Response:
        return self.client.post(
            f"{API}/heartbeat",
            json={
                "policy_version": policy_version,
                "quota_used_sec": 0,
                "locked": False,
                "agent_version": "1.0.0",
                "command_results": [],
            },
            headers=self.headers,
        )

    def device_policy(self) -> dict[str, Any]:
        r = self.client.get(f"{API}/policy", headers=self.headers)
        assert r.status_code == 200, r.text
        return dict(r.json())

    def custom_parts(self) -> dict[str, Any]:
        """A full PUT body that differs from the defaults in all four parts."""
        initial = self.initial_policy
        time_part = copy.deepcopy(initial["time"])
        time_part["daily_quota_min"] = {"weekday": 60, "weekend": 100}
        web = copy.deepcopy(initial["web"])
        web["domains"] = [
            {
                "domain": PARENT_DOMAIN,
                "category": "education",
                "action": "block",
                "subdomains": True,
                "source": "parent",
            }
        ]
        return {
            "time": time_part,
            "apps": {
                "mode": "blocklist",
                "rules": [
                    {
                        "rule_id": "a1",
                        "name": "game.exe",
                        "sha256": None,
                        "category": "games",
                        "action": "block",
                        "source": "parent",
                    }
                ],
            },
            "web": web,
            "always_allow": ["school.example.edu.vn"],
        }

    def put_policy(self) -> dict[str, Any]:
        self.parent_login()
        r = self.client.put(
            f"{API}/children/{self.child_id}/policy",
            json=self.custom_parts(),
            headers=csrf_headers(self.csrf),
        )
        assert r.status_code == 201, r.text
        return dict(r.json())

    def history(self) -> list[dict[str, Any]]:
        self.parent_login()
        r = self.client.get(f"{API}/children/{self.child_id}/policy/history")
        assert r.status_code == 200, r.text
        return list(r.json())

    def parent_id(self) -> str:
        self.parent_login()
        r = self.client.get(f"{API}/auth/me")
        assert r.status_code == 200, r.text
        return str(r.json()["parent_id"])


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> Env:
    """Fresh app on an in-memory DB, clock frozen at BASE_MS, child enrolled with a device."""
    state = {"now": BASE_MS}
    monkeypatch.setattr(clock, "now_ms", lambda: state["now"])

    engines: list[Engine] = []
    real_make_engine = helpers.make_engine

    def capturing_make_engine(url: str, **kwargs: Any) -> Engine:
        engine = real_make_engine(url, **kwargs)
        engines.append(engine)
        return engine

    monkeypatch.setattr(helpers, "make_engine", capturing_make_engine)
    client = helpers.make_client(cookie_secure=False)  # in-memory DB: make_engine("sqlite://")
    assert len(engines) == 1

    csrf = register_login(client, EMAIL, PASSWORD)
    child_id = create_child(client, csrf)
    enrolled = enroll_device(client, csrf, child_id)
    return Env(client, engines[0], state, csrf, enrolled)


@pytest.fixture
def custom_env(env: Env) -> Env:
    """``env`` after a parent PUT: version 2 with custom time, apps, web (parent rule), always_allow."""
    env.put_policy()
    return env


# --------------------------------------------------------------------------- #
# Database helpers
# --------------------------------------------------------------------------- #


def _policy_rows(env: Env) -> list[dict[str, Any]]:
    with Session(env.engine) as session:
        rows = session.scalars(
            select(PolicyRow)
            .where(PolicyRow.child_id == env.child_id)
            .order_by(PolicyRow.version)
        ).all()
        return [
            {"version": r.version, "policy_id": r.policy_id, "created_by": r.created_by}
            for r in rows
        ]


def _audit_rows(env: Env, action: str) -> list[dict[str, Any]]:
    with Session(env.engine) as session:
        rows = session.scalars(
            select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
        ).all()
        return [
            {
                "actor_type": r.actor_type,
                "actor_id": r.actor_id,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "old_value_json": r.old_value_json,
                "new_value_json": r.new_value_json,
            }
            for r in rows
        ]


def _last_seen_at(env: Env) -> int | None:
    with Session(env.engine) as session:
        device = session.get(Device, env.device_id)
        assert device is not None
        return device.last_seen_at


def _trigger_reissue(env: Env) -> tuple[dict[str, Any], Response]:
    """Move to 1 ms under the threshold of the current policy and send a heartbeat."""
    old = env.device_policy()
    env.travel_to(int(old["expires_at"]) - SEVEN_DAYS_MS + 1)
    return old, env.heartbeat(int(old["version"]))


# --------------------------------------------------------------------------- #
# Threshold behaviour
# --------------------------------------------------------------------------- #


def test_threshold_constant_is_seven_days() -> None:
    assert REISSUE_THRESHOLD_MS == SEVEN_DAYS_MS


@pytest.mark.parametrize(
    "remaining_ms",
    [SEVEN_DAYS_MS + 1000, SEVEN_DAYS_MS],
    ids=["more_than_7_days_left", "exactly_7_days_left"],
)
def test_no_reissue_at_or_above_threshold(env: Env, remaining_ms: int) -> None:
    old = env.device_policy()
    env.travel_to(int(old["expires_at"]) - remaining_ms)

    r = env.heartbeat(int(old["version"]))

    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == old["version"]
    assert [row["version"] for row in _policy_rows(env)] == [1]
    assert _audit_rows(env, "policy_reissued") == []
    assert env.device_policy()["policy_id"] == old["policy_id"]


def test_reissue_one_ms_under_threshold(env: Env) -> None:
    old, r = _trigger_reissue(env)

    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == old["version"] + 1

    new = env.device_policy()
    assert new["version"] == old["version"] + 1
    assert new["policy_id"] != old["policy_id"]
    assert new["policy_id"] > old["policy_id"]
    assert new["child_id"] == old["child_id"]
    assert new["issued_at"] == env.now
    assert new["expires_at"] == env.now + POLICY_TTL_MS
    assert verify(new, env.public_key)
    # The old policy stays untouched in the database (immutability).
    assert [row["version"] for row in _policy_rows(env)] == [1, 2]


def test_expired_policy_is_reissued(env: Env) -> None:
    old = env.device_policy()
    env.travel_to(int(old["expires_at"]) + 3 * DAY_MS)

    r = env.heartbeat(int(old["version"]))

    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == old["version"] + 1
    new = env.device_policy()
    assert new["issued_at"] == env.now
    assert new["expires_at"] == env.now + POLICY_TTL_MS
    assert verify(new, env.public_key)


def test_parts_are_unchanged_including_parent_domain_rule(custom_env: Env) -> None:
    env = custom_env
    old = env.device_policy()
    assert old["version"] == 2
    assert any(
        d["domain"] == PARENT_DOMAIN and d["source"] == "parent" for d in old["web"]["domains"]
    )

    _, r = _trigger_reissue(env)
    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == 3

    new = env.device_policy()
    assert new["version"] == 3
    for part in ("time", "apps", "web", "always_allow"):
        assert new[part] == old[part], part
    assert any(
        d["domain"] == PARENT_DOMAIN and d["source"] == "parent" for d in new["web"]["domains"]
    )
    assert new["time"]["daily_quota_min"] == {"weekday": 60, "weekend": 100}
    assert new["always_allow"] == ["school.example.edu.vn"]
    assert verify(new, env.public_key)


def test_second_heartbeat_does_not_issue_again(env: Env) -> None:
    _, first = _trigger_reissue(env)
    new_version = first.json()["latest_policy_version"]
    assert new_version == 2

    env.travel_to(env.now + 60_000)
    second = env.heartbeat(new_version)

    assert second.status_code == 200, second.text
    assert second.json()["latest_policy_version"] == new_version
    assert [row["version"] for row in _policy_rows(env)] == [1, 2]
    assert len(_audit_rows(env, "policy_reissued")) == 1


# --------------------------------------------------------------------------- #
# Audit and history
# --------------------------------------------------------------------------- #


def test_audit_has_one_policy_reissued_row_and_no_policy_updated(env: Env) -> None:
    _, r = _trigger_reissue(env)
    assert r.status_code == 200, r.text
    new = env.device_policy()

    reissued = _audit_rows(env, "policy_reissued")
    assert len(reissued) == 1
    row = reissued[0]
    assert row["actor_type"] == "system"
    assert row["actor_id"] == "system"
    assert row["target_type"] == "policy"
    assert row["target_id"] == str(new["policy_id"])
    assert row["old_value_json"] is None
    assert row["new_value_json"] is None
    assert _audit_rows(env, "policy_updated") == []
    assert len(_audit_rows(env, "policy_created")) == 1  # only version 1


def test_history_shows_created_by_system(env: Env) -> None:
    _, r = _trigger_reissue(env)
    assert r.status_code == 200, r.text
    reissue_time = env.now

    history = env.history()  # parent logs in again: the 12 h session has long expired

    assert [entry["version"] for entry in history] == [2, 1]  # newest first
    assert history[0]["created_by"] == "system"
    assert history[0]["created_at"] == reissue_time
    assert history[1]["created_by"] == env.parent_id()
    assert history[1]["created_by"] != "system"


# --------------------------------------------------------------------------- #
# No push
# --------------------------------------------------------------------------- #


def test_reissue_sends_no_policy_changed_push(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    push_calls: list[tuple[Any, ...]] = []
    sent: list[tuple[str, dict[str, Any]]] = []

    async def spy_push(*args: Any, **kwargs: Any) -> None:
        push_calls.append(args)

    async def spy_send(self: ConnectionManager, device_id: str, message: dict[str, Any]) -> bool:
        sent.append((device_id, message))
        return False

    monkeypatch.setattr(policy_router, "push_policy_changed", spy_push)
    monkeypatch.setattr(ConnectionManager, "send_to_device", spy_send)

    # Positive control: a parent PUT does go through the push helper.
    env.put_policy()
    assert len(push_calls) == 1
    push_calls.clear()

    _, r = _trigger_reissue(env)

    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == 3  # the re-issue really happened
    assert push_calls == []
    assert sent == []


# --------------------------------------------------------------------------- #
# Concurrency
# --------------------------------------------------------------------------- #


def test_integrity_error_on_insert_keeps_heartbeat_working(env: Env) -> None:
    old = env.device_policy()
    target = int(old["expires_at"]) - SEVEN_DAYS_MS + 1
    env.travel_to(target)

    hits: list[int] = []

    def fail_policy_insert(session: Session, flush_context: Any, instances: Any) -> None:
        """Simulate a concurrent writer that took the same (child_id, version)."""
        if any(isinstance(obj, PolicyRow) for obj in session.new):
            hits.append(1)
            raise IntegrityError(
                "INSERT INTO policies",
                {},
                sqlite3.IntegrityError("UNIQUE constraint failed: policies.child_id, policies.version"),
            )

    event.listen(Session, "before_flush", fail_policy_insert)
    try:
        r = env.heartbeat(int(old["version"]))
    finally:
        event.remove(Session, "before_flush", fail_policy_insert)

    assert hits, "the simulated IntegrityError was never triggered"
    assert r.status_code == 200, r.text
    assert r.json()["latest_policy_version"] == old["version"]
    # The heartbeat's own write survives the savepoint rollback.
    assert _last_seen_at(env) == target
    # No new version, no leftover row, no audit row.
    assert [row["version"] for row in _policy_rows(env)] == [1]
    assert all(row["created_by"] != "system" for row in _policy_rows(env))
    assert _audit_rows(env, "policy_reissued") == []
    assert env.device_policy()["policy_id"] == old["policy_id"]