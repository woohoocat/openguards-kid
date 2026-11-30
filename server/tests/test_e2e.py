"""End-to-end test of the whole protocol, driven by FakeAgent. Fully offline."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app import clock
from app.config import Settings
from app.models.tables import Device, EventRow
from common.signing import verify
from tests.helpers import create_child, csrf_headers, make_client, register_login
from tools.fake_agent import (
    FakeAgent,
    PolicyRollbackError,
    SignatureError,
)

T0 = 1_795_000_000_000
MIN_MS = 60_000
PASSWORD = "correct-horse-battery"
API = "/api/v1"


class FakeClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fc = FakeClock(T0)
    monkeypatch.setattr(clock, "now_ms", fc)
    return fc


@pytest.fixture
def client(fake_clock: FakeClock) -> Iterator[TestClient]:
    with make_client() as c:
        yield c


def _engine(c: TestClient) -> Engine:
    return cast(FastAPI, c.app).state.engine  # type: ignore[no-any-return]


def _settings(c: TestClient) -> Settings:
    return cast(FastAPI, c.app).state.settings  # type: ignore[no-any-return]


def _agent_clock() -> int:
    return clock.now_ms()


def _new_agent(parent: TestClient) -> FakeAgent:
    # a separate client = a separate cookie jar, like a real machine
    return FakeAgent(TestClient(cast(FastAPI, parent.app)), now_ms=_agent_clock)


def _wait_for(predicate: Callable[[], bool], timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@dataclass
class Family:
    client: TestClient
    csrf: str
    parent_id: str
    child_id: str

    @property
    def h(self) -> dict[str, str]:
        return csrf_headers(self.csrf)

    def pairing_code(self) -> str:
        r = self.client.post(f"{API}/children/{self.child_id}/pairing-codes", headers=self.h)
        assert r.status_code == 201, r.text
        return str(r.json()["code"])


@dataclass
class Env:
    family: Family
    agent: FakeAgent

    @property
    def client(self) -> TestClient:
        return self.family.client

    @property
    def h(self) -> dict[str, str]:
        return self.family.h

    @property
    def device_id(self) -> str:
        assert self.agent.device_id is not None
        return self.agent.device_id

    @property
    def public_key(self) -> str:
        return _settings(self.client).signing_public_key_b64u

    def issue(self, type_: str, params: dict[str, Any] | None = None) -> str:
        r = self.client.post(
            f"{API}/devices/{self.device_id}/commands",
            json={"type": type_, "params": params or {}},
            headers=self.h,
        )
        assert r.status_code == 201, r.text
        return str(r.json()["command_id"])

    def commands(self) -> dict[str, dict[str, Any]]:
        r = self.client.get(f"{API}/devices/{self.device_id}/commands")
        assert r.status_code == 200, r.text
        return {c["command_id"]: c for c in r.json()}

    def status(self, command_id: str) -> str:
        return str(self.commands()[command_id]["status"])

    def put_policy(self, body: dict[str, Any]) -> dict[str, Any]:
        r = self.client.put(f"{API}/children/{self.family.child_id}/policy", json=body, headers=self.h)
        assert r.status_code == 201, r.text
        return dict(r.json())

    def decide(self, request_id: str, decision: str, **extra: Any) -> Any:
        return self.client.post(
            f"{API}/requests/{request_id}/decision",
            json={"decision": decision, **extra},
            headers=self.h,
        )


@pytest.fixture
def family(client: TestClient) -> Family:
    csrf = register_login(client)
    parent_id = client.get(f"{API}/auth/me").json()["parent_id"]
    return Family(client, csrf, parent_id, create_child(client, csrf))


@pytest.fixture
def env(family: Family) -> Env:
    agent = _new_agent(family.client)
    agent.enroll(family.pairing_code(), "PC")
    return Env(family, agent)


def _event_count(env: Env) -> int:
    with Session(_engine(env.client)) as s:
        return int(s.scalar(select(func.count()).select_from(EventRow)) or 0)


# --------------------------------------------------------------------------- enrollment
def test_enroll_verifies_policy_and_first_heartbeat(env: Env) -> None:
    agent = env.agent
    assert agent.child_id == env.family.child_id and agent.policy_version == 1
    assert agent.policy is not None and verify(agent.policy, env.public_key)
    assert agent.server_public_key == env.public_key

    data = agent.heartbeat()
    assert data == {"latest_policy_version": 1, "commands": []}
    listing = env.client.get(f"{API}/children").json()
    (device,) = listing[0]["devices"]
    assert device["device_id"] == env.device_id and device["last_seen_at"] == T0


def test_enroll_rejects_a_policy_with_a_bad_signature(family: Family) -> None:
    real = TestClient(cast(FastAPI, family.client.app))
    code = family.pairing_code()

    def handler(request: httpx.Request) -> httpx.Response:
        r = real.post(f"{API}/enroll", json=json.loads(request.content))
        data = r.json()
        data["policy"]["version"] = 2  # tampered after signing
        return httpx.Response(r.status_code, json=data)

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://testserver")
    agent = FakeAgent(client, now_ms=_agent_clock)
    with pytest.raises(SignatureError):
        agent.enroll(code, "PC")
    assert agent.device_id is None and agent.access_token is None and agent.policy is None


def test_agent_rejects_lower_policy_versions(env: Env) -> None:
    env.agent.policy_version = 99  # the agent already holds a "newer" policy
    with pytest.raises(PolicyRollbackError):
        env.agent.fetch_policy()
    with pytest.raises(PolicyRollbackError):
        env.agent.heartbeat()


# --------------------------------------------------------------------------- policy
def test_policy_update_reaches_the_agent(env: Env) -> None:
    v2 = env.put_policy({"always_allow": ["school.example.edu.vn"]})
    assert v2["version"] == 2

    data = env.agent.heartbeat()
    assert data["latest_policy_version"] == 2
    assert env.agent.policy_version == 1  # a heartbeat does not fetch by itself

    policy = env.agent.fetch_policy()
    assert policy == v2 and env.agent.policy_version == 2
    assert verify(policy, env.public_key)

    env.agent.heartbeat()
    with Session(_engine(env.client)) as s:
        device = s.get(Device, env.device_id)
        assert device is not None and device.last_policy_version_seen == 2


def test_sync_once_fetches_the_newer_policy(env: Env) -> None:
    env.put_policy({"always_allow": ["school.example.edu.vn"]})
    env.agent.sync_once()
    assert env.agent.policy_version == 2


# --------------------------------------------------------------------------- events
def test_events_accepted_replayed_and_conflicting(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = env.agent
    e1 = agent.make_event("app_start", "game.exe")
    e2 = agent.make_event("app_stop", "game.exe", 42)
    assert agent.send_events([e1, e2]) == {"accepted": 2, "duplicate": False}
    assert agent.frozen_batch is None and _event_count(env) == 2

    # the response of the next batch is lost: the same frozen batch must be resent
    e3 = agent.make_event("domain_query", "example.com")
    original = agent.post_batch
    calls = {"n": 0}

    def lossy(batch: Any) -> httpx.Response:
        response = original(batch)
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ReadTimeout("response lost")
        return response

    monkeypatch.setattr(agent, "post_batch", lossy)
    with pytest.raises(httpx.ReadTimeout):
        agent.send_events([e3])
    frozen = agent.frozen_batch
    assert frozen is not None and frozen["events"] == [e3]

    assert agent.send_events() == {"accepted": 1, "duplicate": True}  # same batch_id, same hash
    assert agent.frozen_batch is None and _event_count(env) == 3  # nothing written twice

    # same batch_id with different content is a conflict
    conflicting = {"batch_id": frozen["batch_id"], "events": [agent.make_event("app_start", "other.exe")]}
    r = agent.post_batch(conflicting)
    assert r.status_code == 409 and r.json()["error"]["code"] == "batch_conflict"
    assert _event_count(env) == 3


# --------------------------------------------------------------------------- commands
def test_add_time_is_delivered_acked_and_never_applied_twice(env: Env, fake_clock: FakeClock) -> None:
    agent = env.agent
    command_id = env.issue("add_time", {"minutes": 15})

    data = agent.heartbeat()
    (signed,) = data["commands"]
    assert signed["command_id"] == command_id and verify(signed, env.public_key)
    assert agent.bonus_minutes == 15 and [c["command_id"] for c in agent.applied] == [command_id]
    assert agent.event_queue[-1]["type"] == "override_granted"
    assert agent.event_queue[-1]["duration_sec"] == 900
    assert agent.pending_results == [{"command_id": command_id, "status": "applied"}]
    assert env.status(command_id) == "delivered"  # delivered, not acked yet

    fake_clock.now = T0 + 1_000
    assert agent.heartbeat()["commands"] == []  # carries the ack
    command = env.commands()[command_id]
    assert command["status"] == "applied" and command["applied_at"] == T0 + 1_000
    assert agent.pending_results == []

    # the server redelivers the same signed command: it must not be applied again
    requests: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"latest_policy_version": 1, "commands": [signed]})

    agent.client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://testserver")
    agent.heartbeat()
    assert requests[0]["command_results"] == []
    assert agent.bonus_minutes == 15 and len(agent.applied) == 1
    assert agent.pending_results == [{"command_id": command_id, "status": "applied"}]  # repeated


def test_agent_never_applies_an_expired_command(env: Env) -> None:
    agent = env.agent
    command_id = env.issue("lock_now")
    agent.now_ms = lambda: T0 + 11 * MIN_MS  # the agent's clock is past expires_at

    agent.heartbeat()
    assert agent.locked is False and agent.applied == []
    assert agent.handled[command_id] == "expired"
    assert agent.pending_results == [{"command_id": command_id, "status": "expired"}]

    agent.heartbeat()
    assert env.status(command_id) == "expired"


def test_agent_ignores_commands_with_a_bad_signature(env: Env) -> None:
    command_id = env.issue("lock_now")
    original = env.agent.client

    def handler(request: httpx.Request) -> httpx.Response:
        r = original.request("POST", str(request.url.path), content=request.content,
                             headers={"Authorization": request.headers["Authorization"],
                                      "Content-Type": "application/json"})
        data = r.json()
        data["commands"][0]["type"] = "unlock"  # tampered after signing
        return httpx.Response(200, json=data)

    env.agent.client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://testserver")
    env.agent.heartbeat()
    assert env.agent.applied == [] and env.agent.locked is False
    assert [c["command_id"] for c in env.agent.invalid_commands] == [command_id]
    assert env.agent.pending_results == []  # nothing reported for a forged command


def test_more_time_request_is_approved_and_delivered(env: Env, fake_clock: FakeClock) -> None:
    agent = env.agent
    request_id = agent.request("more_time")
    r = env.client.get(f"{API}/children/{env.family.child_id}/requests", params={"status": "pending"})
    assert [x["request_id"] for x in r.json()] == [request_id]

    decided = env.decide(request_id, "approved", minutes=25, note="ok")
    assert decided.status_code == 200 and decided.json()["status"] == "approved"

    data = agent.heartbeat()
    (command,) = data["commands"]
    assert command["type"] == "add_time" and command["params"] == {"minutes": 25}
    assert agent.bonus_minutes == 25

    fake_clock.now = T0 + 1_000
    agent.heartbeat()
    assert env.status(command["command_id"]) == "applied"


def test_unblock_site_approval_reaches_the_agent_as_a_new_policy(env: Env) -> None:
    request_id = env.agent.request("unblock_site", "example.com")
    assert env.decide(request_id, "approved").status_code == 200
    assert env.agent.heartbeat()["latest_policy_version"] == 2
    policy = env.agent.fetch_policy()
    assert policy["version"] == 2
    domains = policy["web"]["domains"]
    names = [d["domain"] for d in domains]
    assert len(names) == len(set(names))  # no domain appears twice
    parent_rows = [d for d in domains if d["source"] == "parent"]
    assert parent_rows == [
        {
            "domain": "example.com",
            "category": "uncategorized",
            "action": "allow",
            "subdomains": True,
            "source": "parent",
        }
    ]
    assert domains[0] == parent_rows[0]  # parent rows come first
    assert any(d["source"] == "default" for d in domains)


def test_lock_now_is_pushed_live_and_acked(env: Env) -> None:
    agent = env.agent
    pushed: dict[str, str] = {}

    def trigger() -> None:
        pushed["id"] = env.issue("lock_now")

    messages = agent.listen_ws(5.0, expect=1, on_open=trigger)
    assert len(messages) == 1 and messages[0]["type"] == "command"
    assert messages[0]["command"]["command_id"] == pushed["id"]
    assert agent.locked is True and agent.lock_reason == "manual"
    assert agent.event_queue[-1]["type"] == "locked" and agent.event_queue[-1]["subject"] == "manual"
    assert _wait_for(lambda: env.status(pushed["id"]) == "applied")


def test_policy_changed_is_pushed_to_the_agent(env: Env) -> None:
    messages = env.agent.listen_ws(
        5.0, expect=1, on_open=lambda: env.put_policy({"always_allow": ["school.example.edu.vn"]})
    )
    assert messages == [{"type": "policy_changed", "version": 2}]
    assert env.agent.policy_changed_versions == [2]


# --------------------------------------------------------------------------- purge
def test_purge_removes_events_and_delivers_purge_data(env: Env, fake_clock: FakeClock) -> None:
    agent = env.agent
    agent.send_events([agent.make_event("app_start", "game.exe"), agent.make_event("app_stop", "game.exe", 5)])
    agent.event_queue.append(agent.make_event("domain_query", "example.com"))  # unsent
    assert _event_count(env) == 2

    r = env.client.post(
        f"{API}/children/{env.family.child_id}/purge", json={"password": PASSWORD}, headers=env.h
    )
    assert r.status_code == 200
    assert r.json() == {"events": 2, "ingested_batches": 1, "child_requests": 0, "commands": 0}
    assert _event_count(env) == 0

    data = agent.heartbeat()
    (command,) = data["commands"]
    assert command["type"] == "purge_data" and verify(command, env.public_key)
    assert [c["type"] for c in agent.applied] == ["purge_data"]
    assert agent.policy is None and agent.policy_version == 0
    assert agent.event_queue == [] and agent.frozen_batch is None
    assert agent.send_events() is None  # nothing left to send

    fake_clock.now = T0 + 1_000
    assert agent.heartbeat()["commands"] == []  # the ack; the command is never re-sent
    assert env.status(command["command_id"]) == "applied"

    policy = agent.fetch_policy()  # policies survive a purge
    assert policy["version"] == 1 and agent.policy_version == 1