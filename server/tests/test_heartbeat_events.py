"""Tests for the device-side sync endpoints: heartbeat, policy and events. Fully offline."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app import clock
from app.config import Settings
from app.models.tables import CommandRow, Device, EventRow, IngestedBatch, PolicyRow
from app.services.policy_service import create_policy_version
from common.signing import batch_content_hash, verify
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

T0 = 1_795_000_000_000
MIN_MS = 60_000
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


@dataclass
class World:
    client: TestClient
    csrf: str
    parent_id: str
    child_id: str
    device: dict[str, Any]

    @property
    def h(self) -> dict[str, str]:
        return csrf_headers(self.csrf)

    @property
    def device_id(self) -> str:
        return str(self.device["device_id"])

    @property
    def auth(self) -> dict[str, str]:
        return bearer(self.device)

    @property
    def policy_id(self) -> int:
        return int(self.device["policy"]["policy_id"])

    @property
    def public_key(self) -> str:
        return _settings(self.client).signing_public_key_b64u


@pytest.fixture
def world(client: TestClient) -> World:
    csrf = register_login(client)
    parent_id = client.get(f"{API}/auth/me").json()["parent_id"]
    child_id = create_child(client, csrf)
    device = enroll_device(client, csrf, child_id)
    return World(client, csrf, parent_id, child_id, device)


def _second_device(w: World) -> dict[str, Any]:
    return enroll_device(w.client, w.csrf, w.child_id, fingerprint="b" * 64, name="PC2")


def _code(resp: Any) -> str:
    return str(resp.json()["error"]["code"])


def _count(c: TestClient, model: Any) -> int:
    with Session(_engine(c)) as s:
        return int(s.scalar(select(func.count()).select_from(model)) or 0)


def _issue(w: World, device_id: str, type_: str, params: dict[str, Any] | None = None) -> str:
    r = w.client.post(
        f"{API}/devices/{device_id}/commands",
        json={"type": type_, "params": params or {}},
        headers=w.h,
    )
    assert r.status_code == 201, r.text
    return str(r.json()["command_id"])


def _command_row(c: TestClient, command_id: str) -> CommandRow:
    with Session(_engine(c)) as s:
        row = s.get(CommandRow, command_id)
        assert row is not None
        s.expunge(row)
        return row


def _hb_body(
    policy_version: int = 1, results: list[dict[str, str]] | None = None
) -> dict[str, Any]:
    return {
        "policy_version": policy_version,
        "quota_used_sec": 0,
        "locked": False,
        "agent_version": "0.1.0",
        "command_results": results or [],
    }


def _heartbeat(
    w: World,
    headers: dict[str, str] | None = None,
    *,
    policy_version: int = 1,
    results: list[dict[str, str]] | None = None,
) -> Any:
    return w.client.post(
        f"{API}/heartbeat",
        json=_hb_body(policy_version, results),
        headers=headers if headers is not None else w.auth,
    )


def _event(w: World, **over: Any) -> dict[str, Any]:
    event: dict[str, Any] = {
        "ts": T0,
        "device_id": w.device_id,
        "child_id": w.child_id,
        "type": "app_start",
        "subject": "game.exe",
        "duration_sec": 0,
        "policy_id": w.policy_id,
    }
    event.update(over)
    return event


def _batch(events: list[dict[str, Any]], batch_id: str | None = None) -> dict[str, Any]:
    return {"batch_id": batch_id or str(uuid.uuid4()), "events": events}


def _post_events(w: World, batch: dict[str, Any], headers: dict[str, str] | None = None) -> Any:
    return w.client.post(
        f"{API}/events", json=batch, headers=headers if headers is not None else w.auth
    )


def _policy_id_of(c: TestClient, child_id: str) -> int:
    with Session(_engine(c)) as s:
        return int(s.scalars(select(PolicyRow.policy_id).where(PolicyRow.child_id == child_id)).one())


def _new_policy_version(w: World, now_ms: int) -> dict[str, Any]:
    with Session(_engine(w.client)) as s:
        row = create_policy_version(
            s,
            child_id=w.child_id,
            created_by=w.parent_id,
            private_key_b64u=_settings(w.client).signing_private_key_b64u,
            now_ms=now_ms,
            parts={"always_allow": ["school.example.edu.vn"]},
        )
        s.commit()
        return cast(dict[str, Any], json.loads(row.body_json))


# --------------------------------------------------------------------------- auth on all endpoints
@pytest.mark.parametrize(
    ("method", "path"), [("POST", "/heartbeat"), ("POST", "/events"), ("GET", "/policy")]
)
def test_device_auth_required_and_revoked_is_401(world: World, method: str, path: str) -> None:
    body = {"/heartbeat": _hb_body(), "/events": _batch([_event(world)]), "/policy": None}[path]
    url = f"{API}{path}"
    anon = TestClient(cast(FastAPI, world.client.app))

    r = anon.request(method, url, json=body)
    assert r.status_code == 401 and _code(r) == "invalid_token"
    r = anon.request(method, url, json=body, headers={"Authorization": "Bearer garbage"})
    assert r.status_code == 401 and _code(r) == "invalid_token"

    assert world.client.delete(f"{API}/devices/{world.device_id}", headers=world.h).status_code == 204
    r = world.client.request(method, url, json=body, headers=world.auth)
    assert r.status_code == 401 and _code(r) == "device_revoked"
    assert _count(world.client, EventRow) == 0


# --------------------------------------------------------------------------- heartbeat
def test_heartbeat_updates_last_seen_and_returns_latest_version(
    world: World, fake_clock: FakeClock
) -> None:
    fake_clock.now = T0 + 5_000
    r = _heartbeat(world, policy_version=1)
    assert r.status_code == 200
    assert r.json() == {"latest_policy_version": 1, "commands": []}
    with Session(_engine(world.client)) as s:
        dev = s.get(Device, world.device_id)
        assert dev is not None
        assert dev.last_seen_at == T0 + 5_000 and dev.last_policy_version_seen == 1

    _new_policy_version(world, fake_clock.now)
    fake_clock.now = T0 + 65_000
    r = _heartbeat(world, policy_version=2)
    assert r.json() == {"latest_policy_version": 2, "commands": []}
    with Session(_engine(world.client)) as s:
        dev = s.get(Device, world.device_id)
        assert dev is not None
        assert dev.last_seen_at == T0 + 65_000 and dev.last_policy_version_seen == 2


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.pop("agent_version"),
        lambda b: b.update(command_results=[{"command_id": str(uuid.uuid4()), "status": "pending"}]),
        lambda b: b.update(extra=1),
        lambda b: b.update(quota_used_sec=-1),
    ],
)
def test_heartbeat_invalid_body_is_422(world: World, mutate: Any) -> None:
    body = _hb_body()
    mutate(body)
    r = world.client.post(f"{API}/heartbeat", json=body, headers=world.auth)
    assert r.status_code == 422 and _code(r) == "validation_error"


def test_heartbeat_delivers_and_resends_until_acked(world: World, fake_clock: FakeClock) -> None:
    command_id = _issue(world, world.device_id, "add_time", {"minutes": 10})
    assert _command_row(world.client, command_id).status == "pending"
    signed = json.loads(_command_row(world.client, command_id).body_json)

    r = _heartbeat(world)
    assert set(r.json()) == {"latest_policy_version", "commands"}
    assert r.json()["commands"] == [signed]
    assert verify(r.json()["commands"][0], world.public_key)
    row = _command_row(world.client, command_id)
    assert row.status == "delivered" and row.delivered_at == T0

    fake_clock.now = T0 + 1_000  # delivered commands are re-sent until acked
    assert _heartbeat(world).json()["commands"] == [signed]
    assert _command_row(world.client, command_id).delivered_at == T0  # unchanged

    fake_clock.now = T0 + 2_000
    r = _heartbeat(world, results=[{"command_id": command_id, "status": "applied"}])
    assert r.status_code == 200 and r.json()["commands"] == []
    row = _command_row(world.client, command_id)
    assert row.status == "applied" and row.applied_at == T0 + 2_000

    fake_clock.now = T0 + 3_000
    assert _heartbeat(world).json()["commands"] == []


def test_heartbeat_does_not_deliver_expired_command(world: World, fake_clock: FakeClock) -> None:
    command_id = _issue(world, world.device_id, "lock_now")
    fake_clock.now = T0 + 10 * MIN_MS  # expires_at == now: no longer outstanding
    r = _heartbeat(world)
    assert r.status_code == 200 and r.json()["commands"] == []
    assert _command_row(world.client, command_id).status == "expired"


def test_heartbeat_ignores_foreign_and_unknown_command_ids(world: World) -> None:
    dev2 = _second_device(world)
    foreign_id = _issue(world, dev2["device_id"], "lock_now")
    results = [
        {"command_id": foreign_id, "status": "applied"},
        {"command_id": str(uuid.uuid4()), "status": "rejected"},
    ]
    r = _heartbeat(world, results=results)
    assert r.status_code == 200 and r.json()["commands"] == []  # not delivered to device 1
    row = _command_row(world.client, foreign_id)
    assert row.status == "pending" and row.applied_at is None

    r = _heartbeat(world, headers=bearer(dev2))  # the owner still gets it
    assert [c["command_id"] for c in r.json()["commands"]] == [foreign_id]


# --------------------------------------------------------------------------- GET /policy
def test_get_policy_is_signed_and_latest(world: World, fake_clock: FakeClock) -> None:
    r = world.client.get(f"{API}/policy", headers=world.auth)
    assert r.status_code == 200
    policy = r.json()
    assert policy["version"] == 1 and policy["child_id"] == world.child_id
    assert policy["policy_id"] == world.policy_id
    assert verify(policy, world.public_key)
    assert not verify({**policy, "version": 2}, world.public_key)

    v2 = _new_policy_version(world, T0 + 1_000)
    r = world.client.get(f"{API}/policy", headers=world.auth)
    assert r.json() == v2 and r.json()["version"] == 2
    assert verify(r.json(), world.public_key)


# --------------------------------------------------------------------------- events
def test_events_accepted(world: World) -> None:
    events = [
        _event(world, ts=T0, type="app_start", subject="game.exe", duration_sec=0),
        _event(world, ts=T0 + 1000, type="app_stop", subject="game.exe", duration_sec=42),
    ]
    batch = _batch(events)
    r = _post_events(world, batch)
    assert r.status_code == 200
    assert r.json() == {"accepted": 2, "duplicate": False}

    with Session(_engine(world.client)) as s:
        rows = list(s.scalars(select(EventRow).order_by(EventRow.id)))
        assert [
            (e.ts, e.device_id, e.child_id, e.type, e.subject, e.duration_sec, e.policy_id)
            for e in rows
        ] == [
            (T0, world.device_id, world.child_id, "app_start", "game.exe", 0, world.policy_id),
            (T0 + 1000, world.device_id, world.child_id, "app_stop", "game.exe", 42, world.policy_id),
        ]
        ledger = s.get(IngestedBatch, batch["batch_id"])
        assert ledger is not None
        assert ledger.device_id == world.device_id and ledger.event_count == 2
        assert ledger.received_at == T0
        assert ledger.content_hash == batch_content_hash(events)


def test_events_null_subject_types_are_stored(world: World) -> None:
    events = [
        _event(world, type="quota_warning", subject=None, duration_sec=300),
        _event(world, type="unlock_request", subject=None, duration_sec=0),
    ]
    assert _post_events(world, _batch(events)).json() == {"accepted": 2, "duplicate": False}


def test_events_same_batch_again_is_duplicate(world: World) -> None:
    batch = _batch([_event(world), _event(world, ts=T0 + 1)])
    assert _post_events(world, batch).json() == {"accepted": 2, "duplicate": False}
    r = _post_events(world, batch)
    assert r.status_code == 200
    assert r.json() == {"accepted": 2, "duplicate": True}
    assert _count(world.client, EventRow) == 2
    assert _count(world.client, IngestedBatch) == 1


def test_events_same_id_different_content_is_409(world: World) -> None:
    first, second = _event(world, ts=T0), _event(world, ts=T0 + 1)
    batch = _batch([first, second])
    assert _post_events(world, batch).status_code == 200

    changed = {**batch, "events": [first, {**second, "ts": T0 + 2}]}
    r = _post_events(world, changed)
    assert r.status_code == 409 and _code(r) == "batch_conflict"

    reordered = {**batch, "events": [second, first]}  # membership order is part of the hash
    r = _post_events(world, reordered)
    assert r.status_code == 409 and _code(r) == "batch_conflict"
    assert _count(world.client, EventRow) == 2


def test_events_same_id_from_other_device_is_409_before_other_checks(world: World) -> None:
    dev2 = _second_device(world)
    batch = _batch([_event(world)])
    assert _post_events(world, batch).status_code == 200

    # device 2 posts device 1's exact batch: step (2) conflict wins over step (3) mismatch
    r = _post_events(world, batch, headers=bearer(dev2))
    assert r.status_code == 409 and _code(r) == "batch_conflict"

    # device 2 posts its own events under the same batch_id: different hash, also 409
    own = _batch([_event(world, device_id=dev2["device_id"])], batch_id=batch["batch_id"])
    r = _post_events(world, own, headers=bearer(dev2))
    assert r.status_code == 409 and _code(r) == "batch_conflict"
    assert _count(world.client, EventRow) == 1


def test_events_wrong_device_id_is_422(world: World) -> None:
    batch = _batch([_event(world), _event(world, device_id=str(uuid.uuid4()))])
    r = _post_events(world, batch)
    assert r.status_code == 422 and _code(r) == "device_id_mismatch"
    assert _count(world.client, EventRow) == 0 and _count(world.client, IngestedBatch) == 0


def test_events_wrong_child_id_is_422(world: World) -> None:
    other_child = create_child(world.client, world.csrf, "Bo")
    batch = _batch([_event(world, child_id=other_child)])
    r = _post_events(world, batch)
    assert r.status_code == 422 and _code(r) == "child_id_mismatch"
    assert _count(world.client, EventRow) == 0 and _count(world.client, IngestedBatch) == 0


def test_events_check_order_device_then_child_then_policy(world: World) -> None:
    other_child = create_child(world.client, world.csrf, "Bo")
    bad_policy = _policy_id_of(world.client, other_child)

    all_wrong = _event(
        world, device_id=str(uuid.uuid4()), child_id=other_child, policy_id=bad_policy
    )
    r = _post_events(world, _batch([all_wrong]))
    assert r.status_code == 422 and _code(r) == "device_id_mismatch"

    child_and_policy_wrong = _event(world, child_id=other_child, policy_id=bad_policy)
    r = _post_events(world, _batch([child_and_policy_wrong]))
    assert r.status_code == 422 and _code(r) == "child_id_mismatch"


@pytest.mark.parametrize("kind", ["other_child_policy", "nonexistent", "huge"])
def test_events_unknown_policy_id_is_422(world: World, kind: str) -> None:
    if kind == "other_child_policy":
        bad = _policy_id_of(world.client, create_child(world.client, world.csrf, "Bo"))
    elif kind == "nonexistent":
        bad = 999_999
    else:
        bad = 10**30  # beyond SQLite's integer range must still be a clean 422
    batch = _batch([_event(world), _event(world, policy_id=bad)])
    r = _post_events(world, batch)
    assert r.status_code == 422 and _code(r) == "unknown_policy_id"
    assert _count(world.client, EventRow) == 0 and _count(world.client, IngestedBatch) == 0


@pytest.mark.parametrize(
    "bad_event",
    [
        {"type": "app_start", "subject": None},  # subject required
        {"type": "quota_warning", "subject": None, "duration_sec": 123},  # not 600/300/60
        {"url": "https://example.com/page"},  # extras forbidden (metadata only)
    ],
)
def test_one_invalid_event_rejects_whole_batch(world: World, bad_event: dict[str, Any]) -> None:
    batch = _batch([_event(world), _event(world, **bad_event)])
    r = _post_events(world, batch)
    assert r.status_code == 422 and _code(r) == "validation_error"
    assert _count(world.client, EventRow) == 0 and _count(world.client, IngestedBatch) == 0


def test_events_size_bounds(world: World) -> None:
    r = _post_events(world, _batch([_event(world) for _ in range(501)]))
    assert r.status_code == 422 and _code(r) == "validation_error"
    assert _count(world.client, EventRow) == 0

    r = _post_events(world, _batch([]))
    assert r.status_code == 422 and _code(r) == "validation_error"

    r = _post_events(world, _batch([_event(world, ts=T0 + i) for i in range(500)]))
    assert r.status_code == 200 and r.json() == {"accepted": 500, "duplicate": False}
    assert _count(world.client, EventRow) == 500


def test_events_out_of_range_integers_are_422_not_500(world: World) -> None:
    r = _post_events(world, _batch([_event(world, ts=2**63)]))
    assert r.status_code == 422
    assert _count(world.client, EventRow) == 0 and _count(world.client, IngestedBatch) == 0