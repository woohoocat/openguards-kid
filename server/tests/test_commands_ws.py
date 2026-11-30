"""Tests for the command layer and the device WebSocket channel. Fully offline."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from starlette.websockets import WebSocketDisconnect

from app import clock
from app.config import Settings
from app.models.tables import AuditLog, CommandRow, Device
from app.security import make_access_token
from app.services.command_service import (
    apply_results,
    command_dict,
    issue_command,
    mark_delivered,
    outstanding_commands,
)
from app.services.ws_manager import ConnectionManager, get_manager
from common.models import CommandResult, CommandType
from common.signing import verify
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
DAY_MS = 86_400_000
API = "/api/v1"
WS_URL = "/api/v1/ws"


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
def client(fake_clock: FakeClock, tmp_path: Path) -> Iterator[TestClient]:
    # A file database on purpose: every session gets its own connection, as in production.
    # The default in-memory engine is a StaticPool, i.e. ONE connection shared by the test
    # thread, the HTTP worker threads and the WS handler. Closing a polling session rolls that
    # shared connection back, which could undo an ack the handler had flushed but not yet
    # committed (the ack was lost and the poll below timed out).
    c = make_client(db_path=tmp_path / "ogk.db")
    try:
        with c:  # entered: HTTP and WebSocket share one event loop
            yield c
    finally:
        _engine(c).dispose()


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
    def url(self) -> str:
        return f"{API}/devices/{self.device_id}/commands"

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


def _post(w: World, type_: str, params: dict[str, Any] | None = None) -> Any:
    return w.client.post(
        w.url, json={"type": type_, "params": params if params is not None else {}}, headers=w.h
    )


def _code(resp: Any) -> str:
    return str(resp.json()["error"]["code"])


def _rows(c: TestClient) -> list[CommandRow]:
    with Session(_engine(c)) as s:
        return list(s.scalars(select(CommandRow).order_by(CommandRow.issued_at)))


def _status(c: TestClient, command_id: str) -> str:
    with Session(_engine(c)) as s:
        row = s.get(CommandRow, command_id)
        assert row is not None
        return row.status


def _wait_for(predicate: Callable[[], bool], timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


# --------------------------------------------------------------------------- issue endpoint
def test_issue_happy_path(world: World) -> None:
    r = _post(world, "add_time", {"minutes": 15})
    assert r.status_code == 201
    assert r.json() == {"command_id": r.json()["command_id"], "status": "pending"}
    command_id = r.json()["command_id"]

    rows = _rows(world.client)
    assert len(rows) == 1
    row = rows[0]
    assert row.command_id == command_id
    assert row.status == "pending" and row.type == "add_time"
    assert row.delivered_at is None and row.applied_at is None

    body = json.loads(row.body_json)
    assert row.body_json == json.dumps(body, separators=(",", ":"), ensure_ascii=False)
    assert body["device_id"] == world.device_id
    assert body["issued_by"] == world.parent_id
    assert body["type"] == "add_time" and body["params"] == {"minutes": 15}
    assert body["issued_at"] == row.issued_at == T0
    assert body["expires_at"] == row.expires_at
    assert verify(body, world.public_key)
    assert not verify({**body, "params": {"minutes": 120}}, world.public_key)

    with Session(_engine(world.client)) as s:
        audit = list(s.scalars(select(AuditLog).where(AuditLog.action == "command_issued")))
    assert len(audit) == 1
    assert audit[0].actor_type == "parent" and audit[0].actor_id == world.parent_id
    assert audit[0].target_id == command_id and audit[0].ip


@pytest.mark.parametrize(
    ("type_", "params"),
    [("lock_now", {}), ("unlock", {}), ("add_time", {"minutes": 1}), ("add_time", {"minutes": 120})],
)
def test_all_parent_types_ten_minute_ttl(world: World, type_: str, params: dict[str, Any]) -> None:
    assert _post(world, type_, params).status_code == 201
    (row,) = _rows(world.client)
    assert row.expires_at - row.issued_at == 10 * MIN_MS


def test_purge_data_ttl_is_seven_days_via_service(world: World) -> None:
    with Session(_engine(world.client)) as s:
        device = s.get(Device, world.device_id)
        assert device is not None
        row = issue_command(
            s,
            device=device,
            issued_by=world.parent_id,
            type=CommandType.PURGE_DATA,
            params={},
            now_ms=T0,
            private_key_b64u=_settings(world.client).signing_private_key_b64u,
        )
        assert row.expires_at - row.issued_at == 7 * DAY_MS
        assert verify(command_dict(row), world.public_key)


def test_purge_data_via_endpoint_is_422(world: World) -> None:
    r = _post(world, "purge_data")
    assert r.status_code == 422 and _code(r) == "invalid_command"
    assert _rows(world.client) == []


def test_unknown_type_is_422(world: World) -> None:
    r = _post(world, "reboot")
    assert r.status_code == 422 and _code(r) == "invalid_command"
    assert _rows(world.client) == []


@pytest.mark.parametrize(
    ("type_", "params"),
    [
        ("add_time", {}),
        ("add_time", {"minutes": 0}),
        ("add_time", {"minutes": 121}),
        ("add_time", {"minutes": 1.5}),
        ("lock_now", {"minutes": 5}),
        ("unlock", {"x": 1}),
    ],
)
def test_invalid_params_are_422_and_nothing_stored(
    world: World, type_: str, params: dict[str, Any]
) -> None:
    r = _post(world, type_, params)
    assert r.status_code == 422 and _code(r) == "invalid_command"
    assert _rows(world.client) == []


def test_issue_command_service_raises_before_insert(world: World) -> None:
    with Session(_engine(world.client)) as s:
        device = s.get(Device, world.device_id)
        assert device is not None
        with pytest.raises(ValueError):
            issue_command(
                s,
                device=device,
                issued_by=world.parent_id,
                type=CommandType.ADD_TIME,
                params={"minutes": 0},
                now_ms=T0,
                private_key_b64u=_settings(world.client).signing_private_key_b64u,
            )
        assert list(s.scalars(select(CommandRow))) == []


def test_other_parent_gets_404(world: World) -> None:
    other = TestClient(cast(FastAPI, world.client.app))
    csrf2 = register_login(other, email="q@example.com")
    r = other.post(world.url, json={"type": "lock_now", "params": {}}, headers=csrf_headers(csrf2))
    assert r.status_code == 404 and _code(r) == "not_found"
    r = other.get(world.url)
    assert r.status_code == 404 and _code(r) == "not_found"
    assert _rows(world.client) == []


def test_auth_and_csrf_required(world: World) -> None:
    anon = TestClient(cast(FastAPI, world.client.app))
    r = anon.post(world.url, json={"type": "lock_now", "params": {}})
    assert r.status_code == 401 and _code(r) == "not_authenticated"
    r = world.client.post(world.url, json={"type": "lock_now", "params": {}})  # no CSRF header
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    assert _rows(world.client) == []


def test_revoked_device_is_409(world: World) -> None:
    r = world.client.delete(f"{API}/devices/{world.device_id}", headers=world.h)
    assert r.status_code == 204
    r = _post(world, "lock_now")
    assert r.status_code == 409 and _code(r) == "device_revoked"
    assert _rows(world.client) == []


def test_list_newest_first_with_lazy_expiry(world: World, fake_clock: FakeClock) -> None:
    c1 = _post(world, "lock_now").json()["command_id"]
    fake_clock.now = T0 + 1000
    c2 = _post(world, "unlock").json()["command_id"]

    r = world.client.get(world.url)
    assert r.status_code == 200
    items = r.json()
    assert [i["command_id"] for i in items] == [c2, c1]
    assert set(items[0]) == {"command_id", "type", "status", "issued_at", "applied_at"}
    assert items[0]["type"] == "unlock" and items[0]["issued_at"] == T0 + 1000
    assert items[0]["applied_at"] is None

    fake_clock.now = T0 + 10 * MIN_MS  # c1 expires exactly now, c2 one second later
    items = world.client.get(world.url).json()
    assert {i["command_id"]: i["status"] for i in items} == {c1: "expired", c2: "pending"}


# --------------------------------------------------------------------------- service rules
def test_lazy_expiry_in_service(world: World, fake_clock: FakeClock) -> None:
    c1 = _post(world, "lock_now").json()["command_id"]
    fake_clock.now = T0 + 1000
    c2 = _post(world, "add_time", {"minutes": 5}).json()["command_id"]
    engine = _engine(world.client)

    with Session(engine) as s:
        mark_delivered(s, [s.get(CommandRow, c2)], T0 + 2000)  # type: ignore[list-item]
        s.commit()

    with Session(engine) as s:
        rows = outstanding_commands(s, world.device_id, T0 + 10 * MIN_MS - 1)
        assert [r.command_id for r in rows] == [c1, c2]

        rows = outstanding_commands(s, world.device_id, T0 + 10 * MIN_MS)
        assert [r.command_id for r in rows] == [c2]  # expires_at > now is required
        s.commit()
    assert _status(world.client, c1) == "expired"

    with Session(engine) as s:
        assert outstanding_commands(s, world.device_id, T0 + 10 * MIN_MS + 1000) == []
        s.commit()
    assert _status(world.client, c2) == "expired"  # delivered rows expire too


def test_mark_delivered_only_touches_pending(world: World) -> None:
    c1 = _post(world, "lock_now").json()["command_id"]
    engine = _engine(world.client)
    with Session(engine) as s:
        row = s.get(CommandRow, c1)
        assert row is not None
        mark_delivered(s, [row], T0 + 5)
        mark_delivered(s, [row], T0 + 99)  # already delivered: unchanged
        s.commit()
    with Session(engine) as s:
        row = s.get(CommandRow, c1)
        assert row is not None
        assert row.status == "delivered" and row.delivered_at == T0 + 5


def test_apply_results_ignores_other_devices_unknown_and_terminal(world: World) -> None:
    dev2 = enroll_device(world.client, world.csrf, world.child_id, fingerprint="b" * 64, name="PC2")
    engine = _engine(world.client)
    key = _settings(world.client).signing_private_key_b64u

    def result(command_id: str, status: str) -> CommandResult:
        return CommandResult.model_validate({"command_id": command_id, "status": status})

    with Session(engine) as s:
        d1, d2 = s.get(Device, world.device_id), s.get(Device, dev2["device_id"])
        assert d1 is not None and d2 is not None
        c1 = issue_command(s, device=d1, issued_by=world.parent_id, type=CommandType.LOCK_NOW,
                           params={}, now_ms=T0, private_key_b64u=key).command_id
        c2 = issue_command(s, device=d2, issued_by=world.parent_id, type=CommandType.LOCK_NOW,
                           params={}, now_ms=T0, private_key_b64u=key).command_id
        s.commit()

    with Session(engine) as s:
        # another device's command and an unknown id are ignored
        apply_results(s, world.device_id, [result(c2, "applied"), result(str(uuid.uuid4()), "applied")], T0 + 1000)
        s.commit()
        row2 = s.get(CommandRow, c2)
        assert row2 is not None and row2.status == "pending" and row2.applied_at is None

        apply_results(s, world.device_id, [result(c1, "applied")], T0 + 2000)
        s.commit()
        row1 = s.get(CommandRow, c1)
        assert row1 is not None and row1.status == "applied" and row1.applied_at == T0 + 2000

        # terminal commands are never touched again
        apply_results(s, world.device_id, [result(c1, "rejected")], T0 + 3000)
        s.commit()
        row1 = s.get(CommandRow, c1)
        assert row1 is not None and row1.status == "applied" and row1.applied_at == T0 + 2000

        # rejected: status only, no applied_at; then terminal as well
        apply_results(s, dev2["device_id"], [result(c2, "rejected")], T0 + 4000)
        apply_results(s, dev2["device_id"], [result(c2, "applied")], T0 + 5000)
        s.commit()
        row2 = s.get(CommandRow, c2)
        assert row2 is not None and row2.status == "rejected" and row2.applied_at is None


# --------------------------------------------------------------------------- connection manager
class _FakeWS:
    def __init__(self, fail: bool = False) -> None:
        self.sent: list[dict[str, Any]] = []
        self.closed_code: int | None = None
        self.fail = fail

    async def send_json(self, message: dict[str, Any]) -> None:
        if self.fail:
            raise RuntimeError("socket closed")
        self.sent.append(message)

    async def close(self, code: int = 1000) -> None:
        self.closed_code = code


def test_manager_replace_disconnect_and_failures() -> None:
    async def scenario() -> None:
        m = ConnectionManager()
        a, b = _FakeWS(), _FakeWS()
        assert await m.send_to_device("d", {"x": 1}) is False  # nobody connected

        await m.connect("d", a)  # type: ignore[arg-type]
        await m.connect("d", b)  # type: ignore[arg-type]
        assert a.closed_code == 1000 and b.closed_code is None

        m.disconnect("d", a)  # type: ignore[arg-type]  # stale socket: must not unregister b
        assert await m.send_to_device("d", {"x": 2}) is True
        assert b.sent == [{"x": 2}] and a.sent == []

        m.disconnect("d", b)  # type: ignore[arg-type]
        assert await m.send_to_device("d", {"x": 3}) is False

        bad = _FakeWS(fail=True)
        await m.connect("e", bad)  # type: ignore[arg-type]
        assert await m.send_to_device("e", {"x": 4}) is False

    asyncio.run(scenario())


def test_get_manager_is_lazy_and_cached() -> None:
    app = FastAPI()
    assert not hasattr(app.state, "ws_manager")
    manager = get_manager(app)
    assert isinstance(manager, ConnectionManager)
    assert get_manager(app) is manager and app.state.ws_manager is manager


# --------------------------------------------------------------------------- WebSocket
def _reject(client: TestClient, headers: dict[str, str]) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(WS_URL, headers=headers):
            pass


def test_ws_rejects_bad_tokens(world: World) -> None:
    secret = _settings(world.client).token_secret
    expired = make_access_token(world.device_id, T0 - 1, secret)
    unknown_device = make_access_token(str(uuid.uuid4()), T0 + 900_000, secret)
    for headers in (
        {},
        {"Authorization": "Bearer garbage"},
        {"Authorization": "Bearer a.b"},
        {"Authorization": f"Basic {world.device['access_token']}"},
        {"Authorization": f"Bearer {expired}"},
        {"Authorization": f"Bearer {unknown_device}"},
    ):
        _reject(world.client, headers)


def test_ws_rejects_revoked_device(world: World) -> None:
    assert world.client.delete(f"{API}/devices/{world.device_id}", headers=world.h).status_code == 204
    _reject(world.client, world.auth)


def test_ws_delivers_outstanding_commands_on_connect(world: World, fake_clock: FakeClock) -> None:
    c1 = _post(world, "lock_now").json()["command_id"]
    fake_clock.now = T0 + 1000
    c2 = _post(world, "add_time", {"minutes": 15}).json()["command_id"]
    fake_clock.now = T0 + 2000

    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        m1, m2 = ws.receive_json(), ws.receive_json()

    assert m1["type"] == "command" and m1["command"]["command_id"] == c1
    assert m2["type"] == "command" and m2["command"]["command_id"] == c2
    assert verify(m1["command"], world.public_key) and verify(m2["command"], world.public_key)
    with Session(_engine(world.client)) as s:
        for cid in (c1, c2):
            row = s.get(CommandRow, cid)
            assert row is not None and row.status == "delivered" and row.delivered_at == T0 + 2000


def test_ws_live_push_on_post(world: World) -> None:
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        r = _post(world, "add_time", {"minutes": 5})
        assert r.status_code == 201
        assert r.json() == {"command_id": r.json()["command_id"], "status": "pending"}
        msg = ws.receive_json()

    (row,) = _rows(world.client)
    assert msg == {"type": "command", "command": json.loads(row.body_json)}
    assert row.command_id == r.json()["command_id"]
    assert row.status == "delivered" and row.delivered_at == T0  # push succeeded


def test_post_without_connection_stays_pending(world: World) -> None:
    command_id = _post(world, "lock_now").json()["command_id"]
    assert _status(world.client, command_id) == "pending"


def test_ws_ack_applies_and_unacked_are_redelivered(world: World, fake_clock: FakeClock) -> None:
    c1 = _post(world, "lock_now").json()["command_id"]
    fake_clock.now = T0 + 1000
    c2 = _post(world, "unlock").json()["command_id"]

    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert [ws.receive_json()["command"]["command_id"] for _ in range(2)] == [c1, c2]

    fake_clock.now = T0 + 5000
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        # delivered commands are re-sent until acked
        assert [ws.receive_json()["command"]["command_id"] for _ in range(2)] == [c1, c2]
        ws.send_json({"type": "ack", "command_id": c1, "status": "applied"})
        assert _wait_for(lambda: _status(world.client, c1) == "applied")

    with Session(_engine(world.client)) as s:
        row = s.get(CommandRow, c1)
        assert row is not None and row.applied_at == T0 + 5000

    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert ws.receive_json()["command"]["command_id"] == c2  # c1 is no longer outstanding
        c3 = _post(world, "add_time", {"minutes": 10}).json()["command_id"]
        assert ws.receive_json()["command"]["command_id"] == c3


def test_ws_ignores_malformed_messages_without_closing(world: World) -> None:
    command_id = _post(world, "lock_now").json()["command_id"]
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert ws.receive_json()["command"]["command_id"] == command_id
        ws.send_text("not json")
        ws.send_bytes(b"\x00\x01")
        ws.send_json([1, 2, 3])
        ws.send_json({"type": "hello"})
        ws.send_json({"type": "ack"})
        ws.send_json({"type": "ack", "command_id": command_id, "status": "pending"})
        ws.send_json({"type": "ack", "command_id": "not-a-uuid", "status": "applied"})
        ws.send_json({"type": "ack", "command_id": command_id, "status": "applied"})
        # the connection survived all of the above and still processes a valid ack
        assert _wait_for(lambda: _status(world.client, command_id) == "applied")


def test_ws_ack_cannot_touch_other_devices_commands(world: World) -> None:
    dev2 = enroll_device(world.client, world.csrf, world.child_id, fingerprint="c" * 64, name="PC2")
    r = world.client.post(
        f"{API}/devices/{dev2['device_id']}/commands",
        json={"type": "lock_now", "params": {}},
        headers=world.h,
    )
    foreign_id = r.json()["command_id"]
    own_id = _post(world, "lock_now").json()["command_id"]

    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert ws.receive_json()["command"]["command_id"] == own_id
        ws.send_json({"type": "ack", "command_id": foreign_id, "status": "applied"})
        ws.send_json({"type": "ack", "command_id": own_id, "status": "applied"})
        assert _wait_for(lambda: _status(world.client, own_id) == "applied")
    assert _status(world.client, foreign_id) == "pending"


def test_ws_second_connection_replaces_first(world: World) -> None:
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws1:
        with world.client.websocket_connect(WS_URL, headers=world.auth) as ws2:
            closed = ws1.receive()
            assert closed["type"] == "websocket.close" and closed["code"] == 1000

            _post(world, "lock_now")  # goes to the new connection only
            msg = ws2.receive_json()
            assert msg["type"] == "command"