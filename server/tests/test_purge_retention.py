"""Tests for the child-data purge endpoint and the retention job. Fully offline."""

from __future__ import annotations

import base64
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

import app.routers.purge as purge_router
from app import clock
from app.config import Settings
from app.db import create_all, make_engine
from app.jobs import retention
from app.jobs.retention import COUNT_KEYS, run_retention
from app.models.tables import (
    AuditLog,
    Child,
    ChildRequest,
    CommandRow,
    Device,
    EventRow,
    IngestedBatch,
    PairingCode,
    PolicyRow,
    RefreshToken,
    WebSession,
)
from common.signing import generate_keypair, verify
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

T0 = 1_795_000_000_000
DAY_MS = 86_400_000
NOW = T0
CUT90 = NOW - 90 * DAY_MS
PASSWORD = "correct-horse-battery"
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
def client(fake_clock: FakeClock) -> Iterator[TestClient]:
    with make_client() as c:
        yield c


def _engine(c: TestClient) -> Engine:
    return cast(FastAPI, c.app).state.engine  # type: ignore[no-any-return]


def _settings(c: TestClient) -> Settings:
    return cast(FastAPI, c.app).state.settings  # type: ignore[no-any-return]


def _code(resp: Any) -> str:
    return str(resp.json()["error"]["code"])


def _add(c: TestClient, *objs: Any) -> None:
    with Session(_engine(c)) as s:
        s.add_all(objs)
        s.commit()


def _count(c: TestClient, model: Any, *conds: Any) -> int:
    with Session(_engine(c)) as s:
        return int(s.scalar(select(func.count()).select_from(model).where(*conds)) or 0)


def _column(c: TestClient, column: Any, *conds: Any) -> list[Any]:
    with Session(_engine(c)) as s:
        return sorted(s.scalars(select(column).where(*conds)))


# =========================================================================== purge
@dataclass
class Family:
    client: TestClient
    csrf: str
    parent_id: str
    child_a: str
    child_b: str
    a1: dict[str, Any]
    a2: dict[str, Any]  # revoked at the end of seeding
    b1: dict[str, Any]

    @property
    def h(self) -> dict[str, str]:
        return csrf_headers(self.csrf)

    @property
    def public_key(self) -> str:
        return _settings(self.client).signing_public_key_b64u


def _send_events(c: TestClient, dev: dict[str, Any], count: int) -> None:
    events = [
        {
            "ts": T0 + i,
            "device_id": dev["device_id"],
            "child_id": dev["child_id"],
            "type": "app_start",
            "subject": "game.exe",
            "duration_sec": 0,
            "policy_id": dev["policy"]["policy_id"],
        }
        for i in range(count)
    ]
    r = c.post(
        f"{API}/events",
        json={"batch_id": str(uuid.uuid4()), "events": events},
        headers=bearer(dev),
    )
    assert r.status_code == 200, r.text


@pytest.fixture
def family(client: TestClient) -> Family:
    csrf = register_login(client)
    parent_id = client.get(f"{API}/auth/me").json()["parent_id"]
    child_a, child_b = create_child(client, csrf, "A"), create_child(client, csrf, "B")
    a1 = enroll_device(client, csrf, child_a, "a" * 64, "A1")
    a2 = enroll_device(client, csrf, child_a, "b" * 64, "A2")
    b1 = enroll_device(client, csrf, child_b, "c" * 64, "B1")
    h = csrf_headers(csrf)

    _send_events(client, a1, 2)
    _send_events(client, a2, 1)
    _send_events(client, b1, 2)
    for dev in (a1, b1):
        assert client.post(f"{API}/requests", json={"kind": "more_time"}, headers=bearer(dev)).status_code == 201
    for dev, type_, params in ((a1, "lock_now", {}), (a2, "add_time", {"minutes": 5}), (b1, "lock_now", {})):
        r = client.post(
            f"{API}/devices/{dev['device_id']}/commands",
            json={"type": type_, "params": params},
            headers=h,
        )
        assert r.status_code == 201, r.text
    assert client.delete(f"{API}/devices/{a2['device_id']}", headers=h).status_code == 204
    return Family(client, csrf, parent_id, child_a, child_b, a1, a2, b1)


def _snapshot(c: TestClient, child_id: str) -> dict[str, int]:
    with Session(_engine(c)) as s:
        device_ids = list(s.scalars(select(Device.device_id).where(Device.child_id == child_id)))

    return {
        "events": _count(c, EventRow, EventRow.child_id == child_id),
        "ingested_batches": _count(c, IngestedBatch, IngestedBatch.device_id.in_(device_ids)),
        "child_requests": _count(c, ChildRequest, ChildRequest.child_id == child_id),
        "commands": _count(c, CommandRow, CommandRow.device_id.in_(device_ids)),
    }


def _purge(f: Family, child_id: str, password: str = PASSWORD, headers: dict[str, str] | None = None) -> Any:
    return f.client.post(
        f"{API}/children/{child_id}/purge",
        json={"password": password},
        headers=headers if headers is not None else f.h,
    )


def _purge_commands(f: Family, child_id: str) -> list[CommandRow]:
    with Session(_engine(f.client)) as s:
        ids = select(Device.device_id).where(Device.child_id == child_id)
        rows = list(
            s.scalars(
                select(CommandRow).where(CommandRow.device_id.in_(ids), CommandRow.type == "purge_data")
            )
        )
        s.expunge_all()
        return rows


def _audit_actions(c: TestClient) -> list[str]:
    return [str(a) for a in _column(c, AuditLog.action)]


def test_purge_deletes_only_that_childs_activity(family: Family) -> None:
    before_a, before_b = _snapshot(family.client, family.child_a), _snapshot(family.client, family.child_b)
    assert before_a == {"events": 3, "ingested_batches": 2, "child_requests": 1, "commands": 2}
    assert before_b == {"events": 2, "ingested_batches": 1, "child_requests": 1, "commands": 1}

    r = _purge(family, family.child_a)
    assert r.status_code == 200
    assert r.json() == before_a  # counts of deleted rows per table

    after_a = _snapshot(family.client, family.child_a)
    assert after_a == {"events": 0, "ingested_batches": 0, "child_requests": 0, "commands": 1}
    assert _snapshot(family.client, family.child_b) == before_b  # the other child is untouched


def test_purge_issues_purge_data_to_non_revoked_devices_only(family: Family) -> None:
    assert _purge(family, family.child_a).status_code == 200
    (cmd,) = _purge_commands(family, family.child_a)  # a2 is revoked: no command for it
    assert cmd.device_id == family.a1["device_id"]
    assert cmd.status == "pending" and cmd.expires_at - cmd.issued_at == 7 * DAY_MS
    signed = json.loads(cmd.body_json)
    assert signed["type"] == "purge_data" and signed["params"] == {}
    assert signed["issued_by"] == family.parent_id
    assert verify(signed, family.public_key)
    assert _purge_commands(family, family.child_b) == []


def test_purge_keeps_configuration_and_writes_one_audit_row(family: Family) -> None:
    c = family.client
    models = (Child, Device, PolicyRow)
    before = {m: _count(c, m) for m in models}
    audit_ids = set(_column(c, AuditLog.id))

    r = _purge(family, family.child_a)
    assert r.status_code == 200
    assert {m: _count(c, m) for m in models} == before  # children, devices, policies kept
    assert audit_ids <= set(_column(c, AuditLog.id))  # audit_log keeps every old row

    with Session(_engine(c)) as s:
        new = list(s.scalars(select(AuditLog).where(AuditLog.id.not_in(audit_ids)).order_by(AuditLog.id)))
    assert [a.action for a in new] == ["child_data_purged", "command_issued"]
    purged = new[0]
    assert purged.actor_type == "parent" and purged.actor_id == family.parent_id
    assert purged.target_type == "child" and purged.target_id == family.child_a and purged.ip
    assert json.loads(purged.new_value_json or "{}") == r.json()  # row counts only
    assert _count(c, AuditLog, AuditLog.action == "child_data_purged") == 1


def test_wrong_password_is_401_and_deletes_nothing(family: Family) -> None:
    before = (_snapshot(family.client, family.child_a), _snapshot(family.client, family.child_b))
    r = _purge(family, family.child_a, password="not the password")
    assert r.status_code == 401 and _code(r) == "invalid_credentials"
    assert "not the password" not in r.text
    assert (_snapshot(family.client, family.child_a), _snapshot(family.client, family.child_b)) == before
    assert _purge_commands(family, family.child_a) == []
    actions = _audit_actions(family.client)
    assert actions.count("purge_denied") == 1 and "child_data_purged" not in actions
    with Session(_engine(family.client)) as s:
        denied = s.scalars(select(AuditLog).where(AuditLog.action == "purge_denied")).one()
    assert denied.actor_id == family.parent_id and denied.target_id == family.child_a and denied.ip

    r = family.client.post(f"{API}/children/{family.child_a}/purge", json={}, headers=family.h)
    assert r.status_code == 422 and _code(r) == "validation_error"


def test_purge_requires_session_and_csrf(family: Family) -> None:
    anon = TestClient(cast(FastAPI, family.client.app))
    r = anon.post(f"{API}/children/{family.child_a}/purge", json={"password": PASSWORD})
    assert r.status_code == 401 and _code(r) == "not_authenticated"
    r = family.client.post(f"{API}/children/{family.child_a}/purge", json={"password": PASSWORD})
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    assert _snapshot(family.client, family.child_a)["events"] == 3


def test_purge_idor_is_404(family: Family) -> None:
    other = TestClient(cast(FastAPI, family.client.app))
    h2 = csrf_headers(register_login(other, email="q@example.com", password="another-password-1"))
    before = _snapshot(family.client, family.child_a)
    for child_id in (family.child_a, str(uuid.uuid4())):
        r = other.post(
            f"{API}/children/{child_id}/purge", json={"password": "another-password-1"}, headers=h2
        )
        assert r.status_code == 404 and _code(r) == "not_found"
    assert _snapshot(family.client, family.child_a) == before
    actions = _audit_actions(family.client)
    assert "child_data_purged" not in actions and "purge_denied" not in actions


def test_purge_is_one_transaction(
    family: Family, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(purge_router, "issue_command", boom)
    before = _snapshot(family.client, family.child_a)
    with pytest.raises(RuntimeError):
        _purge(family, family.child_a)
    assert _snapshot(family.client, family.child_a) == before  # deletions rolled back
    assert "child_data_purged" not in _audit_actions(family.client)


def test_second_purge_replaces_the_previous_purge_command(family: Family) -> None:
    assert _purge(family, family.child_a).status_code == 200
    (first,) = _purge_commands(family, family.child_a)
    r = _purge(family, family.child_a)
    assert r.status_code == 200
    assert r.json() == {"events": 0, "ingested_batches": 0, "child_requests": 0, "commands": 1}
    (second,) = _purge_commands(family, family.child_a)
    assert second.command_id != first.command_id
    assert _count(family.client, AuditLog, AuditLog.action == "child_data_purged") == 2


def test_purge_data_is_pushed_over_ws(family: Family) -> None:
    with family.client.websocket_connect(WS_URL, headers=bearer(family.a1)) as ws:
        first = ws.receive_json()  # the outstanding lock_now of the seed
        assert first["command"]["type"] == "lock_now"
        assert _purge(family, family.child_a).status_code == 200
        msg = ws.receive_json()
    assert msg["type"] == "command" and msg["command"]["type"] == "purge_data"
    (cmd,) = _purge_commands(family, family.child_a)
    assert cmd.command_id == msg["command"]["command_id"]
    assert cmd.status == "delivered" and cmd.delivered_at == T0


# =========================================================================== retention
@dataclass
class World:
    client: TestClient
    csrf: str
    parent_id: str
    child_id: str
    device: dict[str, Any]

    @property
    def device_id(self) -> str:
        return str(self.device["device_id"])

    @property
    def policy_id(self) -> int:
        return int(self.device["policy"]["policy_id"])


@pytest.fixture
def world(client: TestClient) -> World:
    csrf = register_login(client)
    parent_id = client.get(f"{API}/auth/me").json()["parent_id"]
    child_id = create_child(client, csrf)
    return World(client, csrf, parent_id, child_id, enroll_device(client, csrf, child_id))


def _run(c: TestClient, now: int = NOW) -> dict[str, int]:
    with Session(_engine(c)) as s:
        counts = run_retention(s, now)
        s.commit()
        return counts


def _event_row(w: World, ts: int, *, device_id: str | None = None, policy_id: int | None = None) -> EventRow:
    return EventRow(
        ts=ts,
        device_id=device_id or w.device_id,
        child_id=w.child_id,
        type="app_start",
        subject="a.exe",
        duration_sec=0,
        policy_id=policy_id or w.policy_id,
    )


def _batch_row(device_id: str, received_at: int) -> IngestedBatch:
    return IngestedBatch(
        batch_id=str(uuid.uuid4()), device_id=device_id, content_hash="h", event_count=1, received_at=received_at
    )


def _command_row(w: World, expires_at: int, device_id: str | None = None) -> CommandRow:
    return CommandRow(
        command_id=str(uuid.uuid4()),
        device_id=device_id or w.device_id,
        type="lock_now",
        status="expired",
        issued_by=w.parent_id,
        issued_at=expires_at - 600_000,
        expires_at=expires_at,
        body_json="{}",
    )


def _request_row(
    w: World, status: str, decided_at: int | None, device_id: str | None = None
) -> ChildRequest:
    return ChildRequest(
        request_id=str(uuid.uuid4()),
        child_id=w.child_id,
        device_id=device_id or w.device_id,
        kind="more_time",
        subject=None,
        status=status,
        created_at=NOW - 500 * DAY_MS,
        decided_at=decided_at,
    )


def test_events_older_than_90_days_are_deleted(world: World) -> None:
    _add(world.client, *[_event_row(world, ts) for ts in (CUT90 - 1, CUT90, NOW)])
    counts = _run(world.client)
    assert counts["events"] == 1
    assert _column(world.client, EventRow.ts) == [CUT90, NOW]


def test_ingested_batches_older_than_90_days_are_deleted(world: World) -> None:
    _add(world.client, *[_batch_row(world.device_id, t) for t in (CUT90 - 1, CUT90, NOW)])
    counts = _run(world.client)
    assert counts["ingested_batches"] == 1
    assert _column(world.client, IngestedBatch.received_at) == [CUT90, NOW]


def test_commands_are_deleted_90_days_after_expiry(world: World) -> None:
    _add(world.client, *[_command_row(world, t) for t in (CUT90 - 1, CUT90, NOW)])
    counts = _run(world.client)
    assert counts["commands"] == 1
    assert _column(world.client, CommandRow.expires_at) == [CUT90, NOW]


def test_child_requests_are_deleted_90_days_after_decision(world: World) -> None:
    _add(
        world.client,
        _request_row(world, "approved", CUT90 - 1),
        _request_row(world, "denied", CUT90),
        _request_row(world, "approved", NOW),
        _request_row(world, "pending", None),  # undecided requests never age out
    )
    counts = _run(world.client)
    assert counts["child_requests"] == 1
    assert _column(world.client, ChildRequest.status) == ["approved", "denied", "pending"]


def _make_versions(w: World) -> int:
    """v1 (existing) plus v2..v4; returns v1's policy_id."""
    with Session(_engine(w.client)) as s:
        v1 = s.scalars(
            select(PolicyRow).where(PolicyRow.child_id == w.child_id, PolicyRow.version == 1)
        ).one()
        v1.created_at = NOW - 300 * DAY_MS
        for version, created in ((2, NOW - 200 * DAY_MS), (3, NOW - 100 * DAY_MS), (4, NOW - 1 * DAY_MS)):
            s.add(
                PolicyRow(
                    child_id=w.child_id, version=version, body_json="{}",
                    created_at=created, created_by=w.parent_id,
                )
            )
        s.commit()
        return int(v1.policy_id)


def _versions(w: World, child_id: str | None = None) -> list[int]:
    return _column(w.client, PolicyRow.version, PolicyRow.child_id == (child_id or w.child_id))


def test_old_policy_versions_kept_while_referenced(world: World) -> None:
    v1_id = _make_versions(world)
    _add(world.client, _event_row(world, NOW, policy_id=v1_id))  # a recent event uses v1
    counts = _run(world.client)
    # v2 is unreferenced and was superseded long ago; v3 was superseded yesterday (grace);
    # v4 is the latest; v1 is still referenced.
    assert _versions(world) == [1, 3, 4]
    assert counts["policies"] == 1


def test_old_policy_versions_deleted_once_events_expire(world: World) -> None:
    v1_id = _make_versions(world)
    _add(world.client, _event_row(world, CUT90 - 1, policy_id=v1_id))  # expires in this run
    counts = _run(world.client)
    assert _versions(world) == [3, 4]
    assert counts["events"] == 1 and counts["policies"] == 2


def test_latest_policy_is_never_deleted(world: World) -> None:
    other_child = create_child(world.client, world.csrf, "Bo")
    with Session(_engine(world.client)) as s:
        for row in s.scalars(select(PolicyRow).where(PolicyRow.child_id == other_child)):
            row.created_at = NOW - 500 * DAY_MS
        s.commit()
    counts = _run(world.client)
    assert counts["policies"] == 0
    assert _versions(world, other_child) == [1] and _versions(world) == [1]


def test_revoked_devices_are_deleted_after_30_days_with_their_dependents(world: World) -> None:
    c = world.client
    dev_old = world.device
    dev_recent = enroll_device(c, world.csrf, world.child_id, "b" * 64, "PC2")
    dev_live = enroll_device(c, world.csrf, world.child_id, "c" * 64, "PC3")
    old_id, recent_id, live_id = (d["device_id"] for d in (dev_old, dev_recent, dev_live))

    with Session(_engine(c)) as s:
        s.get(Device, old_id).revoked_at = NOW - 31 * DAY_MS  # type: ignore[union-attr]
        s.get(Device, recent_id).revoked_at = NOW - 29 * DAY_MS  # type: ignore[union-attr]
        s.commit()
    for tag, device_id in (("old", old_id), ("recent", recent_id)):
        _add(
            c,
            _event_row(world, NOW, device_id=device_id),
            _batch_row(device_id, NOW),
            _command_row(world, NOW, device_id),
            _request_row(world, "pending", None, device_id),
            RefreshToken(
                token_hash=f"rt-{tag}", device_id=device_id, issued_at=NOW,
                expires_at=NOW + DAY_MS, revoked_at=None,
            ),
        )

    counts = _run(c)
    assert sorted(_column(c, Device.device_id)) == sorted([recent_id, live_id])
    assert counts["devices"] == 1 and counts["events"] == 1 and counts["ingested_batches"] == 1
    assert counts["commands"] == 1 and counts["child_requests"] == 1
    assert counts["refresh_tokens"] >= 1
    assert _count(c, EventRow, EventRow.device_id == old_id) == 0
    assert _count(c, EventRow, EventRow.device_id == recent_id) == 1
    assert _count(c, RefreshToken, RefreshToken.device_id == old_id) == 0
    assert _count(c, RefreshToken, RefreshToken.token_hash == "rt-recent") == 1


def test_pairing_codes_refresh_tokens_and_web_sessions(world: World) -> None:
    c = world.client
    h24, d30 = DAY_MS, 30 * DAY_MS

    def pairing(name: str, expires: int, used: int | None) -> PairingCode:
        return PairingCode(
            code_hash=name, parent_id=world.parent_id, child_id=world.child_id,
            expires_at=expires, used_at=used,
        )

    def refresh(name: str, expires: int, revoked: int | None) -> RefreshToken:
        return RefreshToken(
            token_hash=name, device_id=world.device_id, issued_at=NOW - 400 * DAY_MS,
            expires_at=expires, revoked_at=revoked,
        )

    def session(name: str, expires: int, revoked: int | None) -> WebSession:
        return WebSession(
            session_hash=name, parent_id=world.parent_id, created_at=NOW - 400 * DAY_MS,
            expires_at=expires, revoked_at=revoked,
        )

    _add(
        c,
        pairing("pc-expired-old", NOW - h24 - 1, None),
        pairing("pc-expired-edge", NOW - h24, None),
        pairing("pc-expired-new", NOW - 3_600_000, None),
        pairing("pc-used-old", NOW + 600_000, NOW - h24 - 1),
        pairing("pc-used-new", NOW + 600_000, NOW - 3_600_000),
        refresh("rt-expired-old", NOW - d30 - 1, None),
        refresh("rt-revoked-old", NOW + DAY_MS, NOW - d30 - 1),
        refresh("rt-expired-edge", NOW - d30, None),
        refresh("rt-revoked-new", NOW + DAY_MS, NOW - 29 * DAY_MS),
        session("ws-expired-old", NOW - d30 - 1, None),
        session("ws-revoked-old", NOW + DAY_MS, NOW - d30 - 1),
        session("ws-expired-edge", NOW - d30, None),
        session("ws-revoked-new", NOW + DAY_MS, NOW - 29 * DAY_MS),
    )
    counts = _run(c)
    assert counts["pairing_codes"] == 2 and counts["refresh_tokens"] == 2 and counts["web_sessions"] == 2
    kept_pairing = _column(c, PairingCode.code_hash, PairingCode.code_hash.like("pc-%"))
    assert kept_pairing == ["pc-expired-edge", "pc-expired-new", "pc-used-new"]
    assert _column(c, RefreshToken.token_hash, RefreshToken.token_hash.like("rt-%")) == [
        "rt-expired-edge", "rt-revoked-new",
    ]
    assert _column(c, WebSession.session_hash, WebSession.session_hash.like("ws-%")) == [
        "ws-expired-edge", "ws-revoked-new",
    ]
    assert c.get(f"{API}/auth/me").status_code == 200  # the live session survived


def test_audit_log_retention_and_ip_clearing(world: World) -> None:
    def row(tag: str, age_days: int, ip: str | None, action: str = "x") -> AuditLog:
        return AuditLog(
            ts=NOW - age_days * DAY_MS, actor_type="parent", actor_id=world.parent_id, ip=ip,
            action=action, target_type="child", target_id=tag,
        )

    _add(
        world.client,
        row("a", 366, "1.1.1.1"),  # past 12 months: deleted
        row("b", 365, "1.1.1.1"),  # exactly 12 months: kept, ip cleared
        row("c", 100, "1.1.1.1"),  # kept, ip cleared
        row("d", 80, "1.1.1.1"),  # kept, ip stays
        row("e", 100, "1.1.1.1", "child_data_purged"),  # inside its period: kept
        row("f", 366, "1.1.1.1", "child_data_purged"),  # after its own 12 months: deleted
    )
    counts = _run(world.client)
    assert counts["audit_log"] == 2 and counts["audit_log_ip_cleared"] == 3
    with Session(_engine(world.client)) as s:
                rows = {r.target_id: r for r in s.scalars(select(AuditLog).where(AuditLog.target_id.in_(list("abcdef"))))}
    assert sorted(rows) == ["b", "c", "d", "e"]
    assert [rows[k].ip for k in "bcde"] == [None, None, "1.1.1.1", None]
    assert rows["e"].action == "child_data_purged"


def test_run_retention_reports_all_tables_and_is_idempotent(world: World) -> None:
    _add(world.client, _event_row(world, CUT90 - 1))
    first = _run(world.client)
    assert set(first) == set(COUNT_KEYS) and first["events"] == 1
    assert _run(world.client) == dict.fromkeys(COUNT_KEYS, 0)


def test_main_entry_point(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db_url = f"sqlite:///{tmp_path / 'ret.db'}"
    engine = make_engine(db_url)
    create_all(engine)
    with Session(engine) as s:
        s.add(
            AuditLog(
                ts=0, actor_type="system", actor_id="x", ip=None, action="old",
                target_type="t", target_id="t",
            )
        )
        s.commit()
    engine.dispose()

    private, public = generate_keypair()
    secret = base64.urlsafe_b64encode(b"t" * 32).rstrip(b"=").decode("ascii")
    monkeypatch.delenv("OGK_ENV", raising=False)
    monkeypatch.setenv("OGK_DB_URL", db_url)
    monkeypatch.setenv("OGK_TOKEN_SECRET", secret)
    monkeypatch.setenv("OGK_SIGNING_PRIVATE_KEY", private)
    monkeypatch.setenv("OGK_SIGNING_PUBLIC_KEY", public)

    assert retention.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) == set(COUNT_KEYS) and out["audit_log"] == 1
    check = make_engine(db_url)
    with Session(check) as s:
        assert list(s.scalars(select(AuditLog))) == []
    check.dispose()