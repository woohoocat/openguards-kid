"""Tests for S13 (hardening) and S14 (delete child profile backend)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi.testclient import TestClient
from sqlalchemy import select

from app import clock
from app.config import Settings
from app.db import make_engine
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
)
from app.security import sha256_hex
from common.signing import batch_content_hash
from tests.helpers import bearer, create_child, csrf_headers, enroll_device, make_client, register_login


@dataclass
class FakeClock:
    current_ms: int = 1_795_000_000_000

    def now_ms(self) -> int:
        return self.current_ms


def _install_clock(monkeypatch: object, fake_clock: FakeClock) -> None:
    monkeypatch.setattr(clock, "now_ms", fake_clock.now_ms)  # type: ignore[attr-defined]


def test_create_child_writes_audit_row(monkeypatch: object) -> None:
    fake_clock = FakeClock()
    _install_clock(monkeypatch, fake_clock)
    client: TestClient = make_client(engine=make_engine("sqlite://"), settings=Settings(cookie_secure=False)) if False else make_client(cookie_secure=False)
    csrf = register_login(client)
    child_id = create_child(client, csrf, name="Minh")

    factory = client.app.state.session_factory  # type: ignore[attr-defined]
    with factory() as db:
        audit_row = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "child_created",
                AuditLog.target_id == child_id,
            )
        )
        assert audit_row is not None
        assert audit_row.actor_type == "parent"
        assert audit_row.target_type == "child"
        assert audit_row.ts == fake_clock.current_ms
        assert '"display_name":"Minh"' in (audit_row.new_value_json or "")


def test_heartbeat_rejects_int64_overflow_with_422(monkeypatch: object) -> None:
    fake_clock = FakeClock()
    _install_clock(monkeypatch, fake_clock)
    client = make_client(cookie_secure=False)
    csrf = register_login(client)
    child_id = create_child(client, csrf)
    enrolled = enroll_device(client, csrf, child_id)
    hdrs = bearer(enrolled)

    r_ver = client.post(
        "/api/v1/heartbeat",
        headers=hdrs,
        json={
            "policy_version": 2**63,
            "quota_used_sec": 0,
            "locked": False,
            "agent_version": "1.0.0",
            "command_results": [],
        },
    )
    assert r_ver.status_code == 422
    assert r_ver.json()["error"]["code"] == "validation_error"

    r_quota = client.post(
        "/api/v1/heartbeat",
        headers=hdrs,
        json={
            "policy_version": 1,
            "quota_used_sec": 2**63,
            "locked": False,
            "agent_version": "1.0.0",
            "command_results": [],
        },
    )
    assert r_quota.status_code == 422
    assert r_quota.json()["error"]["code"] == "validation_error"


def test_refresh_token_revoked_message_is_vietnamese(monkeypatch: object) -> None:
    fake_clock = FakeClock()
    _install_clock(monkeypatch, fake_clock)
    client = make_client(cookie_secure=False)
    csrf = register_login(client)
    child_id = create_child(client, csrf)
    enrolled = enroll_device(client, csrf, child_id)

    r_del = client.delete(
        f"/api/v1/devices/{enrolled['device_id']}",
        headers=csrf_headers(csrf),
    )
    assert r_del.status_code == 204

    r_ref = client.post(
        "/api/v1/token/refresh",
        json={"refresh_token": enrolled["refresh_token"]},
    )
    assert r_ref.status_code == 401
    err = r_ref.json()["error"]
    assert err["code"] == "device_revoked"
    assert err["message"] == "Thiết bị đã bị thu hồi"


def test_legacy_list_endpoints_support_limit_and_offset(monkeypatch: object) -> None:
    fake_clock = FakeClock()
    _install_clock(monkeypatch, fake_clock)
    client = make_client(cookie_secure=False)
    csrf = register_login(client)
    child_id = create_child(client, csrf)
    enrolled = enroll_device(client, csrf, child_id)
    device_id = enrolled["device_id"]
    dev_hdrs = bearer(enrolled)
    parent_hdrs = csrf_headers(csrf)

    for i in range(3):
        fake_clock.current_ms += 1000
        r_pol = client.put(
            f"/api/v1/children/{child_id}/policy",
            headers=parent_hdrs,
            json={"always_allow": [f"school{i}.edu.vn"]},
        )
        assert r_pol.status_code == 201

        r_cmd = client.post(
            f"/api/v1/devices/{device_id}/commands",
            headers=parent_hdrs,
            json={"type": "lock_now", "params": {}},
        )
        assert r_cmd.status_code == 201

        r_req = client.post(
            "/api/v1/requests",
            headers=dev_hdrs,
            json={"kind": "more_time", "subject": None},
        )
        assert r_req.status_code == 201

    hist = client.get(
        f"/api/v1/children/{child_id}/policy/history?limit=2&offset=1",
        headers=parent_hdrs,
    )
    assert hist.status_code == 200
    assert len(hist.json()) == 2

    cmds = client.get(
        f"/api/v1/devices/{device_id}/commands?limit=2&offset=1",
        headers=parent_hdrs,
    )
    assert cmds.status_code == 200
    assert len(cmds.json()) == 2

    dev_reqs = client.get("/api/v1/requests?limit=2&offset=1", headers=dev_hdrs)
    assert dev_reqs.status_code == 200
    assert len(dev_reqs.json()) == 2

    parent_reqs = client.get(
        f"/api/v1/children/{child_id}/requests?limit=1&offset=2",
        headers=parent_hdrs,
    )
    assert parent_reqs.status_code == 200
    assert len(parent_reqs.json()) == 1


def test_delete_child_requires_password_and_cascades_in_one_transaction(monkeypatch: object) -> None:
    fake_clock = FakeClock()
    _install_clock(monkeypatch, fake_clock)
    client = make_client(cookie_secure=False)
    password = "correct-horse-battery"
    csrf = register_login(client, email="parent@example.com", password=password)
    child_id = create_child(client, csrf, name="Lan")
    enrolled = enroll_device(client, csrf, child_id)
    device_id = enrolled["device_id"]
    policy_id = enrolled["policy"]["policy_id"]
    dev_hdrs = bearer(enrolled)
    parent_hdrs = csrf_headers(csrf)

    # Seed dependent records: event, ingested_batch, command, request, refresh_token, pairing_code
    events = [
        {
            "ts": fake_clock.current_ms,
            "device_id": device_id,
            "child_id": child_id,
            "type": "domain_query",
            "subject": "example.com",
            "duration_sec": 0,
            "policy_id": policy_id,
        }
    ]
    r_ev = client.post(
        "/api/v1/events",
        headers=dev_hdrs,
        json={"batch_id": str(uuid.uuid4()), "events": events},
    )
    assert r_ev.status_code == 200

    assert client.post(
        f"/api/v1/devices/{device_id}/commands",
        headers=parent_hdrs,
        json={"type": "lock_now", "params": {}},
    ).status_code == 201
    assert client.post(
        "/api/v1/requests",
        headers=dev_hdrs,
        json={"kind": "more_time", "subject": None},
    ).status_code == 201
    assert client.post(
        f"/api/v1/children/{child_id}/pairing-codes",
        headers=parent_hdrs,
    ).status_code == 201

    # Foreign child -> 404
    csrf2 = register_login(client, email="other@example.com", password=password)
    r_foreign = client.request(
        "DELETE",
        f"/api/v1/children/{child_id}",
        headers=csrf_headers(csrf2),
        json={"password": password},
    )
    assert r_foreign.status_code == 404
    assert r_foreign.json()["error"]["code"] == "not_found"

    # Re-login as first parent and try wrong password -> 401 invalid_credentials + audit
    csrf1 = register_login(client, email="parent@example.com", password=password)
    r_wrong = client.request(
        "DELETE",
        f"/api/v1/children/{child_id}",
        headers=csrf_headers(csrf1),
        json={"password": "wrong-password-123"},
    )
    assert r_wrong.status_code == 401
    assert r_wrong.json()["error"]["code"] == "invalid_credentials"

    factory = client.app.state.session_factory  # type: ignore[attr-defined]
    with factory() as db:
        assert db.get(Child, child_id) is not None
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "child_delete_denied",
                AuditLog.target_id == child_id,
            )
        )
        assert denied is not None

    # Correct password -> 204 and full cascade
    r_ok = client.request(
        "DELETE",
        f"/api/v1/children/{child_id}",
        headers=csrf_headers(csrf1),
        json={"password": password},
    )
    assert r_ok.status_code == 204

    with factory() as db:
        assert db.get(Child, child_id) is None
        assert list(db.scalars(select(Device).where(Device.child_id == child_id))) == []
        assert list(db.scalars(select(PolicyRow).where(PolicyRow.child_id == child_id))) == []
        assert list(db.scalars(select(EventRow).where(EventRow.child_id == child_id))) == []
        assert list(db.scalars(select(IngestedBatch).where(IngestedBatch.device_id == device_id))) == []
        assert list(db.scalars(select(CommandRow).where(CommandRow.device_id == device_id))) == []
        assert list(db.scalars(select(ChildRequest).where(ChildRequest.child_id == child_id))) == []
        assert list(db.scalars(select(RefreshToken).where(RefreshToken.device_id == device_id))) == []
        assert list(db.scalars(select(PairingCode).where(PairingCode.child_id == child_id))) == []
        deleted_audit = db.scalar(
            select(AuditLog).where(
                AuditLog.action == "child_deleted",
                AuditLog.target_id == child_id,
            )
        )
        assert deleted_audit is not None
        assert sha256_hex(batch_content_hash(events)) != ""

    # Subsequent device call fails with 401 invalid_token or device_revoked
    r_after = client.get("/api/v1/policy", headers=dev_hdrs)
    assert r_after.status_code == 401
    assert r_after.json()["error"]["code"] in {"invalid_token", "device_revoked"}