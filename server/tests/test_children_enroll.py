"""Tests for children, pairing, enrollment, refresh and revocation. Fully offline."""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app import clock
from app.config import Settings
from app.db import make_engine
from app.deps import get_current_device
from app.main import create_app
from app.models.tables import AuditLog, Device, PairingCode, PolicyRow, RefreshToken
from app.security import parse_access_token, sha256_hex
from common.signing import generate_keypair, verify

T0 = 1_795_000_000_000
DAY_MS = 86_400_000
PASSWORD = "correct horse battery"
FINGERPRINT = "a" * 64
DEVICE_URL = "/api/v1/_test/device"


class FakeClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


@dataclass
class Actor:
    client: TestClient
    csrf: str
    parent_id: str

    @property
    def h(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fc = FakeClock(T0)
    monkeypatch.setattr(clock, "now_ms", fc)
    return fc


@pytest.fixture
def settings() -> Settings:
    private, public = generate_keypair()
    return Settings(
        token_secret=b"t" * 32,
        signing_private_key_b64u=private,
        signing_public_key_b64u=public,
        cookie_secure=False,  # TestClient talks plain http
    )


@pytest.fixture
def engine() -> Engine:
    return make_engine("sqlite://")


def _build_app(settings: Settings, engine: Engine) -> FastAPI:
    app = create_app(settings=settings, engine=engine)

    def whoami(device: Device = Depends(get_current_device)) -> dict[str, str]:
        return {"device_id": device.device_id}

    app.add_api_route(DEVICE_URL, whoami, methods=["GET"])
    return app


@pytest.fixture
def app(settings: Settings, engine: Engine, fake_clock: FakeClock) -> FastAPI:
    return _build_app(settings, engine)


def _signup(app: FastAPI, email: str) -> Actor:
    client = TestClient(app)
    r = client.post("/api/v1/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code == 201
    parent_id = r.json()["parent_id"]
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200
    return Actor(client, r.json()["csrf_token"], parent_id)


@pytest.fixture
def parent_a(app: FastAPI) -> Actor:
    return _signup(app, "a@example.com")


@pytest.fixture
def parent_b(app: FastAPI) -> Actor:
    return _signup(app, "b@example.com")


@pytest.fixture
def anon(app: FastAPI) -> TestClient:
    return TestClient(app)


def _create_child(a: Actor, name: str = "Kid") -> str:
    r = a.client.post("/api/v1/children", json={"display_name": name}, headers=a.h)
    assert r.status_code == 201, r.text
    return str(r.json()["child_id"])


def _pairing_code(a: Actor, child_id: str) -> dict[str, Any]:
    r = a.client.post(f"/api/v1/children/{child_id}/pairing-codes", headers=a.h)
    assert r.status_code == 201, r.text
    return dict(r.json())


def _enroll(c: TestClient, code: str, fingerprint: str = FINGERPRINT, name: str = "PC") -> Any:
    return c.post(
        "/api/v1/enroll",
        json={"code": code, "fingerprint_hash": fingerprint, "device_name": name},
    )


def _enrolled_device(a: Actor, anon: TestClient) -> dict[str, Any]:
    child_id = _create_child(a)
    r = _enroll(anon, _pairing_code(a, child_id)["code"])
    assert r.status_code == 201, r.text
    return dict(r.json())


def _code(resp: Any) -> str:
    return str(resp.json()["error"]["code"])


# --------------------------------------------------------------------------- happy path
def test_happy_path(
    app: FastAPI, parent_a: Actor, anon: TestClient, settings: Settings,
    engine: Engine, fake_clock: FakeClock,
) -> None:
    child_id = _create_child(parent_a)
    pc = _pairing_code(parent_a, child_id)
    assert re.fullmatch(r"[A-HJ-NP-Z2-9]{8}", pc["code"])
    assert pc["expires_at"] == T0 + settings.pairing_ttl_sec * 1000

    with Session(engine) as s:  # only the hash is stored, and the code is unused
        row = s.get(PairingCode, sha256_hex(pc["code"]))
        assert row is not None and row.used_at is None and row.child_id == child_id
        assert s.get(PairingCode, pc["code"]) is None

    r = _enroll(anon, pc["code"])
    assert r.status_code == 201
    body = r.json()
    assert set(body) == {
        "device_id", "child_id", "access_token", "access_expires_at",
        "refresh_token", "refresh_expires_at", "server_public_key", "policy",
    }
    assert body["child_id"] == child_id
    assert body["access_expires_at"] == T0 + settings.access_ttl_sec * 1000
    assert body["refresh_expires_at"] == T0 + settings.refresh_ttl_sec * 1000
    assert body["server_public_key"] == settings.signing_public_key_b64u

    policy = body["policy"]
    assert verify(policy, body["server_public_key"])
    assert not verify({**policy, "version": 2}, body["server_public_key"])
    assert policy["child_id"] == child_id and policy["version"] == 1

    assert parse_access_token(body["access_token"], settings.token_secret, T0) == body["device_id"]
    r = anon.get(DEVICE_URL, headers={"Authorization": f"Bearer {body['access_token']}"})
    assert r.status_code == 200 and r.json() == {"device_id": body["device_id"]}

    with Session(engine) as s:
        dev = s.get(Device, body["device_id"])
        assert dev is not None
        assert dev.parent_id == parent_a.parent_id and dev.child_id == child_id
        assert dev.secret_hash == sha256_hex(body["refresh_token"])
        assert s.get(PairingCode, sha256_hex(pc["code"])).used_at == T0  # type: ignore[union-attr]
        assert len(list(s.scalars(select(PolicyRow).where(PolicyRow.child_id == child_id)))) == 1

    fake_clock.now = T0 + DAY_MS
    r = anon.post("/api/v1/token/refresh", json={"refresh_token": body["refresh_token"]})
    assert r.status_code == 200
    refreshed = r.json()
    assert set(refreshed) == {"access_token", "access_expires_at", "refresh_expires_at"}
    assert refreshed["access_expires_at"] == fake_clock.now + settings.access_ttl_sec * 1000
    assert refreshed["refresh_expires_at"] == fake_clock.now + settings.refresh_ttl_sec * 1000

    with Session(engine) as s:
        actions = [a for a in s.scalars(select(AuditLog.action).order_by(AuditLog.id))]
    for expected in ("policy_created", "consent_pairing_code_created", "device_enrolled"):
        assert expected in actions


# --------------------------------------------------------------------------- pairing codes
def test_code_is_single_use(parent_a: Actor, anon: TestClient) -> None:
    code = _pairing_code(parent_a, _create_child(parent_a))["code"]
    assert _enroll(anon, code).status_code == 201
    r = _enroll(anon, code, fingerprint="b" * 64)
    assert r.status_code == 400 and _code(r) == "invalid_pairing_code"


def test_code_is_normalized(parent_a: Actor, anon: TestClient) -> None:
    code = _pairing_code(parent_a, _create_child(parent_a))["code"]
    typed = f" {code[:4].lower()}-{code[4:].lower()} "
    assert _enroll(anon, typed).status_code == 201


def test_expired_code(
    parent_a: Actor, anon: TestClient, settings: Settings, fake_clock: FakeClock
) -> None:
    code = _pairing_code(parent_a, _create_child(parent_a))["code"]
    fake_clock.now = T0 + settings.pairing_ttl_sec * 1000  # expires_at is exclusive
    r = _enroll(anon, code)
    assert r.status_code == 400 and _code(r) == "invalid_pairing_code"


def test_wrong_code(anon: TestClient) -> None:
    r = _enroll(anon, "AAAAAAAA")
    assert r.status_code == 400 and _code(r) == "invalid_pairing_code"


def test_enroll_validation_422(parent_a: Actor, anon: TestClient) -> None:
    code = _pairing_code(parent_a, _create_child(parent_a))["code"]
    for fingerprint in ("A" * 64, "a" * 63, "g" * 64):
        r = _enroll(anon, code, fingerprint=fingerprint)
        assert r.status_code == 422 and _code(r) == "validation_error"
    for name in ("", "x" * 65):
        r = _enroll(anon, code, name=name)
        assert r.status_code == 422 and _code(r) == "validation_error"
    assert _enroll(anon, code).status_code == 201  # the code was never consumed


def test_enroll_rate_limit(settings: Settings, engine: Engine, fake_clock: FakeClock) -> None:
    limited = dataclasses.replace(settings, enroll_rate=(3, 60))
    c = TestClient(_build_app(limited, engine))
    for _ in range(3):
        assert _enroll(c, "AAAAAAAA").status_code == 400
    r = _enroll(c, "AAAAAAAA")
    assert r.status_code == 429 and _code(r) == "rate_limited"
    fake_clock.now += 61_000
    assert _enroll(c, "AAAAAAAA").status_code == 400


# --------------------------------------------------------------------------- children
def test_create_child_validation(parent_a: Actor) -> None:
    url = "/api/v1/children"
    for payload in (
        {"display_name": ""},
        {"display_name": "x" * 65},
        {"display_name": "Kid", "age_group": "12_17"},
        {},
    ):
        r = parent_a.client.post(url, json=payload, headers=parent_a.h)
        assert r.status_code == 422 and _code(r) == "validation_error"
    r = parent_a.client.post(url, json={"display_name": "x" * 64}, headers=parent_a.h)
    assert r.status_code == 201


def test_children_require_auth_and_csrf(app: FastAPI, parent_a: Actor, anon: TestClient) -> None:
    r = anon.get("/api/v1/children")
    assert r.status_code == 401 and _code(r) == "not_authenticated"

    url = "/api/v1/children"
    r = parent_a.client.post(url, json={"display_name": "Kid"})
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    r = parent_a.client.post(url, json={"display_name": "Kid"}, headers={"X-CSRF-Token": "bogus"})
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    assert parent_a.client.get(url).json() == []  # nothing was created

    fake_id = "00000000-0000-4000-8000-000000000000"
    r = parent_a.client.post(f"{url}/{fake_id}/pairing-codes")
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    r = parent_a.client.delete(f"/api/v1/devices/{fake_id}")
    assert r.status_code == 403 and _code(r) == "csrf_failed"


def test_list_children_only_own(
    parent_a: Actor, parent_b: Actor, anon: TestClient, fake_clock: FakeClock
) -> None:
    a1 = _create_child(parent_a, "A1")
    fake_clock.now += 1_000  # distinct created_at so the listing order is deterministic
    a2 = _create_child(parent_a, "A2")
    b1 = _create_child(parent_b, "B1")
    enrolled = _enroll(anon, _pairing_code(parent_a, a1)["code"]).json()

    listed_a = parent_a.client.get("/api/v1/children").json()
    assert [c["child_id"] for c in listed_a] == [a1, a2]
    assert all(c["age_group"] == "6_11" for c in listed_a)
    assert listed_a[0]["devices"] == [
        {"device_id": enrolled["device_id"], "device_name": "PC",
         "last_seen_at": None, "revoked": False}
    ]
    assert listed_a[1]["devices"] == []

    listed_b = parent_b.client.get("/api/v1/children").json()
    assert [c["child_id"] for c in listed_b] == [b1]
    assert listed_b[0]["devices"] == []


# --------------------------------------------------------------------------- IDOR
def test_idor_returns_404(parent_a: Actor, parent_b: Actor, anon: TestClient) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    child_id, device_id = enrolled["child_id"], enrolled["device_id"]

    r = parent_b.client.post(f"/api/v1/children/{child_id}/pairing-codes", headers=parent_b.h)
    assert r.status_code == 404 and _code(r) == "not_found"
    r = parent_b.client.delete(f"/api/v1/devices/{device_id}", headers=parent_b.h)
    assert r.status_code == 404 and _code(r) == "not_found"

    # Missing resources look exactly the same as foreign ones.
    missing = "00000000-0000-4000-8000-000000000000"
    r = parent_b.client.post(f"/api/v1/children/{missing}/pairing-codes", headers=parent_b.h)
    assert r.status_code == 404 and _code(r) == "not_found"
    r = parent_b.client.delete(f"/api/v1/devices/{missing}", headers=parent_b.h)
    assert r.status_code == 404 and _code(r) == "not_found"

    devices = parent_a.client.get("/api/v1/children").json()[0]["devices"]
    assert devices[0]["revoked"] is False  # the foreign delete changed nothing


# --------------------------------------------------------------------------- refresh / revoke
def test_refresh_rejects_bad_tokens(anon: TestClient) -> None:
    for token in ("garbage", ""):
        r = anon.post("/api/v1/token/refresh", json={"refresh_token": token})
        assert r.status_code == 401 and _code(r) == "invalid_token"


def test_refresh_is_sliding_without_rotation(
    parent_a: Actor, anon: TestClient, settings: Settings, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    token = enrolled["refresh_token"]

    fake_clock.now = T0 + 20 * DAY_MS
    assert anon.post("/api/v1/token/refresh", json={"refresh_token": token}).status_code == 200
    # Past the ORIGINAL 30-day expiry, but the sliding window moved it to day 50.
    fake_clock.now = T0 + 40 * DAY_MS
    assert anon.post("/api/v1/token/refresh", json={"refresh_token": token}).status_code == 200
    # Idle for a full TTL: expired.
    fake_clock.now += settings.refresh_ttl_sec * 1000
    r = anon.post("/api/v1/token/refresh", json={"refresh_token": token})
    assert r.status_code == 401 and _code(r) == "invalid_token"


def test_revoke_device(
    parent_a: Actor, anon: TestClient, engine: Engine, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    device_id = enrolled["device_id"]
    bearer = {"Authorization": f"Bearer {enrolled['access_token']}"}
    assert anon.get(DEVICE_URL, headers=bearer).status_code == 200

    fake_clock.now = T0 + 5_000
    r = parent_a.client.delete(f"/api/v1/devices/{device_id}", headers=parent_a.h)
    assert r.status_code == 204

    r = anon.post("/api/v1/token/refresh", json={"refresh_token": enrolled["refresh_token"]})
    assert r.status_code == 401 and _code(r) == "device_revoked"
    r = anon.get(DEVICE_URL, headers=bearer)
    assert r.status_code == 401 and _code(r) == "device_revoked"

    listed = parent_a.client.get("/api/v1/children").json()[0]["devices"]
    assert listed[0]["revoked"] is True

    with Session(engine) as s:
        dev = s.get(Device, device_id)
        assert dev is not None and dev.revoked_at == T0 + 5_000
        tokens = list(s.scalars(select(RefreshToken).where(RefreshToken.device_id == device_id)))
        assert tokens and all(t.revoked_at == T0 + 5_000 for t in tokens)
        actions = list(s.scalars(select(AuditLog.action)))
        assert actions.count("device_revoked") == 1

    # Idempotent: a second revoke is still 204 and is not audited again.
    fake_clock.now = T0 + 9_000
    assert parent_a.client.delete(f"/api/v1/devices/{device_id}", headers=parent_a.h).status_code == 204
    with Session(engine) as s:
        dev = s.get(Device, device_id)
        assert dev is not None and dev.revoked_at == T0 + 5_000
        assert list(s.scalars(select(AuditLog.action))).count("device_revoked") == 1


# --------------------------------------------------------------------------- refresh (CONTRACT §7f)
REFRESH_URL = "/api/v1/token/refresh"
REVOKED_MESSAGE = "device has been revoked"


def _refresh(c: TestClient, token: str) -> Any:
    return c.post(REFRESH_URL, json={"refresh_token": token})


def _assert_device_revoked(resp: Any) -> None:
    assert resp.status_code == 401 and _code(resp) == "device_revoked"
    assert resp.json()["error"]["message"] == REVOKED_MESSAGE


def test_refresh_unknown_token_is_invalid_token(parent_a: Actor, anon: TestClient) -> None:
    _enrolled_device(parent_a, anon)
    r = _refresh(anon, "no-such-refresh-token")
    assert r.status_code == 401 and _code(r) == "invalid_token"


def test_refresh_after_parent_revokes_device(
    parent_a: Actor, anon: TestClient, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    fake_clock.now = T0 + 5_000
    r = parent_a.client.delete(f"/api/v1/devices/{enrolled['device_id']}", headers=parent_a.h)
    assert r.status_code == 204
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_with_revoked_row_only(
    parent_a: Actor, anon: TestClient, engine: Engine, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    with Session(engine) as s:  # the device itself stays active
        row = s.get(RefreshToken, sha256_hex(enrolled["refresh_token"]))
        assert row is not None
        row.revoked_at = T0 + 1_000
        s.commit()
    fake_clock.now = T0 + 2_000
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_with_revoked_device_row_only(
    parent_a: Actor, anon: TestClient, engine: Engine, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    with Session(engine) as s:  # the refresh token row stays unrevoked
        dev = s.get(Device, enrolled["device_id"])
        assert dev is not None
        dev.revoked_at = T0 + 1_000
        s.commit()
        row = s.get(RefreshToken, sha256_hex(enrolled["refresh_token"]))
        assert row is not None and row.revoked_at is None
    fake_clock.now = T0 + 2_000
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_expired_token_is_invalid_token(
    parent_a: Actor, anon: TestClient, settings: Settings, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    fake_clock.now = T0 + settings.refresh_ttl_sec * 1000  # expires_at is exclusive
    r = _refresh(anon, enrolled["refresh_token"])
    assert r.status_code == 401 and _code(r) == "invalid_token"


def test_refresh_revoked_and_expired_is_device_revoked(
    parent_a: Actor, anon: TestClient, settings: Settings, fake_clock: FakeClock
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    fake_clock.now = T0 + 5_000
    r = parent_a.client.delete(f"/api/v1/devices/{enrolled['device_id']}", headers=parent_a.h)
    assert r.status_code == 204
    fake_clock.now = T0 + settings.refresh_ttl_sec * 1000 + 1  # now also past expiry
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_revoked_row_and_expired_is_device_revoked(
    parent_a: Actor, anon: TestClient, engine: Engine, settings: Settings,
    fake_clock: FakeClock,
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    with Session(engine) as s:  # revoked row, active device
        row = s.get(RefreshToken, sha256_hex(enrolled["refresh_token"]))
        assert row is not None
        row.revoked_at = T0 + 1_000
        s.commit()
    fake_clock.now = T0 + settings.refresh_ttl_sec * 1000 + 1
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_revoked_device_and_expired_unrevoked_row_is_device_revoked(
    parent_a: Actor, anon: TestClient, engine: Engine, settings: Settings,
    fake_clock: FakeClock,
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    with Session(engine) as s:  # revoked device, unrevoked row
        dev = s.get(Device, enrolled["device_id"])
        assert dev is not None
        dev.revoked_at = T0 + 1_000
        s.commit()
    fake_clock.now = T0 + settings.refresh_ttl_sec * 1000 + 1
    _assert_device_revoked(_refresh(anon, enrolled["refresh_token"]))


def test_refresh_succeeds_twice_with_the_same_token(
    parent_a: Actor, anon: TestClient, settings: Settings, engine: Engine,
    fake_clock: FakeClock,
) -> None:
    enrolled = _enrolled_device(parent_a, anon)
    token = enrolled["refresh_token"]
    expected_keys = {"access_token", "access_expires_at", "refresh_expires_at"}

    fake_clock.now = T0 + DAY_MS
    first = _refresh(anon, token)
    assert first.status_code == 200
    fake_clock.now = T0 + 2 * DAY_MS
    second = _refresh(anon, token)
    assert second.status_code == 200

    for resp, at in ((first, T0 + DAY_MS), (second, T0 + 2 * DAY_MS)):
        body = resp.json()
        assert set(body) == expected_keys
        assert body["access_expires_at"] == at + settings.access_ttl_sec * 1000
        assert body["refresh_expires_at"] == at + settings.refresh_ttl_sec * 1000
        assert parse_access_token(body["access_token"], settings.token_secret, at) == (
            enrolled["device_id"]
        )

    with Session(engine) as s:  # no rotation: still exactly the one enrolled token row
        rows = list(s.scalars(select(RefreshToken).where(
            RefreshToken.device_id == enrolled["device_id"])))
        assert [r.token_hash for r in rows] == [sha256_hex(token)]