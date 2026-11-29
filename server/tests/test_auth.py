"""Tests for parent authentication (CONTRACT §8). Fully offline."""

from __future__ import annotations

import dataclasses
import uuid
from collections.abc import Iterator

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app import clock
from app.config import Settings
from app.db import make_engine
from app.deps import get_current_device
from app.main import create_app
from app.models.tables import AuditLog, Child, Device, Parent
from app.security import make_access_token
from common.signing import generate_keypair

T0 = 1_795_000_000_000
EMAIL = "mom@example.com"
PASSWORD = "correct horse battery"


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


@pytest.fixture
def client(settings: Settings, engine: Engine, fake_clock: FakeClock) -> Iterator[TestClient]:
    app = create_app(settings=settings, engine=engine)
    with TestClient(app) as c:
        yield c


def _register(c: TestClient, email: str = EMAIL, password: str = PASSWORD):
    return c.post("/api/v1/auth/register", json={"email": email, "password": password})


def _login(c: TestClient, email: str = EMAIL, password: str = PASSWORD):
    return c.post("/api/v1/auth/login", json={"email": email, "password": password})


def _error_code(resp) -> str:
    return resp.json()["error"]["code"]


def test_full_flow(client: TestClient) -> None:
    r = _register(client)
    assert r.status_code == 201
    parent_id = r.json()["parent_id"]

    r = _login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["parent_id"] == parent_id
    assert body["role"] == "parent"
    csrf = body["csrf_token"]
    set_cookie = r.headers["set-cookie"].lower()
    assert "ogk_session=" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "max-age=43200" in set_cookie

    r = client.get("/api/v1/auth/me")
    assert r.status_code == 200
    assert r.json() == {
        "parent_id": parent_id,
        "email": EMAIL,
        "role": "parent",
        "csrf_token": csrf,
    }

    r = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 204

    r = client.get("/api/v1/auth/me")
    assert r.status_code == 401
    assert _error_code(r) == "not_authenticated"


def test_email_is_normalized(client: TestClient) -> None:
    assert _register(client, email="  Mom@Example.COM ").status_code == 201
    assert _login(client, email="mom@example.com").status_code == 200
    assert _register(client, email="MOM@example.com").status_code == 409


def test_duplicate_email_409(client: TestClient) -> None:
    assert _register(client).status_code == 201
    r = _register(client)
    assert r.status_code == 409
    assert _error_code(r) == "email_taken"


def test_weak_password_422(client: TestClient) -> None:
    r = _register(client, password="short")
    assert r.status_code == 422
    assert _error_code(r) == "weak_password"


def test_invalid_email_and_missing_field_422(client: TestClient) -> None:
    r = _register(client, email="not-an-email")
    assert r.status_code == 422
    assert _error_code(r) == "validation_error"
    r = client.post("/api/v1/auth/register", json={"email": EMAIL})
    assert r.status_code == 422
    assert _error_code(r) == "validation_error"
    assert PASSWORD not in r.text


def test_wrong_password_and_unknown_email_401(client: TestClient) -> None:
    _register(client)
    r = _login(client, password="wrong password!!")
    assert r.status_code == 401
    assert _error_code(r) == "invalid_credentials"
    r = _login(client, email="nobody@example.com")
    assert r.status_code == 401
    assert _error_code(r) == "invalid_credentials"


def test_lockout_and_recovery(client: TestClient, settings: Settings, fake_clock: FakeClock) -> None:
    _register(client)
    for _ in range(settings.lockout_threshold):
        assert _login(client, password="wrong password!!").status_code == 401

    r = _login(client)  # correct password, but locked
    assert r.status_code == 423
    assert _error_code(r) == "account_locked"

    fake_clock.now += settings.lockout_sec * 1000 + 1
    assert _login(client).status_code == 200


def test_login_rate_limit(settings: Settings, engine: Engine, fake_clock: FakeClock) -> None:
    limited = dataclasses.replace(settings, login_rate=(3, 60))
    with TestClient(create_app(settings=limited, engine=engine)) as c:
        for _ in range(3):
            assert _login(c, email="nobody@example.com").status_code == 401
        r = _login(c, email="nobody@example.com")
        assert r.status_code == 429
        assert _error_code(r) == "rate_limited"
        fake_clock.now += 61_000  # window passes
        assert _login(c, email="nobody@example.com").status_code == 401


def test_logout_requires_csrf(client: TestClient) -> None:
    _register(client)
    csrf = _login(client).json()["csrf_token"]

    r = client.post("/api/v1/auth/logout")
    assert r.status_code == 403
    assert _error_code(r) == "csrf_failed"

    r = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "bogus"})
    assert r.status_code == 403
    assert _error_code(r) == "csrf_failed"

    assert client.get("/api/v1/auth/me").status_code == 200  # session untouched
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204


def test_logout_without_session_401(client: TestClient) -> None:
    r = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "x"})
    assert r.status_code == 401
    assert _error_code(r) == "not_authenticated"


def test_expired_session_401(client: TestClient, settings: Settings, fake_clock: FakeClock) -> None:
    _register(client)
    _login(client)
    assert client.get("/api/v1/auth/me").status_code == 200
    fake_clock.now += settings.session_ttl_sec * 1000 + 1
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 401
    assert _error_code(r) == "not_authenticated"


def test_audit_rows_written_with_ip(client: TestClient, engine: Engine) -> None:
    _register(client)
    _login(client, password="wrong password!!")
    csrf = _login(client).json()["csrf_token"]
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    with Session(engine) as s:
        rows = list(s.scalars(select(AuditLog).order_by(AuditLog.id)))
    assert [r.action for r in rows] == ["register", "login_failed", "login_success", "logout"]
    assert all(r.ip for r in rows)


def test_error_body_for_unknown_route(client: TestClient) -> None:
    r = client.get("/api/v1/nope")
    assert r.status_code == 404
    assert set(r.json()) == {"error"}


# --------------------------------------------------------------------------- device auth
@pytest.fixture
def device_client(settings: Settings, engine: Engine, fake_clock: FakeClock) -> Iterator[TestClient]:
    app = create_app(settings=settings, engine=engine)

    def whoami(device: Device = Depends(get_current_device)) -> dict[str, str]:
        return {"device_id": device.device_id}

    app.add_api_route("/api/v1/_test/device", whoami, methods=["GET"])
    with TestClient(app) as c:
        yield c


def test_device_dep_rejects_garbage_token(device_client: TestClient) -> None:
    url = "/api/v1/_test/device"
    r = device_client.get(url)
    assert r.status_code == 401 and _error_code(r) == "invalid_token"
    r = device_client.get(url, headers={"Authorization": "Bearer garbage"})
    assert r.status_code == 401 and _error_code(r) == "invalid_token"
    r = device_client.get(url, headers={"Authorization": "Bearer a.b"})
    assert r.status_code == 401 and _error_code(r) == "invalid_token"


def test_device_dep_valid_expired_and_revoked(
    device_client: TestClient, engine: Engine, settings: Settings, fake_clock: FakeClock
) -> None:
    parent_id, child_id, device_id = (str(uuid.uuid4()) for _ in range(3))
    with Session(engine) as s:
        s.add(Parent(parent_id=parent_id, email="p@example.com", password_hash="x",
                     role="parent", created_at=T0))
        s.add(Child(child_id=child_id, parent_id=parent_id, display_name="kid", created_at=T0))
        s.add(Device(device_id=device_id, child_id=child_id, parent_id=parent_id,
                     device_name="pc", fingerprint_hash="f" * 64, secret_hash="x",
                     enrolled_at=T0))
        s.commit()

    url = "/api/v1/_test/device"
    token = make_access_token(device_id, T0 + 900_000, settings.token_secret)
    headers = {"Authorization": f"Bearer {token}"}

    r = device_client.get(url, headers=headers)
    assert r.status_code == 200 and r.json() == {"device_id": device_id}

    fake_clock.now = T0 + 900_000  # expired
    r = device_client.get(url, headers=headers)
    assert r.status_code == 401 and _error_code(r) == "invalid_token"

    fake_clock.now = T0
    with Session(engine) as s:
        dev = s.get(Device, device_id)
        assert dev is not None
        dev.revoked_at = T0
        s.commit()
    r = device_client.get(url, headers=headers)
    assert r.status_code == 401 and _error_code(r) == "device_revoked"