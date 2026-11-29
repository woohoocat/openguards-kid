"""Shared test helpers (reused by all server tests).

Mirrors the fixtures of the existing tests: fresh in-memory app, plain-http
cookies, register/login, child creation, pairing + enrollment.

``make_client`` returns an un-entered ``TestClient``. Use it as a context
manager (``with make_client() as client:``) when WebSockets are involved, so
that HTTP requests and WebSocket sessions share one event loop.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.db import make_engine
from app.main import create_app
from common.signing import generate_keypair

__all__ = [
    "bearer",
    "create_child",
    "csrf_headers",
    "enroll_device",
    "make_client",
    "register_login",
]


def make_client(**settings_overrides: Any) -> TestClient:
    """Fresh app on a fresh in-memory DB; the app is also kept on ``client.app``."""
    private, public = generate_keypair()
    values: dict[str, Any] = {
        "token_secret": b"t" * 32,
        "signing_private_key_b64u": private,
        "signing_public_key_b64u": public,
        "cookie_secure": False,  # TestClient talks plain http
    }
    values.update(settings_overrides)
    settings = Settings(**values)
    app = create_app(settings=settings, engine=make_engine("sqlite://"))
    client = TestClient(app)
    client.app = app  # type: ignore[assignment]
    return client


def register_login(
    client: TestClient,
    email: str = "p@example.com",
    password: str = "correct-horse-battery",
) -> str:
    """Register + log in; the client keeps the session cookie. Returns the CSRF token."""
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return str(r.json()["csrf_token"])


def csrf_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}


def create_child(client: TestClient, csrf: str, name: str = "Bi") -> str:
    r = client.post("/api/v1/children", json={"display_name": name}, headers=csrf_headers(csrf))
    assert r.status_code == 201, r.text
    return str(r.json()["child_id"])


def enroll_device(
    client: TestClient,
    csrf: str,
    child_id: str,
    fingerprint: str = "a" * 64,
    name: str = "PC",
) -> dict[str, Any]:
    """Create a pairing code and enroll a device with it. Returns the /enroll JSON."""
    r = client.post(f"/api/v1/children/{child_id}/pairing-codes", headers=csrf_headers(csrf))
    assert r.status_code == 201, r.text
    code = r.json()["code"]
    r = client.post(
        "/api/v1/enroll",
        json={"code": code, "fingerprint_hash": fingerprint, "device_name": name},
    )
    assert r.status_code == 201, r.text
    return dict(r.json())


def bearer(enroll_json: dict[str, Any]) -> dict[str, str]:
    """Authorization header carrying the enrollment access token."""
    return {"Authorization": f"Bearer {enroll_json['access_token']}"}