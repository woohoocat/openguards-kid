"""Shared FastAPI dependencies, error type and error handlers (CONTRACT §1, §8)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import clock
from app.config import Settings
from app.models.tables import Device, Parent, WebSession
from app.security import check_csrf, parse_access_token, sha256_hex

__all__ = [
    "COOKIE_NAME",
    "CSRF_HEADER",
    "ApiError",
    "DbSession",
    "SettingsDep",
    "api_error_handler",
    "client_ip",
    "get_current_device",
    "get_current_parent",
    "get_current_session",
    "get_db",
    "get_settings_dep",
    "http_error_handler",
    "require_csrf",
    "validation_error_handler",
]

COOKIE_NAME = "ogk_session"
CSRF_HEADER = "X-CSRF-Token"


class ApiError(Exception):
    """An API error rendered as ``{"error": {"code", "message"}}`` (CONTRACT §1)."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status, content={"error": {"code": code, "message": message}}
    )


async def api_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Render ApiError in the contract error format."""
    assert isinstance(exc, ApiError)
    return _error_response(exc.status, exc.code, exc.message)


async def validation_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Map request validation failures to 422 ``validation_error``.

    The offending input is never echoed back (it may contain a password).
    """
    assert isinstance(exc, RequestValidationError)
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(p) for p in err.get("loc", ())[1:])
        msg = str(err.get("msg", "invalid value"))
        parts.append(f"{loc}: {msg}" if loc else msg)
    message = "; ".join(parts) or "invalid request"
    return _error_response(422, "validation_error", message)


async def http_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Keep framework-level errors (404, 405, ...) in the contract error format."""
    assert isinstance(exc, StarletteHTTPException)
    codes = {404: "not_found", 405: "method_not_allowed"}
    code = codes.get(exc.status_code, "http_error")
    return _error_response(exc.status_code, code, str(exc.detail))


# --------------------------------------------------------------------------- basic deps
def get_db(request: Request) -> Iterator[Session]:
    """Yield a session bound to the engine given to ``create_app``; always close it.

    ``app.db.get_session`` is bound to the module-level default engine, so it
    cannot see an engine injected into ``create_app`` (e.g. in-memory test
    engines). The factory is therefore taken from ``app.state.session_factory``.
    Committing is the caller's responsibility.
    """
    factory: sessionmaker[Session] = request.app.state.session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()


def get_settings_dep(request: Request) -> Settings:
    """Settings attached to the app by ``create_app``."""
    settings: Settings = request.app.state.settings
    return settings


def client_ip(request: Request) -> str:
    """Remote address of the caller (``request.client.host``)."""
    return request.client.host if request.client else "unknown"


DbSession = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings_dep)]


# --------------------------------------------------------------------------- parent auth [S]
def get_current_session(request: Request, db: DbSession) -> WebSession:
    """The live (not expired, not revoked) web session named by the cookie."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise ApiError(401, "not_authenticated", "authentication required")
    row = db.get(WebSession, sha256_hex(token))
    if row is None or row.revoked_at is not None or row.expires_at <= clock.now_ms():
        raise ApiError(401, "not_authenticated", "authentication required")
    return row


def get_current_parent(
    session: Annotated[WebSession, Depends(get_current_session)], db: DbSession
) -> Parent:
    """The parent account owning the live session cookie."""
    parent = db.get(Parent, session.parent_id)
    if parent is None:
        raise ApiError(401, "not_authenticated", "authentication required")
    return parent


def require_csrf(request: Request, settings: SettingsDep) -> None:
    """Check ``X-CSRF-Token`` against the session token in the cookie (§8)."""
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise ApiError(401, "not_authenticated", "authentication required")
    header = request.headers.get(CSRF_HEADER)
    if not header or not check_csrf(token, header, settings.token_secret):
        raise ApiError(403, "csrf_failed", "missing or invalid CSRF token")


# --------------------------------------------------------------------------- device auth [D]
def get_current_device(request: Request, db: DbSession, settings: SettingsDep) -> Device:
    """Resolve the device from ``Authorization: Bearer <access_token>`` (§8)."""
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "invalid_token", "missing or invalid access token")
    device_id = parse_access_token(token, settings.token_secret, clock.now_ms())
    if device_id is None:
        raise ApiError(401, "invalid_token", "missing or invalid access token")
    device = db.get(Device, device_id)
    if device is None:
        raise ApiError(401, "invalid_token", "missing or invalid access token")
    if device.revoked_at is not None:
        raise ApiError(401, "device_revoked", "device has been revoked")
    return device