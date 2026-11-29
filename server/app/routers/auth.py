"""Parent authentication: register / login / logout / me (CONTRACT §8)."""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import clock
from app.deps import (
    COOKIE_NAME,
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_parent,
    get_current_session,
    require_csrf,
)
from app.models.tables import Parent, WebSession
from app.security import (
    hash_password,
    make_csrf_token,
    new_opaque_token,
    sha256_hex,
    validate_password_strength,
    verify_password,
)
from app.services.audit import write_audit
from common.models import Role

router = APIRouter(prefix="/auth", tags=["auth"])

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_MAX_EMAIL_LEN = 254
_MAX_PASSWORD_LEN = 1024  # bounds Argon2 work per request

# Verified against when the email is unknown, to equalize response timing.
_DUMMY_HASH = hash_password("openguard-kids-dummy-password")


class RegisterRequest(BaseModel):
    email: str = Field(max_length=_MAX_EMAIL_LEN)
    password: str = Field(max_length=_MAX_PASSWORD_LEN)


class LoginRequest(BaseModel):
    email: str = Field(max_length=_MAX_EMAIL_LEN)
    password: str = Field(max_length=_MAX_PASSWORD_LEN)


def _normalize_email(raw: str) -> str:
    return raw.strip().lower()


def _invalid_credentials() -> ApiError:
    return ApiError(401, "invalid_credentials", "invalid email or password")


@router.post("/register", status_code=201)
def register(body: RegisterRequest, request: Request, db: DbSession, settings: SettingsDep) -> dict[str, Any]:
    email = _normalize_email(body.email)
    if not _EMAIL_RE.match(email):
        raise ApiError(422, "validation_error", "email: invalid email address")
    try:
        validate_password_strength(body.password, settings.min_password_len)
    except ValueError as exc:
        raise ApiError(422, "weak_password", str(exc)) from exc

    if db.scalar(select(Parent.parent_id).where(Parent.email == email)) is not None:
        raise ApiError(409, "email_taken", "email is already registered")

    parent_id = str(uuid.uuid4())
    db.add(
        Parent(
            parent_id=parent_id,
            email=email,
            password_hash=hash_password(body.password),
            role=Role.PARENT.value,
            failed_login_count=0,
            locked_until=None,
            created_at=clock.now_ms(),
        )
    )
    write_audit(
        db,
        actor_type="parent",
        actor_id=parent_id,
        action="register",
        target_type="parent",
        target_id=parent_id,
        ip=client_ip(request),
    )
    try:
        db.commit()
    except IntegrityError as exc:  # concurrent duplicate registration
        db.rollback()
        raise ApiError(409, "email_taken", "email is already registered") from exc
    return {"parent_id": parent_id}


@router.post("/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> dict[str, Any]:
    ip = client_ip(request)
    if not request.app.state.limiters["login"].allow(ip):
        raise ApiError(429, "rate_limited", "too many login attempts")

    email = _normalize_email(body.email)
    parent = db.scalar(select(Parent).where(Parent.email == email))

    if parent is None:
        verify_password(_DUMMY_HASH, body.password)  # equalize timing
        write_audit(
            db,
            actor_type="system",
            actor_id="anonymous",
            action="login_failed",
            target_type="parent",
            target_id="unknown",
            ip=ip,
        )
        db.commit()
        raise _invalid_credentials()

    now = clock.now_ms()
    if parent.locked_until is not None and parent.locked_until > now:
        raise ApiError(423, "account_locked", "account is temporarily locked")

    if not verify_password(parent.password_hash, body.password):
        parent.failed_login_count += 1
        locked = parent.failed_login_count >= settings.lockout_threshold
        if locked:
            parent.locked_until = now + settings.lockout_sec * 1000
            parent.failed_login_count = 0  # a fresh budget once the lock expires
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="login_failed",
            target_type="parent",
            target_id=parent.parent_id,
            ip=ip,
            new={"locked": locked},
        )
        db.commit()
        raise _invalid_credentials()

    parent.failed_login_count = 0
    parent.locked_until = None
    token = new_opaque_token()
    db.add(
        WebSession(
            session_hash=sha256_hex(token),
            parent_id=parent.parent_id,
            created_at=now,
            expires_at=now + settings.session_ttl_sec * 1000,
            revoked_at=None,
        )
    )
    write_audit(
        db,
        actor_type="parent",
        actor_id=parent.parent_id,
        action="login_success",
        target_type="parent",
        target_id=parent.parent_id,
        ip=ip,
    )
    db.commit()

    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=settings.session_ttl_sec,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return {
        "parent_id": parent.parent_id,
        "role": parent.role,
        "csrf_token": make_csrf_token(token, settings.token_secret),
    }


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    session: Annotated[WebSession, Depends(get_current_session)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> Response:
    session.revoked_at = clock.now_ms()
    db.add(session)
    write_audit(
        db,
        actor_type="parent",
        actor_id=session.parent_id,
        action="logout",
        target_type="parent",
        target_id=session.parent_id,
        ip=client_ip(request),
    )
    db.commit()
    resp = Response(status_code=204)
    resp.delete_cookie(
        COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    return resp


@router.get("/me")
def me(
    request: Request,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
) -> dict[str, Any]:
    token = request.cookies.get(COOKIE_NAME, "")
    return {
        "parent_id": parent.parent_id,
        "email": parent.email,
        "role": parent.role,
        "csrf_token": make_csrf_token(token, settings.token_secret),
    }