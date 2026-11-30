"""Device enrollment and token refresh (CONTRACT §7b, §7f, §8)."""

from __future__ import annotations

import uuid
from typing import Any, cast

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import CursorResult, update

from app import clock
from app.deps import ApiError, DbSession, SettingsDep, client_ip
from app.models.tables import Child, Device, PairingCode, RefreshToken
from app.security import (
    make_access_token,
    new_opaque_token,
    normalize_pairing_code,
    sha256_hex,
)
from app.services.audit import write_audit
from app.services.policy_service import get_latest_policy, policy_dict

router = APIRouter(tags=["enroll"])


class EnrollRequest(BaseModel):
    code: str = Field(max_length=64)
    fingerprint_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    device_name: str = Field(min_length=1, max_length=64)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(max_length=256)


def _invalid_pairing_code() -> ApiError:
    return ApiError(400, "invalid_pairing_code", "invalid or expired pairing code")


def _invalid_token() -> ApiError:
    return ApiError(401, "invalid_token", "invalid refresh token")


def _device_revoked() -> ApiError:
    # Same status, code and message as get_current_device in app.deps (CONTRACT §7f, §8).
    return ApiError(401, "device_revoked", "device has been revoked")


@router.post("/enroll", status_code=201)
def enroll(
    body: EnrollRequest,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
) -> dict[str, Any]:
    ip = client_ip(request)
    if not request.app.state.limiters["enroll"].allow(ip):
        raise ApiError(429, "rate_limited", "too many enrollment attempts")

    now = clock.now_ms()
    code_hash = sha256_hex(normalize_pairing_code(body.code))
    code = db.get(PairingCode, code_hash)
    if code is None or code.used_at is not None or code.expires_at <= now:
        raise _invalid_pairing_code()
    child = db.get(Child, code.child_id)
    if child is None:
        raise _invalid_pairing_code()
    latest = get_latest_policy(db, child.child_id)
    if latest is None:  # create_child always issues v1, so this is an invariant breach
        raise ApiError(500, "policy_missing", "child has no policy")

    # Atomic single-use claim: only one concurrent request can flip used_at.
    claim = cast(
        "CursorResult[Any]",
        db.execute(
            update(PairingCode)
            .where(
                PairingCode.code_hash == code_hash,
                PairingCode.used_at.is_(None),
                PairingCode.expires_at > now,
            )
            .values(used_at=now)
        ),
    )
    if claim.rowcount != 1:
        db.rollback()
        raise _invalid_pairing_code()

    refresh_token = new_opaque_token()
    refresh_expires_at = now + settings.refresh_ttl_sec * 1000
    access_expires_at = now + settings.access_ttl_sec * 1000
    device_id = str(uuid.uuid4())

    db.add(
        Device(
            device_id=device_id,
            child_id=child.child_id,
            parent_id=child.parent_id,  # denormalised copy; children.parent_id is authoritative
            device_name=body.device_name,
            fingerprint_hash=body.fingerprint_hash,
            secret_hash=sha256_hex(refresh_token),  # informational only
            enrolled_at=now,
            last_seen_at=None,
            last_policy_version_seen=None,
            revoked_at=None,
        )
    )
    db.flush()  # the device row must exist before the refresh token FK
    db.add(
        RefreshToken(
            token_hash=sha256_hex(refresh_token),
            device_id=device_id,
            issued_at=now,
            expires_at=refresh_expires_at,
            revoked_at=None,
        )
    )
    write_audit(
        db,
        actor_type="device",
        actor_id=device_id,
        action="device_enrolled",
        target_type="device",
        target_id=device_id,
        ip=ip,
        new={"child_id": child.child_id},
    )
    db.commit()

    return {
        "device_id": device_id,
        "child_id": child.child_id,
        "access_token": make_access_token(device_id, access_expires_at, settings.token_secret),
        "access_expires_at": access_expires_at,
        "refresh_token": refresh_token,
        "refresh_expires_at": refresh_expires_at,
        "server_public_key": settings.signing_public_key_b64u,
        "policy": policy_dict(latest),
    }


@router.post("/token/refresh")
def refresh_token(
    body: RefreshRequest,
    db: DbSession,
    settings: SettingsDep,
) -> dict[str, Any]:
    now = clock.now_ms()
    row = db.get(RefreshToken, sha256_hex(body.refresh_token))
    if row is None:
        raise _invalid_token()
    if row.revoked_at is not None:  # wins over expiry: a revoked token is never "just expired"
        raise _device_revoked()
    device = db.get(Device, row.device_id)
    if device is None:
        raise _invalid_token()
    if device.revoked_at is not None:
        raise _device_revoked()
    if row.expires_at <= now:
        raise _invalid_token()

    # Sliding window, NO rotation: the same refresh token stays valid.
    row.expires_at = now + settings.refresh_ttl_sec * 1000
    access_expires_at = now + settings.access_ttl_sec * 1000
    db.commit()
    return {
        "access_token": make_access_token(device.device_id, access_expires_at, settings.token_secret),
        "access_expires_at": access_expires_at,
        "refresh_expires_at": row.expires_at,
    }