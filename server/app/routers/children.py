"""Children, pairing codes and device revocation (CONTRACT §7b, §8)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from app import clock
from app.deps import (
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_parent,
    require_csrf,
)
from app.models.tables import Child, Device, PairingCode, Parent, RefreshToken
from app.security import new_pairing_code, sha256_hex
from app.services.audit import write_audit
from app.services.ownership import get_owned_child, get_owned_device
from app.services.policy_service import create_policy_version

router = APIRouter(tags=["children"])

_CODE_ATTEMPTS = 5


class CreateChildRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=64)
    age_group: Literal["6_11"] = "6_11"  # §7b: only "6_11" is allowed in v1


@router.post("/children", status_code=201)
def create_child(
    body: CreateChildRequest,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, Any]:
    now = clock.now_ms()
    child = Child(
        child_id=str(uuid.uuid4()),
        parent_id=parent.parent_id,
        display_name=body.display_name,
        age_group=body.age_group,
        created_at=now,
    )
    db.add(child)
    db.flush()
    try:
        create_policy_version(
            db,
            child_id=child.child_id,
            created_by=parent.parent_id,
            private_key_b64u=settings.signing_private_key_b64u,
            now_ms=now,
            ip=client_ip(request),
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return {"child_id": child.child_id}


@router.get("/children")
def list_children(
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
) -> list[dict[str, Any]]:
    children = list(
        db.scalars(
            select(Child)
            .where(Child.parent_id == parent.parent_id)
            .order_by(Child.created_at, Child.child_id)
        )
    )
    devices_by_child: dict[str, list[dict[str, Any]]] = {c.child_id: [] for c in children}
    if children:
        devices = db.scalars(
            select(Device)
            .where(Device.child_id.in_(list(devices_by_child)))
            .order_by(Device.enrolled_at, Device.device_id)
        )
        for dev in devices:
            devices_by_child[dev.child_id].append(
                {
                    "device_id": dev.device_id,
                    "device_name": dev.device_name,
                    "last_seen_at": dev.last_seen_at,
                    "revoked": dev.revoked_at is not None,
                }
            )
    return [
        {
            "child_id": c.child_id,
            "display_name": c.display_name,
            "age_group": c.age_group,
            "devices": devices_by_child[c.child_id],
        }
        for c in children
    ]


@router.post("/children/{child_id}/pairing-codes", status_code=201)
def create_pairing_code(
    child_id: str,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, Any]:
    child = get_owned_child(db, parent.parent_id, child_id)
    for _ in range(_CODE_ATTEMPTS):
        code = new_pairing_code()
        code_hash = sha256_hex(code)
        if db.get(PairingCode, code_hash) is None:
            break
    else:  # pragma: no cover - astronomically unlikely
        raise ApiError(500, "internal_error", "could not allocate a pairing code")

    expires_at = clock.now_ms() + settings.pairing_ttl_sec * 1000
    db.add(
        PairingCode(
            code_hash=code_hash,
            parent_id=parent.parent_id,
            child_id=child.child_id,
            expires_at=expires_at,
            used_at=None,
        )
    )
    # The plaintext code is never stored or logged; only its hash exists server-side.
    write_audit(
        db,
        actor_type="parent",
        actor_id=parent.parent_id,
        action="consent_pairing_code_created",
        target_type="child",
        target_id=child.child_id,
        ip=client_ip(request),
        new={"expires_at": expires_at},
    )
    db.commit()
    return {"code": code, "expires_at": expires_at}


@router.delete("/devices/{device_id}", status_code=204)
def revoke_device(
    device_id: str,
    request: Request,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> Response:
    device = get_owned_device(db, parent.parent_id, device_id)
    now = clock.now_ms()
    if device.revoked_at is None:
        device.revoked_at = now
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="device_revoked",
            target_type="device",
            target_id=device.device_id,
            ip=client_ip(request),
            new={"child_id": device.child_id, "revoked_at": now},
        )
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.device_id == device.device_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    db.commit()
    return Response(status_code=204)