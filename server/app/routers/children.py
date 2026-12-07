"""Children, pairing codes and device revocation (CONTRACT §7b, §8)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update

from app import clock
from app.deps import (
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_parent,
    require_csrf,
)
from app.models.tables import (
    Child,
    ChildRequest,
    CommandRow,
    Device,
    EventRow,
    IngestedBatch,
    PairingCode,
    Parent,
    PolicyRow,
    RefreshToken,
)
from app.security import new_pairing_code, sha256_hex, verify_password
from app.services.audit import write_audit
from app.services.ownership import get_owned_child, get_owned_device
from app.services.policy_service import create_policy_version

router = APIRouter(tags=["children"])

_CODE_ATTEMPTS = 5


class CreateChildRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=64)
    age_group: Literal["6_11"] = "6_11"  # §7b: only "6_11" is allowed in v1


class DeleteChildRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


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
    ip = client_ip(request)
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
            ip=ip,
        )
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="child_created",
            target_type="child",
            target_id=child.child_id,
            ip=ip,
            new={"display_name": child.display_name, "age_group": child.age_group},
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


@router.delete("/children/{child_id}", status_code=204)
def delete_child(
    child_id: str,
    body: DeleteChildRequest,
    request: Request,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> Response:
    child = get_owned_child(db, parent.parent_id, child_id)
    ip = client_ip(request)
    if not verify_password(parent.password_hash, body.password):
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="child_delete_denied",
            target_type="child",
            target_id=child.child_id,
            ip=ip,
        )
        db.commit()
        raise ApiError(401, "invalid_credentials", "Mật khẩu không đúng")

    device_ids = list(
        db.scalars(select(Device.device_id).where(Device.child_id == child.child_id))
    )
    try:
        db.execute(delete(EventRow).where(EventRow.child_id == child.child_id))
        if device_ids:
            db.execute(delete(IngestedBatch).where(IngestedBatch.device_id.in_(device_ids)))
            db.execute(delete(CommandRow).where(CommandRow.device_id.in_(device_ids)))
        db.execute(delete(ChildRequest).where(ChildRequest.child_id == child.child_id))
        if device_ids:
            db.execute(delete(RefreshToken).where(RefreshToken.device_id.in_(device_ids)))
        db.execute(delete(PairingCode).where(PairingCode.child_id == child.child_id))
        db.execute(delete(Device).where(Device.child_id == child.child_id))
        db.execute(delete(PolicyRow).where(PolicyRow.child_id == child.child_id))
        db.execute(delete(Child).where(Child.child_id == child.child_id))
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="child_deleted",
            target_type="child",
            target_id=child.child_id,
            ip=ip,
        )
        db.commit()
    except Exception:
        db.rollback()
        raise
    return Response(status_code=204)