"""Parent policy endpoints (CONTRACT 3, 7c, 8)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, Query, Request
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import clock
from app.deps import (
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_parent,
    require_csrf,
)
from app.models.tables import Device, Parent, PolicyRow
from app.services.ownership import get_owned_child
from app.services.policy_service import create_policy_version, get_latest_policy, policy_dict
from app.services.ws_manager import get_manager

router = APIRouter(tags=["policy"])

_PART_KEYS: tuple[str, ...] = ("time", "apps", "web", "always_allow")


class PutPolicyRequest(BaseModel):
    """Any non-empty subset of the four replaceable parts.

    Parts are typed ``Any`` on purpose: every structural error must surface as
    422 ``invalid_policy`` from the PolicyBody validation, not as a request error.
    Unknown keys are kept (extra="allow") so the handler can reject them as
    ``invalid_policy`` as well.
    """

    model_config = ConfigDict(extra="allow")

    time: Any = None
    apps: Any = None
    web: Any = None
    always_allow: Any = None


def describe_error(exc: ValueError) -> str:
    """Short, input-free description of a ValueError / pydantic ValidationError."""
    if isinstance(exc, ValidationError):
        text = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
    else:
        text = str(exc)
    return text[:500] or "invalid input"


async def push_policy_changed(app: FastAPI, db: Session, child_id: str, version: int) -> None:
    """Best-effort ``policy_changed`` push to every non-revoked device of the child."""
    device_ids = list(
        db.scalars(
            select(Device.device_id).where(
                Device.child_id == child_id, Device.revoked_at.is_(None)
            )
        )
    )
    manager = get_manager(app)
    for device_id in device_ids:
        await manager.send_to_device(device_id, {"type": "policy_changed", "version": version})


@router.get("/children/{child_id}/policy")
def get_policy(
    child_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
) -> dict[str, Any]:
    """The latest signed policy of one of the caller's children."""
    child = get_owned_child(db, parent.parent_id, child_id)
    row = get_latest_policy(db, child.child_id)
    if row is None:
        raise ApiError(404, "not_found", "no policy issued for this child")
    return policy_dict(row)


@router.put("/children/{child_id}/policy", status_code=201)
async def put_policy(
    child_id: str,
    body: PutPolicyRequest,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, Any]:
    """Issue version + 1 with the given parts replaced; push ``policy_changed``."""
    child = get_owned_child(db, parent.parent_id, child_id)

    unknown = sorted(body.model_extra or {})
    if unknown:
        raise ApiError(422, "invalid_policy", f"unknown policy parts: {unknown}")
    parts = {key: getattr(body, key) for key in _PART_KEYS if key in body.model_fields_set}
    if not parts:
        raise ApiError(
            422, "invalid_policy", "at least one of time, apps, web, always_allow is required"
        )
    if any(value is None for value in parts.values()):
        raise ApiError(422, "invalid_policy", "policy parts must not be null")

    try:
        row = create_policy_version(
            db,
            child_id=child.child_id,
            created_by=parent.parent_id,
            private_key_b64u=settings.signing_private_key_b64u,
            now_ms=clock.now_ms(),
            parts=parts,
            ip=client_ip(request),
        )
    except ValueError as exc:  # includes pydantic.ValidationError
        db.rollback()
        raise ApiError(422, "invalid_policy", describe_error(exc)) from None
    db.commit()

    await push_policy_changed(request.app, db, child.child_id, row.version)
    return policy_dict(row)


@router.get("/children/{child_id}/policy/history")
def policy_history(
    child_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[dict[str, Any]]:
    """Policy versions of one of the caller's children, newest first."""
    child = get_owned_child(db, parent.parent_id, child_id)
    rows = db.scalars(
        select(PolicyRow)
        .where(PolicyRow.child_id == child.child_id)
        .order_by(PolicyRow.version.desc())
        .limit(limit)
        .offset(offset)
    )
    return [
        {
            "version": r.version,
            "policy_id": r.policy_id,
            "created_at": r.created_at,
            "created_by": r.created_by,
        }
        for r in rows
    ]