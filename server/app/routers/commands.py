"""Parent-side command endpoints (CONTRACT 4, 7c, 8)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from app import clock
from app.deps import (
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_parent,
    require_csrf,
)
from app.models.tables import CommandRow, Parent
from app.services.command_service import (
    command_dict,
    issue_command,
    mark_delivered,
    outstanding_commands,
)
from app.services.ownership import get_owned_device
from app.services.ws_manager import get_manager
from common.models import CommandType

router = APIRouter(tags=["commands"])

# purge_data may only be issued through the purge endpoint (CONTRACT 7c).
PARENT_COMMAND_TYPES = frozenset(
    {CommandType.LOCK_NOW, CommandType.UNLOCK, CommandType.ADD_TIME}
)


class IssueCommandRequest(BaseModel):
    type: str
    params: dict[str, Any] = Field(default_factory=dict)


@router.post("/devices/{device_id}/commands", status_code=201)
async def post_command(
    device_id: str,
    body: IssueCommandRequest,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, Any]:
    """Issue a signed command to one of the caller's devices and push it over WS."""
    device = get_owned_device(db, parent.parent_id, device_id)  # 404 if not owned

    try:
        command_type = CommandType(body.type)
    except ValueError:
        raise ApiError(422, "invalid_command", "unknown command type") from None
    if command_type not in PARENT_COMMAND_TYPES:
        raise ApiError(422, "invalid_command", "command type not allowed")

    if device.revoked_at is not None:
        raise ApiError(409, "device_revoked", "device has been revoked")

    now = clock.now_ms()
    try:
        row = issue_command(
            db,
            device=device,
            issued_by=parent.parent_id,
            type=command_type,
            params=body.params,
            now_ms=now,
            private_key_b64u=settings.signing_private_key_b64u,
            ip=client_ip(request),
        )
    except ValueError:  # includes pydantic.ValidationError; input is not echoed
        db.rollback()
        raise ApiError(422, "invalid_command", "invalid command parameters") from None
    db.commit()

    pushed = await get_manager(request.app).send_to_device(
        device.device_id, {"type": "command", "command": command_dict(row)}
    )
    if pushed:
        mark_delivered(db, [row], now)
        db.commit()

    return {"command_id": row.command_id, "status": "pending"}


@router.get("/devices/{device_id}/commands")
def list_commands(
    device_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[dict[str, Any]]:
    """Commands of one of the caller's devices, newest first."""
    device = get_owned_device(db, parent.parent_id, device_id)
    # Lazily expire stale commands so the listing shows the truth (CONTRACT 7c).
    outstanding_commands(db, device.device_id, clock.now_ms())
    db.commit()
    rows = db.scalars(
        select(CommandRow)
        .where(CommandRow.device_id == device.device_id)
        .order_by(CommandRow.issued_at.desc(), CommandRow.command_id.desc())
        .limit(limit)
        .offset(offset)
    )
    return [
        {
            "command_id": r.command_id,
            "type": r.type,
            "status": r.status,
            "issued_at": r.issued_at,
            "applied_at": r.applied_at,
        }
        for r in rows
    ]