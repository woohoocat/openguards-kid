"""Child-data purge (CONTRACT 7b "Child-data purge", 7c "Purge"; PRIVACY.md section 4)."""

from __future__ import annotations

from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import Delete, delete, select, update
from sqlalchemy.engine import CursorResult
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
from app.models.tables import ChildRequest, CommandRow, Device, EventRow, IngestedBatch, Parent
from app.security import verify_password
from app.services.audit import write_audit
from app.services.command_service import command_dict, issue_command, mark_delivered
from app.services.ownership import get_owned_child
from app.services.ws_manager import get_manager
from common.models import CommandType

router = APIRouter(tags=["purge"])


class PurgeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


def _delete(db: Session, stmt: Delete) -> int:
    result = cast("CursorResult[Any]", db.execute(stmt))
    return int(result.rowcount)


@router.post("/children/{child_id}/purge")
async def purge_child_data(
    child_id: str,
    body: PurgeRequest,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, int]:
    """Delete a child's activity data in ONE transaction and issue purge_data to devices.

    Deleted in dependency order: events, ingested_batches, child_requests, commands.
    Kept: children, devices, policies, audit_log. Requires the parent's password.
    """
    child = get_owned_child(db, parent.parent_id, child_id)  # 404 if not owned
    ip = client_ip(request)

    if not verify_password(parent.password_hash, body.password):
        write_audit(
            db,
            actor_type="parent",
            actor_id=parent.parent_id,
            action="purge_denied",
            target_type="child",
            target_id=child.child_id,
            ip=ip,
        )
        db.commit()
        raise ApiError(401, "invalid_credentials", "invalid credentials")

    now = clock.now_ms()
    device_ids = list(db.scalars(select(Device.device_id).where(Device.child_id == child.child_id)))

    counts: dict[str, int] = {
        "events": _delete(db, delete(EventRow).where(EventRow.child_id == child.child_id)),
        "ingested_batches": _delete(
            db, delete(IngestedBatch).where(IngestedBatch.device_id.in_(device_ids))
        ),
        "child_requests": _delete(
            db, delete(ChildRequest).where(ChildRequest.child_id == child.child_id)
        ),
        "commands": _delete(db, delete(CommandRow).where(CommandRow.device_id.in_(device_ids))),
    }

    db.execute(
        update(Device)
        .where(Device.child_id == child.child_id)
        .values(quota_used_sec=None, locked=None)
    )

    write_audit(
        db,
        actor_type="parent",
        actor_id=parent.parent_id,
        action="child_data_purged",
        target_type="child",
        target_id=child.child_id,
        ip=ip,
        new=counts,  # row counts only, never child activity
    )

    targets = list(
        db.scalars(
            select(Device)
            .where(Device.child_id == child.child_id, Device.revoked_at.is_(None))
            .order_by(Device.enrolled_at, Device.device_id)
        )
    )
    issued = [
        issue_command(
            db,
            device=device,
            issued_by=parent.parent_id,
            type=CommandType.PURGE_DATA,
            params={},
            now_ms=now,
            private_key_b64u=settings.signing_private_key_b64u,
            ip=ip,
        )
        for device in targets
    ]
    db.commit()  # single commit: deletions, audit row and purge_data commands together

    manager = get_manager(request.app)
    pushed = [
        row
        for row in issued
        if await manager.send_to_device(
            row.device_id, {"type": "command", "command": command_dict(row)}
        )
    ]
    if pushed:
        mark_delivered(db, pushed, now)
        db.commit()
    return counts