"""Child requests: device side and parent decisions (CONTRACT 7c, 8)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select

from app import clock
from app.deps import (
    ApiError,
    DbSession,
    SettingsDep,
    client_ip,
    get_current_device,
    get_current_parent,
    require_csrf,
)
from app.models.tables import ChildRequest, Device, Parent
from app.routers.policy import describe_error, push_policy_changed
from app.services.command_service import command_dict, mark_delivered
from app.services.ownership import get_owned_child
from app.services.request_service import create_request, decide_request, request_dict
from app.services.ws_manager import get_manager
from common.models import RequestKind, RequestStatus

router = APIRouter(tags=["requests"])


class CreateRequestBody(BaseModel):
    kind: RequestKind
    subject: str | None = None


class DecisionBody(BaseModel):
    decision: Literal["approved", "denied"]
    note: str | None = Field(default=None, max_length=500)
    minutes: Annotated[int, Field(strict=True, ge=1, le=120)] | None = None


def _list(
    db: DbSession,
    child_id: str,
    status: RequestStatus | None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    stmt = select(ChildRequest).where(ChildRequest.child_id == child_id)
    if status is not None:
        stmt = stmt.where(ChildRequest.status == status.value)
    stmt = (
        stmt.order_by(ChildRequest.created_at.desc(), ChildRequest.request_id.desc())
        .limit(limit)
        .offset(offset)
    )
    return [request_dict(r) for r in db.scalars(stmt)]


# --------------------------------------------------------------------------- device side [D]
@router.post("/requests", status_code=201)
def post_request(
    body: CreateRequestBody,
    db: DbSession,
    device: Annotated[Device, Depends(get_current_device)],
) -> dict[str, Any]:
    """The child asks for more time or for a site/app to be unblocked."""
    row = create_request(db, device, body.kind, body.subject, clock.now_ms())
    db.commit()
    return {"request_id": row.request_id}


@router.get("/requests")
def list_device_requests(
    db: DbSession,
    device: Annotated[Device, Depends(get_current_device)],
    status: RequestStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[dict[str, Any]]:
    """Requests of the device's child (newest first), optionally filtered by status."""
    return _list(db, device.child_id, status, limit=limit, offset=offset)


# --------------------------------------------------------------------------- parent side [S]
@router.get("/children/{child_id}/requests")
def list_child_requests(
    child_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    status: RequestStatus | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> list[dict[str, Any]]:
    child = get_owned_child(db, parent.parent_id, child_id)
    return _list(db, child.child_id, status, limit=limit, offset=offset)


@router.post("/requests/{request_id}/decision")
async def decide(
    request_id: str,
    body: DecisionBody,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    parent: Annotated[Parent, Depends(get_current_parent)],
    _csrf: Annotated[None, Depends(require_csrf)],
) -> dict[str, Any]:
    """Approve or deny a pending request; push the resulting command / policy_changed."""
    row = db.get(ChildRequest, request_id)
    if row is None:
        raise ApiError(404, "not_found", "resource not found")
    get_owned_child(db, parent.parent_id, row.child_id)  # ownership via the request's child

    now = clock.now_ms()
    try:
        result = decide_request(
            db,
            parent=parent,
            request_row=row,
            decision=RequestStatus(body.decision),
            note=body.note,
            minutes=body.minutes,
            private_key_b64u=settings.signing_private_key_b64u,
            now_ms=now,
            ip=client_ip(request),
        )
    except ValueError as exc:  # includes pydantic.ValidationError
        db.rollback()
        raise ApiError(422, "validation_error", describe_error(exc)) from None
    db.commit()

    command = result["command"]
    if command is not None:
        pushed = await get_manager(request.app).send_to_device(
            command.device_id, {"type": "command", "command": command_dict(command)}
        )
        if pushed:
            mark_delivered(db, [command], now)
            db.commit()
    policy = result["policy"]
    if policy is not None:
        await push_policy_changed(request.app, db, row.child_id, policy.version)

    updated: dict[str, Any] = result["request"]
    return updated