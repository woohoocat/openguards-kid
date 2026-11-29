"""Child-request workflow (CONTRACT section 7c "Child requests").

Neither function commits; the caller owns the transaction.
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.deps import ApiError
from app.models.tables import ChildRequest, CommandRow, Device, Parent, PolicyRow
from app.services.audit import write_audit
from app.services.command_service import issue_command
from app.services.policy_service import (
    create_policy_version,
    get_latest_policy,
    policy_dict,
)
from common.models import (
    CommandType,
    RequestKind,
    RequestStatus,
    _validate_domain,
    _validate_exe_name,
)

__all__ = ["DEFAULT_MORE_TIME_MINUTES", "create_request", "decide_request", "request_dict"]

DEFAULT_MORE_TIME_MINUTES = 15  # CONTRACT 7c: minutes default 15 (1..120)


def request_dict(row: ChildRequest) -> dict[str, Any]:
    """All child_requests columns as a JSON-ready dict."""
    return {
        "request_id": row.request_id,
        "child_id": row.child_id,
        "device_id": row.device_id,
        "kind": row.kind,
        "subject": row.subject,
        "status": row.status,
        "created_at": row.created_at,
        "decided_at": row.decided_at,
        "decided_by": row.decided_by,
        "response_note": row.response_note,
    }


def _validate_subject(kind: RequestKind, subject: str | None) -> None:
    """more_time: subject null. unblock_site: exe name if it ends with ".exe", else domain."""
    if kind is RequestKind.MORE_TIME:
        if subject is not None:
            raise ApiError(422, "validation_error", "more_time requests must not have a subject")
        return
    if subject is None:
        raise ApiError(422, "validation_error", "unblock_site requests require a subject")
    try:
        if subject.endswith(".exe"):
            _validate_exe_name(subject)
        else:
            _validate_domain(subject)
    except ValueError as exc:
        raise ApiError(422, "validation_error", f"invalid subject: {exc}") from None


def create_request(
    session: Session,
    device: Device,
    kind: RequestKind,
    subject: str | None,
    now_ms: int,
) -> ChildRequest:
    """Insert a pending request of the device's child. Raises ApiError 422 on bad input."""
    try:
        request_kind = RequestKind(kind)
    except ValueError:
        raise ApiError(422, "validation_error", "unknown request kind") from None
    _validate_subject(request_kind, subject)
    row = ChildRequest(
        request_id=str(uuid.uuid4()),
        child_id=device.child_id,
        device_id=device.device_id,
        kind=request_kind.value,
        subject=subject,
        status=RequestStatus.PENDING.value,
        created_at=now_ms,
    )
    session.add(row)
    session.flush()
    return row


def _approve_more_time(
    session: Session,
    *,
    parent: Parent,
    request_row: ChildRequest,
    minutes: int | None,
    private_key_b64u: str,
    now_ms: int,
    ip: str | None,
) -> CommandRow:
    device = session.get(Device, request_row.device_id)
    if device is None:  # cannot happen (foreign key), kept defensive
        raise ApiError(404, "not_found", "resource not found")
    if device.revoked_at is not None:
        raise ApiError(409, "device_revoked", "device has been revoked")
    return issue_command(
        session,
        device=device,
        issued_by=parent.parent_id,
        type=CommandType.ADD_TIME,
        params={"minutes": DEFAULT_MORE_TIME_MINUTES if minutes is None else minutes},
        now_ms=now_ms,
        private_key_b64u=private_key_b64u,
        ip=ip,
    )


def _approve_unblock_site(
    session: Session,
    *,
    parent: Parent,
    request_row: ChildRequest,
    private_key_b64u: str,
    now_ms: int,
    ip: str | None,
) -> PolicyRow:
    subject = request_row.subject
    if subject is None:  # cannot happen (validated on creation)
        raise ValueError("unblock_site request has no subject")
    latest = get_latest_policy(session, request_row.child_id)
    if latest is None:
        raise ValueError("child has no policy")
    body = policy_dict(latest)

    parts: dict[str, Any]
    if subject.endswith(".exe"):
        apps = copy.deepcopy(body["apps"])
        if apps["mode"] == "allowlist":
            apps["rules"].append(
                {
                    "rule_id": str(uuid.uuid4()),
                    "name": subject,
                    "sha256": None,
                    "category": "uncategorized",
                    "action": "allow",
                    "source": "parent",
                }
            )
        else:  # blocklist: remove every rule with that name
            apps["rules"] = [r for r in apps["rules"] if r["name"] != subject]
        parts = {"apps": apps}
    else:
        web = copy.deepcopy(body["web"])
        rule = {
            "domain": subject,
            "category": "uncategorized",
            "action": "allow",
            "subdomains": True,
            "source": "parent",
        }
        domains: list[dict[str, Any]] = []
        placed = False
        for existing in web["domains"]:
            if existing["domain"] == subject:
                if not placed:  # replace in place; drop any duplicates
                    domains.append(rule)
                    placed = True
            else:
                domains.append(existing)
        if not placed:
            domains.append(rule)
        web["domains"] = domains
        parts = {"web": web}

    return create_policy_version(
        session,
        child_id=request_row.child_id,
        created_by=parent.parent_id,
        private_key_b64u=private_key_b64u,
        now_ms=now_ms,
        parts=parts,
        ip=ip,
    )


def decide_request(
    session: Session,
    *,
    parent: Parent,
    request_row: ChildRequest,
    decision: RequestStatus,
    note: str | None,
    minutes: int | None,
    private_key_b64u: str,
    now_ms: int,
    ip: str | None,
) -> dict[str, Any]:
    """Approve or deny a pending request (CONTRACT 7c).

    Returns ``{"request": <request dict>, "command": CommandRow | None,
    "policy": PolicyRow | None}``; ``command`` / ``policy`` are the artifacts created
    by an approval, for the caller to push over WebSocket. Raises ApiError 409
    ``already_decided`` if the request is not pending; invalid ``minutes`` raises
    ValueError / ValidationError before anything is changed. Does not commit.
    """
    if request_row.status != RequestStatus.PENDING.value:
        raise ApiError(409, "already_decided", "request was already decided")
    decision = RequestStatus(decision)
    if decision is RequestStatus.PENDING:
        raise ValueError("decision must be approved or denied")

    command: CommandRow | None = None
    policy: PolicyRow | None = None
    if decision is RequestStatus.APPROVED:
        if RequestKind(request_row.kind) is RequestKind.MORE_TIME:
            command = _approve_more_time(
                session,
                parent=parent,
                request_row=request_row,
                minutes=minutes,
                private_key_b64u=private_key_b64u,
                now_ms=now_ms,
                ip=ip,
            )
        else:
            policy = _approve_unblock_site(
                session,
                parent=parent,
                request_row=request_row,
                private_key_b64u=private_key_b64u,
                now_ms=now_ms,
                ip=ip,
            )

    request_row.status = decision.value
    request_row.decided_at = now_ms
    request_row.decided_by = parent.parent_id
    request_row.response_note = note
    write_audit(
        session,
        actor_type="parent",
        actor_id=parent.parent_id,
        action="request_decided",
        target_type="child_request",
        target_id=request_row.request_id,
        ip=ip,
        old={"status": RequestStatus.PENDING.value},
        new={
            "status": decision.value,
            "kind": request_row.kind,
            "subject": request_row.subject,
            "response_note": note,
            "command_id": None if command is None else command.command_id,
            "policy_version": None if policy is None else policy.version,
        },
    )
    session.flush()
    return {"request": request_dict(request_row), "command": command, "policy": policy}