"""Command layer: issue, deliver and settle signed parent->device commands.

CONTRACT section 4 (Command), section 5 (signing), section 7 (verbatim body),
section 7b (TTL) and section 7c (outstanding, delivery and result rules).

None of these functions commits; the caller owns the transaction.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.tables import CommandRow, Device
from app.services.audit import write_audit
from common.models import (
    Command,
    CommandBody,
    CommandResult,
    CommandStatus,
    CommandType,
    to_wire,
)
from common.signing import sign

__all__ = [
    "COMMAND_TTL_MS",
    "PURGE_TTL_MS",
    "apply_results",
    "command_dict",
    "issue_command",
    "mark_delivered",
    "outstanding_commands",
]

COMMAND_TTL_MS = 10 * 60 * 1000  # CONTRACT 7b: 10 minutes
PURGE_TTL_MS = 7 * 24 * 60 * 60 * 1000  # CONTRACT 7b: purge_data lives 7 days

_OUTSTANDING_STATUSES = (CommandStatus.PENDING.value, CommandStatus.DELIVERED.value)


def issue_command(
    session: Session,
    *,
    device: Device,
    issued_by: str,
    type: CommandType,  # noqa: A002 - name fixed by the task's exact API
    params: Mapping[str, Any],
    now_ms: int,
    private_key_b64u: str,
    ip: str | None = None,
) -> CommandRow:
    """Build, sign, validate and store one command (status ``pending``).

    Invalid input raises ``ValueError`` / ``pydantic.ValidationError`` before
    anything is inserted. Does not commit.
    """
    command_type = CommandType(type)  # ValueError for unknown types
    ttl_ms = PURGE_TTL_MS if command_type == CommandType.PURGE_DATA else COMMAND_TTL_MS
    body = CommandBody(
        command_id=str(uuid.uuid4()),
        device_id=device.device_id,
        type=command_type,
        params=dict(params),
        issued_at=now_ms,
        expires_at=now_ms + ttl_ms,
        issued_by=issued_by,
    )
    signed = sign(to_wire(body), private_key_b64u)
    command = Command.model_validate(signed)  # the signed object must be a valid Command

    row = CommandRow(
        command_id=command.command_id,
        device_id=command.device_id,
        type=command_type.value,
        status=CommandStatus.PENDING.value,
        issued_by=command.issued_by,
        issued_at=body.issued_at,
        expires_at=body.expires_at,
        body_json=json.dumps(signed, separators=(",", ":"), ensure_ascii=False),
    )
    session.add(row)
    session.flush()
    write_audit(
        session,
        actor_type="parent",
        actor_id=issued_by,
        action="command_issued",
        target_type="command",
        target_id=row.command_id,
        ip=ip,
        new={
            "device_id": row.device_id,
            "type": row.type,
            "params": dict(params),
            "expires_at": row.expires_at,
        },
    )
    return row


def outstanding_commands(session: Session, device_id: str, now_ms: int) -> list[CommandRow]:
    """Commands still to be acted on by the device (CONTRACT 7c).

    Outstanding = status in {pending, delivered} and ``expires_at > now_ms``.
    Rows of those statuses that are past expiry are lazily marked ``expired``.
    Ordered by ``issued_at``. Does not commit.
    """
    rows = list(
        session.scalars(
            select(CommandRow)
            .where(
                CommandRow.device_id == device_id,
                CommandRow.status.in_(_OUTSTANDING_STATUSES),
            )
            .order_by(CommandRow.issued_at, CommandRow.command_id)
        )
    )
    live: list[CommandRow] = []
    for row in rows:
        if row.expires_at <= now_ms:
            row.status = CommandStatus.EXPIRED.value
        else:
            live.append(row)
    if len(live) != len(rows):
        session.flush()
    return live


def mark_delivered(session: Session, rows: Sequence[CommandRow], now_ms: int) -> None:
    """pending -> delivered (sets ``delivered_at``); other statuses stay as they are."""
    for row in rows:
        if row.status == CommandStatus.PENDING.value:
            row.status = CommandStatus.DELIVERED.value
            row.delivered_at = now_ms
    session.flush()


def apply_results(
    session: Session,
    device_id: str,
    results: Sequence[CommandResult],
    now_ms: int,
) -> None:
    """Record device-reported results (CONTRACT 7c).

    Only commands of THIS device in pending/delivered state are updated;
    unknown ids, other devices' commands and terminal commands are ignored.
    ``applied`` also sets ``applied_at``._OUS
    """
    for result in results:
        row = session.get(CommandRow, result.command_id)
        if row is None or row.device_id != device_id:
            continue
        if row.status not in _OUTSTANDING_STATUSES:
            continue
        status = CommandStatus(result.status)
        row.status = status.value
        if status == CommandStatus.APPLIED:
            row.applied_at = now_ms
    session.flush()


def command_dict(row: CommandRow) -> dict[str, Any]:
    """The signed command as a parsed dict (CONTRACT 7c)."""
    parsed: dict[str, Any] = json.loads(row.body_json)
    return parsed