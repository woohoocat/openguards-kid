"""Audit-log helper (CONTRACT §7b: audit_log actions with actor and ip)."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy.orm import Session

from app import clock
from app.models.tables import AuditLog


def _dump(value: Any) -> str | None:
    """JSON text with sorted keys and no ASCII escaping, or None for None."""
    if value is None:
        return None
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def write_audit(
    session: Session,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str,
    ip: str | None = None,
    old: Any = None,
    new: Any = None,
) -> None:
    """Add one AuditLog row to the session. Does NOT commit (the caller owns the transaction)."""
    session.add(
        AuditLog(
            ts=clock.now_ms(),
            actor_type=actor_type,
            actor_id=actor_id,
            ip=ip,
            action=action,
            target_type=target_type,
            target_id=target_id,
            old_value_json=_dump(old),
            new_value_json=_dump(new),
        )
    )