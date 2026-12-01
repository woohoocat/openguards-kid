"""Parent audit-log view (CONTRACT 7S10). Read only.

A row belongs to a parent when ANY of these holds (all resolved in SQL):

* actor_type ``parent`` and actor_id is the parent_id;
* target_type ``parent`` and target_id is the parent_id;
* target_type ``child`` and target_id is one of the parent's children;
* target_type ``device`` and target_id is a device of one of those children;
* target_type ``policy`` and target_id is the policy_id (as text) of a policy of
  one of those children.

Rows whose target_id is ``unknown`` belong to nobody. Ownership always goes
through ``children.parent_id`` (CONTRACT 7b).
"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import ColumnElement, String, and_, cast, func, or_, select
from sqlalchemy.orm import Session

from app.models.tables import AuditLog, Child, Device, PolicyRow

PAGE_SIZE: Final[int] = 50
UNKNOWN_TARGET: Final[str] = "unknown"


def _ownership_clause(parent_id: str) -> ColumnElement[bool]:
    """WHERE clause selecting the audit rows that belong to ``parent_id``."""
    child_ids = select(Child.child_id).where(Child.parent_id == parent_id)
    device_ids = select(Device.device_id).where(Device.child_id.in_(child_ids))
    policy_ids = select(cast(PolicyRow.policy_id, String)).where(
        PolicyRow.child_id.in_(child_ids)
    )
    return and_(
        AuditLog.target_id != UNKNOWN_TARGET,
        or_(
            and_(AuditLog.actor_type == "parent", AuditLog.actor_id == parent_id),
            and_(AuditLog.target_type == "parent", AuditLog.target_id == parent_id),
            and_(AuditLog.target_type == "child", AuditLog.target_id.in_(child_ids)),
            and_(AuditLog.target_type == "device", AuditLog.target_id.in_(device_ids)),
            and_(AuditLog.target_type == "policy", AuditLog.target_id.in_(policy_ids)),
        ),
    )


def list_parent_audit(session: Session, *, parent_id: str, page: int) -> dict[str, Any]:
    """One page of the parent's audit rows, newest first (ts desc, id desc).

    Returns ``{"items": [...], "total": int, "page": int, "pages": int}``.
    ``pages`` is at least 1; a page past the end gives an empty ``items``.
    Each item carries the raw column values (``old_value_json`` and
    ``new_value_json`` are still JSON text or None).
    """
    page = max(int(page), 1)
    clause = _ownership_clause(parent_id)
    total = session.scalar(select(func.count()).select_from(AuditLog).where(clause)) or 0
    pages = max(1, -(-total // PAGE_SIZE))
    items: list[dict[str, Any]] = []
    if page <= pages:
        rows = session.scalars(
            select(AuditLog)
            .where(clause)
            .order_by(AuditLog.ts.desc(), AuditLog.id.desc())
            .limit(PAGE_SIZE)
            .offset((page - 1) * PAGE_SIZE)
        ).all()
        items = [
            {
                "id": row.id,
                "ts": row.ts,
                "actor_type": row.actor_type,
                "actor_id": row.actor_id,
                "ip": row.ip,
                "action": row.action,
                "target_type": row.target_type,
                "target_id": row.target_id,
                "old_value_json": row.old_value_json,
                "new_value_json": row.new_value_json,
            }
            for row in rows
        ]
    return {"items": items, "total": total, "page": page, "pages": pages}