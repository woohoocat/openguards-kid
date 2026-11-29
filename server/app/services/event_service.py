"""Event batch ingestion (CONTRACT section 2 and section 7c "Events")."""

from __future__ import annotations

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.deps import ApiError
from app.models.tables import Device, EventRow, IngestedBatch, PolicyRow
from common.models import Event, EventBatch, to_wire
from common.signing import batch_content_hash

__all__ = ["ingest_batch"]

_INT64_MAX = 2**63 - 1  # SQLite INTEGER range


def _batch_conflict() -> ApiError:
    return ApiError(409, "batch_conflict", "batch_id was already used with different content")


def _resolve_existing(
    existing: IngestedBatch, device: Device, content_hash: str
) -> tuple[int, bool]:
    """Step (2): stored batch_id from another device or with another hash is a conflict."""
    if existing.device_id != device.device_id or existing.content_hash != content_hash:
        raise _batch_conflict()
    return existing.event_count, True


def _check_events(session: Session, device: Device, events: Sequence[Event]) -> None:
    """Step (3), in contract order: device_id, child_id, then policy_id."""
    if any(e.device_id != device.device_id for e in events):
        raise ApiError(
            422, "device_id_mismatch", "event device_id does not match the authenticated device"
        )
    if any(e.child_id != device.child_id for e in events):
        raise ApiError(422, "child_id_mismatch", "event child_id does not match the device's child")

    policy_ids = {e.policy_id for e in events}
    queryable = {p for p in policy_ids if 0 <= p <= _INT64_MAX}  # larger ints cannot exist
    owned: set[int] = set()
    if queryable:
        rows = session.execute(
            select(PolicyRow.policy_id, PolicyRow.child_id).where(
                PolicyRow.policy_id.in_(queryable)
            )
        ).all()
        owned = {policy_id for policy_id, child_id in rows if child_id == device.child_id}
    if policy_ids - owned:
        raise ApiError(
            422, "unknown_policy_id", "policy_id does not exist or belongs to another child"
        )


def ingest_batch(
    session: Session, device: Device, batch: EventBatch, now_ms: int
) -> tuple[int, bool]:
    """Ingest one batch following the exact check order of CONTRACT 7c.

    Returns ``(accepted, duplicate)``. Raises ``ApiError``. All events and the
    ``ingested_batches`` row are inserted in the caller's single transaction (this
    function does not commit); any failure stores nothing.
    """
    events = batch.events

    # (1) hash over to_wire(validated events), never over raw request text.
    content_hash = batch_content_hash([to_wire(e) for e in events])

    # (2) idempotency.
    existing = session.get(IngestedBatch, batch.batch_id)
    if existing is not None:
        return _resolve_existing(existing, device, content_hash)

    # (3) ownership / consistency checks.
    _check_events(session, device, events)
    if any(e.ts > _INT64_MAX or e.duration_sec > _INT64_MAX for e in events):
        raise ApiError(422, "validation_error", "ts or duration_sec out of range")

    # (4) insert everything.
    session.add_all(
        [
            EventRow(
                ts=e.ts,
                device_id=e.device_id,
                child_id=e.child_id,
                type=e.type.value,
                subject=e.subject,
                duration_sec=e.duration_sec,
                policy_id=e.policy_id,
            )
            for e in events
        ]
    )
    session.add(
        IngestedBatch(
            batch_id=batch.batch_id,
            device_id=device.device_id,
            content_hash=content_hash,
            event_count=len(events),
            received_at=now_ms,
        )
    )
    try:
        session.flush()
    except IntegrityError:
        # A concurrent request stored the same batch_id first: resolve as in step (2).
        session.rollback()
        existing = session.get(IngestedBatch, batch.batch_id)
        if existing is None:
            raise
        return _resolve_existing(existing, device, content_hash)
    return len(events), False