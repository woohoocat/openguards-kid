"""POST /events [D] (CONTRACT section 2, section 8)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app import clock
from app.deps import DbSession, get_current_device
from app.models.tables import Device
from app.services.event_service import ingest_batch
from common.models import EventBatch

router = APIRouter(tags=["events"])


@router.post("/events")
def post_events(
    batch: EventBatch,
    db: DbSession,
    device: Annotated[Device, Depends(get_current_device)],
) -> dict[str, Any]:
    """Ingest an event batch from the authenticated device (idempotent per batch_id)."""
    accepted, duplicate = ingest_batch(db, device, batch, clock.now_ms())
    db.commit()
    return {"accepted": accepted, "duplicate": duplicate}