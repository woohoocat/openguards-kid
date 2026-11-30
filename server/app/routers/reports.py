"""Parent report endpoints (CONTRACT 7S7)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends

from app import clock
from app.deps import DbSession, get_current_parent
from app.models.tables import Parent
from app.services.ownership import get_owned_child
from app.services.report_service import build_summary, list_requests_page

router = APIRouter(tags=["reports"])


@router.get("/children/{child_id}/reports/summary")
def report_summary(
    child_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    period: Literal["day", "week"] = "day",
    date: str | None = None,
) -> dict[str, Any]:
    """Daily or weekly usage summary of one of the caller's children."""
    child = get_owned_child(db, parent.parent_id, child_id)  # 404 if not owned
    return build_summary(
        db, child_id=child.child_id, period=period, date=date, now_ms=clock.now_ms()
    )


@router.get("/children/{child_id}/reports/requests")
def report_requests(
    child_id: str,
    db: DbSession,
    parent: Annotated[Parent, Depends(get_current_parent)],
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """Paged request history of one of the caller's children."""
    child = get_owned_child(db, parent.parent_id, child_id)  # 404 if not owned
    return list_requests_page(db, child_id=child.child_id, limit=limit, offset=offset)