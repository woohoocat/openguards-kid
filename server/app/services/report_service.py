"""Child reports (CONTRACT 7S7). Takes a child_id only; ownership is the caller's job."""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Literal
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.deps import ApiError
from app.models.tables import ChildRequest, Device, EventRow
from app.services.policy_service import get_latest_policy, policy_dict
from app.services.request_service import request_dict
from common.models import EventType

TOP_LIMIT = 10
WEEK_DAYS = 7
MIN_PAGE_LIMIT = 1
MAX_PAGE_LIMIT = 100
MAX_OFFSET = 2**63 - 1

_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
_ONE_MS = dt.timedelta(milliseconds=1)
_ONE_DAY = dt.timedelta(days=1)


def _invalid(message: str) -> ApiError:
    return ApiError(422, "validation_error", message)


def _parse_date(value: str) -> dt.date:
    """Strict ``YYYY-MM-DD``; other ISO forms are rejected."""
    if _DATE_RE.fullmatch(value) is None:
        raise _invalid("date must be YYYY-MM-DD")
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        raise _invalid("date is not a valid calendar date") from None


def _local_date(ts_ms: int, tz: ZoneInfo) -> dt.date:
    return (_EPOCH + dt.timedelta(milliseconds=ts_ms)).astimezone(tz).date()


def _midnight_ms(day: dt.date, tz: ZoneInfo) -> int:
    """Epoch ms at which the local day starts (integer arithmetic only)."""
    local = dt.datetime(day.year, day.month, day.day, tzinfo=tz)
    return (local - _EPOCH) // _ONE_MS


def _day_bounds(day: dt.date, tz: ZoneInfo) -> tuple[int, int]:
    """``[start, end)`` of a local day; its length follows the zone's transitions."""
    return _midnight_ms(day, tz), _midnight_ms(day + _ONE_DAY, tz)


def _usage_sec(session: Session, child_id: str, start_ms: int, end_ms: int) -> int:
    stmt = select(func.coalesce(func.sum(EventRow.duration_sec), 0)).where(
        EventRow.child_id == child_id,
        EventRow.type == EventType.APP_STOP.value,
        EventRow.ts >= start_ms,
        EventRow.ts < end_ms,
    )
    return int(session.scalar(stmt) or 0)


def _top_apps(session: Session, child_id: str, start_ms: int, end_ms: int) -> list[dict[str, Any]]:
    total = func.sum(EventRow.duration_sec)
    stmt = (
        select(EventRow.subject, total)
        .where(
            EventRow.child_id == child_id,
            EventRow.type == EventType.APP_STOP.value,
            EventRow.ts >= start_ms,
            EventRow.ts < end_ms,
        )
        .group_by(EventRow.subject)
        .having(total > 0)
        .order_by(total.desc(), EventRow.subject.asc())
        .limit(TOP_LIMIT)
    )
    return [
        {"subject": subject, "duration_sec": int(duration)}
        for subject, duration in session.execute(stmt)
    ]


def _top_domains(
    session: Session, child_id: str, start_ms: int, end_ms: int
) -> list[dict[str, Any]]:
    hits = func.count()
    stmt = (
        select(EventRow.subject, hits)
        .where(
            EventRow.child_id == child_id,
            EventRow.type == EventType.DOMAIN_QUERY.value,
            EventRow.ts >= start_ms,
            EventRow.ts < end_ms,
        )
        .group_by(EventRow.subject)
        .order_by(hits.desc(), EventRow.subject.asc())
        .limit(TOP_LIMIT)
    )
    return [{"subject": subject, "count": int(count)} for subject, count in session.execute(stmt)]


def _blocked(session: Session, child_id: str, start_ms: int, end_ms: int) -> dict[str, int]:
    apps = EventType.BLOCKED_APP.value
    domains = EventType.BLOCKED_DOMAIN.value
    stmt = (
        select(EventRow.type, func.count())
        .where(
            EventRow.child_id == child_id,
            EventRow.type.in_([apps, domains]),
            EventRow.ts >= start_ms,
            EventRow.ts < end_ms,
        )
        .group_by(EventRow.type)
    )
    counts: dict[str, int] = {kind: int(count) for kind, count in session.execute(stmt)}
    return {"apps": counts.get(apps, 0), "domains": counts.get(domains, 0)}


def _devices(
    session: Session, child_id: str, today_start_ms: int, today_end_ms: int
) -> list[dict[str, Any]]:
    stmt = (
        select(Device)
        .where(Device.child_id == child_id, Device.revoked_at.is_(None))
        .order_by(Device.enrolled_at, Device.device_id)
    )
    items: list[dict[str, Any]] = []
    for device in session.scalars(stmt):
        seen = device.last_seen_at
        seen_today = seen is not None and today_start_ms <= seen < today_end_ms
        items.append(
            {
                "device_id": device.device_id,
                "device_name": device.device_name,
                "last_seen_at": seen,
                "quota_used_sec": device.quota_used_sec if seen_today else None,
                "locked": device.locked,
                "agent_version": device.agent_version,
            }
        )
    return items


def build_summary(
    session: Session,
    *,
    child_id: str,
    period: Literal["day", "week"],
    date: str | None,
    now_ms: int,
) -> dict[str, Any]:
    """Usage summary of one child for a local day, or the 7 days ending on ``date``."""
    if period not in ("day", "week"):
        raise _invalid("period must be day or week")

    row = get_latest_policy(session, child_id)
    if row is None:
        raise ApiError(404, "not_found", "no policy issued for this child")
    tz_name: str = policy_dict(row)["timezone"]
    tz = ZoneInfo(tz_name)

    today = _local_date(now_ms, tz)
    to_date = today if date is None else _parse_date(date)
    length = WEEK_DAYS if period == "week" else 1
    try:
        dates = [to_date - dt.timedelta(days=back) for back in range(length - 1, -1, -1)]
        bounds = [_day_bounds(day, tz) for day in dates]
    except OverflowError:
        raise _invalid("date is out of range") from None

    start_ms = bounds[0][0]
    end_ms = bounds[-1][1]
    days = [
        {"date": day.isoformat(), "usage_sec": _usage_sec(session, child_id, low, high)}
        for day, (low, high) in zip(dates, bounds, strict=True)
    ]
    today_start_ms, today_end_ms = _day_bounds(today, tz)

    return {
        "child_id": child_id,
        "timezone": tz_name,
        "period": period,
        "from_date": dates[0].isoformat(),
        "to_date": to_date.isoformat(),
        "days": days,
        "top_apps": _top_apps(session, child_id, start_ms, end_ms),
        "top_domains": _top_domains(session, child_id, start_ms, end_ms),
        "blocked": _blocked(session, child_id, start_ms, end_ms),
        "devices": _devices(session, child_id, today_start_ms, today_end_ms),
    }


def list_requests_page(
    session: Session, *, child_id: str, limit: int, offset: int
) -> dict[str, Any]:
    """One page of the child's requests, newest first, with the unpaged total."""
    if not MIN_PAGE_LIMIT <= limit <= MAX_PAGE_LIMIT:
        raise _invalid("limit must be between 1 and 100")
    if not 0 <= offset <= MAX_OFFSET:
        raise _invalid("offset is out of range")

    total = session.scalar(
        select(func.count()).select_from(ChildRequest).where(ChildRequest.child_id == child_id)
    )
    stmt = (
        select(ChildRequest)
        .where(ChildRequest.child_id == child_id)
        .order_by(ChildRequest.created_at.desc(), ChildRequest.request_id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {
        "items": [request_dict(row) for row in session.scalars(stmt)],
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
    }