"""Dashboard pages: shared templates, session helper and security headers (CONTRACT 7S9).

Pages live outside the ``/api/v1`` prefix. They only read the session; every
write goes through the JSON API (see ``dashboard/static/app.js``).
"""

from __future__ import annotations
 
import json
import re
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from typing import Annotated, Any, Final
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
 
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select                                    # NEW
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from common.models import Category, RequestStatus                # CHANGED: + RequestStatus

from app import clock
from app.config import Settings
from app.deps import ApiError, get_current_parent, get_current_session, get_db, get_settings_dep
from app.models import Parent
from app.models.tables import Child, ChildRequest                # NEW
from app.routers.children import list_children
from app.services import audit_view, child_view as cv, report_service
from app.services.ownership import get_owned_child
from app.services.policy_service import get_latest_policy, policy_dict
from app.services.request_service import request_dict           # NEW

# pages.py -> web -> app -> server -> repo root
REPO_ROOT: Final[Path] = Path(__file__).resolve().parents[3]
DASHBOARD_DIR: Final[Path] = REPO_ROOT / "dashboard"
TEMPLATES_DIR: Final[Path] = DASHBOARD_DIR / "templates"
STATIC_DIR: Final[Path] = DASHBOARD_DIR / "static"

SECURITY_HEADERS: Final[dict[str, str]] = {
    "Content-Security-Policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}

CONNECTED_WINDOW_MS: Final[int] = 180_000
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(include_in_schema=False)

DbDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings_dep)]



def apply_security_headers(response: Response) -> Response:
    """Set the 7S9 headers on ``response`` (overwriting any existing value)."""
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


def current_parent_or_none(request: Request, db: Session) -> Parent | None:
    """Return the logged-in parent, or None when there is no live session."""
    try:
        session = get_current_session(request, db)
        return get_current_parent(session, db)
    except (ApiError, StarletteHTTPException):
        return None


def render(
    request: Request,
    template_name: str,
    context: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
) -> HTMLResponse:
    """Render a template and attach the security headers."""
    response = templates.TemplateResponse(
        request, template_name, context or {}, status_code=status_code
    )
    apply_security_headers(response)
    return response


def redirect_to_login() -> RedirectResponse:
    """303 to /login, with the same headers as every page."""
    response = RedirectResponse("/login", status_code=303)
    apply_security_headers(response)
    return response

def build_child_view(db: Session, child: dict[str, Any], now: int) -> dict[str, Any]:
    """Merge one ``list_children`` entry with today's per-device status.

    Only the child's own data is read: ``child`` comes from the caller's
    ``list_children`` and the summary is built for that same child id.
    """
    summary = report_service.build_summary(
        db, child_id=child["child_id"], period="day", date=None, now_ms=now
    )
    status_by_device = {d["device_id"]: d for d in summary["devices"]}
    devices: list[dict[str, Any]] = []
    for device in child["devices"]:
        revoked = bool(device.get("revoked"))
        # The summary lists non-revoked devices only.
        status = {} if revoked else status_by_device.get(device["device_id"], {})
        last_seen = device.get("last_seen_at")
        quota_sec = status.get("quota_used_sec")
        devices.append(
            {
                "device_id": device["device_id"],
                "device_name": device["device_name"],
                "revoked": revoked,
                "connected": (
                    not revoked
                    and last_seen is not None
                    and now - last_seen <= CONNECTED_WINDOW_MS
                ),
                "locked": status.get("locked"),
                "used_minutes": None if quota_sec is None else quota_sec // 60,
            }
        )
    devices.sort(key=lambda d: d["revoked"])  # stable: revoked devices last
    return {
        "child_id": child["child_id"],
        "display_name": child["display_name"],
        "devices": devices,
    }

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: DbDep) -> HTMLResponse:
    """Login and register forms; the JS in app.js talks to the JSON API."""
    parent = current_parent_or_none(request, db)
    return render(request, "login.html", {"parent": parent, "title": "Đăng nhập"})



@router.get("/", response_class=HTMLResponse, response_model=None)
def index_page(request: Request, db: DbDep) -> Response:
    """Overview: the parent's children with their devices."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    now = clock.now_ms()
    children = [build_child_view(db, c, now) for c in list_children(db, parent)]
    return render(
        request,
        "overview.html",
        {"parent": parent, "title": "Tổng quan", "children": children},
    )
    
@router.get(
    "/partials/children/{child_id}/devices",
    response_class=HTMLResponse,
    response_model=None,
)
def devices_partial(child_id: str, request: Request, db: DbDep) -> Response:
    """Device list fragment, refreshed by HTMX every 30 s."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        # HTMX never swaps a 4xx body; HX-Redirect sends the whole page to /login.
        response = Response(status_code=401, headers={"HX-Redirect": "/login"})
        return apply_security_headers(response)
    owned = get_owned_child(db, parent.parent_id, child_id)
    entry = next(
        (c for c in list_children(db, parent) if c["child_id"] == owned.child_id),
        None,
    )
    if entry is None:
        raise ApiError(404, "not_found", "Không tìm thấy hồ sơ của trẻ.")
    child = build_child_view(db, entry, clock.now_ms())
    return render(request, "partials/devices.html", {"parent": parent, "child": child})


@router.get("/privacy", response_class=HTMLResponse)
def privacy_page(request: Request, db: DbDep) -> HTMLResponse:
    """What is collected and what is not. Public: no login needed."""
    parent = current_parent_or_none(request, db)
    return render(request, "privacy.html", {"parent": parent, "title": "Quyền riêng tư"})

REPORT_PERIODS: Final[tuple[str, ...]] = ("day", "week")
REPORT_REQUEST_LIMIT: Final[int] = 20
DATE_PATTERN: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}$")
INVALID_REPORT_MESSAGE: Final[str] = (
    "Khoảng thời gian hoặc ngày không hợp lệ. "
    "Hãy chọn một ngày hoặc 7 ngày, và nhập ngày theo dạng năm-tháng-ngày."
)
REQUEST_KIND_LABELS: Final[dict[str, str]] = {
    "more_time": "Xin thêm thời gian",
    "unblock_site": "Xin mở chặn",
}
REQUEST_STATUS_LABELS: Final[dict[str, str]] = {
    "pending": "Đang chờ",
    "approved": "Đã chấp thuận",
    "denied": "Đã từ chối",
}
CHART_WIDTH: Final[int] = 320
CHART_BASELINE: Final[int] = 140
CHART_MAX_BAR: Final[int] = 120
CHART_MAX_BAR_WIDTH: Final[int] = 64
 
 
def format_duration(seconds: int | None) -> str:
    """Vietnamese duration: 0 -> '0 phút', <60 s -> 'dưới 1 phút', else floored minutes."""
    if not seconds or seconds <= 0:
        return "0 phút"
    if seconds < 60:
        return "dưới 1 phút"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} phút"
    return f"{minutes // 60} giờ {minutes % 60} phút"
 
 
templates.env.filters["duration"] = format_duration
 
 
def format_date_vi(iso_date: str) -> str:
    """'2026-03-07' -> '07/03/2026'."""
    return f"{iso_date[8:10]}/{iso_date[5:7]}/{iso_date[:4]}"
 
 
def parse_report_query(period: str | None, date: str | None) -> tuple[str, str | None] | None:
    """Return (period, date) or None when either value is invalid."""
    chosen = period or "day"
    if chosen not in REPORT_PERIODS:
        return None
    if not date:
        return chosen, None
    if DATE_PATTERN.match(date) is None:
        return None
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        return None
    return chosen, date
 
 
def build_chart(days: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Bar geometry (integers) for the usage chart; one bar per day."""
    count = max(len(days), 1)
    peak = max((d["usage_sec"] for d in days), default=0)
    slot = CHART_WIDTH // count
    bar_width = min(slot * 6 // 10, CHART_MAX_BAR_WIDTH)
    bars: list[dict[str, Any]] = []
    for index, day in enumerate(days):
        usage = day["usage_sec"]
        height = 0 if peak <= 0 or usage <= 0 else max(2, usage * CHART_MAX_BAR // peak)
        x = index * slot + (slot - bar_width) // 2
        bars.append(
            {
                "x": x,
                "y": CHART_BASELINE - height,
                "width": bar_width,
                "height": height,
                "label_x": x + bar_width // 2,
                "label": f"{day['date'][8:10]}/{day['date'][5:7]}",
                "date": format_date_vi(day["date"]),
                "usage_sec": usage,
            }
        )
    return bars
 
 
def build_request_rows(items: list[dict[str, Any]], tz_name: str) -> list[dict[str, Any]]:
    """Read-only request rows with the time shown in the child's timezone."""
    zone: tzinfo
    try:
        zone = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        zone = timezone.utc
    rows: list[dict[str, Any]] = []
    for item in items:
        when = datetime.fromtimestamp(item["created_at"] // 1000, tz=zone)
        rows.append(
            {
                "time": when.strftime("%d/%m/%Y %H:%M"),
                "kind_label": REQUEST_KIND_LABELS.get(item["kind"], item["kind"]),
                "subject": item.get("subject"),
                "status_label": REQUEST_STATUS_LABELS.get(item["status"], item["status"]),
                "response_note": item.get("response_note"),
            }
        )
    return rows
 
 
def build_report_context(
    db: Session,
    parent: Parent,
    child_id: str,
    period: str | None,
    date: str | None,
) -> dict[str, Any]:
    """Context shared by the full report page and its HTMX fragment.
 
    Ownership is checked first; data comes only from ``report_service``.
    """
    owned = get_owned_child(db, parent.parent_id, child_id)
    entries = list_children(db, parent)
    entry = next((c for c in entries if c["child_id"] == owned.child_id), None)
    if entry is None:
        raise ApiError(404, "not_found", "Không tìm thấy hồ sơ của trẻ.")
    context: dict[str, Any] = {
        "parent": parent,
        "title": "Báo cáo",
        "child": {"child_id": entry["child_id"], "display_name": entry["display_name"]},
        "children": [
            {"child_id": c["child_id"], "display_name": c["display_name"]} for c in entries
        ],
        "period": period if period in REPORT_PERIODS else "day",
        "date_value": "",
        "error": None,
        "report": None,
        "requests": [],
    }
    parsed = parse_report_query(period, date)
    if parsed is None:
        context["error"] = INVALID_REPORT_MESSAGE
        return context
    chosen, chosen_date = parsed
    try:
        summary = report_service.build_summary(
            db,
            child_id=owned.child_id,
            period="week" if chosen == "week" else "day",
            date=chosen_date,
            now_ms=clock.now_ms(),
        )
    except ApiError as exc:
        status = getattr(exc, "status", getattr(exc, "status_code", None))
        if status != 422:
            raise
        context["error"] = INVALID_REPORT_MESSAGE
        return context
    page = report_service.list_requests_page(
        db, child_id=owned.child_id, limit=REPORT_REQUEST_LIMIT, offset=0
    )
    first, last = format_date_vi(summary["from_date"]), format_date_vi(summary["to_date"])
    context["period"] = chosen
    context["date_value"] = summary["to_date"]
    context["report"] = {
        "timezone": summary["timezone"],
        "range_label": f"Ngày {last}" if chosen == "day" else f"Từ {first} đến {last}",
        "bars": build_chart(summary["days"]),
        "top_apps": summary["top_apps"],
        "top_domains": summary["top_domains"],
        "blocked_apps": summary["blocked"]["apps"],
        "blocked_domains": summary["blocked"]["domains"],
    }
    context["requests"] = build_request_rows(page["items"], summary["timezone"])
    return context
 
 
@router.get("/reports", response_class=HTMLResponse, response_model=None)
def reports_index(request: Request, db: DbDep) -> Response:
    """303 to the first child's report; a short page when there is no child."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    children = list_children(db, parent)
    if not children:
        return render(
            request,
            "report.html",
            {"parent": parent, "title": "Báo cáo", "child": None, "children": []},
        )
    response = RedirectResponse(f"/children/{quote(children[0]['child_id'], safe='')}/report", status_code=303)
    return apply_security_headers(response)
 
 
@router.get("/children/{child_id}/report", response_class=HTMLResponse, response_model=None)
def report_page(
    child_id: str,
    request: Request,
    db: DbDep,
    period: str | None = None,
    date: str | None = None,
) -> Response:
    """Full report page; an invalid period or date answers 422 with a message."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    context = build_report_context(db, parent, child_id, period, date)
    return render(request, "report.html", context, status_code=422 if context["error"] else 200)
 
 
@router.get(
    "/partials/children/{child_id}/report",
    response_class=HTMLResponse,
    response_model=None,
)
def report_partial(
    child_id: str,
    request: Request,
    db: DbDep,
    period: str | None = None,
    date: str | None = None,
) -> Response:
    """Report fragment for HTMX when the period or date changes."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        response = Response(status_code=401, headers={"HX-Redirect": "/login"})
        return apply_security_headers(response)
    context = build_report_context(db, parent, child_id, period, date)
    return render(
        request, "partials/report.html", context, status_code=422 if context["error"] else 200
    )
    
TIME_DAYS: Final[tuple[tuple[str, str], ...]] = (
    ("Thứ Hai", "T2"),
    ("Thứ Ba", "T3"),
    ("Thứ Tư", "T4"),
    ("Thứ Năm", "T5"),
    ("Thứ Sáu", "T6"),
    ("Thứ Bảy", "T7"),
    ("Chủ nhật", "CN"),
)
SLOTS_PER_DAY: Final[int] = 48
CATEGORY_LABELS: Final[dict[str, str]] = {
    "education": "Học tập",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "inappropriate": "Không phù hợp",
    "uncategorized": "Chưa phân loại",
}


def slot_label(index: int) -> str:
    """'HH:MM' of the half-hour boundary ``index`` (0 -> '00:00', 48 -> '24:00')."""
    return f"{index // 2:02d}:{index % 2 * 30:02d}"


def build_schedule_rows(schedule: list[str]) -> list[dict[str, Any]]:
    """48 half-hour rows, each with 7 day cells (day 0 = Monday, '1' = allowed)."""
    rows: list[dict[str, Any]] = []
    for index in range(SLOTS_PER_DAY):
        label, end_label = slot_label(index), slot_label(index + 1)
        cells: list[dict[str, Any]] = []
        for day, (name, _short) in enumerate(TIME_DAYS):
            line = schedule[day] if day < len(schedule) else ""
            cells.append(
                {
                    "value": f"{day}-{index}",
                    "checked": len(line) > index and line[index] == "1",
                    "aria": f"{name} {label}–{end_label}",
                }
            )
        rows.append({"index": index, "label": label, "cells": cells})
    return rows


def build_time_rules_context(db: Session, parent: Parent, child_id: str) -> dict[str, Any]:
    """Context of the time rules page; ownership is checked first."""
    owned = get_owned_child(db, parent.parent_id, child_id)
    entries = list_children(db, parent)
    entry = next((c for c in entries if c["child_id"] == owned.child_id), None)
    row = get_latest_policy(db, owned.child_id)
    if entry is None or row is None:
        raise ApiError(404, "not_found", "Không tìm thấy chính sách của trẻ.")
    policy = policy_dict(row)
    rules = policy["time"]
    budgets = rules.get("group_budget_min", {})
    return {
        "parent": parent,
        "title": "Quy tắc thời gian",
        "child": {"child_id": entry["child_id"], "display_name": entry["display_name"]},
        "children": [
            {"child_id": c["child_id"], "display_name": c["display_name"]} for c in entries
        ],
        "version": policy["version"],
        "timezone": policy["timezone"],
        "quota_weekday": rules["daily_quota_min"]["weekday"],
        "quota_weekend": rules["daily_quota_min"]["weekend"],
        "budgets": [
            {
                "category": c.value,
                "label": CATEGORY_LABELS.get(c.value, c.value),
                "value": budgets.get(c.value),
            }
            for c in Category
        ],
        "days": [
            {"index": i, "name": name, "short": short}
            for i, (name, short) in enumerate(TIME_DAYS)
        ],
        "rows": build_schedule_rows(rules["schedule"]),
        "warn_before_min": ",".join(str(int(m)) for m in rules.get("warn_before_min", [])),
        "grace_sec": rules["grace_sec"],
        "idle_timeout_sec": rules["idle_timeout_sec"],
    }


@router.get("/rules", response_class=HTMLResponse, response_model=None)
def rules_index(request: Request, db: DbDep) -> Response:
    """303 to the first child's time rules; a short page when there is no child."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    children = list_children(db, parent)
    if not children:
        return render(
            request,
            "rules_time.html",
            {"parent": parent, "title": "Quy tắc thời gian", "child": None, "children": []},
        )
    target = f"/children/{quote(children[0]['child_id'], safe='')}/rules/time"
    return apply_security_headers(RedirectResponse(target, status_code=303))


@router.get("/children/{child_id}/rules/time", response_class=HTMLResponse, response_model=None)
def rules_time_page(child_id: str, request: Request, db: DbDep) -> Response:
    """Time rules form: quotas, group budgets and the weekly half-hour schedule."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    return render(request, "rules_time.html", build_time_rules_context(db, parent, child_id))


ACTION_LABELS: Final[dict[str, str]] = {"allow": "Cho phép", "block": "Chặn"}
ALWAYS_ALLOWED_FIXED: Final[tuple[str, ...]] = ("tongdai111.vn", "moet.gov.vn")
SHA_SHORT_LEN: Final[int] = 8


def build_web_rules_context(db: Session, parent: Parent, child_id: str) -> dict[str, Any]:
    """Context of the apps-and-web rules page; ownership is checked first.

    Only parent domain rows are exposed: the default category table is never rendered.
    """
    owned = get_owned_child(db, parent.parent_id, child_id)
    entries = list_children(db, parent)
    entry = next((c for c in entries if c["child_id"] == owned.child_id), None)
    row = get_latest_policy(db, owned.child_id)
    if entry is None or row is None:
        raise ApiError(404, "not_found", "Không tìm thấy chính sách của trẻ.")
    policy = policy_dict(row)
    apps = policy["apps"]
    web = policy["web"]
    app_rules = [
        {
            "rule_id": r["rule_id"],
            "name": r["name"],
            "sha256": r.get("sha256") or "",
            "sha_short": (r.get("sha256") or "")[:SHA_SHORT_LEN],
            "category": r["category"],
            "category_label": CATEGORY_LABELS.get(r["category"], r["category"]),
            "action": r["action"],
            "action_label": ACTION_LABELS.get(r["action"], r["action"]),
            "source": r.get("source", "parent"),
        }
        for r in apps.get("rules", [])
    ]
    domain_rules = [
        {
            "domain": d["domain"],
            "category": d["category"],
            "category_label": CATEGORY_LABELS.get(d["category"], d["category"]),
            "action": d["action"],
            "action_label": ACTION_LABELS.get(d["action"], d["action"]),
            "subdomains": bool(d.get("subdomains", True)),
        }
        for d in web.get("domains", [])
        if d.get("source") == "parent"
    ]
    category_actions = web.get("category_actions", {})
    return {
        "parent": parent,
        "title": "Ứng dụng và web",
        "child": {"child_id": entry["child_id"], "display_name": entry["display_name"]},
        "children": [
            {"child_id": c["child_id"], "display_name": c["display_name"]} for c in entries
        ],
        "version": policy["version"],
        "apps_mode": apps.get("mode", "blocklist"),
        "app_rules": app_rules,
        "categories": [
            {
                "category": c.value,
                "label": CATEGORY_LABELS.get(c.value, c.value),
                "action": category_actions.get(c.value, "allow"),
            }
            for c in Category
        ],
        "action_labels": ACTION_LABELS,
        "safesearch": bool(web.get("safesearch", True)),
        "domain_rules": domain_rules,
        "always_allow_text": "\n".join(policy.get("always_allow", [])),
        "always_allowed_fixed": ALWAYS_ALLOWED_FIXED,
    }


@router.get("/rules/web", response_class=HTMLResponse, response_model=None)
def rules_web_index(request: Request, db: DbDep) -> Response:
    """303 to the first child's apps-and-web rules; a short page when there is no child."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    children = list_children(db, parent)
    if not children:
        return render(
            request,
            "rules_web.html",
            {"parent": parent, "title": "Ứng dụng và web", "child": None, "children": []},
        )
    target = f"/children/{quote(children[0]['child_id'], safe='')}/rules/web"
    return apply_security_headers(RedirectResponse(target, status_code=303))


@router.get("/children/{child_id}/rules/web", response_class=HTMLResponse, response_model=None)
def rules_web_page(child_id: str, request: Request, db: DbDep) -> Response:
    """Apps mode, app rules, category actions, parent domain rules and always-allow list."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    return render(request, "rules_web.html", build_web_rules_context(db, parent, child_id))

REQUEST_HISTORY_LIMIT: Final[int] = 20
DEFAULT_TIMEZONE: Final[str] = "UTC"


def child_timezone(db: Session, child_id: str) -> str:
    """Timezone of the child's latest policy ('UTC' if there is no policy)."""
    row = get_latest_policy(db, child_id)
    if row is None:
        return DEFAULT_TIMEZONE
    tz_name = policy_dict(row).get("timezone")
    return tz_name if isinstance(tz_name, str) else DEFAULT_TIMEZONE


def build_decision_rows(
    db: Session, items: list[dict[str, Any]], names: dict[str, str]
) -> list[dict[str, Any]]:
    """Request rows for the decision page: read-only fields plus ids and raw codes."""
    zones: dict[str, str] = {}
    rows: list[dict[str, Any]] = []
    for item in items:
        child_id = item["child_id"]
        if child_id not in zones:
            zones[child_id] = child_timezone(db, child_id)
        row = build_request_rows([item], zones[child_id])[0]
        row.update(
            {
                "request_id": item["request_id"],
                "child_name": names.get(child_id, ""),
                "kind": item["kind"],
                "status": item["status"],
            }
        )
        rows.append(row)
    return rows


def build_requests_context(db: Session, parent: Parent) -> dict[str, Any]:
    """All pending requests and the newest decided ones of the parent's own children.

    Owner-scoped: the query joins through ``children.parent_id`` (CONTRACT 7b).
    """
    names = {c["child_id"]: c["display_name"] for c in list_children(db, parent)}
    owned = (
        select(ChildRequest)
        .join(Child, Child.child_id == ChildRequest.child_id)
        .where(Child.parent_id == parent.parent_id)
    )
    newest_first = (ChildRequest.created_at.desc(), ChildRequest.request_id)
    pending_value = RequestStatus.PENDING.value
    pending = db.scalars(
        owned.where(ChildRequest.status == pending_value).order_by(*newest_first)
    ).all()
    decided = db.scalars(
        owned.where(ChildRequest.status != pending_value)
        .order_by(*newest_first)
        .limit(REQUEST_HISTORY_LIMIT)
    ).all()
    return {
        "has_children": bool(names),
        "history_limit": REQUEST_HISTORY_LIMIT,
        "pending": build_decision_rows(db, [request_dict(r) for r in pending], names),
        "decided": build_decision_rows(db, [request_dict(r) for r in decided], names),
    }


@router.get("/requests", response_class=HTMLResponse, response_model=None)
def requests_page(request: Request, db: DbDep) -> Response:
    """Child requests: pending ones with decision controls, then recent decided ones."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    context = build_requests_context(db, parent)
    context.update({"parent": parent, "title": "Yêu cầu"})
    return render(request, "requests.html", context)


@router.get("/partials/requests", response_class=HTMLResponse, response_model=None)
def requests_partial(request: Request, db: DbDep) -> Response:
    """The request list fragment, loaded by the "Làm mới" button through HTMX."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        response = Response(status_code=401, headers={"HX-Redirect": "/login"})
        return apply_security_headers(response)
    context = build_requests_context(db, parent)
    context["parent"] = parent
    return render(request, "partials/requests.html", context)

AUDIT_DEFAULT_TIMEZONE: Final[str] = "Asia/Ho_Chi_Minh"
AUDIT_TIME_FORMAT: Final[str] = "%d/%m/%Y %H:%M:%S"
AUDIT_PAGE_CAP: Final[int] = 10**18
AUDIT_ACTOR_LABELS: Final[dict[str, str]] = {
    "parent": "Phụ huynh",
    "device": "Thiết bị",
    "system": "Hệ thống",
}
AUDIT_TARGET_LABELS: Final[dict[str, str]] = {
    "parent": "Tài khoản phụ huynh",
    "child": "Hồ sơ của trẻ",
    "device": "Thiết bị",
    "policy": "Chính sách",
}
AUDIT_ACTION_LABELS: Final[dict[str, str]] = {
    "register": "Đăng ký tài khoản",
    "login_success": "Đăng nhập thành công",
    "login_failed": "Đăng nhập thất bại",
    "logout": "Đăng xuất",
    "consent_pairing_code_created": "Đồng ý và tạo mã ghép nối",
    "device_enrolled": "Thiết bị được ghép nối",
    "device_revoked": "Thu hồi thiết bị",
    "command_issued": "Gửi lệnh tới thiết bị",
    "request_decided": "Quyết định yêu cầu của trẻ",
    "policy_created": "Tạo chính sách",
    "policy_updated": "Cập nhật chính sách",
    "policy_reissued": "Gia hạn chính sách",
    "purge_denied": "Từ chối yêu cầu xóa dữ liệu",
    "child_data_purged": "Đã xóa dữ liệu hoạt động của trẻ",
}


def parse_audit_page(raw: str | None) -> int:
    """Positive ASCII integer -> that page; anything else -> 1 (huge values are capped)."""
    if raw is None or not (raw.isascii() and raw.isdigit()):
        return 1
    digits = raw.lstrip("0")
    if not digits:
        return 1
    if len(digits) > 18:
        return AUDIT_PAGE_CAP
    return int(digits)


def audit_timezone(db: Session, parent: Parent) -> str:
    """Timezone of the first child's latest policy, else Asia/Ho_Chi_Minh."""
    children = list_children(db, parent)
    if not children:
        return AUDIT_DEFAULT_TIMEZONE
    row = get_latest_policy(db, children[0]["child_id"])
    if row is None:
        return AUDIT_DEFAULT_TIMEZONE
    name = policy_dict(row).get("timezone")
    if isinstance(name, str):
        try:
            ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError, TypeError, OSError):
            return AUDIT_DEFAULT_TIMEZONE
        return name
    return AUDIT_DEFAULT_TIMEZONE


def format_audit_json(raw: str | None) -> str | None:
    """Indented JSON text (ensure_ascii=False); None when the value is null/absent."""
    if raw is None:
        return None
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        return raw
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=False, indent=2)


def build_audit_rows(items: list[dict[str, Any]], tz_name: str) -> list[dict[str, Any]]:
    """Display rows for the audit page (labels, local time, formatted JSON)."""
    zone: tzinfo
    try:
        zone = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError, OSError):
        zone = timezone.utc
    rows: list[dict[str, Any]] = []
    for item in items:
        try:
            when = datetime.fromtimestamp(item["ts"] // 1000, tz=zone).strftime(
                AUDIT_TIME_FORMAT
            )
        except (OverflowError, OSError, ValueError):
            when = "—"
        rows.append(
            {
                "id": item["id"],
                "time": when,
                "actor_label": AUDIT_ACTOR_LABELS.get(item["actor_type"], item["actor_type"]),
                "action": item["action"],
                "action_label": AUDIT_ACTION_LABELS.get(item["action"], item["action"]),
                "target_label": AUDIT_TARGET_LABELS.get(item["target_type"], item["target_type"]),
                "ip": item.get("ip") or "",
                "old_json": format_audit_json(item.get("old_value_json")),
                "new_json": format_audit_json(item.get("new_value_json")),
            }
        )
    return rows


@router.get("/audit", response_class=HTMLResponse, response_model=None)
def audit_page(request: Request, db: DbDep, page: str | None = None) -> Response:
    """Parent audit log: read only, 50 rows per page, newest first."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    data = audit_view.list_parent_audit(
        db, parent_id=parent.parent_id, page=parse_audit_page(page)
    )
    tz_name = audit_timezone(db, parent)
    current, pages = data["page"], data["pages"]
    return render(
        request,
        "audit.html",
        {
            "parent": parent,
            "title": "Nhật ký",
            "items": build_audit_rows(data["items"], tz_name),
            "total": data["total"],
            "page": current,
            "pages": pages,
            "timezone": tz_name,
            "prev_page": min(current - 1, pages) if current > 1 else None,
            "next_page": current + 1 if current < pages else None,
        },
    )


def resolve_child_session_or_none(
    request: Request, db: Session, settings: Settings
) -> cv.ChildSession | None:
    """Return the active child-view session from ``ogk_child_view``, or None."""
    cookie = request.cookies.get(cv.CHILD_COOKIE_NAME)
    try:
        return cv.resolve_session(db, settings.token_secret, cookie, clock.now_ms())
    except ApiError:
        return None


@router.get("/child", response_class=HTMLResponse, response_model=None)
def child_today_page(
    request: Request,
    db: DbDep,
    settings: SettingsDep,
    period: str | None = None,
    date: str | None = None,
) -> Response:
    """Child-view Today/Week summary page; 401 when session is missing or revoked."""
    session = resolve_child_session_or_none(request, db, settings)
    if session is None:
        return render(
            request,
            "child/no_session.html",
            {"title": "Mở lại từ khay hệ thống"},
            status_code=401,
        )
    parsed = parse_report_query(period, date)
    if parsed is None:
        return render(
            request,
            "child/no_session.html",
            {"title": "Dữ liệu không hợp lệ", "custom_message": INVALID_REPORT_MESSAGE},
            status_code=422,
        )
    parsed_period, parsed_date = parsed
    now = clock.now_ms()
    me = cv.child_me(db, session.child_id)
    summary = cv.summary_view(
        db,
        child_id=session.child_id,
        period=parsed_period,
        date=parsed_date,
        now_ms=now,
    )
    req_page = cv.requests_view(db, child_id=session.child_id, limit=20, offset=0)
    devices = [
        {
            "device_name": d["device_name"],
            "online": (
                d["last_seen_at"] is not None
                and (now - d["last_seen_at"]) < CONNECTED_WINDOW_MS
            ),
            "quota_text": (
                format_duration(d["quota_used_sec"])
                if d["quota_used_sec"] is not None
                else "Chưa có dữ liệu"
            ),
            "locked": d["locked"],
        }
        for d in summary["devices"]
    ]
    context: dict[str, Any] = {
        "title": "Hôm nay em đã dùng gì",
        "active_nav": "today",
        "display_name": me["display_name"],
        "timezone": me["timezone"],
        "period": parsed_period,
        "from_date_vi": format_date_vi(summary["from_date"]),
        "to_date_vi": format_date_vi(summary["to_date"]),
        "total_usage_text": format_duration(sum(d["usage_sec"] for d in summary["days"])),
        "chart_bars": build_chart(summary["days"]),
        "top_apps": [
            {
                "subject": x["subject"],
                "duration_text": format_duration(x["duration_sec"]),
            }
            for x in summary["top_apps"]
        ],
        "top_domains": summary["top_domains"],
        "blocked_apps": summary["blocked"]["apps"],
        "blocked_domains": summary["blocked"]["domains"],
        "devices": devices,
        "requests": build_request_rows(req_page["items"], me["timezone"]),
    }
    return render(request, "child/today.html", context, status_code=200)

CHILD_CHANGES_PAGE_SIZE: Final[int] = 20
CHILD_CHANGE_ACTION_LABELS: Final[dict[str, str]] = {
    "policy_created": "Tạo bộ quy tắc ban đầu",
    "policy_updated": "Cập nhật quy tắc",
}


def _resolve_child_zone(tz_name: str) -> tzinfo:
    """Resolve a timezone name to a tzinfo, falling back to UTC."""
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError, OSError):
        return timezone.utc


def build_child_change_rows(
    items: list[dict[str, Any]], tz_name: str
) -> list[dict[str, Any]]:
    """Format child changelog items for display in the child's local timezone."""
    zone = _resolve_child_zone(tz_name)
    rows: list[dict[str, Any]] = []
    for item in items:
        try:
            when_text = datetime.fromtimestamp(item["ts"] // 1000, tz=zone).strftime(
                AUDIT_TIME_FORMAT
            )
        except (OverflowError, OSError, ValueError):
            when_text = "—"
        old_val = item.get("old")
        new_val = item.get("new")
        rows.append(
            {
                "time_text": when_text,
                "actor_label": item["actor_label"],
                "action_label": CHILD_CHANGE_ACTION_LABELS.get(item["action"], item["action"]),
                "ip_text": item.get("ip") or "Đã ẩn sau 90 ngày",
                "old_text": (
                    json.dumps(old_val, ensure_ascii=False, indent=2)
                    if old_val is not None
                    else None
                ),
                "new_text": (
                    json.dumps(new_val, ensure_ascii=False, indent=2)
                    if new_val is not None
                    else None
                ),
            }
        )
    return rows


@router.get("/child/rules", response_class=HTMLResponse, response_model=None)
def child_rules_page(request: Request, db: DbDep, settings: SettingsDep) -> Response:
    """Child-view read-only rules page; 401 when session is missing or revoked."""
    session = resolve_child_session_or_none(request, db, settings)
    if session is None:
        return render(
            request,
            "child/no_session.html",
            {"title": "Mở lại từ khay hệ thống"},
            status_code=401,
        )
    me = cv.child_me(db, session.child_id)
    pol = cv.policy_view(db, session.child_id)
    time_cfg = pol["time"]
    apps_cfg = pol["apps"]
    app_mode = apps_cfg["mode"]
    app_mode_label = (
        "Chặn các ứng dụng trong danh sách"
        if app_mode == "blocklist"
        else "Chỉ cho phép các ứng dụng trong danh sách"
    )
    safesearch_val = (
        pol["web"]["safesearch"]
        if isinstance(pol.get("web"), dict) and "safesearch" in pol["web"]
        else pol.get("safesearch", True)
    )
    context: dict[str, Any] = {
        "title": "Quy tắc của em",
        "active_nav": "rules",
        "display_name": me["display_name"],
        "timezone": pol["timezone"],
        "version": pol["version"],
        "weekday_quota_text": format_duration(time_cfg["daily_quota_min"]["weekday"] * 60),
        "weekend_quota_text": format_duration(time_cfg["daily_quota_min"]["weekend"] * 60),
        "grace_sec": time_cfg["grace_sec"],
        "idle_timeout_min": time_cfg["idle_timeout_sec"] // 60,
        "group_budgets": [
            {
                "category": k,
                "label": CATEGORY_LABELS.get(k, k),
                "budget_text": format_duration(v * 60),
            }
            for k, v in time_cfg["group_budget_min"].items()
        ],
        "schedule_rows": build_schedule_rows(time_cfg["schedule"]),
        "time_days": TIME_DAYS,
        "app_mode": app_mode,
        "app_mode_label": app_mode_label,
        "app_rules": [
            {
                "name": r["name"],
                "category_label": CATEGORY_LABELS.get(r["category"], r["category"]),
                "action_label": ACTION_LABELS.get(r["action"], r["action"]),
                "source_label": "Phụ huynh" if r["source"] == "parent" else "Mặc định",
            }
            for r in apps_cfg["rules"]
        ],
        "category_rules": [
            {
                "category": k,
                "label": CATEGORY_LABELS.get(k, k),
                "action": v,
                "action_label": ACTION_LABELS.get(v, v),
            }
            for k, v in pol["category_actions"].items()
        ],
        "safesearch": bool(safesearch_val),
        "parent_domains": [
            {
                "domain": d["domain"],
                "category_label": CATEGORY_LABELS.get(d["category"], d["category"]),
                "action_label": ACTION_LABELS.get(d["action"], d["action"]),
                "subdomains": bool(d["subdomains"]),
            }
            for d in pol["parent_domains"]
        ],
        "fixed_exempt_hosts": list(ALWAYS_ALLOWED_FIXED),
        "parent_always_allow": list(pol["always_allow"]),
    }
    return render(request, "child/rules.html", context, status_code=200)


@router.get("/child/changes", response_class=HTMLResponse, response_model=None)
def child_changes_page(
    request: Request,
    db: DbDep,
    settings: SettingsDep,
    page: str | None = None,
) -> Response:
    """Child-view policy changelog page; 401 when session is missing or revoked."""
    session = resolve_child_session_or_none(request, db, settings)
    if session is None:
        return render(
            request,
            "child/no_session.html",
            {"title": "Mở lại từ khay hệ thống"},
            status_code=401,
        )
    current_page = parse_audit_page(page)
    offset = min((current_page - 1) * CHILD_CHANGES_PAGE_SIZE, 2**63 - 1)
    me = cv.child_me(db, session.child_id)
    data = cv.changelog_page(
        db,
        child_id=session.child_id,
        limit=CHILD_CHANGES_PAGE_SIZE,
        offset=offset,
    )
    total = data["total"]
    total_pages = max(1, (total + CHILD_CHANGES_PAGE_SIZE - 1) // CHILD_CHANGES_PAGE_SIZE)
    has_prev = current_page > 1
    has_next = (offset + len(data["items"])) < total
    context: dict[str, Any] = {
        "title": "Lịch sử thay đổi",
        "active_nav": "changes",
        "display_name": me["display_name"],
        "timezone": me["timezone"],
        "items": build_child_change_rows(data["items"], me["timezone"]),
        "total": total,
        "current_page": current_page,
        "total_pages": total_pages,
        "has_prev": has_prev,
        "has_next": has_next,
    }
    return render(request, "child/changes.html", context, status_code=200)