"""Child-view endpoints (CONTRACT 7S3, 7S8).

Read-only. The child session cookie ``ogk_child_view`` is the ONLY credential
read here (never the parent cookie); the child id comes only from it.
server/app/routers/child_view.py
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import RedirectResponse

from app import clock
from app.deps import ApiError, DbSession, SettingsDep, get_current_device
from app.models.tables import Device
from app.services import child_view as cv

router = APIRouter(prefix="/child-view", tags=["child-view"])

_NO_STORE = "no-store"


def get_child_session(request: Request, db: DbSession, settings: SettingsDep) -> cv.ChildSession:
    """Verify the child cookie and re-check the device (exists, same child, not revoked)."""
    return cv.resolve_session(
        db, settings.token_secret, request.cookies.get(cv.CHILD_COOKIE_NAME), clock.now_ms()
    )


ChildSessionDep = Annotated[cv.ChildSession, Depends(get_child_session)]


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = _NO_STORE


@router.post("/ticket", status_code=201)
def create_ticket(
    response: Response,
    settings: SettingsDep,
    device: Annotated[Device, Depends(get_current_device)],
) -> dict[str, Any]:
    """[D] One-time ticket URL, valid 60 s."""
    url, expires_at = cv.build_ticket_url(
        device=device,
        secret=settings.token_secret,
        public_base_url=settings.public_base_url,
        now_ms=clock.now_ms(),
    )
    _no_store(response)
    return {"url": url, "expires_at": expires_at}


@router.get("/open")
def open_ticket(
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    ticket: Annotated[str, Query()] = "",
) -> RedirectResponse:
    """[-] Consume the ticket, set the session cookie, redirect to the child page."""
    now = clock.now_ms()
    parsed = cv.parse_ticket(settings.token_secret, ticket, now)
    if parsed is None:
        raise ApiError(401, "invalid_ticket", "The ticket is invalid, expired or already used.")
    if not cv.get_nonce_store(request.app).consume(parsed.nonce, parsed.exp, now):
        raise ApiError(401, "invalid_ticket", "The ticket is invalid, expired or already used.")
    if not cv.device_is_active(db, parsed.child_id, parsed.device_id):
        raise ApiError(401, "invalid_ticket", "The ticket is invalid, expired or already used.")

    cookie_value, max_age = cv.create_session_cookie(settings.token_secret, parsed, now)
    response = RedirectResponse(url=cv.CHILD_PAGE_PATH, status_code=303)
    response.set_cookie(
        key=cv.CHILD_COOKIE_NAME,
        value=cookie_value,
        max_age=max_age,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )
    response.headers["Cache-Control"] = _NO_STORE
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@router.get("/me", dependencies=[Depends(_no_store)])
def child_me(db: DbSession, session: ChildSessionDep) -> dict[str, Any]:
    """Display name and timezone of the session's child."""
    return cv.child_me(db, session.child_id)


@router.get("/reports/summary", dependencies=[Depends(_no_store)])
def child_report_summary(
    db: DbSession,
    session: ChildSessionDep,
    period: Literal["day", "week"] = "day",
    date: str | None = None,
) -> dict[str, Any]:
    """Daily or weekly usage summary (7S7 shape, reduced ``devices`` items)."""
    return cv.summary_view(
        db, child_id=session.child_id, period=period, date=date, now_ms=clock.now_ms()
    )


@router.get("/reports/requests", dependencies=[Depends(_no_store)])
def child_report_requests(
    db: DbSession,
    session: ChildSessionDep,
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """Paged request history of the session's child."""
    return cv.requests_view(db, child_id=session.child_id, limit=limit, offset=offset)


@router.get("/policy", dependencies=[Depends(_no_store)])
def child_policy(db: DbSession, session: ChildSessionDep) -> dict[str, Any]:
    """The latest policy as shown to the child."""
    return cv.policy_view(db, session.child_id)


@router.get("/changelog", dependencies=[Depends(_no_store)])
def child_changelog(
    db: DbSession,
    session: ChildSessionDep,
    limit: int = 20,
    offset: int = 0,
) -> dict[str, Any]:
    """policy_created / policy_updated entries of the session's child, newest first."""
    return cv.changelog_page(db, child_id=session.child_id, limit=limit, offset=offset)