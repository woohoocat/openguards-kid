"""Dashboard pages: shared templates, session helper and security headers (CONTRACT 7S9).

Pages live outside the ``/api/v1`` prefix. They only read the session; every
write goes through the JSON API (see ``dashboard/static/app.js``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.deps import ApiError, get_current_parent, get_current_session, get_db
from app.models import Parent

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

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(include_in_schema=False)

DbDep = Annotated[Session, Depends(get_db)]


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


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: DbDep) -> HTMLResponse:
    """Login and register forms; the JS in app.js talks to the JSON API."""
    parent = current_parent_or_none(request, db)
    return render(request, "login.html", {"parent": parent, "title": "Đăng nhập"})


@router.get("/", response_class=HTMLResponse, response_model=None)
def index_page(request: Request, db: DbDep) -> Response:
    """Overview placeholder (a later task replaces the body)."""
    parent = current_parent_or_none(request, db)
    if parent is None:
        return redirect_to_login()
    return render(request, "base.html", {"parent": parent, "title": "Tổng quan"})