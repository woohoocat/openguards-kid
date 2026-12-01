"""FastAPI application factory (CONTRACT §8).

Run with: ``uvicorn app.main:create_app --factory``
"""

from __future__ import annotations

import importlib
import pkgutil

from fastapi import APIRouter, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import routers
from app.config import Settings, get_settings
from app.db import create_all, make_engine
from app.deps import (
    ApiError,
    api_error_handler,
    http_error_handler,
    validation_error_handler,
)
from app.security import RateLimiter
from app.web import pages

API_PREFIX = "/api/v1"


def _mount_routers(app: FastAPI) -> None:
    """Import every module in ``app.routers`` that defines ``router`` and mount it."""
    for info in sorted(pkgutil.iter_modules(routers.__path__), key=lambda m: m.name):
        module = importlib.import_module(f"{routers.__name__}.{info.name}")
        router = getattr(module, "router", None)
        if isinstance(router, APIRouter):
            app.include_router(router, prefix=API_PREFIX)


def create_app(settings: Settings | None = None, engine: Engine | None = None) -> FastAPI:
    """Build the application. There is deliberately no module-level ``app``."""
    cfg = settings if settings is not None else get_settings()
    eng = engine if engine is not None else make_engine(cfg.db_url)
    create_all(eng)

    app = FastAPI(title="OpenGuard Kids server")
    app.state.settings = cfg
    app.state.engine = eng
    app.state.session_factory = sessionmaker[Session](bind=eng, expire_on_commit=False)
    app.state.limiters = {
        "login": RateLimiter(*cfg.login_rate),
        "enroll": RateLimiter(*cfg.enroll_rate),
    }

    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)

    _mount_routers(app)
    app.include_router(pages.router)
    app.mount("/static", StaticFiles(directory=pages.STATIC_DIR), name="static")
    return app