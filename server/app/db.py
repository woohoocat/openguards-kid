"""Engine and session plumbing for the OpenGuard Kids server.

SQLite only (CONTRACT section 0): WAL journal and ``foreign_keys=ON`` are applied
on EVERY new DBAPI connection, not just the first one.
"""

from collections.abc import Iterator
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.tables import Base

__all__ = [
    "DEFAULT_DATABASE_URL",
    "SessionLocal",
    "create_all",
    "get_session",
    "make_engine",
]

DEFAULT_DATABASE_URL = "sqlite:///./ogk.db"


def _set_sqlite_pragmas(dbapi_connection: Any, connection_record: Any) -> None:
    """Connect-event hook: PRAGMAs must run outside of a transaction."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


def make_engine(url: str = DEFAULT_DATABASE_URL) -> Engine:
    """Create a SQLite engine with WAL and foreign key enforcement on every connection.

    In-memory URLs use a StaticPool so that every session sees the same database.
    """
    parsed = make_url(url)
    if parsed.get_backend_name() != "sqlite":
        raise ValueError("only SQLite URLs are supported")
    kwargs: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
    if parsed.database in (None, "", ":memory:"):
        kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)
    event.listen(engine, "connect", _set_sqlite_pragmas)
    return engine


# Bound to the default engine (connects lazily, so importing creates no file).
# Re-bind with ``SessionLocal.configure(bind=engine)`` to use another engine.
SessionLocal: sessionmaker[Session] = sessionmaker(
    bind=make_engine(), expire_on_commit=False
)


def get_session() -> Iterator[Session]:
    """FastAPI-style dependency: yield a session and always close it.

    Committing is the caller's responsibility.
    """
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def create_all(engine: Engine) -> None:
    """Create every table (no migrations; Alembic is out of scope)."""
    Base.metadata.create_all(engine)