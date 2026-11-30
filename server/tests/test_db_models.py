"""Offline tests for the server's SQLAlchemy models (in-memory SQLite)."""

import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import SessionLocal, create_all, get_session, make_engine
from app.models import (
    ACTOR_TYPES,
    AuditLog,
    Base,
    Child,
    ChildRequest,
    CommandRow,
    Device,
    EventRow,
    Parent,
    PolicyRow,
)
from common.models import (
    CommandStatus,
    CommandType,
    EventType,
    RequestKind,
    RequestStatus,
    Role,
)
from common.models import Event as WireEvent

NOW = 1_795_000_000_000

EXPECTED_COLUMNS: dict[str, set[str]] = {
    "parents": {
        "parent_id", "email", "password_hash", "role", "failed_login_count",
        "locked_until", "totp_secret_enc", "created_at",
    },
    "children": {"child_id", "parent_id", "display_name", "age_group", "created_at"},
    "devices": {
        "device_id", "child_id", "parent_id", "device_name", "fingerprint_hash",
        "secret_hash", "enrolled_at", "last_seen_at", "last_policy_version_seen",
        "revoked_at", "quota_used_sec", "locked", "agent_version",
    },
    "pairing_codes": {"code_hash", "parent_id", "child_id", "expires_at", "used_at"},
    "refresh_tokens": {"token_hash", "device_id", "issued_at", "expires_at", "revoked_at"},
    "web_sessions": {"session_hash", "parent_id", "created_at", "expires_at", "revoked_at"},
    "policies": {"policy_id", "child_id", "version", "body_json", "created_at", "created_by"},
    "events": {"id", "ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"},
    "ingested_batches": {"batch_id", "device_id", "content_hash", "event_count", "received_at"},
    "commands": {
        "command_id", "device_id", "type", "status", "issued_by", "issued_at",
        "expires_at", "delivered_at", "applied_at", "body_json",
    },
    "child_requests": {
        "request_id", "child_id", "device_id", "kind", "subject", "status",
        "created_at", "decided_at", "decided_by", "response_note",
    },
    "audit_log": {
        "id", "ts", "actor_type", "actor_id", "ip", "action", "target_type",
        "target_id", "old_value_json", "new_value_json",
    },
}


def uid() -> str:
    return str(uuid.uuid4())


@dataclass(frozen=True)
class Graph:
    parent_id: str
    child_id: str
    device_id: str
    policy_id: int


@pytest.fixture
def engine() -> Iterator[Engine]:
    eng = make_engine("sqlite:///:memory:")
    create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    with Session(engine) as s:
        yield s


@pytest.fixture
def graph(session: Session) -> Graph:
    parent_id, child_id, device_id = uid(), uid(), uid()
    session.add(
        Parent(
            parent_id=parent_id, email=f"{uid()}@example.test", password_hash="h",
            role="parent", created_at=NOW,
        )
    )
    session.flush()
    session.add(
        Child(child_id=child_id, parent_id=parent_id, display_name="Kid", created_at=NOW)
    )
    session.flush()
    policy = PolicyRow(
        child_id=child_id, version=1, body_json="{}", created_at=NOW, created_by=parent_id
    )
    session.add_all(
        [
            Device(
                device_id=device_id, child_id=child_id, parent_id=parent_id,
                device_name="pc", fingerprint_hash="f", secret_hash="s", enrolled_at=NOW,
            ),
            policy,
        ]
    )
    session.commit()
    return Graph(parent_id, child_id, device_id, policy.policy_id)


# --------------------------------------------------------------------------- #
# Schema shape
# --------------------------------------------------------------------------- #


def test_create_all_creates_exactly_the_expected_tables(engine: Engine) -> None:
    assert set(inspect(engine).get_table_names()) == set(EXPECTED_COLUMNS)
    assert set(Base.metadata.tables) == set(EXPECTED_COLUMNS)


@pytest.mark.parametrize("table", sorted(EXPECTED_COLUMNS))
def test_every_table_has_exactly_the_specified_columns(engine: Engine, table: str) -> None:
    columns = {c["name"] for c in inspect(engine).get_columns(table)}
    assert columns == EXPECTED_COLUMNS[table]


def test_events_has_exactly_the_7_contract_columns_plus_id(engine: Engine) -> None:
    columns = {c["name"] for c in inspect(engine).get_columns("events")}
    assert columns == set(WireEvent.model_fields) | {"id"}
    assert len(WireEvent.model_fields) == 7


def test_events_indexes(engine: Engine) -> None:
    indexed = {tuple(ix["column_names"]) for ix in inspect(engine).get_indexes("events")}
    assert ("child_id", "ts") in indexed
    assert ("device_id", "ts") in indexed
    assert ("child_id", "type", "ts") in indexed


# --------------------------------------------------------------------------- #
# Engine pragmas
# --------------------------------------------------------------------------- #


def test_foreign_keys_pragma_is_on(engine: Engine) -> None:
    with engine.connect() as conn:
        assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1


def test_wal_journal_mode_on_file_database(tmp_path: Path) -> None:
    eng = make_engine(f"sqlite:///{tmp_path / 'wal.db'}")
    try:
        with eng.connect() as conn:
            assert str(conn.exec_driver_sql("PRAGMA journal_mode").scalar()).lower() == "wal"
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
    finally:
        eng.dispose()


def test_make_engine_rejects_non_sqlite_urls() -> None:
    with pytest.raises(ValueError):
        make_engine("postgresql://localhost/db")


def test_get_session_yields_working_session_and_closes_it(engine: Engine) -> None:
    original = SessionLocal.kw.get("bind")
    SessionLocal.configure(bind=engine)
    try:
        gen = get_session()
        s = next(gen)
        assert s.execute(text("SELECT 1")).scalar() == 1
        with pytest.raises(StopIteration):
            next(gen)
        assert not s.in_transaction()
    finally:
        SessionLocal.configure(bind=original)


# --------------------------------------------------------------------------- #
# Constraints
# --------------------------------------------------------------------------- #


def test_foreign_key_insert_is_enforced(session: Session) -> None:
    session.add(Child(child_id=uid(), parent_id=uid(), display_name="x", created_at=NOW))
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        session.flush()
    session.rollback()


def test_foreign_key_delete_is_enforced(session: Session, graph: Graph) -> None:
    session.delete(session.get(Parent, graph.parent_id))
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        session.flush()
    session.rollback()


def test_event_policy_id_must_reference_existing_policy(session: Session, graph: Graph) -> None:
    session.add(
        EventRow(
            ts=NOW, device_id=graph.device_id, child_id=graph.child_id,
            type="app_start", subject="a.exe", duration_sec=0, policy_id=graph.policy_id + 999,
        )
    )
    with pytest.raises(IntegrityError, match="FOREIGN KEY"):
        session.flush()
    session.rollback()


def test_unique_child_id_version(session: Session, graph: Graph) -> None:
    session.add(
        PolicyRow(
            child_id=graph.child_id, version=1, body_json="{}", created_at=NOW,
            created_by=graph.parent_id,
        )
    )
    with pytest.raises(IntegrityError, match="UNIQUE"):
        session.flush()
    session.rollback()

    # A different version for the same child is fine.
    session.add(
        PolicyRow(
            child_id=graph.child_id, version=2, body_json="{}", created_at=NOW,
            created_by=graph.parent_id,
        )
    )
    session.flush()


def test_policy_id_is_autoincrement_and_increasing(session: Session, graph: Graph) -> None:
    second = PolicyRow(
        child_id=graph.child_id, version=2, body_json="{}", created_at=NOW,
        created_by=graph.parent_id,
    )
    session.add(second)
    session.flush()
    assert second.policy_id > graph.policy_id


def test_parent_email_is_unique(session: Session, graph: Graph) -> None:
    existing = session.get(Parent, graph.parent_id)
    assert existing is not None
    session.add(
        Parent(
            parent_id=uid(), email=existing.email, password_hash="h", role="admin",
            created_at=NOW,
        )
    )
    with pytest.raises(IntegrityError, match="UNIQUE"):
        session.flush()
    session.rollback()


def test_policy_version_must_be_positive(session: Session, graph: Graph) -> None:
    session.add(
        PolicyRow(
            child_id=graph.child_id, version=0, body_json="{}", created_at=NOW,
            created_by=graph.parent_id,
        )
    )
    with pytest.raises(IntegrityError, match="ck_policies_version_positive"):
        session.flush()
    session.rollback()


def test_event_duration_must_not_be_negative(session: Session, graph: Graph) -> None:
    session.add(
        EventRow(
            ts=NOW, device_id=graph.device_id, child_id=graph.child_id, type="app_stop",
            subject="a.exe", duration_sec=-1, policy_id=graph.policy_id,
        )
    )
    with pytest.raises(IntegrityError, match="ck_events_duration_sec_non_negative"):
        session.flush()
    session.rollback()


def _parent(_: Graph, v: str) -> Parent:
    return Parent(
        parent_id=uid(), email=f"{uid()}@example.test", password_hash="h", role=v,
        created_at=NOW,
    )


def _event(g: Graph, v: str) -> EventRow:
    return EventRow(
        ts=NOW, device_id=g.device_id, child_id=g.child_id, type=v, subject=None,
        duration_sec=0, policy_id=g.policy_id,
    )


def _command(g: Graph, *, type_: str = "lock_now", status: str = "pending") -> CommandRow:
    return CommandRow(
        command_id=uid(), device_id=g.device_id, type=type_, status=status,
        issued_by=g.parent_id, issued_at=NOW, expires_at=NOW + 1, body_json="{}",
    )


def _request(g: Graph, *, kind: str = "more_time", status: str = "pending") -> ChildRequest:
    return ChildRequest(
        request_id=uid(), child_id=g.child_id, device_id=g.device_id, kind=kind,
        subject=None, status=status, created_at=NOW,
    )


def _audit(_: Graph, v: str) -> AuditLog:
    return AuditLog(
        ts=NOW, actor_type=v, actor_id="x", action="a", target_type="t", target_id="id"
    )


# (constraint name, allowed values, row factory taking (graph, value))
ENUM_CASES: list[tuple[str, list[str], Callable[[Graph, str], object]]] = [
    ("ck_parents_role", [m.value for m in Role], _parent),
    ("ck_events_type", [m.value for m in EventType], _event),
    ("ck_commands_type", [m.value for m in CommandType], lambda g, v: _command(g, type_=v)),
    ("ck_commands_status", [m.value for m in CommandStatus], lambda g, v: _command(g, status=v)),
    ("ck_child_requests_kind", [m.value for m in RequestKind], lambda g, v: _request(g, kind=v)),
    (
        "ck_child_requests_status",
        [m.value for m in RequestStatus],
        lambda g, v: _request(g, status=v),
    ),
    ("ck_audit_log_actor_type", list(ACTOR_TYPES), _audit),
]


@pytest.mark.parametrize(
    ("constraint", "values", "factory"), ENUM_CASES, ids=[c[0] for c in ENUM_CASES]
)
def test_enum_check_constraints_accept_all_values_and_reject_others(
    session: Session,
    graph: Graph,
    constraint: str,
    values: list[str],
    factory: Callable[[Graph, str], object],
) -> None:
    for value in values:
        session.add(factory(graph, value))
    session.flush()  # every legal value is accepted

    session.add(factory(graph, "bogus_value"))
    with pytest.raises(IntegrityError, match=constraint):
        session.flush()
    session.rollback()


# --------------------------------------------------------------------------- #
# Defaults and relationships
# --------------------------------------------------------------------------- #


def test_defaults(session: Session, graph: Graph) -> None:
    parent = session.get(Parent, graph.parent_id)
    child = session.get(Child, graph.child_id)
    assert parent is not None and child is not None
    assert parent.failed_login_count == 0
    assert parent.locked_until is None
    assert parent.totp_secret_enc is None
    assert child.age_group == "6_11"


def test_relationships_support_idor_safe_traversal(session: Session, graph: Graph) -> None:
    device = session.get(Device, graph.device_id)
    assert device is not None
    assert device.child.child_id == graph.child_id
    assert device.child.parent.parent_id == graph.parent_id