"""SQLAlchemy 2.x typed models for the OpenGuard Kids server (CONTRACT v1.1).

Conventions (task spec):
* UUID keys are ``String(36)``; timestamps are ``BigInteger`` epoch milliseconds.
* Enum columns are plain ``String`` with a named ``CheckConstraint`` listing the
  values of the enum imported from ``common.models`` (never redefined here).
* JSON blobs are ``Text``. ``body_json`` of policies/commands holds the exact
  signed text and must be stored and served verbatim (CONTRACT section 7).
* Metadata only: ``events`` has exactly the 7 contract fields plus a surrogate id.
"""

from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from common.models import (
    CommandStatus,
    CommandType,
    EventType,
    RequestKind,
    RequestStatus,
    Role,
)

__all__ = [
    "ACTOR_TYPES",
    "AuditLog",
    "Base",
    "Child",
    "ChildRequest",
    "CommandRow",
    "Device",
    "EventRow",
    "IngestedBatch",
    "PairingCode",
    "Parent",
    "PolicyRow",
    "RefreshToken",
    "WebSession",
]

# audit_log.actor_type is not a CONTRACT enum; the task spec lists these values.
ACTOR_TYPES: tuple[str, ...] = ("parent", "child", "device", "system")


class Base(DeclarativeBase):
    """Declarative base for all server tables."""


def _in_list(values: "list[str] | tuple[str, ...]") -> str:
    return ", ".join(f"'{v}'" for v in values)


def _enum_check(column: str, enum_cls: type[StrEnum], name: str) -> CheckConstraint:
    """CHECK (<column> IN (<all enum values>)) with an explicit constraint name."""
    return CheckConstraint(
        f"{column} IN ({_in_list([m.value for m in enum_cls])})", name=name
    )


def _uuid_pk() -> Mapped[str]:
    return mapped_column(String(36), primary_key=True)


# --------------------------------------------------------------------------- #
# Accounts
# --------------------------------------------------------------------------- #


class Parent(Base):
    __tablename__ = "parents"
    __table_args__ = (_enum_check("role", Role, "ck_parents_role"),)

    parent_id: Mapped[str] = _uuid_pk()
    email: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    locked_until: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class Child(Base):
    __tablename__ = "children"

    child_id: Mapped[str] = _uuid_pk()
    parent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=False
    )
    display_name: Mapped[str] = mapped_column(String, nullable=False)
    age_group: Mapped[str] = mapped_column(
        String, nullable=False, default="6_11", server_default="6_11"
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)

    # Needed for IDOR-safe queries: child -> owning parent.
    parent: Mapped["Parent"] = relationship()


class Device(Base):
    __tablename__ = "devices"

    device_id: Mapped[str] = _uuid_pk()
    child_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("children.child_id"), nullable=False
    )
    parent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=False
    )
    device_name: Mapped[str] = mapped_column(String, nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String, nullable=False)
    secret_hash: Mapped[str] = mapped_column(String, nullable=False)
    enrolled_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_seen_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_policy_version_seen: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # Values of the last heartbeat (CONTRACT 7S4, 7S7).
    quota_used_sec: Mapped[int | None] = mapped_column(Integer, nullable=True)
    locked: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String, nullable=True)

    # Needed for IDOR-safe queries: device -> child (-> parent).
    child: Mapped["Child"] = relationship()


# --------------------------------------------------------------------------- #
# Auth material (only hashes are stored)
# --------------------------------------------------------------------------- #


class PairingCode(Base):
    __tablename__ = "pairing_codes"

    code_hash: Mapped[str] = mapped_column(String, primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("children.child_id"), nullable=False
    )
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    token_hash: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.device_id"), nullable=False
    )
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class WebSession(Base):
    __tablename__ = "web_sessions"

    session_hash: Mapped[str] = mapped_column(String, primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=False
    )
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


# --------------------------------------------------------------------------- #
# Policies, events, commands
# --------------------------------------------------------------------------- #


class PolicyRow(Base):
    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("child_id", "version", name="uq_policies_child_id_version"),
        CheckConstraint("version >= 1", name="ck_policies_version_positive"),
        # AUTOINCREMENT: policy_id is a global, never-reused counter (CONTRACT section 1).
        {"sqlite_autoincrement": True},
    )

    policy_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    child_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("children.child_id"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    # The EXACT signed JSON text, exactly as issued (CONTRACT section 7). It must
    # never be re-serialized, parsed-and-dumped, or normalized before storing or
    # serving, because the Ed25519 signature is only valid for these exact bytes.
    # serving, because the Ed25519 signature is only valid for these exact bytes.
    body_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # A parent_id or the literal "system" (CONTRACT 7S6); intentionally no ForeignKey.
    created_by: Mapped[str] = mapped_column(String(36), nullable=False)


class EventRow(Base):
    """Exactly the 7 contract Event fields plus the surrogate ``id``. Nothing else."""

    __tablename__ = "events"
    __table_args__ = (
        _enum_check("type", EventType, "ck_events_type"),
        CheckConstraint("duration_sec >= 0", name="ck_events_duration_sec_non_negative"),
        Index("ix_events_child_id_ts", "child_id", "ts"),
        Index("ix_events_device_id_ts", "device_id", "ts"),
        Index("ix_events_child_id_type_ts", "child_id", "type", "ts"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(BigInteger, nullable=False)
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.device_id"), nullable=False
    )
    child_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("children.child_id"), nullable=False
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    subject: Mapped[str | None] = mapped_column(String, nullable=True)
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("policies.policy_id"), nullable=False
    )


class IngestedBatch(Base):
    """Idempotency ledger: PK batch_id + content_hash (CONTRACT section 2)."""

    __tablename__ = "ingested_batches"

    batch_id: Mapped[str] = _uuid_pk()
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.device_id"), nullable=False
    )
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    received_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class CommandRow(Base):
    __tablename__ = "commands"
    __table_args__ = (
        _enum_check("type", CommandType, "ck_commands_type"),
        _enum_check("status", CommandStatus, "ck_commands_status"),
    )

    command_id: Mapped[str] = _uuid_pk()
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.device_id"), nullable=False
    )
    type: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    issued_by: Mapped[str] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=False
    )
    issued_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    delivered_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    applied_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # The EXACT signed JSON text, exactly as issued (CONTRACT section 7). It must
    # never be re-serialized, parsed-and-dumped, or normalized before storing or
    # serving, because the Ed25519 signature is only valid for these exact bytes.
    body_json: Mapped[str] = mapped_column(Text, nullable=False)


# --------------------------------------------------------------------------- #
# Child requests and audit
# --------------------------------------------------------------------------- #


class ChildRequest(Base):
    __tablename__ = "child_requests"
    __table_args__ = (
        _enum_check("kind", RequestKind, "ck_child_requests_kind"),
        _enum_check("status", RequestStatus, "ck_child_requests_status"),
    )

    request_id: Mapped[str] = _uuid_pk()
    child_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("children.child_id"), nullable=False
    )
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.device_id"), nullable=False
    )
    kind: Mapped[str] = mapped_column(String, nullable=False)
    subject: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    decided_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    decided_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("parents.parent_id"), nullable=True
    )
    response_note: Mapped[str | None] = mapped_column(String, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(
            f"actor_type IN ({_in_list(ACTOR_TYPES)})", name="ck_audit_log_actor_type"
        ),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(BigInteger, nullable=False)
    actor_type: Mapped[str] = mapped_column(String, nullable=False)
    actor_id: Mapped[str] = mapped_column(String, nullable=False)
    ip: Mapped[str | None] = mapped_column(String, nullable=True)
    action: Mapped[str] = mapped_column(String, nullable=False)
    target_type: Mapped[str] = mapped_column(String, nullable=False)
    target_id: Mapped[str] = mapped_column(String, nullable=False)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)