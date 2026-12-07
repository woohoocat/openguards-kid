"""Pydantic v2 wire models for OpenGuard Kids CONTRACT v1.0 (sections 1-4 and 6).

Design notes:
* Every model is ``extra="forbid"`` and ``frozen=True``.
* Every field is required (no defaults), so ``to_wire(Model.model_validate(d)) == d``
  for any valid wire dict ``d``.
* Integers are validated in strict mode: floats, numeric strings and bools are
  rejected (CONTRACT section 5 forbids floats anywhere).
* ``*Body`` models are "everything except ``signature``". The server builds a
  body, signs ``canonical_bytes(to_wire(body))``, then validates as Policy/Command.
* Frozen is shallow: dict-typed fields (category_actions, group_budget_min,
  params) are plain dicts that must be treated as read-only.
"""

import re
import uuid
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    field_validator,
    model_validator,
)

__all__ = [
    "Action",
    "AppRule",
    "AppRules",
    "Category",
    "Command",
    "CommandBody",
    "CommandResult",
    "CommandStatus",
    "CommandType",
    "DailyQuotaMin",
    "DomainRule",
    "Event",
    "EventBatch",
    "EventType",
    "HeartbeatRequest",
    "HeartbeatResponse",
    "LockReason",
    "Policy",
    "PolicyBody",
    "RequestKind",
    "RequestStatus",
    "Role",
    "TimeRules",
    "WebRules",
    "to_wire",
]

# --------------------------------------------------------------------------- #
# Section 1: closed enums
# --------------------------------------------------------------------------- #


class EventType(StrEnum):
    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


class Category(StrEnum):
    EDUCATION = "education"
    ENTERTAINMENT = "entertainment"
    SOCIAL = "social"
    GAMES = "games"
    INAPPROPRIATE = "inappropriate"
    UNCATEGORIZED = "uncategorized"


class Action(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"


class CommandType(StrEnum):
    LOCK_NOW = "lock_now"
    UNLOCK = "unlock"
    ADD_TIME = "add_time"
    PURGE_DATA = "purge_data"


class CommandStatus(StrEnum):
    PENDING = "pending"
    DELIVERED = "delivered"
    APPLIED = "applied"
    REJECTED = "rejected"
    EXPIRED = "expired"


class RequestKind(StrEnum):
    MORE_TIME = "more_time"
    UNBLOCK_SITE = "unblock_site"


class RequestStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


class Role(StrEnum):
    PARENT = "parent"
    ADMIN = "admin"


class LockReason(StrEnum):
    MANUAL = "manual"
    SCHEDULE = "schedule"
    QUOTA = "quota"
    CLOCK_ROLLBACK = "clock_rollback"


# --------------------------------------------------------------------------- #
# Reusable validated types
# --------------------------------------------------------------------------- #


def _normalize_uuid(value: object) -> str:
    """Accept a UUIDv4 in any case; return the lowercase hyphenated form."""
    if isinstance(value, uuid.UUID):
        value = str(value)
    if not isinstance(value, str):
        raise ValueError("UUID must be a string")
    if len(value) != 36:
        raise ValueError("UUID must be in 8-4-4-4-12 hyphenated form")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise ValueError("not a valid UUID") from exc
    canonical = str(parsed)
    if canonical != value.lower():
        raise ValueError("UUID must be in 8-4-4-4-12 hyphenated form")
    if parsed.version != 4:
        raise ValueError("UUID must be version 4")
    return canonical


_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN_RE = re.compile(rf"(?:{_LABEL}\.)+{_LABEL}")


def _validate_domain(value: str) -> str:
    """Syntactic check of a bare lowercase domain (no scheme/path/port/trailing dot)."""
    if value != value.lower():
        raise ValueError("domain must be lowercase")
    if "://" in value or any(c in value for c in "/\\?#@"):
        raise ValueError("domain must not contain a scheme, path, query or credentials")
    if ":" in value:
        raise ValueError("domain must not contain a port")
    if value.endswith("."):
        raise ValueError("domain must not have a trailing dot")
    if len(value) > 253 or not _DOMAIN_RE.fullmatch(value):
        raise ValueError("not a valid domain name")
    if value.rsplit(".", 1)[1].isdigit():
        raise ValueError("domain must not be an IP address")
    return value


_EXE_FORBIDDEN = frozenset('/\\:*?"<>|')


def _validate_exe_name(value: str) -> str:
    """Bare lowercase executable file name, no path."""
    if not value:
        raise ValueError("executable name must not be empty")
    if value != value.lower():
        raise ValueError("executable name must be lowercase")
    if value != value.strip():
        raise ValueError("executable name must not have surrounding whitespace")
    if any(c in _EXE_FORBIDDEN or ord(c) < 32 for c in value):
        raise ValueError("executable name must be a bare file name (no path separators)")
    return value


_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")


def _validate_b64url_nopad(value: str) -> str:
    """base64url WITHOUT padding (format only; length is checked by the crypto layer)."""
    if not _B64URL_RE.fullmatch(value) or len(value) % 4 == 1:
        raise ValueError("must be base64url without padding")
    return value


def _validate_timezone(value: str) -> str:
    try:
        ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise ValueError(f"unknown IANA timezone: {value!r}") from exc
    return value


UuidStr = Annotated[str, BeforeValidator(_normalize_uuid)]
DomainStr = Annotated[str, AfterValidator(_validate_domain)]
ExeName = Annotated[str, AfterValidator(_validate_exe_name)]
Base64UrlNoPad = Annotated[str, AfterValidator(_validate_b64url_nopad)]
Timezone = Annotated[str, AfterValidator(_validate_timezone)]
NonNegInt = Annotated[int, Field(strict=True, ge=0)]
Timestamp = NonNegInt  # Unix epoch milliseconds, UTC
QuotaMin = Annotated[int, Field(strict=True, ge=0, le=1440)]
Sha256Hex = Annotated[
    str, StringConstraints(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
]
ScheduleRow = Annotated[
    str, StringConstraints(min_length=48, max_length=48, pattern=r"^[01]{48}$")
]
RuleSource = Literal["parent", "default"]


class _Wire(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _check_window(issued_at: int, expires_at: int) -> None:
    if expires_at <= issued_at:
        raise ValueError("expires_at must be greater than issued_at")


# --------------------------------------------------------------------------- #
# Section 2: Event / EventBatch
# --------------------------------------------------------------------------- #

_APP_SUBJECT_TYPES = frozenset(
    {EventType.APP_START, EventType.APP_STOP, EventType.BLOCKED_APP}
)
_DOMAIN_SUBJECT_TYPES = frozenset({EventType.DOMAIN_QUERY, EventType.BLOCKED_DOMAIN})
_ZERO_DURATION_TYPES = frozenset(
    {
        EventType.APP_START,
        EventType.DOMAIN_QUERY,
        EventType.BLOCKED_APP,
        EventType.BLOCKED_DOMAIN,
        EventType.LOCKED,
        EventType.UNLOCK_REQUEST,
    }
)
_ALLOWED_WARN_BEFORE_MIN = frozenset({10, 5, 1})
_WARNING_SECONDS = frozenset({600, 300, 60})
_LOCK_REASONS = frozenset(r.value for r in LockReason)


class Event(_Wire):
    """Exactly 7 fields; per-type subject/duration rules from the section 2 table."""

    ts: Timestamp
    device_id: UuidStr
    child_id: UuidStr
    type: EventType
    subject: str | None
    duration_sec: NonNegInt
    policy_id: StrictInt

    @model_validator(mode="after")
    def _check_type_rules(self) -> Self:
        t, subject, duration = self.type, self.subject, self.duration_sec

        if t in _APP_SUBJECT_TYPES:
            if subject is None:
                raise ValueError(f"{t.value}: subject (exe name) is required")
            _validate_exe_name(subject)
        elif t in _DOMAIN_SUBJECT_TYPES:
            if subject is None:
                raise ValueError(f"{t.value}: subject (eTLD+1) is required")
            _validate_domain(subject)
        elif t is EventType.QUOTA_WARNING:
            if subject is not None:
                raise ValueError("quota_warning: subject must be null")
            if duration not in _WARNING_SECONDS:
                raise ValueError("quota_warning: duration_sec must be 600, 300 or 60")
        elif t is EventType.LOCKED:
            if subject not in _LOCK_REASONS:
                raise ValueError("locked: subject must be a LockReason value")
        elif t is EventType.UNLOCK_REQUEST:
            if subject is not None:
                try:
                    _validate_exe_name(subject)
                except ValueError:
                    _validate_domain(subject)
        elif t is EventType.OVERRIDE_GRANTED:
            if subject != "add_time":
                raise ValueError('override_granted: subject must be "add_time"')

        if t in _ZERO_DURATION_TYPES and duration != 0:
            raise ValueError(f"{t.value}: duration_sec must be 0")
        return self


class EventBatch(_Wire):
    batch_id: UuidStr
    events: Annotated[tuple[Event, ...], Field(min_length=1, max_length=500)]


# --------------------------------------------------------------------------- #
# Section 3: Policy
# --------------------------------------------------------------------------- #


class DailyQuotaMin(_Wire):
    weekday: QuotaMin
    weekend: QuotaMin


class TimeRules(_Wire):
    daily_quota_min: DailyQuotaMin
    schedule: Annotated[tuple[ScheduleRow, ...], Field(min_length=7, max_length=7)]
    group_budget_min: dict[Category, QuotaMin]
    warn_before_min: tuple[NonNegInt, ...]
    grace_sec: NonNegInt
    idle_timeout_sec: NonNegInt
    @field_validator("warn_before_min")
    @classmethod
    def _check_warn_before_min(cls, value: tuple[int, ...]) -> tuple[int, ...]:
        """CONTRACT 7: every item in {10, 5, 1}, no duplicates (empty is allowed)."""
        invalid = sorted(set(value) - _ALLOWED_WARN_BEFORE_MIN)
        if invalid:
            raise ValueError(f"warn_before_min items must be in {{10, 5, 1}}, got: {invalid}")
        if len(set(value)) != len(value):
            raise ValueError("warn_before_min must not contain duplicates")
        return value


class AppRule(_Wire):
    rule_id: Annotated[str, StringConstraints(min_length=1)]
    name: ExeName
    sha256: Sha256Hex | None
    category: Category
    action: Action
    source: RuleSource


class AppRules(_Wire):
    mode: Literal["blocklist", "allowlist"]
    rules: tuple[AppRule, ...]


class DomainRule(_Wire):
    domain: DomainStr
    category: Category
    action: Action
    subdomains: StrictBool
    source: RuleSource


class WebRules(_Wire):
    category_actions: dict[Category, Action]
    domains: tuple[DomainRule, ...]
    safesearch: StrictBool
    doh_block: tuple[DomainStr, ...]

    @field_validator("category_actions")
    @classmethod
    def _all_categories_present(cls, value: dict[Category, Action]) -> dict[Category, Action]:
        missing = set(Category) - set(value)
        if missing:
            names = ", ".join(sorted(c.value for c in missing))
            raise ValueError(f"category_actions is missing categories: {names}")
        return value


class PolicyBody(_Wire):
    """A policy without its signature (what the server signs)."""

    policy_id: StrictInt
    version: Annotated[int, Field(strict=True, ge=1)]
    child_id: UuidStr
    issued_at: Timestamp
    expires_at: Timestamp
    timezone: Timezone
    time: TimeRules
    apps: AppRules
    web: WebRules
    always_allow: tuple[DomainStr, ...]

    @model_validator(mode="after")
    def _check_expiry(self) -> Self:
        _check_window(self.issued_at, self.expires_at)
        return self


class Policy(PolicyBody):
    signature: Base64UrlNoPad


# --------------------------------------------------------------------------- #
# Section 4: Command
# --------------------------------------------------------------------------- #


class CommandBody(_Wire):
    """A command without its signature (what the server signs)."""

    command_id: UuidStr
    device_id: UuidStr
    type: CommandType
    params: dict[str, StrictInt]
    issued_at: Timestamp
    expires_at: Timestamp
    issued_by: UuidStr

    @model_validator(mode="after")
    def _check_params_and_expiry(self) -> Self:
        _check_window(self.issued_at, self.expires_at)
        if self.type is CommandType.ADD_TIME:
            if set(self.params) != {"minutes"}:
                raise ValueError('add_time: params must be exactly {"minutes": int}')
            if not 1 <= self.params["minutes"] <= 120:
                raise ValueError("add_time: minutes must be in 1..120")
        elif self.params:
            raise ValueError(f"{self.type.value}: params must be empty")
        return self


class Command(CommandBody):
    signature: Base64UrlNoPad


# --------------------------------------------------------------------------- #
# Section 6: Heartbeat
# --------------------------------------------------------------------------- #

_RESULT_STATUSES = frozenset(
    {CommandStatus.APPLIED, CommandStatus.REJECTED, CommandStatus.EXPIRED}
)
_INT64_MAX = 2**63 - 1
NonNegInt64 = Annotated[int, Field(strict=True, ge=0, le=_INT64_MAX)]


class CommandResult(_Wire):
    command_id: UuidStr
    status: CommandStatus

    @field_validator("status")
    @classmethod
    def _status_subset(cls, value: CommandStatus) -> CommandStatus:
        if value not in _RESULT_STATUSES:
            raise ValueError("status must be one of: applied, rejected, expired")
        return value


class HeartbeatRequest(_Wire):
    policy_version: NonNegInt64
    quota_used_sec: NonNegInt64
    locked: StrictBool
    agent_version: Annotated[str, StringConstraints(min_length=1)]
    command_results: tuple[CommandResult, ...]


class HeartbeatResponse(_Wire):
    latest_policy_version: NonNegInt
    commands: tuple[Command, ...]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def to_wire(model: BaseModel) -> dict[str, Any]:
    """Return a JSON-compatible dict: enums as plain strings, tuples as lists, nulls kept."""
    return model.model_dump(mode="json")