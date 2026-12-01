"""Child-view service (CONTRACT 7S3, 7S8).

Read-only access for a child, opened from a one-time device ticket.

* Ticket and session cookie are stateless HMAC tokens:
  ``b64u(json) + "." + b64u(HMAC-SHA256(token_secret, purpose + first_part))``
  with distinct purposes, so neither can be used as the other or as an
  access token.
* Used ticket nonces live in memory (``app.state``) until they expire.
* The child id used by every session endpoint comes ONLY from the signed
  cookie. Nothing in this module writes to the database.
  this is server/app/services/child_view.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import date as date_cls
from typing import Any, Literal

from fastapi import FastAPI
from sqlalchemy import String, and_, cast, func, select
from sqlalchemy.orm import Session

from app.deps import ApiError
from app.models.tables import AuditLog, Child, Device, PolicyRow
from app.services import report_service
from app.services.policy_service import get_latest_policy, policy_dict

__all__ = [
    "API_PREFIX",
    "CHILD_COOKIE_NAME",
    "CHILD_PAGE_PATH",
    "SESSION_TTL_SEC",
    "TICKET_TTL_MS",
    "ChildSession",
    "NonceStore",
    "Ticket",
    "build_ticket_url",
    "changelog_page",
    "child_me",
    "create_session_cookie",
    "device_is_active",
    "get_nonce_store",
    "parse_ticket",
    "policy_view",
    "requests_view",
    "resolve_session",
    "summary_view",
]

API_PREFIX = "/api/v1"  # same value as app.main.API_PREFIX (not imported: circular)
CHILD_COOKIE_NAME = "ogk_child_view"
CHILD_PAGE_PATH = "/child"  # served in D5
TICKET_TTL_MS = 60_000
SESSION_TTL_SEC = 30 * 60
SESSION_TTL_MS = SESSION_TTL_SEC * 1000

_TICKET_PURPOSE = b"ogk-child-ticket:"
_SESSION_PURPOSE = b"ogk-child-session:"
_MAX_TOKEN_LEN = 1024
_NONCE_STATE_ATTR = "child_view_nonces"
_DEFAULT_TIMEZONE = "Asia/Ho_Chi_Minh"  # fallback only; every child has a policy

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CHANGELOG_ACTIONS = ("policy_created", "policy_updated")  # never policy_reissued
_DEVICE_KEYS = ("device_name", "last_seen_at", "quota_used_sec", "locked")
_LABEL_PARENT = "Phụ huynh"
_LABEL_SYSTEM = "Hệ thống"

_store_lock = threading.Lock()


@dataclass(frozen=True)
class Ticket:
    """A verified, unexpired (but not yet consumed) ticket."""

    child_id: str
    device_id: str
    exp: int
    nonce: str


@dataclass(frozen=True)
class ChildSession:
    """A verified child session; both ids come from the signed cookie."""

    child_id: str
    device_id: str
    exp: int


# --------------------------------------------------------------------------
# Token primitives
# --------------------------------------------------------------------------


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)


def _mac(secret: bytes, purpose: bytes, first_part: str) -> str:
    digest = hmac.new(secret, purpose + first_part.encode("ascii"), hashlib.sha256).digest()
    return _b64u_encode(digest)


def _seal(secret: bytes, purpose: bytes, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    first = _b64u_encode(raw)
    return f"{first}.{_mac(secret, purpose, first)}"


def _unseal(secret: bytes, purpose: bytes, token: str) -> dict[str, Any] | None:
    """Return the payload if the MAC is valid (constant-time compare), else None."""
    if not token or len(token) > _MAX_TOKEN_LEN or not token.isascii():
        return None
    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    first, mac = parts
    expected = _mac(secret, purpose, first)
    if not hmac.compare_digest(expected.encode("ascii"), mac.encode("ascii")):
        return None
    try:
        payload = json.loads(_b64u_decode(first).decode("utf-8"))
    except ValueError:  # includes binascii.Error and UnicodeDecodeError
        return None
    return payload if isinstance(payload, dict) else None


def _is_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# --------------------------------------------------------------------------
# Ticket
# --------------------------------------------------------------------------


def build_ticket_url(
    *, device: Device, secret: bytes, public_base_url: str, now_ms: int
) -> tuple[str, int]:
    """Return ``(url, expires_at)`` for a fresh one-time ticket of ``device``."""
    expires_at = now_ms + TICKET_TTL_MS
    payload: dict[str, Any] = {
        "c": device.child_id,
        "d": device.device_id,
        "exp": expires_at,
        "n": secrets.token_urlsafe(16),
    }
    ticket = _seal(secret, _TICKET_PURPOSE, payload)
    url = f"{public_base_url.rstrip('/')}{API_PREFIX}/child-view/open?ticket={ticket}"
    return url, expires_at


def parse_ticket(secret: bytes, token: str, now_ms: int) -> Ticket | None:
    """Verify MAC, shape and expiry. Does NOT consume the nonce."""
    payload = _unseal(secret, _TICKET_PURPOSE, token)
    if payload is None:
        return None
    child_id, device_id = payload.get("c"), payload.get("d")
    exp, nonce = payload.get("exp"), payload.get("n")
    if not (_is_str(child_id) and _is_str(device_id) and _is_str(nonce) and _is_int(exp)):
        return None
    if now_ms >= exp:
        return None
    return Ticket(child_id=child_id, device_id=device_id, exp=exp, nonce=nonce)


class NonceStore:
    """In-memory set of used ticket nonces; thread-safe, pruned on every use."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._used: dict[str, int] = {}

    def consume(self, nonce: str, exp_ms: int, now_ms: int) -> bool:
        """Atomically mark ``nonce`` used. False if it was already used."""
        with self._lock:
            expired = [key for key, exp in self._used.items() if exp <= now_ms]
            for key in expired:
                del self._used[key]
            if nonce in self._used:
                return False
            self._used[nonce] = exp_ms
            return True


def get_nonce_store(app: FastAPI) -> NonceStore:
    """The app's NonceStore, created lazily in ``app.state`` (one per app)."""
    store = getattr(app.state, _NONCE_STATE_ATTR, None)
    if isinstance(store, NonceStore):
        return store
    with _store_lock:
        store = getattr(app.state, _NONCE_STATE_ATTR, None)
        if not isinstance(store, NonceStore):
            store = NonceStore()
            setattr(app.state, _NONCE_STATE_ATTR, store)
        return store


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------


def create_session_cookie(secret: bytes, ticket: Ticket, now_ms: int) -> tuple[str, int]:
    """Return ``(cookie_value, max_age_sec)`` for the consumed ``ticket``."""
    payload: dict[str, Any] = {
        "c": ticket.child_id,
        "d": ticket.device_id,
        "exp": now_ms + SESSION_TTL_MS,
    }
    return _seal(secret, _SESSION_PURPOSE, payload), SESSION_TTL_SEC


def device_is_active(session: Session, child_id: str, device_id: str) -> bool:
    """True if the device exists, belongs to ``child_id`` and is not revoked."""
    device = session.get(Device, device_id)
    return device is not None and device.child_id == child_id and device.revoked_at is None


def resolve_session(
    session: Session, secret: bytes, cookie: str | None, now_ms: int
) -> ChildSession:
    """Verify the cookie and re-check the device on EVERY request."""
    parsed = _parse_session(secret, cookie or "", now_ms)
    if parsed is None:
        raise ApiError(401, "invalid_session", "The child session is missing or expired.")
    if not device_is_active(session, parsed.child_id, parsed.device_id):
        raise ApiError(401, "device_revoked", "This device is no longer enrolled.")
    return parsed


def _parse_session(secret: bytes, token: str, now_ms: int) -> ChildSession | None:
    payload = _unseal(secret, _SESSION_PURPOSE, token)
    if payload is None:
        return None
    child_id, device_id, exp = payload.get("c"), payload.get("d"), payload.get("exp")
    if not (_is_str(child_id) and _is_str(device_id) and _is_int(exp)):
        return None
    if now_ms >= exp:
        return None
    return ChildSession(child_id=child_id, device_id=device_id, exp=exp)


# --------------------------------------------------------------------------
# Query validation (same limits as the parent report endpoints, 7S7)
# --------------------------------------------------------------------------


def _validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_error", message)


def _validate_date(value: str | None) -> None:
    if value is None:
        return
    if not _DATE_RE.fullmatch(value):
        raise _validation_error("date must be YYYY-MM-DD")
    try:
        date_cls.fromisoformat(value)
    except ValueError:
        raise _validation_error("date must be a valid calendar date") from None


def _validate_page(limit: int, offset: int) -> None:
    if not report_service.MIN_PAGE_LIMIT <= limit <= report_service.MAX_PAGE_LIMIT:
        raise _validation_error(
            f"limit must be between {report_service.MIN_PAGE_LIMIT} "
            f"and {report_service.MAX_PAGE_LIMIT}"
        )
    if not 0 <= offset <= report_service.MAX_OFFSET:
        raise _validation_error("offset must be >= 0")


# --------------------------------------------------------------------------
# Child-safe views
# --------------------------------------------------------------------------


def _latest_policy_dict(session: Session, child_id: str) -> dict[str, Any] | None:
    row = get_latest_policy(session, child_id)
    return None if row is None else policy_dict(row)


def child_me(session: Session, child_id: str) -> dict[str, Any]:
    """``{display_name, timezone}`` (timezone of the latest policy)."""
    child = session.get(Child, child_id)
    if child is None:
        raise ApiError(401, "device_revoked", "This device is no longer enrolled.")
    body = _latest_policy_dict(session, child_id)
    timezone = body.get("timezone") if body is not None else None
    return {
        "display_name": child.display_name,
        "timezone": timezone if isinstance(timezone, str) else _DEFAULT_TIMEZONE,
    }


def summary_view(
    session: Session,
    *,
    child_id: str,
    period: Literal["day", "week"],
    date: str | None,
    now_ms: int,
) -> dict[str, Any]:
    """7S7 summary; each ``devices`` item reduced to the child-safe keys."""
    _validate_date(date)
    summary = dict(
        report_service.build_summary(
            session, child_id=child_id, period=period, date=date, now_ms=now_ms
        )
    )
    devices = summary.get("devices") or []
    summary["devices"] = [
        {key: device.get(key) for key in _DEVICE_KEYS}
        for device in devices
        if isinstance(device, dict)
    ]
    return summary


def requests_view(session: Session, *, child_id: str, limit: int, offset: int) -> dict[str, Any]:
    """7S7 request page of the child."""
    _validate_page(limit, offset)
    return report_service.list_requests_page(session, child_id=child_id, limit=limit, offset=offset)


def policy_view(session: Session, child_id: str) -> dict[str, Any]:
    """The latest policy as shown to the child (no signature, no default rows)."""
    body = _latest_policy_dict(session, child_id)
    if body is None:
        raise ApiError(404, "not_found", "No policy has been issued yet.")
    web = body.get("web")
    web = web if isinstance(web, dict) else {}
    rows = web.get("domains")
    parent_domains = [
        row for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict) and row.get("source") == "parent"
    ]
    return {
        "version": body.get("version"),
        "issued_at": body.get("issued_at"),
        "timezone": body.get("timezone"),
        "time": body.get("time"),
        "apps": body.get("apps"),
        "category_actions": web.get("category_actions"),
        "safesearch": web.get("safesearch"),
        "parent_domains": parent_domains,
        "always_allow": body.get("always_allow"),
    }


def _loads(text: str | None) -> Any:
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _actor_label(actor_type: str) -> str:
    return _LABEL_PARENT if actor_type == "parent" else _LABEL_SYSTEM


def changelog_page(session: Session, *, child_id: str, limit: int, offset: int) -> dict[str, Any]:
    """policy_created / policy_updated audit rows of THIS child's policies only.

    Audit rows target ``("policy", str(policy_id))`` (see policy_service); the
    child's policy ids are resolved from ``policies.child_id``. No actor_id.
    """
    _validate_page(limit, offset)
    policy_ids = select(cast(PolicyRow.policy_id, String)).where(PolicyRow.child_id == child_id)
    condition = and_(
        AuditLog.target_type == "policy",
        AuditLog.action.in_(_CHANGELOG_ACTIONS),
        AuditLog.target_id.in_(policy_ids),
    )
    total = session.scalar(select(func.count()).select_from(AuditLog).where(condition)) or 0
    rows = session.scalars(
        select(AuditLog)
        .where(condition)
        .order_by(AuditLog.ts.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    items = [
        {
            "ts": row.ts,
            "actor_type": row.actor_type,
            "actor_label": _actor_label(row.actor_type),
            "action": row.action,
            "ip": row.ip,
            "old": _loads(row.old_value_json),
            "new": _loads(row.new_value_json),
        }
        for row in rows
    ]
    return {"items": items, "total": int(total), "limit": limit, "offset": offset}