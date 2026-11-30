"""Policy issuing service (CONTRACT §3, §5, §7, §7b).

A policy is immutable once issued: every change creates a new PolicyRow with
version + 1. ``policy_id`` is DB-assigned and part of the signed body, so the
row is inserted and flushed first, then the body is built, signed and stored.
``body_json`` is the exact signed text and is served verbatim.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.tables import Child, PolicyRow
from app.services.audit import write_audit
from app.services.categories import compile_domains
from common.models import Policy, PolicyBody, to_wire
from common.signing import sign

__all__ = [
    "DEFAULT_DOH",
    "REISSUE_THRESHOLD_MS",
    "build_default_body",
    "create_policy_version",
    "get_latest_policy",
    "policy_dict",
    "reissue_if_expiring",
]

DEFAULT_DOH: list[str] = [
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
]

_SUPPORTED_AGE_GROUPS = frozenset({"6_11"})
_DEFAULT_TIMEZONE = "Asia/Ho_Chi_Minh"
_POLICY_TTL_MS = 30 * 24 * 60 * 60 * 1000  # §7b: expires_at = issued_at + 30 days
REISSUE_THRESHOLD_MS = 7 * 24 * 60 * 60 * 1000  # §7S2: re-issue below 7 days left
_PART_KEYS: tuple[str, ...] = ("time", "apps", "web", "always_allow")
# §7b default schedule: allowed 07:00-21:00 = slots 14..41.
_DEFAULT_SCHEDULE_ROW = "0" * 14 + "1" * 28 + "0" * 6


def build_default_body(
    child_id: str,
    age_group: str,
    policy_id: int,
    version: int,
    now_ms: int,
    domain_rows: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Return the unsigned default policy body of CONTRACT §7b (validated as PolicyBody)."""
    if age_group not in _SUPPORTED_AGE_GROUPS:
        raise ValueError(f"unsupported age_group: {age_group!r}")
    body: dict[str, Any] = {
        "policy_id": policy_id,
        "version": version,
        "child_id": child_id,
        "issued_at": now_ms,
        "expires_at": now_ms + _POLICY_TTL_MS,
        "timezone": _DEFAULT_TIMEZONE,
        "time": {
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": [_DEFAULT_SCHEDULE_ROW] * 7,
            "group_budget_min": {"games": 45},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 60,
            "idle_timeout_sec": 300,
        },
        "apps": {"mode": "blocklist", "rules": []},
        "web": {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": "allow",
            },
            "domains": [dict(row) for row in domain_rows],
            "safesearch": True,
            "doh_block": list(DEFAULT_DOH),
        },
        "always_allow": [],
    }
    return to_wire(PolicyBody.model_validate(body))


def get_latest_policy(session: Session, child_id: str) -> PolicyRow | None:
    """Return the highest-version PolicyRow of the child, or None."""
    return session.scalars(
        select(PolicyRow)
        .where(PolicyRow.child_id == child_id)
        .order_by(PolicyRow.version.desc())
        .limit(1)
    ).first()


def policy_dict(row: PolicyRow) -> dict[str, Any]:
    """Parse the stored signed text. Nothing is normalized (CONTRACT §7)."""
    result = json.loads(row.body_json)
    if not isinstance(result, dict):
        raise ValueError("stored policy body is not a JSON object")
    return result


def _plain(value: Any) -> Any:
    if isinstance(value, BaseModel):
        return to_wire(value)
    return copy.deepcopy(value)


def _normalize_parts(parts: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(parts, Mapping):
        raise ValueError("parts must be a mapping")
    unknown = sorted(set(parts) - set(_PART_KEYS))
    if unknown:
        raise ValueError(f"unknown policy parts: {unknown}")
    return {key: _plain(value) for key, value in parts.items()}


def _parts_of(body: Mapping[str, Any]) -> dict[str, Any]:
    return {key: body[key] for key in _PART_KEYS}


def _compile_web(body: dict[str, Any]) -> None:
    """Recompile ``body["web"]["domains"]`` in place (CONTRACT 7S1, 7f).

    A malformed ``web`` part is left untouched so that PolicyBody validation
    rejects it exactly as before.
    """
    web = body.get("web")
    if not isinstance(web, dict):
        return
    actions = web.get("category_actions")
    rows = web.get("domains")
    if not isinstance(actions, Mapping) or not isinstance(rows, (list, tuple)):
        return
    body["web"] = {**web, "domains": compile_domains(actions, rows)}


def _redacted_parts(body: Mapping[str, Any]) -> dict[str, Any]:
    """The four parts with ``web.domains`` replaced by ``web.parent_domains`` (7S1, 7S6)."""
    parts = copy.deepcopy(_parts_of(body))
    web = parts["web"]
    if isinstance(web, dict) and "domains" in web:
        redacted: dict[str, Any] = {}
        for key, value in web.items():
            if key == "domains":
                redacted["parent_domains"] = [
                    row for row in value if isinstance(row, dict) and row.get("source") == "parent"
                ]
            else:
                redacted[key] = value
        parts["web"] = redacted
    return parts


def _changed_parts(
    old: Mapping[str, Any], new: Mapping[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (old, new) restricted to the top-level parts whose redacted forms differ."""
    changed = [key for key in _PART_KEYS if old[key] != new[key]]
    return {key: old[key] for key in changed}, {key: new[key] for key in changed}


def _issue_policy_version(
    session: Session,
    *,
    child_id: str,
    created_by: str,
    private_key_b64u: str,
    now_ms: int,
    parts: Mapping[str, Any] | None,
    ip: str | None,
    reissue: bool,
) -> PolicyRow:
    """Shared issuing path. Does NOT commit.

    ``reissue=True`` writes the ``policy_reissued`` audit row (system actor, no
    old/new values, CONTRACT 7S2/7S6) instead of ``policy_created`` / ``policy_updated``.
    """
    child = session.get(Child, child_id)
    if child is None:
        raise ValueError(f"child not found: {child_id}")
    normalized = None if parts is None else _normalize_parts(parts)

    latest = get_latest_policy(session, child_id)
    version = 1 if latest is None else latest.version + 1

    # Build the unsigned body (policy_id is a placeholder until the row exists).
    if normalized is None or latest is None:
        base = build_default_body(child.child_id, child.age_group, 0, version, now_ms)
    else:
        base = policy_dict(latest)
        base.pop("signature", None)
        base.update(
            policy_id=0,
            version=version,
            issued_at=now_ms,
            expires_at=now_ms + _POLICY_TTL_MS,
        )
    if normalized is not None:
        base.update(normalized)
    _compile_web(base)

    # Dry run: validate and sign BEFORE touching the database.
    draft = to_wire(PolicyBody.model_validate(base))
    sign(draft, private_key_b64u)

    old_parts = None if latest is None else _redacted_parts(policy_dict(latest))

    row = PolicyRow(
        child_id=child_id,
        version=version,
        body_json="{}",
        created_at=now_ms,
        created_by=created_by,
    )
    session.add(row)
    session.flush()  # assigns the DB policy_id
    try:
        final = to_wire(PolicyBody.model_validate({**draft, "policy_id": row.policy_id}))
        signed = sign(final, private_key_b64u)
        Policy.model_validate(signed)
        row.body_json = json.dumps(signed, separators=(",", ":"), ensure_ascii=False)
        session.flush()
    except Exception:
        session.delete(row)
        session.flush()
        raise

    if reissue:
        write_audit(
            session,
            actor_type="system",
            actor_id="system",
            action="policy_reissued",
            target_type="policy",
            target_id=str(row.policy_id),
            ip=ip,
            old=None,
            new=None,
        )
        return row

    new_parts = _redacted_parts(final)
    if old_parts is None:
        old_value: dict[str, Any] | None = None
        new_value: dict[str, Any] = new_parts
    else:
        old_value, new_value = _changed_parts(old_parts, new_parts)
    write_audit(
        session,
        actor_type="parent",
        actor_id=created_by,
        action="policy_created" if version == 1 else "policy_updated",
        target_type="policy",
        target_id=str(row.policy_id),
        ip=ip,
        old=old_value,
        new=new_value,
    )
    return row


def create_policy_version(
    session: Session,
    *,
    child_id: str,
    created_by: str,
    private_key_b64u: str,
    now_ms: int,
    parts: Mapping[str, Any] | None = None,
    ip: str | None = None,
) -> PolicyRow:
    """Issue the next signed policy version for a child. Does NOT commit.

    ``parts=None`` issues the default policy (§7b). Otherwise the child's latest
    body is copied and ``time``/``apps``/``web``/``always_allow`` are replaced by
    the keys present in ``parts``. In every case ``web.domains`` is recompiled
    from the effective web part (default table + parent rows, §7S1) before
    validation and signing. Invalid input (including duplicate parent domains)
    raises (ValueError or pydantic ValidationError) before any row is inserted.
    """
    return _issue_policy_version(
        session,
        child_id=child_id,
        created_by=created_by,
        private_key_b64u=private_key_b64u,
        now_ms=now_ms,
        parts=parts,
        ip=ip,
        reissue=False,
    )


def _is_expiring(row: PolicyRow, now_ms: int) -> bool:
    """True when the signed ``expires_at`` is less than the threshold away (or past)."""
    return int(policy_dict(row)["expires_at"]) - now_ms < REISSUE_THRESHOLD_MS


def _unchanged_parts(row: PolicyRow) -> dict[str, Any]:
    """The four parts of a stored policy, with ``web.domains`` reduced to parent rows.

    Default rows are dropped so the recompile (7S1) rebuilds them from the table.
    """
    parts = _parts_of(policy_dict(row))
    web = parts["web"]
    if isinstance(web, dict) and isinstance(web.get("domains"), list):
        parts["web"] = {
            **web,
            "domains": [
                domain
                for domain in web["domains"]
                if isinstance(domain, dict) and domain.get("source") == "parent"
            ],
        }
    return parts


def reissue_if_expiring(
    session: Session, *, child_id: str, private_key_b64u: str, now_ms: int
) -> PolicyRow | None:
    """Re-issue the child's latest policy when it has < 7 days left (CONTRACT 7S2).

    Returns the new row, or None when the child has no policy, the policy is
    still fresh, or a concurrent issuer won the race. Does NOT commit.
    The caller's earlier writes are flushed first; the condition is re-checked
    inside a savepoint, and only that savepoint is rolled back on a version clash.
    """
    latest = get_latest_policy(session, child_id)
    if latest is None or not _is_expiring(latest, now_ms):
        return None

    session.flush()  # persist the caller's earlier writes before the savepoint
    try:
        with session.begin_nested():
            current = get_latest_policy(session, child_id)
            if current is None or not _is_expiring(current, now_ms):
                return None
            return _issue_policy_version(
                session,
                child_id=child_id,
                created_by="system",
                private_key_b64u=private_key_b64u,
                now_ms=now_ms,
                parts=_unchanged_parts(current),
                ip=None,
                reissue=True,
            )
    except IntegrityError:
        return None