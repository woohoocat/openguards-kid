"""Retention job (PRIVACY.md section 1, CONTRACT 7c).

Run with ``python -m app.jobs.retention`` (scheduled externally, from ``server/``).

Periods applied (a row is deleted when its reference time is strictly older than the period):

* events: 90 days by ``ts``
* ingested_batches: 90 days by ``received_at``
* commands: 90 days after ``expires_at``
* child_requests: 90 days after ``decided_at`` (pending requests are kept)
* policies: the latest version of a child is kept; an older version is deleted once no
  remaining event references it AND it was superseded more than 90 days ago
* devices: 30 days after ``revoked_at`` (dependents deleted first, see below)
* pairing_codes: 24 h after ``expires_at`` or ``used_at``
* refresh_tokens, web_sessions: 30 days after ``expires_at`` or ``revoked_at``
* audit_log: rows 12 months (365 days) by ``ts``; ``ip`` set to NULL after 90 days

Deletion order follows foreign keys: events, batches, commands and requests first, then
revoked devices together with everything that references them, then policies (events
reference them), then the credential tables and the audit log. The audit row
``child_data_purged`` is an ordinary audit row, so it is deleted only after its own 12
months and is never removed earlier.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from typing import Any, cast

from sqlalchemy import Delete, Table, Update, delete, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from app import clock
from app.config import load_settings
from app.db import make_engine
from app.models.tables import (
    AuditLog,
    ChildRequest,
    CommandRow,
    Device,
    EventRow,
    IngestedBatch,
    PairingCode,
    PolicyRow,
    RefreshToken,
    WebSession,
)

__all__ = ["COUNT_KEYS", "main", "run_retention"]

DAY_MS = 86_400_000
EVENTS_MS = 90 * DAY_MS
INGESTED_BATCHES_MS = 90 * DAY_MS
COMMANDS_MS = 90 * DAY_MS
CHILD_REQUESTS_MS = 90 * DAY_MS
POLICY_SUPERSEDED_MS = 90 * DAY_MS
REVOKED_DEVICE_MS = 30 * DAY_MS
PAIRING_CODE_MS = 1 * DAY_MS
TOKEN_MS = 30 * DAY_MS
AUDIT_IP_MS = 90 * DAY_MS
AUDIT_LOG_MS = 365 * DAY_MS  # "12 months"

COUNT_KEYS: tuple[str, ...] = (
    "events",
    "ingested_batches",
    "commands",
    "child_requests",
    "devices",
    "policies",
    "pairing_codes",
    "refresh_tokens",
    "web_sessions",
    "audit_log",
    "audit_log_ip_cleared",
)

_CHUNK = 500  # stay far below SQLite's bound-parameter limit


def _rows(session: Session, stmt: Delete | Update) -> int:
    result = cast("CursorResult[Any]", session.execute(stmt))
    return int(result.rowcount)


def _chunks(values: Sequence[str]) -> Iterator[list[str]]:
    for start in range(0, len(values), _CHUNK):
        yield list(values[start : start + _CHUNK])


def run_retention(session: Session, now_ms: int) -> dict[str, int]:
    """Apply every retention period and return the number of rows touched per table.

    Does not commit. Rows removed through the revoked-device cascade are counted under
    their own table.
    """
    counts: dict[str, int] = dict.fromkeys(COUNT_KEYS, 0)

    # 1-4: activity data.
    cut = now_ms - EVENTS_MS
    counts["events"] += _rows(session, delete(EventRow).where(EventRow.ts < cut))
    cut = now_ms - INGESTED_BATCHES_MS
    counts["ingested_batches"] += _rows(
        session, delete(IngestedBatch).where(IngestedBatch.received_at < cut)
    )
    cut = now_ms - COMMANDS_MS
    counts["commands"] += _rows(session, delete(CommandRow).where(CommandRow.expires_at < cut))
    cut = now_ms - CHILD_REQUESTS_MS
    counts["child_requests"] += _rows(
        session,
        delete(ChildRequest).where(
            ChildRequest.decided_at.is_not(None), ChildRequest.decided_at < cut
        ),
    )

    # 5: devices revoked more than 30 days ago. Their dependents reference them by foreign
    # key, so these are deleted first (even if still inside their own period).
    cut = now_ms - REVOKED_DEVICE_MS
    revoked = list(
        session.scalars(
            select(Device.device_id).where(Device.revoked_at.is_not(None), Device.revoked_at < cut)
        )
    )
    for ids in _chunks(revoked):
        counts["refresh_tokens"] += _rows(
            session, delete(RefreshToken).where(RefreshToken.device_id.in_(ids))
        )
        counts["events"] += _rows(session, delete(EventRow).where(EventRow.device_id.in_(ids)))
        counts["ingested_batches"] += _rows(
            session, delete(IngestedBatch).where(IngestedBatch.device_id.in_(ids))
        )
        counts["commands"] += _rows(session, delete(CommandRow).where(CommandRow.device_id.in_(ids)))
        counts["child_requests"] += _rows(
            session, delete(ChildRequest).where(ChildRequest.device_id.in_(ids))
        )
        counts["devices"] += _rows(session, delete(Device).where(Device.device_id.in_(ids)))

    # 6: superseded policy versions that no remaining event references.
    policies = cast(Table, PolicyRow.__table__)
    events = cast(Table, EventRow.__table__)
    newer = policies.alias("newer_policy")
    superseded_cut = now_ms - POLICY_SUPERSEDED_MS
    counts["policies"] += _rows(
        session,
        delete(policies).where(
            select(newer.c.policy_id)
            .where(
                newer.c.child_id == policies.c.child_id,
                newer.c.version > policies.c.version,
                newer.c.created_at < superseded_cut,
            )
            .exists(),
            policies.c.policy_id.not_in(select(events.c.policy_id)),
        ),
    )

    # 7: pairing codes, refresh tokens, web sessions.
    cut = now_ms - PAIRING_CODE_MS
    counts["pairing_codes"] += _rows(
        session,
        delete(PairingCode).where(
            (PairingCode.expires_at < cut)
            | (PairingCode.used_at.is_not(None) & (PairingCode.used_at < cut))
        ),
    )
    cut = now_ms - TOKEN_MS
    counts["refresh_tokens"] += _rows(
        session,
        delete(RefreshToken).where(
            (RefreshToken.expires_at < cut)
            | (RefreshToken.revoked_at.is_not(None) & (RefreshToken.revoked_at < cut))
        ),
    )
    counts["web_sessions"] += _rows(
        session,
        delete(WebSession).where(
            (WebSession.expires_at < cut)
            | (WebSession.revoked_at.is_not(None) & (WebSession.revoked_at < cut))
        ),
    )

    # 8: audit log. child_data_purged rows follow the same 12-month rule as every other row.
    counts["audit_log"] += _rows(
        session, delete(AuditLog).where(AuditLog.ts < now_ms - AUDIT_LOG_MS)
    )
    counts["audit_log_ip_cleared"] += _rows(
        session,
        update(AuditLog)
        .where(AuditLog.ts < now_ms - AUDIT_IP_MS, AuditLog.ip.is_not(None))
        .values(ip=None),
    )
    session.flush()
    return counts


def main() -> int:
    """Entry point: ``python -m app.jobs.retention``. Prints the counts as JSON."""
    from sqlalchemy.orm import Session as _Session

    settings = load_settings()
    engine = make_engine(settings.db_url)
    with _Session(engine) as session:
        counts = run_retention(session, clock.now_ms())
        session.commit()
    print(json.dumps(counts, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())