"""Local SQLite store of the agent (AGENT_SPEC sections 3, 15-17).

Design notes:
* Stdlib ``sqlite3`` only. One connection (``check_same_thread=False``,
  autocommit mode) guarded by ONE internal ``RLock``: the WebSocket thread and
  the sync thread share the store.
* ``transaction()`` is reentrant: an inner call joins the outer transaction.
  If an inner block raises and the outer block swallows the exception, the
  inner writes are committed with the outer transaction (no savepoints).
* The store never reads a clock; every time value is passed in by the caller.
* PRIVACY (AGENT_SPEC section 18): every connection runs ``PRAGMA secure_delete=ON``
  so deleted bytes are overwritten, and ``purge_local_data`` / ``clear_all`` end
  with ``PRAGMA wal_checkpoint(TRUNCATE)`` once the outermost transaction has
  committed, so no stale copy stays behind in the main file or the WAL.
* No value is ever logged. No Windows imports.
"""

import base64
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from pydantic import ValidationError

from agent.core.identity import Identity, Tokens
from agent.core.ports import NullProtector, Protector
from common.models import Event, Policy, to_wire
from common.signing import verify

__all__ = ["MAX_BATCH_EVENTS", "MAX_QUEUE_ROWS", "SCHEMA_VERSION", "Store"]

SCHEMA_VERSION = 1
MAX_QUEUE_ROWS = 50_000
# CONTRACT section 2 / common.models.EventBatch: 1..500 events per batch.
MAX_BATCH_EVENTS = 500

_HANDLED_RETENTION_MS = 86_400_000
_IDENTITY_KEYS = (
    "device_id",
    "child_id",
    "server_url",
    "server_public_key",
    "fingerprint_hash",
)
_TABLES = ("kv", "policy", "events", "handled_commands", "pending_results")
_SQL_CHUNK = 500

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS kv ("
    " key TEXT PRIMARY KEY,"
    " value TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS policy ("
    " id INTEGER PRIMARY KEY CHECK(id = 1),"
    " version INTEGER NOT NULL,"
    " body_json TEXT NOT NULL,"
    " received_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS events ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " ts INTEGER NOT NULL,"
    " type TEXT NOT NULL,"
    " subject TEXT,"
    " duration_sec INTEGER NOT NULL,"
    " policy_id INTEGER NOT NULL,"
    " batch_id TEXT)",
    "CREATE INDEX IF NOT EXISTS events_batch_id ON events(batch_id)",
    "CREATE TABLE IF NOT EXISTS handled_commands ("
    " command_id TEXT PRIMARY KEY,"
    " status TEXT NOT NULL,"
    " expires_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS pending_results ("
    " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " command_id TEXT NOT NULL UNIQUE,"
    " status TEXT NOT NULL)",
)


def _require_str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str")
    return str(value)


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return int(value)


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class Store:
    reset_happened: bool

    def __init__(
        self,
        path: str | os.PathLike[str] = ":memory:",
        protector: Protector | None = None,
    ) -> None:
        self._protector: Protector = protector if protector is not None else NullProtector()
        self._lock = threading.RLock()
        self._depth = 0
        self._checkpoint_pending = False
        self.reset_happened = False
        conn = sqlite3.connect(os.fspath(path), check_same_thread=False, isolation_level=None)
        try:
            conn.execute("PRAGMA secure_delete=ON")  # per connection; must precede any write
            self._init_db(conn)
        except BaseException:
            conn.close()  # release the file handle so open_or_reset can rename it
            raise
        self._conn = conn

    @classmethod
    def open_or_reset(
        cls,
        path: str | os.PathLike[str],
        protector: Protector | None = None,
        *,
        now_ms: int = 0,
    ) -> "Store":
        """Open the store; move an unusable DB file aside and start fresh.

        Unusable = not a SQLite database, malformed, or ``user_version`` other
        than 0 / SCHEMA_VERSION. Operational errors (locked, cannot open) are
        NOT treated as corruption and propagate. ``:memory:`` never resets.
        """
        raw_path = os.fspath(path)
        if raw_path == ":memory:":
            return cls(raw_path, protector)
        try:
            return cls(raw_path, protector)
        except sqlite3.OperationalError:
            raise
        except sqlite3.DatabaseError:
            if not os.path.exists(raw_path):
                raise
        aside = f"{raw_path}.corrupt-{now_ms}"
        os.replace(raw_path, aside)
        for suffix in ("-wal", "-shm"):
            sibling = raw_path + suffix
            if os.path.exists(sibling):
                os.replace(sibling, aside + suffix)
        store = cls(raw_path, protector)
        store.reset_happened = True
        return store

    @staticmethod
    def _init_db(conn: sqlite3.Connection) -> None:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            raise sqlite3.DatabaseError(f"unsupported schema version {version}")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _SCHEMA:
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ #
    # Transactions
    # ------------------------------------------------------------------ #

    def _rollback(self) -> None:
        if self._conn.in_transaction:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass

    def _run_deferred_checkpoint(self) -> None:
        """Truncate the WAL if a purge asked for it; call only outside a transaction.

        Best effort: the deletion is already committed, so a failing checkpoint
        (for example a locked database) must not turn into an error here.
        """
        if not self._checkpoint_pending:
            return
        self._checkpoint_pending = False
        try:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        except sqlite3.Error:
            pass

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """BEGIN IMMEDIATE; commit on success, roll back on exception; reentrant.

        A WAL checkpoint requested inside (by a purge) runs after the OUTERMOST
        block has committed; a rollback cancels the request.
        """
        with self._lock:
            if self._depth > 0:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                return
            self._conn.execute("BEGIN IMMEDIATE")
            self._depth = 1
            try:
                yield
            except BaseException:
                self._rollback()
                self._checkpoint_pending = False
                raise
            else:
                try:
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._rollback()
                    self._checkpoint_pending = False
                    raise
            finally:
                self._depth = 0
            self._run_deferred_checkpoint()

    # ------------------------------------------------------------------ #
    # Key-value
    # ------------------------------------------------------------------ #

    def get(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
            return None if row is None else row[0]

    def set(self, key: str, value: str) -> None:
        _require_str(key, "key")
        _require_str(value, "value")
        with self.transaction():
            self._conn.execute(
                "INSERT INTO kv(key, value) VALUES(?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def delete(self, key: str) -> None:
        with self.transaction():
            self._conn.execute("DELETE FROM kv WHERE key = ?", (key,))

    def get_json(self, key: str) -> Any | None:
        raw = self.get(key)
        return None if raw is None else json.loads(raw)

    def set_json(self, key: str, value: Any) -> None:
        self.set(key, _dumps(value))

    def _bump(self, key: str) -> None:
        with self.transaction():
            raw = self.get(key)
            try:
                current = int(raw) if raw is not None else 0
            except ValueError:
                current = 0
            self.set(key, str(current + 1))

    # ------------------------------------------------------------------ #
    # Identity and tokens
    # ------------------------------------------------------------------ #

    def save_enrollment(self, identity: Identity, tokens: Tokens) -> None:
        for name in _IDENTITY_KEYS:
            _require_str(getattr(identity, name), name)
        with self.transaction():
            self.clear_all()
            for name in _IDENTITY_KEYS:
                self.set(name, getattr(identity, name))
            self.save_tokens(tokens)

    def load_identity(self) -> Identity | None:
        with self._lock:
            values = {name: self.get(name) for name in _IDENTITY_KEYS}
        if any(v is None for v in values.values()):
            return None
        return Identity(**values)  # type: ignore[arg-type]

    def clear_all(self) -> None:
        with self.transaction():
            for table in _TABLES:
                self._conn.execute(f"DELETE FROM {table}")
            self._checkpoint_pending = True  # physical erase after the outermost commit

    def save_tokens(self, tokens: Tokens) -> None:
        payload = {
            "access_token": _require_str(tokens.access_token, "access_token"),
            "access_expires_at": _require_int(tokens.access_expires_at, "access_expires_at"),
            "refresh_token": _require_str(tokens.refresh_token, "refresh_token"),
            "refresh_expires_at": _require_int(tokens.refresh_expires_at, "refresh_expires_at"),
        }
        blob = self._protector.protect(_dumps(payload).encode("utf-8"))
        self.set("tokens", base64.b64encode(blob).decode("ascii"))

    def load_tokens(self) -> Tokens | None:
        raw = self.get("tokens")
        if raw is None:
            return None
        try:
            data = json.loads(self._protector.unprotect(base64.b64decode(raw, validate=True)))
            if not isinstance(data, dict):
                return None
            access_token = data["access_token"]
            access_expires_at = data["access_expires_at"]
            refresh_token = data["refresh_token"]
            refresh_expires_at = data["refresh_expires_at"]
        except Exception:  # noqa: BLE001 - undecodable secrets count as absent
            return None
        if not (isinstance(access_token, str) and isinstance(refresh_token, str)):
            return None
        for stamp in (access_expires_at, refresh_expires_at):
            if isinstance(stamp, bool) or not isinstance(stamp, int):
                return None
        return Tokens(access_token, access_expires_at, refresh_token, refresh_expires_at)

    # ------------------------------------------------------------------ #
    # Policy cache
    # ------------------------------------------------------------------ #

    def save_policy(self, raw: Mapping[str, Any]) -> None:
        if not isinstance(raw, Mapping):
            raise ValueError("policy must be a mapping")
        version = raw.get("version")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("policy version must be an int >= 1")
        timezone = raw.get("timezone")
        if not isinstance(timezone, str):
            raise ValueError("policy timezone must be a str")
        try:
            body = _dumps(dict(raw))
        except TypeError as exc:
            raise ValueError("policy is not JSON serializable") from exc
        with self.transaction():
            row = self._conn.execute("SELECT version FROM policy WHERE id = 1").fetchone()
            if row is not None and version < row[0]:
                raise ValueError("policy version is lower than the stored one")
            self._conn.execute(
                "INSERT INTO policy(id, version, body_json, received_at) VALUES(1, ?, ?, 0)"
                " ON CONFLICT(id) DO UPDATE SET version = excluded.version,"
                " body_json = excluded.body_json, received_at = excluded.received_at",
                (version, body),
            )
            self.set("timezone", timezone)

    def load_policy(self, public_key_b64u: str) -> tuple[dict[str, Any], Policy] | None:
        """Re-verify and re-validate the cache; a failing cache is discarded."""
        with self.transaction():  # read + discard must be atomic
            row = self._conn.execute(
                "SELECT version, body_json FROM policy WHERE id = 1"
            ).fetchone()
            if row is None:
                return None
            stored_version, body_json = row
            try:
                raw = json.loads(body_json)
                if not isinstance(raw, dict) or not verify(raw, public_key_b64u):
                    raise ValueError("policy signature is not valid")
                policy = Policy.model_validate(raw)
                if policy.version != stored_version:
                    raise ValueError("policy version column does not match the body")
            except (ValueError, ValidationError):
                self.clear_policy()
                return None
            return raw, policy

    def policy_version(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT version FROM policy WHERE id = 1").fetchone()
            return 0 if row is None else int(row[0])

    def clear_policy(self) -> None:
        with self.transaction():
            self._conn.execute("DELETE FROM policy")

    # ------------------------------------------------------------------ #
    # Engine state and clock guard
    # ------------------------------------------------------------------ #

    def save_engine_state(self, state: Mapping[str, Any]) -> None:
        self.set_json("engine_state", dict(state))

    def load_engine_state(self) -> dict[str, Any] | None:
        try:
            data = self.get_json("engine_state")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def save_clock_guard(self, snapshot: Mapping[str, int]) -> None:
        for key, value in snapshot.items():
            _require_str(key, "clock guard key")
            _require_int(value, f"clock guard value {key}")
        self.set_json("clock_guard", dict(snapshot))

    def load_clock_guard(self) -> dict[str, int] | None:
        try:
            data = self.get_json("clock_guard")
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        for value in data.values():
            if isinstance(value, bool) or not isinstance(value, int):
                return None
        return data

    # ------------------------------------------------------------------ #
    # Event queue
    # ------------------------------------------------------------------ #

    def enqueue_event(
        self,
        *,
        ts: int,
        type: str,  # noqa: A002 - wire field name
        subject: str | None,
        duration_sec: int,
        policy_id: int,
    ) -> bool:
        with self.transaction():
            identity = self.load_identity()
            if identity is None:
                raise RuntimeError("cannot enqueue an event: device is not enrolled")
            wire = {
                "ts": ts,
                "device_id": identity.device_id,
                "child_id": identity.child_id,
                "type": type,
                "subject": subject,
                "duration_sec": duration_sec,
                "policy_id": policy_id,
            }
            try:
                event = Event.model_validate(wire)
            except ValidationError:
                self._bump("events_dropped_invalid")
                return False
            count = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            overflow = count + 1 - MAX_QUEUE_ROWS
            if overflow > 0:
                frozen = self._conn.execute(
                    "SELECT COUNT(*) FROM events WHERE batch_id IS NOT NULL"
                ).fetchone()[0]
                if frozen >= MAX_QUEUE_ROWS:
                    return False  # no room without touching a frozen row
                self._conn.execute(
                    "DELETE FROM events WHERE seq IN ("
                    " SELECT seq FROM events WHERE batch_id IS NULL ORDER BY seq LIMIT ?)",
                    (overflow,),
                )
            self._conn.execute(
                "INSERT INTO events(ts, type, subject, duration_sec, policy_id, batch_id)"
                " VALUES(?, ?, ?, ?, ?, NULL)",
                (
                    event.ts,
                    event.type.value,
                    event.subject,
                    event.duration_sec,
                    event.policy_id,
                ),
            )
            return True

    def queue_size(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def next_batch(
        self, limit: int = MAX_BATCH_EVENTS
    ) -> tuple[str, list[dict[str, Any]]] | None:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_BATCH_EVENTS:
            raise ValueError(f"limit must be an int in 1..{MAX_BATCH_EVENTS}")
        with self.transaction():
            row = self._conn.execute(
                "SELECT batch_id FROM events WHERE batch_id IS NOT NULL ORDER BY seq LIMIT 1"
            ).fetchone()
            if row is not None:
                batch_id = row[0]
            else:
                seqs = [
                    r[0]
                    for r in self._conn.execute(
                        "SELECT seq FROM events ORDER BY seq LIMIT ?", (limit,)
                    )
                ]
                if not seqs:
                    return None
                batch_id = None
            identity = self.load_identity()
            if identity is None:
                raise RuntimeError("cannot build a batch: device is not enrolled")
            if batch_id is None:
                batch_id = str(uuid.uuid4())
                # Assigning batch_id IS the freeze: membership never changes afterwards.
                self._conn.execute(
                    "UPDATE events SET batch_id = ? WHERE seq >= ? AND seq <= ?"
                    " AND batch_id IS NULL AND seq IN ("
                    " SELECT seq FROM events ORDER BY seq LIMIT ?)",
                    (batch_id, seqs[0], seqs[-1], limit),
                )
            rows = self._conn.execute(
                "SELECT ts, type, subject, duration_sec, policy_id FROM events"
                " WHERE batch_id = ? ORDER BY seq",
                (batch_id,),
            ).fetchall()
            events = [
                to_wire(
                    Event.model_validate(
                        {
                            "ts": ts,
                            "device_id": identity.device_id,
                            "child_id": identity.child_id,
                            "type": type_,
                            "subject": subject,
                            "duration_sec": duration_sec,
                            "policy_id": policy_id,
                        }
                    )
                )
                for ts, type_, subject, duration_sec, policy_id in rows
            ]
            return batch_id, events

    def ack_batch(self, batch_id: str) -> int:
        _require_str(batch_id, "batch_id")
        with self.transaction():
            return self._conn.execute(
                "DELETE FROM events WHERE batch_id = ?", (batch_id,)
            ).rowcount

    def drop_batch(self, batch_id: str) -> int:
        _require_str(batch_id, "batch_id")
        with self.transaction():
            count = self._conn.execute(
                "DELETE FROM events WHERE batch_id = ?", (batch_id,)
            ).rowcount
            if count > 0:
                self._bump("batches_dropped")
            return count

    # ------------------------------------------------------------------ #
    # Handled commands and pending results
    # ------------------------------------------------------------------ #

    def handled_commands(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT command_id, status, expires_at FROM handled_commands"
            ).fetchall()
        return {cid: {"status": status, "expires_at": exp} for cid, status, exp in rows}

    def record_handled(self, command_id: str, status: str, expires_at: int) -> None:
        _require_str(command_id, "command_id")
        status = _require_str(status, "status")
        _require_int(expires_at, "expires_at")
        with self.transaction():
            self._conn.execute(
                "INSERT OR IGNORE INTO handled_commands(command_id, status, expires_at)"
                " VALUES(?, ?, ?)",
                (command_id, status, expires_at),
            )

    def prune_handled(self, now_ms: int) -> int:
        _require_int(now_ms, "now_ms")
        with self.transaction():
            return self._conn.execute(
                "DELETE FROM handled_commands WHERE expires_at < ?",
                (now_ms - _HANDLED_RETENTION_MS,),
            ).rowcount

    def queue_result(self, command_id: str, status: str) -> None:
        _require_str(command_id, "command_id")
        status = _require_str(status, "status")
        with self.transaction():
            self._conn.execute(
                "INSERT OR REPLACE INTO pending_results(command_id, status) VALUES(?, ?)",
                (command_id, status),
            )

    def pending_results(self) -> list[dict[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT command_id, status FROM pending_results ORDER BY seq"
            ).fetchall()
        return [{"command_id": cid, "status": status} for cid, status in rows]

    def clear_results(self, command_ids: Iterable[str]) -> None:
        ids = [_require_str(cid, "command_id") for cid in command_ids]
        if not ids:
            return
        with self.transaction():
            for start in range(0, len(ids), _SQL_CHUNK):
                chunk = ids[start : start + _SQL_CHUNK]
                marks = ",".join("?" * len(chunk))
                self._conn.execute(
                    f"DELETE FROM pending_results WHERE command_id IN ({marks})", chunk
                )

    # ------------------------------------------------------------------ #
    # Purge and sync bookkeeping
    # ------------------------------------------------------------------ #

    def purge_local_data(self, keep_result_for: str | None = None) -> None:
        """Delete policy, ALL events and pending results except ``keep_result_for``.

        Kept: identity, tokens, handled_commands, engine_state, clock_guard,
        timezone, last_sync_ok_at and the counters.
        """
        with self.transaction():
            self._conn.execute("DELETE FROM policy")
            self._conn.execute("DELETE FROM events")
            if keep_result_for is None:
                self._conn.execute("DELETE FROM pending_results")
            else:
                self._conn.execute(
                    "DELETE FROM pending_results WHERE command_id <> ?", (keep_result_for,)
                )
            self._checkpoint_pending = True  # physical erase after the outermost commit

    def mark_sync_ok(self, ts_ms: int) -> None:
        _require_int(ts_ms, "ts_ms")
        self.set("last_sync_ok_at", str(ts_ms))

    def last_sync_ok_at(self) -> int | None:
        raw = self.get("last_sync_ok_at")
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError:
            return None