"""Command verification and application (AGENT_SPEC sections 7, 15 and 16).

``CommandHandler.handle`` takes the RAW dict received from the server and either
ignores it silently or applies it to an ``Evaluator``. There is no store, no I/O
and no clock access: the trusted time arrives as ``trusted_ms`` and the caller
persists ``CommandHandler.to_dict()`` and ``Evaluator.to_dict()`` together.

Behaviour mirrors FakeAgent's ``_verified_command`` / ``_handle_command``:

* raw not a dict, bad signature, ``Command.model_validate`` failure or a foreign
  ``device_id`` -> ``"ignored"`` (never reported, never recorded);
* ``command_id`` already handled -> ``"duplicate"`` (no effect, stored status);
* ``expires_at <= trusted_ms`` -> ``"expired"`` (recorded, no effect);
* otherwise the command is applied and recorded as ``"applied"``.

The ``locked`` event is never emitted here: the evaluator emits it on its next tick.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import ValidationError

from agent.core.evaluator import Evaluator, PendingEvent
from common.models import Command, CommandStatus, CommandType, EventType
from common.signing import verify

__all__ = ["CommandHandler", "HandledResult"]

_DAY_MS = 86_400_000
_APPLIED = CommandStatus.APPLIED.value
_EXPIRED = CommandStatus.EXPIRED.value
_STORED_STATUSES = frozenset({_APPLIED, _EXPIRED})
_RECORD_KEYS = frozenset({"status", "expires_at"})


@dataclass(frozen=True)
class HandledResult:
    """Outcome of ``CommandHandler.handle``.

    ``status`` is None only for ``"ignored"``. ``purge`` is True only when a
    purge_data command was applied by THIS call.
    """

    outcome: Literal["ignored", "duplicate", "expired", "applied"]
    command_id: str | None
    status: Literal["applied", "expired"] | None
    events: tuple[PendingEvent, ...]
    purge: bool


_IGNORED = HandledResult(
    outcome="ignored", command_id=None, status=None, events=(), purge=False
)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_trusted_ms(value: object) -> None:
    if not _is_int(value):
        raise TypeError("trusted_ms must be an int (epoch milliseconds)")
    if value < 0:  # type: ignore[operator]
        raise ValueError("trusted_ms must be >= 0")


def _check_command_id_key(key: object) -> str:
    """A lowercase hyphenated UUIDv4 string, exactly as Command.command_id is stored."""
    if not isinstance(key, str) or len(key) != 36:
        raise ValueError(f"handled key must be a lowercase UUIDv4 string: {key!r}")
    try:
        parsed = uuid.UUID(key)
    except ValueError as exc:
        raise ValueError(f"handled key is not a UUID: {key!r}") from exc
    if str(parsed) != key or parsed.version != 4:
        raise ValueError(f"handled key must be a lowercase UUIDv4 string: {key!r}")
    return key


def _load_handled(handled: Mapping[str, Mapping[str, Any]] | None) -> dict[str, dict[str, Any]]:
    """Strictly validate and deep-copy a persisted handled mapping."""
    if handled is None:
        return {}
    if not isinstance(handled, Mapping):
        raise ValueError("handled must be a mapping")
    result: dict[str, dict[str, Any]] = {}
    for key, record in handled.items():
        command_id = _check_command_id_key(key)
        if not isinstance(record, Mapping) or set(record) != _RECORD_KEYS:
            raise ValueError(
                f"handled[{command_id}] must be a mapping with exactly status and expires_at"
            )
        status = record["status"]
        if not isinstance(status, str) or status not in _STORED_STATUSES:
            raise ValueError(f"handled[{command_id}].status must be 'applied' or 'expired'")
        expires_at = record["expires_at"]
        if not _is_int(expires_at) or expires_at < 0:
            raise ValueError(f"handled[{command_id}].expires_at must be a non-negative int")
        result[command_id] = {"status": status, "expires_at": expires_at}
    return result


class CommandHandler:
    """Verifies, de-duplicates and applies signed commands (see module docstring)."""

    def __init__(
        self,
        public_key_b64u: str,
        device_id: str,
        handled: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        if not isinstance(public_key_b64u, str):
            raise ValueError("public_key_b64u must be a string")
        if not isinstance(device_id, str) or not device_id:
            raise ValueError("device_id must be a non-empty string")
        self._public_key = public_key_b64u
        self._device_id = device_id
        self._handled = _load_handled(handled)

    # ----- queries --------------------------------------------------------- #

    def is_handled(self, command_id: str) -> bool:
        return command_id in self._handled

    def to_dict(self) -> dict[str, dict[str, Any]]:
        """``{command_id: {"status": str, "expires_at": int}}`` (a deep copy)."""
        return copy.deepcopy(self._handled)

    def prune(self, now_ms: int) -> int:
        """Drop records with ``expires_at < now_ms - 86_400_000``; return how many."""
        cutoff = now_ms - _DAY_MS
        stale = [cid for cid, rec in self._handled.items() if rec["expires_at"] < cutoff]
        for command_id in stale:
            del self._handled[command_id]
        return len(stale)

    # ----- the handler ----------------------------------------------------- #

    def handle(
        self,
        raw: object,
        *,
        trusted_ms: int,
        evaluator: Evaluator,
        tz_name: str,
    ) -> HandledResult:
        _check_trusted_ms(trusted_ms)

        # 1. Verify the RAW dict (never a re-serialized model).
        if not isinstance(raw, dict) or not verify(raw, self._public_key):
            return _IGNORED

        # 2. Shape, params and window.
        try:
            command = Command.model_validate(raw)
        except ValidationError:
            return _IGNORED

        # 3. Own device only (literal comparison on the raw value).
        if raw["device_id"] != self._device_id:
            return _IGNORED

        command_id = command.command_id

        # 4. Duplicate delivery: no effect, report the stored status.
        stored = self._handled.get(command_id)
        if stored is not None:
            return HandledResult(
                outcome="duplicate",
                command_id=command_id,
                status=stored["status"],
                events=(),
                purge=False,
            )

        # 5. Expiry is judged with trusted time only.
        if command.expires_at <= trusted_ms:
            self._handled[command_id] = {"status": _EXPIRED, "expires_at": command.expires_at}
            return HandledResult(
                outcome="expired",
                command_id=command_id,
                status="expired",
                events=(),
                purge=False,
            )

        # 6. Apply, then record. An exception here propagates and records nothing.
        events: tuple[PendingEvent, ...] = ()
        purge = False
        if command.type is CommandType.LOCK_NOW:
            evaluator.set_manual_lock(True)
        elif command.type is CommandType.UNLOCK:
            evaluator.set_manual_lock(False)
        elif command.type is CommandType.ADD_TIME:
            minutes = command.params["minutes"]
            evaluator.add_time(command_id, minutes, trusted_ms, tz_name)
            events = (
                PendingEvent(EventType.OVERRIDE_GRANTED.value, "add_time", minutes * 60),
            )
        elif command.type is CommandType.PURGE_DATA:
            evaluator.purge_local()
            purge = True

        self._handled[command_id] = {"status": _APPLIED, "expires_at": command.expires_at}
        return HandledResult(
            outcome="applied",
            command_id=command_id,
            status="applied",
            events=events,
            purge=purge,
        )