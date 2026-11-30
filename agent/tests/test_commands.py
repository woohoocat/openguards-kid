"""Offline tests for agent.core.commands (no clock, no I/O, no Windows modules).

Time is injected as plain integer milliseconds (``trusted_ms``), so no clock object
is needed by the code under test.
"""

from __future__ import annotations

import copy
import json
import uuid
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest

from agent.core import timecalc
from agent.core.commands import CommandHandler, HandledResult
from agent.core.evaluator import EngineState, Evaluator, Observation, PendingEvent
from agent.core.usage import UsageState
from common.models import TimeRules
from common.signing import generate_keypair, sign

TZ = "Asia/Ho_Chi_Minh"
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _ms(dt: datetime) -> int:
    return (dt - _EPOCH) // timedelta(milliseconds=1)


NOW = _ms(datetime(2026, 3, 10, 10, 0, tzinfo=ZoneInfo(TZ)))
DAY_MS = 86_400_000

PRIV, PUB = generate_keypair()
OTHER_PRIV, OTHER_PUB = generate_keypair()
DEVICE_ID = str(uuid.uuid4())
FIXED_ID = "6f1f6f3e-0b7c-4d57-9a53-2f6f8a1c9e11"


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def new_id() -> str:
    return str(uuid.uuid4())


def make_command(
    ctype: str,
    params: dict | None = None,
    *,
    device_id: str = DEVICE_ID,
    command_id: str | None = None,
    issued_at: int = NOW - 1_000,
    expires_at: int = NOW + 600_000,
) -> dict:
    return {
        "command_id": command_id or new_id(),
        "device_id": device_id,
        "type": ctype,
        "params": {} if params is None else params,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "issued_by": new_id(),
    }


def signed(body: dict, key: str = PRIV) -> dict:
    return sign(body, key)


def make_handler(handled: dict | None = None) -> CommandHandler:
    return CommandHandler(PUB, DEVICE_ID, handled)


def make_evaluator() -> Evaluator:
    return Evaluator(UsageState(day_key=timecalc.day_key(NOW, TZ)))


def run(handler: CommandHandler, evaluator: Evaluator, raw: object, now: int = NOW) -> HandledResult:
    return handler.handle(raw, trusted_ms=now, evaluator=evaluator, tz_name=TZ)


def rules(warn: tuple[int, ...] = ()) -> TimeRules:
    return TimeRules.model_validate(
        {
            "daily_quota_min": {"weekday": 60, "weekend": 60},
            "schedule": ["1" * 48] * 7,
            "group_budget_min": {},
            "warn_before_min": list(warn),
            "grace_sec": 0,
            "idle_timeout_sec": 300,
        }
    )


def obs(mono_delta_ms: int = 1_000) -> Observation:
    return Observation(
        trusted_ms=NOW,
        mono_delta_ms=mono_delta_ms,
        idle_sec=0,
        session_active=True,
        workstation_locked=False,
        foreground_category=None,
    )


def assert_ignored(raw: object) -> None:
    handler, evaluator = make_handler(), make_evaluator()
    before = evaluator.to_dict()
    result = run(handler, evaluator, raw)
    assert result == HandledResult("ignored", None, None, (), False)
    assert handler.to_dict() == {}
    assert evaluator.to_dict() == before


# --------------------------------------------------------------------------- #
# ignored: never applied, never recorded
# --------------------------------------------------------------------------- #


def test_bad_signature_is_ignored() -> None:
    raw = signed(make_command("lock_now"))
    raw["signature"] = "A" * 86
    assert_ignored(raw)


def test_missing_signature_is_ignored() -> None:
    assert_ignored(make_command("lock_now"))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["params"].__setitem__("minutes", 120),
        lambda c: c.__setitem__("expires_at", c["expires_at"] + 1),
        lambda c: c.__setitem__("type", "lock_now"),
        lambda c: c.__setitem__("command_id", new_id()),
    ],
    ids=["params", "expires_at", "type", "command_id"],
)
def test_tampered_field_after_signing_is_ignored(mutate) -> None:
    raw = signed(make_command("add_time", {"minutes": 5}))
    mutate(raw)
    assert_ignored(raw)


def test_wrong_key_is_ignored() -> None:
    assert_ignored(signed(make_command("lock_now"), OTHER_PRIV))


def test_wrong_device_is_ignored() -> None:
    assert_ignored(signed(make_command("lock_now", device_id=new_id())))


@pytest.mark.parametrize(
    "garbage",
    [None, 5, 1.5, True, "text", b"bytes", [], ["x"], (), {}, {"signature": "x"}],
    ids=repr,
)
def test_garbage_input_types_are_ignored(garbage: object) -> None:
    assert_ignored(garbage)


def test_list_wrapping_a_valid_command_is_ignored() -> None:
    assert_ignored([signed(make_command("lock_now"))])


@pytest.mark.parametrize(
    ("ctype", "params"),
    [
        ("add_time", {"minutes": 0}),
        ("add_time", {"minutes": 121}),
        ("add_time", {"minutes": -1}),
        ("add_time", {"minutes": True}),
        ("add_time", {"minutes": "5"}),
        ("add_time", {"minutes": 5, "extra": 1}),
        ("add_time", {}),
        ("lock_now", {"minutes": 5}),
        ("unlock", {"x": 1}),
        ("purge_data", {"minutes": 1}),
        ("not_a_command", {}),
    ],
)
def test_invalid_params_are_ignored(ctype: str, params: dict) -> None:
    assert_ignored(signed(make_command(ctype, params)))


def test_invalid_window_is_ignored() -> None:
    assert_ignored(signed(make_command("lock_now", issued_at=NOW, expires_at=NOW)))


def test_trusted_ms_type_is_checked() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    raw = signed(make_command("lock_now"))
    for bad in (1.5, True, "1"):
        with pytest.raises(TypeError):
            handler.handle(raw, trusted_ms=bad, evaluator=evaluator, tz_name=TZ)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        handler.handle(raw, trusted_ms=-1, evaluator=evaluator, tz_name=TZ)
    assert handler.to_dict() == {}


def test_raw_is_never_mutated() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    raw = signed(make_command("add_time", {"minutes": 5}))
    snapshot = copy.deepcopy(raw)
    run(handler, evaluator, raw)
    run(handler, evaluator, raw)
    assert raw == snapshot


# --------------------------------------------------------------------------- #
# duplicate / expired
# --------------------------------------------------------------------------- #


def test_duplicate_add_time_grants_once_and_returns_stored_status() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    raw = signed(make_command("add_time", {"minutes": 10}))

    first = run(handler, evaluator, raw)
    assert first.outcome == "applied"
    assert len(evaluator.usage.grants) == 1

    second = run(handler, evaluator, raw)
    assert second == HandledResult("duplicate", first.command_id, "applied", (), False)
    assert len(evaluator.usage.grants) == 1
    assert evaluator.usage.grants[0].ms_left == 10 * 60_000


@pytest.mark.parametrize(
    ("ctype", "params"),
    [("lock_now", {}), ("add_time", {"minutes": 5}), ("purge_data", {})],
)
def test_expired_command_is_recorded_and_not_applied(ctype: str, params: dict) -> None:
    handler, evaluator = make_handler(), make_evaluator()
    before = evaluator.to_dict()
    command = make_command(ctype, params, expires_at=NOW)  # expires_at <= trusted_ms
    raw = signed(command)

    result = run(handler, evaluator, raw)
    assert result == HandledResult("expired", command["command_id"], "expired", (), False)
    assert evaluator.to_dict() == before
    assert handler.to_dict() == {command["command_id"]: {"status": "expired", "expires_at": NOW}}

    again = run(handler, evaluator, raw, now=NOW - 10_000)  # even if time "moved back"
    assert again == HandledResult("duplicate", command["command_id"], "expired", (), False)
    assert evaluator.to_dict() == before


def test_command_expiring_one_ms_later_is_applied() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    result = run(handler, evaluator, signed(make_command("lock_now", expires_at=NOW + 1)))
    assert result.outcome == "applied"
    assert evaluator.manual_lock is True


# --------------------------------------------------------------------------- #
# applying commands
# --------------------------------------------------------------------------- #


def test_lock_now_then_unlock() -> None:
    handler, evaluator = make_handler(), make_evaluator()

    locked = run(handler, evaluator, signed(make_command("lock_now")))
    assert locked.outcome == "applied"
    assert locked.status == "applied"
    assert locked.events == ()  # the evaluator emits `locked` on its next tick
    assert locked.purge is False
    assert evaluator.manual_lock is True

    unlocked = run(handler, evaluator, signed(make_command("unlock")))
    assert unlocked.outcome == "applied"
    assert unlocked.events == ()
    assert evaluator.manual_lock is False
    assert len(handler.to_dict()) == 2


def test_unlock_without_manual_lock_changes_nothing() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    before = evaluator.to_dict()
    result = run(handler, evaluator, signed(make_command("unlock")))
    assert result.outcome == "applied"
    assert result.events == ()
    assert result.purge is False
    assert evaluator.to_dict() == before


@pytest.mark.parametrize("minutes", [1, 15, 120])
def test_add_time_grants_minutes_until_local_midnight(minutes: int) -> None:
    handler, evaluator = make_handler(), make_evaluator()
    command = make_command("add_time", {"minutes": minutes})
    result = run(handler, evaluator, signed(command))

    assert result.outcome == "applied"
    assert result.command_id == command["command_id"]
    assert result.purge is False
    assert result.events == (PendingEvent("override_granted", "add_time", minutes * 60),)

    [grant] = evaluator.usage.grants
    assert grant.command_id == command["command_id"]
    assert grant.ms_left == minutes * 60_000
    assert grant.expires_at_ms == timecalc.next_local_midnight_ms(NOW, TZ)


def test_lock_now_plus_add_time_stays_locked_manual_after_tick() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    run(handler, evaluator, signed(make_command("lock_now")))
    run(handler, evaluator, signed(make_command("add_time", {"minutes": 15})))

    decision = evaluator.tick(rules(), TZ, obs())
    assert decision.state is EngineState.LOCKED
    assert decision.lock_reason == "manual"
    assert evaluator.state is EngineState.LOCKED
    assert PendingEvent("locked", "manual", 0) in decision.events
    assert decision.pool_left_sec == 15 * 60


def test_purge_clears_grants_and_warned_once() -> None:
    handler = make_handler()
    today = timecalc.day_key(NOW, TZ)
    evaluator = Evaluator(UsageState(day_key=today, total_ms=51 * 60_000))
    evaluator.add_time(new_id(), 1, NOW, TZ)
    decision = evaluator.tick(rules(warn=(10, 5, 1)), TZ, obs(mono_delta_ms=0))
    assert decision.state is EngineState.WARNING
    assert evaluator.to_dict()["warned"] == [[today, 10]]
    assert evaluator.usage.grants
    evaluator.set_manual_lock(True)

    raw = signed(make_command("purge_data"))
    first = run(handler, evaluator, raw)
    assert first.outcome == "applied"
    assert first.status == "applied"
    assert first.events == ()
    assert first.purge is True
    assert evaluator.usage.grants == []
    assert evaluator.to_dict()["warned"] == []
    # kept: totals, manual lock and engine state
    assert evaluator.usage.total_ms == 51 * 60_000
    assert evaluator.manual_lock is True
    assert evaluator.state is EngineState.WARNING

    repeat = run(handler, evaluator, raw)
    assert repeat == HandledResult("duplicate", first.command_id, "applied", (), False)
    assert repeat.purge is False


def test_failed_apply_records_nothing_and_can_be_retried() -> None:
    handler, evaluator = make_handler(), make_evaluator()
    raw = signed(make_command("add_time", {"minutes": 5}))

    with pytest.raises(ZoneInfoNotFoundError):
        handler.handle(raw, trusted_ms=NOW, evaluator=evaluator, tz_name="Not/AZone")
    assert handler.to_dict() == {}
    assert evaluator.usage.grants == []

    retry = run(handler, evaluator, raw)
    assert retry.outcome == "applied"
    assert len(evaluator.usage.grants) == 1


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #


def test_to_dict_round_trip_keeps_dedupe() -> None:
    first_handler, evaluator = make_handler(), make_evaluator()
    command = make_command("add_time", {"minutes": 7})
    raw = signed(command)
    run(first_handler, evaluator, raw)

    persisted = first_handler.to_dict()
    assert persisted == {
        command["command_id"]: {"status": "applied", "expires_at": command["expires_at"]}
    }

    second_handler = make_handler(json.loads(json.dumps(persisted)))
    assert second_handler.is_handled(command["command_id"])
    assert second_handler.to_dict() == persisted
    again = run(second_handler, evaluator, raw)
    assert again == HandledResult("duplicate", command["command_id"], "applied", (), False)
    assert len(evaluator.usage.grants) == 1


def test_handler_copies_its_input_and_output() -> None:
    source = {FIXED_ID: {"status": "applied", "expires_at": 5}}
    handler = make_handler(source)
    source[FIXED_ID]["status"] = "expired"
    out = handler.to_dict()
    out[FIXED_ID]["expires_at"] = 999
    assert handler.to_dict() == {FIXED_ID: {"status": "applied", "expires_at": 5}}


def test_is_handled_is_false_for_unknown_ids() -> None:
    handler = make_handler()
    assert handler.is_handled(FIXED_ID) is False
    assert handler.to_dict() == {}


def test_prune_boundary() -> None:
    ids = [new_id() for _ in range(3)]
    handler = make_handler(
        {
            ids[0]: {"status": "applied", "expires_at": NOW - DAY_MS - 1},  # dropped
            ids[1]: {"status": "expired", "expires_at": NOW - DAY_MS},  # kept (not <)
            ids[2]: {"status": "applied", "expires_at": NOW + 1},  # kept
        }
    )
    assert handler.prune(NOW) == 1
    assert not handler.is_handled(ids[0])
    assert handler.is_handled(ids[1])
    assert handler.is_handled(ids[2])
    assert handler.prune(NOW) == 0
    assert make_handler().prune(NOW) == 0


def test_pruned_command_is_ignored_by_dedupe_but_still_expired() -> None:
    """After pruning, an old replay is caught by the expiry check, not applied."""
    handler, evaluator = make_handler(), make_evaluator()
    command = make_command("lock_now", expires_at=NOW + 1_000)
    raw = signed(command)
    run(handler, evaluator, raw)
    later = NOW + 2 * DAY_MS
    assert handler.prune(later) == 1
    evaluator.set_manual_lock(False)
    result = run(handler, evaluator, raw, now=later)
    assert result.outcome == "expired"
    assert evaluator.manual_lock is False


# --------------------------------------------------------------------------- #
# strict validation of the handled mapping
# --------------------------------------------------------------------------- #

_OK = {"status": "applied", "expires_at": 1}


@pytest.mark.parametrize(
    "handled",
    [
        [],
        "text",
        {"not-a-uuid": _OK},
        {FIXED_ID.upper(): _OK},
        {1: _OK},
        {FIXED_ID: []},
        {FIXED_ID: None},
        {FIXED_ID: {"status": "applied"}},
        {FIXED_ID: {"expires_at": 1}},
        {FIXED_ID: {"status": "applied", "expires_at": 1, "extra": 0}},
        {FIXED_ID: {"status": "pending", "expires_at": 1}},
        {FIXED_ID: {"status": "rejected", "expires_at": 1}},
        {FIXED_ID: {"status": 1, "expires_at": 1}},
        {FIXED_ID: {"status": "applied", "expires_at": 1.0}},
        {FIXED_ID: {"status": "applied", "expires_at": True}},
        {FIXED_ID: {"status": "applied", "expires_at": -1}},
        {FIXED_ID: {"status": "applied", "expires_at": "1"}},
    ],
    ids=repr,
)
def test_malformed_handled_is_rejected(handled: object) -> None:
    with pytest.raises(ValueError):
        CommandHandler(PUB, DEVICE_ID, handled)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "handled",
    [None, {}, {FIXED_ID: {"status": "expired", "expires_at": 0}}, {FIXED_ID: _OK}],
)
def test_valid_handled_is_accepted(handled: dict | None) -> None:
    handler = CommandHandler(PUB, DEVICE_ID, handled)
    assert handler.to_dict() == (handled or {})


@pytest.mark.parametrize("device_id", ["", None, 5])
def test_invalid_device_id_is_rejected(device_id: object) -> None:
    with pytest.raises(ValueError):
        CommandHandler(PUB, device_id)  # type: ignore[arg-type]