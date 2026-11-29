"""Offline pytest suite for common/models.py (CONTRACT v1.0 sections 1-4, 6)."""

import base64
import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

# Make `import common.models` work for a bare `pytest` run from any directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.models import (  # noqa: E402
    Action,
    AppRule,
    Category,
    Command,
    CommandBody,
    CommandStatus,
    CommandType,
    DomainRule,
    Event,
    EventBatch,
    EventType,
    HeartbeatRequest,
    HeartbeatResponse,
    LockReason,
    Policy,
    PolicyBody,
    RequestKind,
    RequestStatus,
    Role,
    to_wire,
)

UUID_A = "3f2b8c1e-5a4d-4e2b-9c1a-7d6e5f4a3b2c"
UUID_B = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
UUID_C = "0b9d7c6e-1f2a-4b3c-a4d5-e6f708192a3b"
UUID_V1 = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
SIG = base64.urlsafe_b64encode(bytes(range(64))).rstrip(b"=").decode()
SHA = "a" * 64
_MISSING = object()


# --------------------------------------------------------------------------- #
# Factories / helpers
# --------------------------------------------------------------------------- #


def make_event(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ts": 1795000000000,
        "device_id": UUID_A,
        "child_id": UUID_B,
        "type": "app_start",
        "subject": "chrome.exe",
        "duration_sec": 0,
        "policy_id": 4021,
    }
    base.update(over)
    return base


def make_policy_dict() -> dict[str, Any]:
    row = "0" * 14 + "1" * 28 + "0" * 6
    return {
        "policy_id": 4021,
        "version": 17,
        "child_id": UUID_B,
        "issued_at": 1795000000000,
        "expires_at": 1795604800000,
        "timezone": "Asia/Ho_Chi_Minh",
        "time": {
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": [row] * 7,
            "group_budget_min": {"games": 45},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 60,
            "idle_timeout_sec": 300,
        },
        "apps": {
            "mode": "blocklist",
            "rules": [
                {
                    "rule_id": "a1",
                    "name": "game.exe",
                    "sha256": None,
                    "category": "games",
                    "action": "block",
                    "source": "parent",
                }
            ],
        },
        "web": {
            "category_actions": {
                "education": "allow",
                "entertainment": "allow",
                "social": "block",
                "games": "block",
                "inappropriate": "block",
                "uncategorized": "allow",
            },
            "domains": [
                {
                    "domain": "example.com",
                    "category": "education",
                    "action": "allow",
                    "subdomains": True,
                    "source": "default",
                }
            ],
            "safesearch": True,
            "doh_block": ["dns.google"],
        },
        "always_allow": ["school.example.edu.vn"],
        "signature": SIG,
    }


def make_command_dict(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "command_id": UUID_C,
        "device_id": UUID_A,
        "type": "add_time",
        "params": {"minutes": 30},
        "issued_at": 1795000000000,
        "expires_at": 1795000300000,
        "issued_by": UUID_B,
        "signature": SIG,
    }
    base.update(over)
    return base


def change(base: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    """Deep-copy `base`, set (or delete, if value is _MISSING) the dotted `path`."""
    data = copy.deepcopy(base)
    cur: Any = data
    parts = path.split(".")
    for part in parts[:-1]:
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    last = parts[-1]
    key: Any = int(last) if isinstance(cur, list) else last
    if value is _MISSING:
        del cur[key]
    else:
        cur[key] = value
    return data


def assert_plain(obj: Any) -> None:
    """Only dict/list/str/int/bool/None, and enums already reduced to exact `str`."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert type(k) is str
            assert_plain(v)
    elif isinstance(obj, list):
        for item in obj:
            assert_plain(item)
    else:
        assert obj is None or type(obj) in (str, int, bool)


# --------------------------------------------------------------------------- #
# Section 1: enums, conventions
# --------------------------------------------------------------------------- #


def test_enum_values_are_exact() -> None:
    assert {e.value for e in EventType} == {
        "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
        "quota_warning", "locked", "unlock_request", "override_granted",
    }
    assert {e.value for e in Category} == {
        "education", "entertainment", "social", "games", "inappropriate", "uncategorized",
    }
    assert {e.value for e in Action} == {"allow", "block"}
    assert {e.value for e in CommandType} == {"lock_now", "unlock", "add_time", "purge_data"}
    assert {e.value for e in CommandStatus} == {
        "pending", "delivered", "applied", "rejected", "expired",
    }
    assert {e.value for e in RequestKind} == {"more_time", "unblock_site"}
    assert {e.value for e in RequestStatus} == {"pending", "approved", "denied"}
    assert {e.value for e in Role} == {"parent", "admin"}
    assert {e.value for e in LockReason} == {"manual", "schedule", "quota", "clock_rollback"}


def test_models_are_frozen_and_forbid_extras() -> None:
    event = Event.model_validate(make_event())
    with pytest.raises(ValidationError):
        event.ts = 1  # type: ignore[misc]
    with pytest.raises(ValidationError):
        Event.model_validate(make_event(extra_field=1))
    policy = Policy.model_validate(make_policy_dict())
    with pytest.raises(ValidationError):
        policy.version = 99  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# UUID fields
# --------------------------------------------------------------------------- #


def test_uuid_uppercase_is_normalized() -> None:
    event = Event.model_validate(make_event(device_id=UUID_A.upper(), child_id=UUID_B.upper()))
    assert event.device_id == UUID_A
    assert event.child_id == UUID_B


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-uuid",
        "",
        UUID_A.replace("-", ""),
        "{" + UUID_A + "}",
        "urn:uuid:" + UUID_A,
        UUID_V1,
        123,
        None,
    ],
)
def test_uuid_invalid(bad: Any) -> None:
    with pytest.raises(ValidationError):
        Event.model_validate(make_event(device_id=bad))


# --------------------------------------------------------------------------- #
# Section 2: Event
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("type_", "subject", "duration"),
    [
        ("app_start", "chrome.exe", 0),
        ("app_stop", "chrome.exe", 125),
        ("app_stop", "chrome.exe", 0),
        ("domain_query", "youtube.com", 0),
        ("blocked_app", "game.exe", 0),
        ("blocked_domain", "hcmus.edu.vn", 0),
        ("quota_warning", None, 600),
        ("quota_warning", None, 300),
        ("quota_warning", None, 60),
        ("locked", "manual", 0),
        ("locked", "schedule", 0),
        ("locked", "quota", 0),
        ("locked", "clock_rollback", 0),
        ("unlock_request", None, 0),
        ("unlock_request", "game.exe", 0),
        ("unlock_request", "youtube.com", 0),
        ("override_granted", "add_time", 900),
    ],
)
def test_event_valid_per_type(type_: str, subject: str | None, duration: int) -> None:
    event = Event.model_validate(make_event(type=type_, subject=subject, duration_sec=duration))
    assert event.type == type_


@pytest.mark.parametrize(
    "over",
    [
        # subject required
        {"type": "app_start", "subject": None},
        {"type": "app_stop", "subject": None, "duration_sec": 5},
        {"type": "domain_query", "subject": None},
        {"type": "blocked_app", "subject": None},
        {"type": "blocked_domain", "subject": None},
        {"type": "locked", "subject": None},
        {"type": "override_granted", "subject": None, "duration_sec": 60},
        # bad exe names
        {"type": "app_stop", "subject": "C:\\games\\g.exe", "duration_sec": 5},
        {"type": "app_start", "subject": "dir/g.exe"},
        {"type": "app_start", "subject": "Chrome.EXE"},
        {"type": "app_start", "subject": ""},
        # bad domains
        {"type": "domain_query", "subject": "https://x.com/a"},
        {"type": "domain_query", "subject": "youtube.com."},
        {"type": "domain_query", "subject": "YouTube.com"},
        {"type": "blocked_domain", "subject": "youtube.com:443"},
        {"type": "blocked_domain", "subject": "x.com/path"},
        # durations
        {"type": "app_start", "duration_sec": 5},
        {"type": "app_stop", "duration_sec": -1},
        {"type": "domain_query", "subject": "x.com", "duration_sec": 1},
        {"type": "blocked_app", "subject": "g.exe", "duration_sec": 1},
        {"type": "locked", "subject": "manual", "duration_sec": 3},
        {"type": "unlock_request", "subject": None, "duration_sec": 1},
        {"type": "quota_warning", "subject": None, "duration_sec": 123},
        {"type": "quota_warning", "subject": None, "duration_sec": 0},
        # subject must be null / specific value
        {"type": "quota_warning", "subject": "x.exe", "duration_sec": 600},
        {"type": "locked", "subject": "bogus"},
        {"type": "unlock_request", "subject": "C:\\a.exe"},
        {"type": "override_granted", "subject": "other", "duration_sec": 60},
        # field-level
        {"type": "bogus_type"},
        {"ts": -1},
        {"ts": 1.5},
        {"ts": 1795000000000.0},
        {"ts": "1795000000000"},
        {"ts": True},
        {"duration_sec": 1.0},
        {"policy_id": "4021"},
        {"policy_id": 1.0},
    ],
)
def test_event_invalid(over: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Event.model_validate(make_event(**over))


def test_event_ts_zero_is_allowed() -> None:
    assert Event.model_validate(make_event(ts=0)).ts == 0


@pytest.mark.parametrize(
    "field", ["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"]
)
def test_event_missing_field(field: str) -> None:
    data = make_event()
    del data[field]
    with pytest.raises(ValidationError):
        Event.model_validate(data)


# --------------------------------------------------------------------------- #
# Section 2: EventBatch
# --------------------------------------------------------------------------- #


def test_batch_valid_bounds() -> None:
    one = EventBatch.model_validate({"batch_id": UUID_C, "events": [make_event()]})
    assert len(one.events) == 1
    many = EventBatch.model_validate({"batch_id": UUID_C, "events": [make_event()] * 500})
    assert len(many.events) == 500


@pytest.mark.parametrize("count", [0, 501])
def test_batch_size_out_of_range(count: int) -> None:
    with pytest.raises(ValidationError):
        EventBatch.model_validate({"batch_id": UUID_C, "events": [make_event()] * count})


def test_batch_invalid_other() -> None:
    with pytest.raises(ValidationError):
        EventBatch.model_validate({"batch_id": "nope", "events": [make_event()]})
    with pytest.raises(ValidationError):
        EventBatch.model_validate({"batch_id": UUID_C, "events": [make_event(ts=-1)]})
    with pytest.raises(ValidationError):
        EventBatch.model_validate({"batch_id": UUID_C, "events": [make_event()], "x": 1})


def test_batch_round_trip() -> None:
    data = {"batch_id": UUID_C, "events": [make_event(), make_event(type="locked", subject="quota")]}
    assert to_wire(EventBatch.model_validate(data)) == data


# --------------------------------------------------------------------------- #
# Section 3: Policy
# --------------------------------------------------------------------------- #


def test_policy_valid() -> None:
    policy = Policy.model_validate(make_policy_dict())
    assert policy.version == 17
    assert policy.web.category_actions[Category.GAMES] is Action.BLOCK


def test_policy_body_without_signature_and_rejects_signature() -> None:
    data = make_policy_dict()
    del data["signature"]
    PolicyBody.model_validate(data)
    with pytest.raises(ValidationError):
        PolicyBody.model_validate(make_policy_dict())  # signature is an extra field there
    with pytest.raises(ValidationError):
        Policy.model_validate(data)  # signature required on Policy


def test_policy_uppercase_uuid_normalized() -> None:
    data = change(make_policy_dict(), "child_id", UUID_B.upper())
    assert Policy.model_validate(data).child_id == UUID_B


@pytest.mark.parametrize("tz", ["Asia/Ho_Chi_Minh", "UTC", "America/New_York"])
def test_timezone_valid(tz: str) -> None:
    assert Policy.model_validate(change(make_policy_dict(), "timezone", tz)).timezone == tz


@pytest.mark.parametrize("tz", ["Mars/Olympus", "", "UTC+7", "../etc/passwd", "Not A Zone", 7])
def test_timezone_invalid(tz: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "timezone", tz))


@pytest.mark.parametrize(
    ("issued", "expires"),
    [(1795000000000, 1795000000000), (1795000000000, 1794999999999), (0, 0)],
)
def test_policy_expiry_must_follow_issue(issued: int, expires: int) -> None:
    data = change(change(make_policy_dict(), "issued_at", issued), "expires_at", expires)
    with pytest.raises(ValidationError, match="expires_at"):
        Policy.model_validate(data)


def test_policy_expiry_minimal_valid() -> None:
    data = change(change(make_policy_dict(), "issued_at", 0), "expires_at", 1)
    Policy.model_validate(data)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("issued_at", -1),
        ("issued_at", 1795000000000.0),
        ("issued_at", "1795000000000"),
        ("expires_at", -5),
        ("version", 0),
        ("version", "17"),
        ("version", 17.0),
        ("policy_id", "4021"),
        ("child_id", "bad"),
    ],
)
def test_policy_scalar_invalid(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), path, value))


# ---- schedule ----


def test_schedule_valid_all_zero_and_all_one() -> None:
    data = change(make_policy_dict(), "time.schedule", ["0" * 48] * 7)
    Policy.model_validate(data)
    data = change(make_policy_dict(), "time.schedule", ["1" * 48] * 7)
    Policy.model_validate(data)


@pytest.mark.parametrize(
    "schedule",
    [
        ["1" * 48] * 6,
        ["1" * 48] * 8,
        [],
        ["1" * 47] + ["1" * 48] * 6,
        ["1" * 49] + ["1" * 48] * 6,
        ["1" * 47 + "2"] + ["1" * 48] * 6,
        ["1" * 47 + "a"] + ["1" * 48] * 6,
        ["1" * 47 + "\n"] + ["1" * 48] * 6,
        ["1" * 48] * 6 + [""],
        ["1" * 48] * 6 + [1],
    ],
)
def test_schedule_invalid(schedule: list[Any]) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "time.schedule", schedule))


# ---- quotas ----


@pytest.mark.parametrize("value", [0, 1, 1440])
def test_quota_valid(value: int) -> None:
    data = change(make_policy_dict(), "time.daily_quota_min.weekday", value)
    assert Policy.model_validate(data).time.daily_quota_min.weekday == value


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("time.daily_quota_min.weekday", -1),
        ("time.daily_quota_min.weekday", 1441),
        ("time.daily_quota_min.weekend", 1441),
        ("time.daily_quota_min.weekend", 90.0),
        ("time.daily_quota_min.weekday", "90"),
        ("time.daily_quota_min.weekday", True),
        ("time.daily_quota_min.weekday", _MISSING),
        ("time.daily_quota_min.extra", 5),
        ("time.group_budget_min", {"bogus": 10}),
        ("time.group_budget_min", {"games": -1}),
        ("time.group_budget_min", {"games": 1441}),
        ("time.group_budget_min", {"games": 4.5}),
        ("time.warn_before_min", [10, -5]),
        ("time.warn_before_min", [10.0]),
        ("time.grace_sec", -1),
        ("time.idle_timeout_sec", 1.5),
    ],
)
def test_time_rules_invalid(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), path, value))


def test_group_budget_absent_category_is_ok() -> None:
    data = change(make_policy_dict(), "time.group_budget_min", {})
    assert Policy.model_validate(data).time.group_budget_min == {}

@pytest.mark.parametrize("warn", [[10, 5, 1], [5], []])
def test_warn_before_min_valid(warn: list[int]) -> None:
    data = change(make_policy_dict(), "time.warn_before_min", warn)
    assert list(Policy.model_validate(data).time.warn_before_min) == warn


@pytest.mark.parametrize("warn", [[3], [10, 10]])
def test_warn_before_min_invalid(warn: list[int]) -> None:
    # [3] is outside {10, 5, 1}; [10, 10] contains a duplicate (CONTRACT section 7).
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "time.warn_before_min", warn))

# ---- sha256 / app rules ----


def test_app_rule_sha256_valid() -> None:
    data = change(make_policy_dict(), "apps.rules.0.sha256", SHA)
    assert Policy.model_validate(data).apps.rules[0].sha256 == SHA
    AppRule.model_validate(make_policy_dict()["apps"]["rules"][0])  # null sha256


@pytest.mark.parametrize(
    "sha",
    ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "", " " + "a" * 63, "a" * 64 + "\n", 5],
)
def test_app_rule_sha256_invalid(sha: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "apps.rules.0.sha256", sha))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("apps.rules.0.name", "C:\\games\\g.exe"),
        ("apps.rules.0.name", "dir/g.exe"),
        ("apps.rules.0.name", "Game.exe"),
        ("apps.rules.0.name", ""),
        ("apps.rules.0.name", " game.exe"),
        ("apps.rules.0.rule_id", ""),
        ("apps.rules.0.category", "bogus"),
        ("apps.rules.0.action", "maybe"),
        ("apps.rules.0.source", "admin"),
        ("apps.rules.0.extra", 1),
        ("apps.mode", "denylist"),
        ("apps.mode", "Blocklist"),
    ],
)
def test_app_rules_invalid(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), path, value))


def test_app_mode_allowlist_valid() -> None:
    data = change(make_policy_dict(), "apps.mode", "allowlist")
    assert Policy.model_validate(data).apps.mode == "allowlist"


# ---- web / domains ----


@pytest.mark.parametrize(
    "domain",
    ["example.com", "hcmus.edu.vn", "school.example.edu.vn", "dns.google",
     "xn--bcher-kva.example", "a-b.c-d.org"],
)
def test_domain_valid(domain: str) -> None:
    rule = DomainRule.model_validate(
        {"domain": domain, "category": "education", "action": "allow",
         "subdomains": False, "source": "parent"}
    )
    assert rule.domain == domain


@pytest.mark.parametrize(
    "domain",
    [
        "https://x.com/a",
        "http://x.com",
        "x.com/",
        "x.com/path",
        "X.com",
        "x.com.",
        "x.com:80",
        "user@x.com",
        "x.com?q=1",
        "localhost",
        "a b.com",
        "-x.com",
        "x-.com",
        "x..com",
        ".x.com",
        "1.2.3.4",
        "",
        "a" * 64 + ".com",
        5,
    ],
)
def test_domain_invalid_everywhere(domain: Any) -> None:
    base = make_policy_dict()
    with pytest.raises(ValidationError):
        Policy.model_validate(change(base, "web.domains.0.domain", domain))
    with pytest.raises(ValidationError):
        Policy.model_validate(change(base, "always_allow", [domain]))
    with pytest.raises(ValidationError):
        Policy.model_validate(change(base, "web.doh_block", [domain]))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("web.domains.0.subdomains", "yes"),
        ("web.domains.0.subdomains", 1),
        ("web.domains.0.source", "other"),
        ("web.domains.0.category", "bogus"),
        ("web.domains.0.action", "deny"),
        ("web.safesearch", "true"),
        ("web.extra", 1),
    ],
)
def test_web_rules_invalid(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), path, value))


@pytest.mark.parametrize("category", [c.value for c in Category])
def test_category_actions_missing_any_category(category: str) -> None:
    data = change(make_policy_dict(), f"web.category_actions.{category}", _MISSING)
    with pytest.raises(ValidationError, match="category_actions"):
        Policy.model_validate(data)


def test_category_actions_extra_or_bad_values() -> None:
    base = make_policy_dict()
    with pytest.raises(ValidationError):
        Policy.model_validate(change(base, "web.category_actions.bogus", "allow"))
    with pytest.raises(ValidationError):
        Policy.model_validate(change(base, "web.category_actions.games", "maybe"))


# ---- signature, structure ----


def test_policy_signature_valid_without_padding() -> None:
    assert Policy.model_validate(make_policy_dict()).signature == SIG


@pytest.mark.parametrize("sig", ["", "abc=", "ab+/", "ab cd", "a", "abcde", 5, None])
def test_policy_signature_invalid(sig: Any) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "signature", sig))


@pytest.mark.parametrize(
    "path",
    ["time", "apps", "web", "always_allow", "timezone", "version", "policy_id", "child_id",
     "issued_at", "expires_at", "signature", "time.schedule", "web.safesearch",
     "web.doh_block", "apps.rules.0.sha256"],
)
def test_policy_missing_fields(path: str) -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), path, _MISSING))


def test_policy_extra_fields_forbidden() -> None:
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "surprise", 1))
    with pytest.raises(ValidationError):
        Policy.model_validate(change(make_policy_dict(), "time.surprise", 1))


# --------------------------------------------------------------------------- #
# Section 4: Command
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("type_", "params"),
    [
        ("lock_now", {}),
        ("unlock", {}),
        ("purge_data", {}),
        ("add_time", {"minutes": 1}),
        ("add_time", {"minutes": 30}),
        ("add_time", {"minutes": 120}),
    ],
)
def test_command_valid(type_: str, params: dict[str, int]) -> None:
    cmd = Command.model_validate(make_command_dict(type=type_, params=params))
    assert cmd.type == type_
    assert cmd.params == params


@pytest.mark.parametrize(
    ("type_", "params"),
    [
        ("add_time", {}),
        ("add_time", {"minutes": 0}),
        ("add_time", {"minutes": 121}),
        ("add_time", {"minutes": -5}),
        ("add_time", {"minutes": 30.0}),
        ("add_time", {"minutes": "30"}),
        ("add_time", {"minutes": True}),
        ("add_time", {"minutes": 30, "extra": 1}),
        ("add_time", {"mins": 30}),
        ("lock_now", {"minutes": 5}),
        ("unlock", {"x": 1}),
        ("purge_data", {"minutes": 1}),
        ("lock_now", None),
        ("lock_now", []),
        ("add_time", "minutes=30"),
    ],
)
def test_command_params_invalid(type_: str, params: Any) -> None:
    with pytest.raises(ValidationError):
        Command.model_validate(make_command_dict(type=type_, params=params))


@pytest.mark.parametrize(
    "over",
    [
        {"expires_at": 1795000000000},
        {"expires_at": 1794999999999},
        {"issued_at": -1},
        {"issued_at": 1.5},
        {"command_id": "bad"},
        {"device_id": UUID_V1},
        {"issued_by": ""},
        {"type": "reboot"},
        {"signature": "abc="},
        {"signature": ""},
        {"extra": 1},
    ],
)
def test_command_invalid_other(over: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Command.model_validate(make_command_dict(**over))


def test_command_uppercase_uuids_normalized() -> None:
    cmd = Command.model_validate(
        make_command_dict(command_id=UUID_C.upper(), device_id=UUID_A.upper(),
                          issued_by=UUID_B.upper())
    )
    assert (cmd.command_id, cmd.device_id, cmd.issued_by) == (UUID_C, UUID_A, UUID_B)


def test_command_body_and_signature() -> None:
    data = make_command_dict()
    del data["signature"]
    CommandBody.model_validate(data)
    with pytest.raises(ValidationError):
        Command.model_validate(data)
    with pytest.raises(ValidationError):
        CommandBody.model_validate(make_command_dict())


@pytest.mark.parametrize("field", list(make_command_dict()))
def test_command_missing_field(field: str) -> None:
    data = make_command_dict()
    del data[field]
    with pytest.raises(ValidationError):
        Command.model_validate(data)


# --------------------------------------------------------------------------- #
# Section 6: Heartbeat
# --------------------------------------------------------------------------- #


def make_heartbeat_request(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "policy_version": 17,
        "quota_used_sec": 1234,
        "locked": False,
        "agent_version": "1.0.0",
        "command_results": [
            {"command_id": UUID_C, "status": "applied"},
            {"command_id": UUID_A, "status": "rejected"},
            {"command_id": UUID_B, "status": "expired"},
        ],
    }
    base.update(over)
    return base


def test_heartbeat_request_valid() -> None:
    assert HeartbeatRequest.model_validate(make_heartbeat_request()).policy_version == 17
    HeartbeatRequest.model_validate(make_heartbeat_request(policy_version=0, command_results=[]))


@pytest.mark.parametrize(
    "over",
    [
        {"policy_version": -1},
        {"policy_version": 1.0},
        {"quota_used_sec": -1},
        {"quota_used_sec": "5"},
        {"locked": "yes"},
        {"locked": 1},
        {"agent_version": ""},
        {"agent_version": 1},
        {"command_results": [{"command_id": UUID_C, "status": "pending"}]},
        {"command_results": [{"command_id": UUID_C, "status": "delivered"}]},
        {"command_results": [{"command_id": UUID_C, "status": "bogus"}]},
        {"command_results": [{"command_id": "bad", "status": "applied"}]},
        {"command_results": [{"command_id": UUID_C, "status": "applied", "x": 1}]},
        {"extra": 1},
    ],
)
def test_heartbeat_request_invalid(over: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HeartbeatRequest.model_validate(make_heartbeat_request(**over))


@pytest.mark.parametrize("field", list(make_heartbeat_request()))
def test_heartbeat_request_missing_field(field: str) -> None:
    data = make_heartbeat_request()
    del data[field]
    with pytest.raises(ValidationError):
        HeartbeatRequest.model_validate(data)


def test_heartbeat_response_valid_and_round_trip() -> None:
    data = {
        "latest_policy_version": 18,
        "commands": [
            make_command_dict(),
            make_command_dict(command_id=UUID_A, type="lock_now", params={}),
        ],
    }
    resp = HeartbeatResponse.model_validate(data)
    assert len(resp.commands) == 2
    assert to_wire(resp) == data
    HeartbeatResponse.model_validate({"latest_policy_version": 0, "commands": []})


@pytest.mark.parametrize(
    "data",
    [
        {"latest_policy_version": -1, "commands": []},
        {"latest_policy_version": 1.0, "commands": []},
        {"latest_policy_version": 1, "commands": [make_command_dict(params={})]},  # add_time, no minutes
        {"latest_policy_version": 1, "commands": [make_command_dict(signature="a=")]},
        {"latest_policy_version": 1, "commands": [], "extra": 1},
        {"commands": []},
    ],
)
def test_heartbeat_response_invalid(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        HeartbeatResponse.model_validate(data)


# --------------------------------------------------------------------------- #
# to_wire / round trips
# --------------------------------------------------------------------------- #


def test_policy_round_trip_equality() -> None:
    data = make_policy_dict()
    wire = to_wire(Policy.model_validate(data))
    assert wire == data
    assert_plain(wire)
    assert json.loads(Policy.model_validate(data).model_dump_json()) == data
    assert to_wire(Policy.model_validate(wire)) == data  # idempotent


def test_policy_round_trip_keeps_nulls_and_string_enums() -> None:
    wire = to_wire(Policy.model_validate(make_policy_dict()))
    assert wire["apps"]["rules"][0]["sha256"] is None
    assert type(wire["apps"]["rules"][0]["category"]) is str
    assert type(wire["web"]["category_actions"]["games"]) is str
    assert type(next(iter(wire["web"]["category_actions"]))) is str
    assert isinstance(wire["time"]["schedule"], list)
    assert isinstance(wire["web"]["doh_block"], list)


@pytest.mark.parametrize(
    ("type_", "params"),
    [("add_time", {"minutes": 45}), ("lock_now", {}), ("unlock", {}), ("purge_data", {})],
)
def test_command_round_trip_equality(type_: str, params: dict[str, int]) -> None:
    data = make_command_dict(type=type_, params=params)
    wire = to_wire(Command.model_validate(data))
    assert wire == data
    assert_plain(wire)
    assert json.loads(Command.model_validate(data).model_dump_json()) == data


def test_event_round_trip_keeps_null_subject() -> None:
    data = make_event(type="quota_warning", subject=None, duration_sec=300)
    wire = to_wire(Event.model_validate(data))
    assert wire == data
    assert wire["subject"] is None
    assert type(wire["type"]) is str


def test_round_trip_normalizes_uppercase_uuid() -> None:
    data = make_command_dict(command_id=UUID_C.upper())
    assert to_wire(Command.model_validate(data))["command_id"] == UUID_C