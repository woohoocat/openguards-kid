"""Offline tests for app.services.audit and app.services.policy_service."""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import clock
from app.db import make_engine
from app.models.tables import AuditLog, Base, Child, Parent, PolicyRow
from app.services.audit import write_audit
from app.services.policy_service import (
    DEFAULT_DOH,
    build_default_body,
    create_policy_version,
    get_latest_policy,
    policy_dict,
)
from common.models import Policy, PolicyBody
from common.signing import generate_keypair, verify

NOW = 1_795_000_000_000
DAY_MS = 86_400_000
PRIVATE_KEY, PUBLIC_KEY = generate_keypair()

DOMAIN_ROW = {
    "domain": "example.com",
    "category": "education",
    "action": "allow",
    "subdomains": True,
    "source": "default",
}


@pytest.fixture
def session() -> Iterator[Session]:
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as s:
        yield s
    engine.dispose()


def _seed(session: Session, email: str = "p@example.com") -> tuple[str, str]:
    parent_id, child_id = str(uuid.uuid4()), str(uuid.uuid4())
    session.add(
        Parent(parent_id=parent_id, email=email, password_hash="x", role="parent", created_at=1)
    )
    session.flush()
    session.add(
        Child(
            child_id=child_id,
            parent_id=parent_id,
            display_name="Kid",
            age_group="6_11",
            created_at=1,
        )
    )
    session.commit()
    return parent_id, child_id


def _issue(
    session: Session,
    parent_id: str,
    child_id: str,
    parts: dict[str, Any] | None = None,
    now_ms: int = NOW,
    ip: str | None = None,
) -> PolicyRow:
    return create_policy_version(
        session,
        child_id=child_id,
        created_by=parent_id,
        private_key_b64u=PRIVATE_KEY,
        now_ms=now_ms,
        parts=parts,
        ip=ip,
    )


def _count(session: Session, model: type) -> int:
    return session.scalar(select(func.count()).select_from(model)) or 0


# --------------------------------------------------------------------------- audit
def test_write_audit_serializes_and_does_not_commit(
    session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(clock, "now_ms", lambda: 777)
    write_audit(
        session,
        actor_type="parent",
        actor_id="a",
        action="x",
        target_type="t",
        target_id="1",
        ip="1.2.3.4",
        old={"b": 1, "a": "é"},
        new=None,
    )
    session.flush()
    row = session.scalars(select(AuditLog)).one()
    assert row.ts == 777
    assert row.ip == "1.2.3.4"
    assert row.old_value_json == '{"a": "é", "b": 1}'
    assert row.new_value_json is None
    session.rollback()
    assert _count(session, AuditLog) == 0


# --------------------------------------------------------------------------- default body
def test_default_body_validates_and_matches_7b() -> None:
    cid = str(uuid.uuid4())
    body = build_default_body(cid, "6_11", 5, 1, NOW, [DOMAIN_ROW])
    model = PolicyBody.model_validate(body)
    assert model.policy_id == 5 and model.version == 1 and model.child_id == cid
    assert model.issued_at == NOW and model.expires_at == NOW + 30 * DAY_MS
    assert body["time"]["schedule"] == ["0" * 14 + "1" * 28 + "0" * 6] * 7
    assert body["time"]["daily_quota_min"] == {"weekday": 90, "weekend": 120}
    assert body["time"]["group_budget_min"] == {"games": 45}
    assert body["time"]["warn_before_min"] == [10, 5, 1]
    assert body["time"]["grace_sec"] == 60 and body["time"]["idle_timeout_sec"] == 300
    assert body["apps"] == {"mode": "blocklist", "rules": []}
    assert body["web"]["domains"] == [DOMAIN_ROW]
    assert body["web"]["safesearch"] is True
    assert body["web"]["doh_block"] == DEFAULT_DOH
    assert body["always_allow"] == []
    assert "signature" not in body


def test_default_body_domains_empty_by_default_and_doh_is_copied() -> None:
    body = build_default_body(str(uuid.uuid4()), "6_11", 1, 1, NOW)
    assert body["web"]["domains"] == []
    body["web"]["doh_block"].append("evil.example")
    assert "evil.example" not in DEFAULT_DOH


def test_default_body_rejects_bad_input() -> None:
    cid = str(uuid.uuid4())
    with pytest.raises(ValueError):
        build_default_body(cid, "12_15", 1, 1, NOW)
    with pytest.raises(ValueError):
        build_default_body(cid, "6_11", 1, 1, NOW, [{**DOMAIN_ROW, "domain": "Not A Domain"}])


# --------------------------------------------------------------------------- versions / ids
def test_versions_increment_and_policy_id_is_in_signed_body(session: Session) -> None:
    parent_id, child_id = _seed(session)
    r1 = _issue(session, parent_id, child_id)
    r2 = _issue(session, parent_id, child_id, {"always_allow": ["school.example.edu.vn"]})
    time3 = copy.deepcopy(policy_dict(r2)["time"])
    time3["daily_quota_min"]["weekday"] = 60
    r3 = _issue(session, parent_id, child_id, {"time": time3}, now_ms=NOW + 1000)

    assert [r.version for r in (r1, r2, r3)] == [1, 2, 3]
    assert r1.policy_id < r2.policy_id < r3.policy_id
    for row in (r1, r2, r3):
        body = policy_dict(row)
        assert body["policy_id"] == row.policy_id
        assert body["version"] == row.version
        assert body["child_id"] == child_id
        Policy.model_validate(body)

    b2, b3 = policy_dict(r2), policy_dict(r3)
    assert b2["always_allow"] == ["school.example.edu.vn"]
    assert b3["always_allow"] == ["school.example.edu.vn"]  # carried over
    assert b3["time"]["daily_quota_min"]["weekday"] == 60
    assert b3["web"] == b2["web"] and b3["apps"] == b2["apps"]
    assert b3["issued_at"] == NOW + 1000
    assert b3["expires_at"] == NOW + 1000 + 30 * DAY_MS
    assert b3["timezone"] == b2["timezone"]


def test_versions_are_per_child(session: Session) -> None:
    parent_id, child_a = _seed(session)
    child_b = str(uuid.uuid4())
    session.add(
        Child(
            child_id=child_b,
            parent_id=parent_id,
            display_name="Kid B",
            age_group="6_11",
            created_at=1,
        )
    )
    session.commit()
    assert _issue(session, parent_id, child_a).version == 1
    assert _issue(session, parent_id, child_a).version == 2
    assert _issue(session, parent_id, child_b).version == 1


# --------------------------------------------------------------------------- signing
def test_signature_verifies_and_tampering_fails(session: Session) -> None:
    parent_id, child_id = _seed(session)
    row = _issue(session, parent_id, child_id, {"always_allow": ["school.example.edu.vn"]})
    signed = policy_dict(row)
    assert verify(signed, PUBLIC_KEY) is True
    assert verify(signed, generate_keypair()[1]) is False

    def set_key(key: str, value: Any) -> Callable[[dict[str, Any]], None]:
        def mutate(d: dict[str, Any]) -> None:
            d[key] = value

        return mutate

    mutations: dict[str, Callable[[dict[str, Any]], None]] = {
        "version": lambda d: d.__setitem__("version", d["version"] + 1),
        "policy_id": lambda d: d.__setitem__("policy_id", d["policy_id"] + 1),
        "child_id": set_key("child_id", str(uuid.uuid4())),
        "issued_at": lambda d: d.__setitem__("issued_at", d["issued_at"] + 1),
        "expires_at": lambda d: d.__setitem__("expires_at", d["expires_at"] + 1),
        "timezone": set_key("timezone", "UTC"),
        "always_allow": set_key("always_allow", []),
        "quota": lambda d: d["time"]["daily_quota_min"].__setitem__("weekday", 1440),
        "schedule": lambda d: d["time"]["schedule"].__setitem__(0, "1" * 48),
        "apps_mode": lambda d: d["apps"].__setitem__("mode", "allowlist"),
        "category": lambda d: d["web"]["category_actions"].__setitem__("social", "allow"),
        "doh": lambda d: d["web"]["doh_block"].pop(),
        "safesearch": lambda d: d["web"].__setitem__("safesearch", False),
        "extra_key": set_key("extra", 1),
        "signature": lambda d: d.__setitem__(
            "signature", ("A" if d["signature"][0] != "A" else "B") + d["signature"][1:]
        ),
    }
    for name, mutate in mutations.items():
        tampered = copy.deepcopy(signed)
        mutate(tampered)
        assert verify(tampered, PUBLIC_KEY) is False, name


# --------------------------------------------------------------------------- storage
def test_body_json_is_verbatim_and_latest_is_returned(session: Session) -> None:
    parent_id, child_id = _seed(session)
    assert get_latest_policy(session, child_id) is None
    _issue(session, parent_id, child_id)
    r2 = _issue(session, parent_id, child_id, {"always_allow": ["school.example.edu.vn"]})
    session.expire_all()

    latest = get_latest_policy(session, child_id)
    assert latest is not None and latest.policy_id == r2.policy_id
    assert latest.version == 2
    parsed = json.loads(latest.body_json)
    assert parsed == policy_dict(latest)
    assert latest.body_json == json.dumps(parsed, separators=(",", ":"), ensure_ascii=False)
    assert verify(policy_dict(latest), PUBLIC_KEY)


def test_create_does_not_commit(session: Session) -> None:
    parent_id, child_id = _seed(session)
    _issue(session, parent_id, child_id)
    session.rollback()
    assert get_latest_policy(session, child_id) is None
    assert _count(session, AuditLog) == 0


# --------------------------------------------------------------------------- invalid input
@pytest.mark.parametrize(
    "bad_parts",
    [
        "schedule_wrong_length",
        "bad_category_enum",
        "unknown_key",
        "bad_domain",
    ],
)
def test_invalid_parts_raise_and_leave_no_new_row(session: Session, bad_parts: str) -> None:
    parent_id, child_id = _seed(session)
    r1 = _issue(session, parent_id, child_id)
    session.commit()
    rows_before, audits_before = _count(session, PolicyRow), _count(session, AuditLog)

    time_part = copy.deepcopy(policy_dict(r1)["time"])
    web_part = copy.deepcopy(policy_dict(r1)["web"])
    cases: dict[str, dict[str, Any]] = {}
    time_part["schedule"] = time_part["schedule"][:6]
    cases["schedule_wrong_length"] = {"time": time_part}
    web_bad_cat = copy.deepcopy(policy_dict(r1)["web"])
    web_bad_cat["category_actions"]["social"] = "maybe"
    cases["bad_category_enum"] = {"web": web_bad_cat}
    cases["unknown_key"] = {"child_id": str(uuid.uuid4())}
    web_part["doh_block"] = ["http://bad.example/path"]
    cases["bad_domain"] = {"web": web_part}

    with pytest.raises((ValueError, ValidationError)):
        _issue(session, parent_id, child_id, cases[bad_parts])
    assert _count(session, PolicyRow) == rows_before
    assert _count(session, AuditLog) == audits_before
    latest = get_latest_policy(session, child_id)
    assert latest is not None and latest.version == 1


def test_bad_key_or_unknown_child_leaves_no_row(session: Session) -> None:
    parent_id, child_id = _seed(session)
    with pytest.raises(ValueError):
        create_policy_version(
            session,
            child_id=child_id,
            created_by=parent_id,
            private_key_b64u="not-a-key",
            now_ms=NOW,
        )
    with pytest.raises(ValueError):
        _issue(session, parent_id, str(uuid.uuid4()))
    assert _count(session, PolicyRow) == 0


# --------------------------------------------------------------------------- audit rows
def test_audit_rows_written(session: Session) -> None:
    parent_id, child_id = _seed(session)
    r1 = _issue(session, parent_id, child_id, ip="10.0.0.1")
    r2 = _issue(
        session, parent_id, child_id, {"always_allow": ["school.example.edu.vn"]}, ip="10.0.0.2"
    )
    parent_row = {
        "domain": "example.com",
        "category": "uncategorized",
        "action": "allow",
        "subdomains": True,
        "source": "parent",
    }
    web3 = copy.deepcopy(policy_dict(r2)["web"])
    web3["domains"] = [parent_row]
    r3 = _issue(session, parent_id, child_id, {"web": web3}, now_ms=NOW + 1000, ip="10.0.0.3")
    r4 = _issue(
        session,
        parent_id,
        child_id,
        {"always_allow": ["school.example.edu.vn"]},  # identical to the current value
        now_ms=NOW + 2000,
        ip="10.0.0.4",
    )
    session.flush()
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id)).all()
    assert [r.action for r in rows] == [
        "policy_created",
        "policy_updated",
        "policy_updated",
        "policy_updated",
    ]
    assert all(r.actor_type == "parent" and r.actor_id == parent_id for r in rows)
    assert [r.ip for r in rows] == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    assert [r.target_id for r in rows] == [str(r.policy_id) for r in (r1, r2, r3, r4)]

    # version 1: old is null, new holds all four parts; web carries parent_domains, not domains
    assert rows[0].old_value_json is None
    new1 = json.loads(rows[0].new_value_json or "null")
    assert set(new1) == {"time", "apps", "web", "always_allow"}
    assert "domains" not in new1["web"]
    assert new1["web"]["parent_domains"] == []

    # version 2: only always_allow changed
    old2 = json.loads(rows[1].old_value_json or "null")
    new2 = json.loads(rows[1].new_value_json or "null")
    assert old2 == {"always_allow": []}
    assert new2 == {"always_allow": ["school.example.edu.vn"]}

    # version 3: only web changed; domains replaced by parent_domains (parent rows only)
    base_web = {k: v for k, v in policy_dict(r2)["web"].items() if k != "domains"}
    old3 = json.loads(rows[2].old_value_json or "null")
    new3 = json.loads(rows[2].new_value_json or "null")
    assert old3 == {"web": {**base_web, "parent_domains": []}}
    assert new3 == {"web": {**base_web, "parent_domains": [parent_row]}}

    # version 4: nothing changed -> both are the empty object, not null
    assert rows[3].old_value_json == "{}"
    assert rows[3].new_value_json == "{}"

    # default rows are never written to audit_log
    def has_default_row(node: Any) -> bool:
        if isinstance(node, dict):
            return node.get("source") == "default" or any(
                has_default_row(v) for v in node.values()
            )
        if isinstance(node, list):
            return any(has_default_row(v) for v in node)
        return False

    for row in rows:
        for raw in (row.old_value_json, row.new_value_json):
            if raw is not None:
                assert not has_default_row(json.loads(raw))
                assert "sim-inappropriate-01.test" not in raw