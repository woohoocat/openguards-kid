"""Tests for parent policy endpoints and the child-request workflow. Fully offline."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app import clock
from app.config import Settings
from app.models.tables import AuditLog, ChildRequest, CommandRow, PolicyRow
from common.signing import verify
from tests.helpers import (
    bearer,
    create_child,
    csrf_headers,
    enroll_device,
    make_client,
    register_login,
)

T0 = 1_795_000_000_000
API = "/api/v1"
WS_URL = "/api/v1/ws"
REQUEST_KEYS = {
    "request_id", "child_id", "device_id", "kind", "subject", "status",
    "created_at", "decided_at", "decided_by", "response_note",
}
ALLOW_RULE = {
    "category": "uncategorized", "action": "allow", "subdomains": True, "source": "parent",
}


class FakeClock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


@pytest.fixture
def fake_clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fc = FakeClock(T0)
    monkeypatch.setattr(clock, "now_ms", fc)
    return fc


@pytest.fixture
def client(fake_clock: FakeClock) -> Iterator[TestClient]:
    with make_client() as c:
        yield c


def _engine(c: TestClient) -> Engine:
    return cast(FastAPI, c.app).state.engine  # type: ignore[no-any-return]


def _settings(c: TestClient) -> Settings:
    return cast(FastAPI, c.app).state.settings  # type: ignore[no-any-return]


@dataclass
class World:
    client: TestClient
    csrf: str
    parent_id: str
    child_id: str
    device: dict[str, Any]

    @property
    def h(self) -> dict[str, str]:
        return csrf_headers(self.csrf)

    @property
    def device_id(self) -> str:
        return str(self.device["device_id"])

    @property
    def auth(self) -> dict[str, str]:
        return bearer(self.device)

    @property
    def public_key(self) -> str:
        return _settings(self.client).signing_public_key_b64u


@pytest.fixture
def world(client: TestClient) -> World:
    csrf = register_login(client)
    parent_id = client.get(f"{API}/auth/me").json()["parent_id"]
    child_id = create_child(client, csrf)
    device = enroll_device(client, csrf, child_id)
    return World(client, csrf, parent_id, child_id, device)


def _second_device(w: World) -> dict[str, Any]:
    return enroll_device(w.client, w.csrf, w.child_id, fingerprint="b" * 64, name="PC2")


def _code(resp: Any) -> str:
    return str(resp.json()["error"]["code"])


# --------------------------------------------------------------------------- policy helpers
def _put(w: World, body: Any, child_id: str | None = None, headers: dict[str, str] | None = None) -> Any:
    return w.client.put(
        f"{API}/children/{child_id or w.child_id}/policy",
        json=body,
        headers=headers if headers is not None else w.h,
    )


def _policy(w: World) -> dict[str, Any]:
    r = w.client.get(f"{API}/children/{w.child_id}/policy")
    assert r.status_code == 200, r.text
    return dict(r.json())


def _versions(w: World, child_id: str | None = None) -> list[int]:
    with Session(_engine(w.client)) as s:
        return list(
            s.scalars(
                select(PolicyRow.version)
                .where(PolicyRow.child_id == (child_id or w.child_id))
                .order_by(PolicyRow.version)
            )
        )


def _audit(w: World, action: str) -> list[AuditLog]:
    with Session(_engine(w.client)) as s:
        rows = list(s.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))
        s.expunge_all()
        return rows


def _rule(name: str, action: str = "block") -> dict[str, Any]:
    return {
        "rule_id": f"r-{name}", "name": name, "sha256": None,
        "category": "games", "action": action, "source": "parent",
    }


def _split_domains(policy: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (parent_rows, default_rows) of web.domains after checking the compile invariants."""
    domains: list[dict[str, Any]] = policy["web"]["domains"]
    names = [d["domain"] for d in domains]
    assert len(names) == len(set(names)), "a domain appears twice"
    parent = [d for d in domains if d["source"] == "parent"]
    default = [d for d in domains if d["source"] == "default"]
    assert default, "compiled default category rows are missing"
    assert len(parent) + len(default) == len(domains)
    assert domains[: len(parent)] == parent  # parent rows first, in their given order
    assert [d["domain"] for d in default] == sorted(d["domain"] for d in default)
    return parent, default


# --------------------------------------------------------------------------- request helpers
def _post_request(w: World, body: Any, auth: dict[str, str] | None = None) -> Any:
    return w.client.post(f"{API}/requests", json=body, headers=auth if auth is not None else w.auth)


def _new_request(
    w: World, kind: str, subject: str | None = None, auth: dict[str, str] | None = None
) -> str:
    r = _post_request(w, {"kind": kind, "subject": subject}, auth)
    assert r.status_code == 201, r.text
    assert set(r.json()) == {"request_id"}
    return str(r.json()["request_id"])


def _decide(w: World, request_id: str, decision: str, **extra: Any) -> Any:
    return w.client.post(
        f"{API}/requests/{request_id}/decision",
        json={"decision": decision, **extra},
        headers=w.h,
    )


def _request_row(w: World, request_id: str) -> ChildRequest:
    with Session(_engine(w.client)) as s:
        row = s.get(ChildRequest, request_id)
        assert row is not None
        s.expunge(row)
        return row


def _commands(w: World) -> list[CommandRow]:
    with Session(_engine(w.client)) as s:
        rows = list(s.scalars(select(CommandRow).order_by(CommandRow.issued_at)))
        s.expunge_all()
        return rows


def _request_count(w: World) -> int:
    with Session(_engine(w.client)) as s:
        return len(list(s.scalars(select(ChildRequest.request_id))))


# --------------------------------------------------------------------------- PUT /policy
def test_put_valid_creates_next_version_and_signature_verifies(
    world: World, fake_clock: FakeClock
) -> None:
    v1 = _policy(world)
    fake_clock.now = T0 + 1_000
    quota = {"weekday": 60, "weekend": 100}
    r = _put(world, {"time": {**v1["time"], "daily_quota_min": quota}})
    assert r.status_code == 201
    v2 = r.json()
    assert v2["version"] == 2 and v2["child_id"] == world.child_id
    assert v2["policy_id"] != v1["policy_id"] and v2["issued_at"] == T0 + 1_000
    assert v2["time"]["daily_quota_min"] == quota
    assert verify(v2, world.public_key)
    assert not verify({**v2, "version": 3}, world.public_key)
    assert _policy(world) == v2
    assert _versions(world) == [1, 2]
    (audit,) = _audit(world, "policy_updated")
    assert audit.actor_id == world.parent_id and audit.ip


def test_partial_update_keeps_untouched_parts(world: World) -> None:
    v1 = _policy(world)
    allow = ["school.example.edu.vn"]
    v2 = _put(world, {"always_allow": allow}).json()
    assert v2["version"] == 2 and v2["always_allow"] == allow
    for key in ("time", "apps", "web"):
        assert v2[key] == v1[key]

    v3 = _put(world, {"apps": {"mode": "allowlist", "rules": []}}).json()
    assert v3["version"] == 3
    assert v3["apps"] == {"mode": "allowlist", "rules": []}
    assert v3["always_allow"] == allow  # kept from v2
    assert v3["time"] == v1["time"] and v3["web"] == v1["web"]
    assert verify(v3, world.public_key)


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"time": None},
        {"bogus": 1},
        {"time": "not an object"},
        {"always_allow": ["Not A Domain"]},
        {"always_allow": "school.example.edu.vn"},
        {"apps": {"mode": "mixed", "rules": []}},
        {"web": {"category_actions": {"education": "allow"}, "domains": [],
                 "safesearch": True, "doh_block": []}},
    ],
)
def test_invalid_policy_is_422_and_no_new_version(world: World, body: Any) -> None:
    r = _put(world, body)
    assert r.status_code == 422 and _code(r) == "invalid_policy"
    assert _versions(world) == [1]


@pytest.mark.parametrize(
    "change",
    [
        {"schedule": ["1" * 47] * 7},  # wrong slot count
        {"schedule": ["1" * 48] * 6},  # wrong day count
        {"schedule": ["2" * 48] * 7},  # not 0/1
        {"daily_quota_min": {"weekday": 1441, "weekend": 120}},
        {"warn_before_min": [7]},
    ],
)
def test_invalid_time_rules_are_422_invalid_policy(world: World, change: dict[str, Any]) -> None:
    v1 = _policy(world)
    r = _put(world, {"time": {**v1["time"], **change}})
    assert r.status_code == 422 and _code(r) == "invalid_policy"
    assert _versions(world) == [1]
    assert _policy(world) == v1


def test_history_newest_first(world: World, fake_clock: FakeClock) -> None:
    fake_clock.now = T0 + 1_000
    assert _put(world, {"always_allow": ["a.example.com"]}).status_code == 201
    fake_clock.now = T0 + 2_000
    assert _put(world, {"always_allow": ["b.example.com"]}).status_code == 201

    r = world.client.get(f"{API}/children/{world.child_id}/policy/history")
    assert r.status_code == 200
    items = r.json()
    assert [i["version"] for i in items] == [3, 2, 1]
    assert set(items[0]) == {"version", "policy_id", "created_at", "created_by"}
    assert items[0]["created_at"] == T0 + 2_000 and items[2]["created_at"] == T0
    assert all(i["created_by"] == world.parent_id for i in items)
    assert len({i["policy_id"] for i in items}) == 3


def test_parent_routes_require_session_and_csrf(world: World) -> None:
    anon = TestClient(cast(FastAPI, world.client.app))
    r = anon.get(f"{API}/children/{world.child_id}/policy")
    assert r.status_code == 401 and _code(r) == "not_authenticated"
    r = world.client.put(f"{API}/children/{world.child_id}/policy", json={"always_allow": []})
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    rid = _new_request(world, "more_time")
    r = world.client.post(f"{API}/requests/{rid}/decision", json={"decision": "denied"})
    assert r.status_code == 403 and _code(r) == "csrf_failed"
    assert _versions(world) == [1] and _request_row(world, rid).status == "pending"


# --------------------------------------------------------------------------- IDOR
def test_other_parent_gets_404_on_every_parent_route(world: World) -> None:
    rid = _new_request(world, "more_time")
    other = TestClient(cast(FastAPI, world.client.app))
    h2 = csrf_headers(register_login(other, email="q@example.com"))
    base = f"{API}/children/{world.child_id}"

    responses = [
        other.get(f"{base}/policy"),
        other.put(f"{base}/policy", json={"always_allow": []}, headers=h2),
        other.get(f"{base}/policy/history"),
        other.get(f"{base}/requests"),
        other.post(f"{API}/requests/{rid}/decision", json={"decision": "approved"}, headers=h2),
        other.post(
            f"{API}/requests/{uuid.uuid4()}/decision", json={"decision": "approved"}, headers=h2
        ),
    ]
    for r in responses:
        assert r.status_code == 404 and _code(r) == "not_found"
    assert _versions(world) == [1]
    assert _request_row(world, rid).status == "pending" and _commands(world) == []


# --------------------------------------------------------------------------- request creation
@pytest.mark.parametrize(
    "body",
    [
        {"kind": "more_time", "subject": "example.com"},
        {"kind": "more_time", "subject": ""},
        {"kind": "unblock_site"},
        {"kind": "unblock_site", "subject": None},
        {"kind": "unblock_site", "subject": ""},
        {"kind": "unblock_site", "subject": "https://example.com/page"},
        {"kind": "unblock_site", "subject": "Example.com"},
        {"kind": "unblock_site", "subject": "Game.EXE"},
        {"kind": "unblock_site", "subject": "dir/game.exe"},
        {"kind": "unblock_site", "subject": "nodot"},
        {"kind": "nonsense"},
        {},
    ],
)
def test_request_validation_is_422(world: World, body: dict[str, Any]) -> None:
    r = _post_request(world, body)
    assert r.status_code == 422 and _code(r) == "validation_error"
    assert _request_count(world) == 0


def test_request_created_pending(world: World, fake_clock: FakeClock) -> None:
    fake_clock.now = T0 + 7
    rid_time = _new_request(world, "more_time")
    rid_site = _new_request(world, "unblock_site", "example.com")
    rid_app = _new_request(world, "unblock_site", "game.exe")
    row = _request_row(world, rid_time)
    assert (row.child_id, row.device_id) == (world.child_id, world.device_id)
    assert (row.kind, row.subject, row.status, row.created_at) == ("more_time", None, "pending", T0 + 7)
    assert row.decided_at is None and row.decided_by is None and row.response_note is None
    assert _request_row(world, rid_site).subject == "example.com"
    assert _request_row(world, rid_app).subject == "game.exe"


@pytest.mark.parametrize(("method", "path"), [("POST", "/requests"), ("GET", "/requests")])
def test_device_request_routes_require_device_auth(world: World, method: str, path: str) -> None:
    body = {"kind": "more_time"} if method == "POST" else None
    url = f"{API}{path}"
    anon = TestClient(cast(FastAPI, world.client.app))
    r = anon.request(method, url, json=body)
    assert r.status_code == 401 and _code(r) == "invalid_token"
    assert world.client.delete(f"{API}/devices/{world.device_id}", headers=world.h).status_code == 204
    r = world.client.request(method, url, json=body, headers=world.auth)
    assert r.status_code == 401 and _code(r) == "device_revoked"
    assert _request_count(world) == 0


def test_list_requests_device_and_parent_views(world: World, fake_clock: FakeClock) -> None:
    dev2 = _second_device(world)
    other_child = create_child(world.client, world.csrf, "Bo")
    dev3 = enroll_device(world.client, world.csrf, other_child, fingerprint="c" * 64, name="PC3")

    r1 = _new_request(world, "more_time")
    fake_clock.now = T0 + 1_000
    r2 = _new_request(world, "unblock_site", "example.com", auth=bearer(dev2))
    fake_clock.now = T0 + 2_000
    _new_request(world, "more_time", auth=bearer(dev3))  # another child

    r = world.client.get(f"{API}/requests", headers=world.auth)
    assert r.status_code == 200
    assert [i["request_id"] for i in r.json()] == [r2, r1]  # the child's, newest first
    assert all(set(i) == REQUEST_KEYS for i in r.json())

    assert _decide(world, r1, "denied", note="not now").status_code == 200
    pending = world.client.get(f"{API}/requests", params={"status": "pending"}, headers=world.auth)
    assert [i["request_id"] for i in pending.json()] == [r2]
    denied = world.client.get(f"{API}/requests", params={"status": "denied"}, headers=world.auth)
    assert [i["request_id"] for i in denied.json()] == [r1]
    assert denied.json()[0]["response_note"] == "not now"  # the child sees the note
    bad = world.client.get(f"{API}/requests", params={"status": "bogus"}, headers=world.auth)
    assert bad.status_code == 422 and _code(bad) == "validation_error"

    parent_view = world.client.get(f"{API}/children/{world.child_id}/requests")
    assert [i["request_id"] for i in parent_view.json()] == [r2, r1]
    parent_pending = world.client.get(
        f"{API}/children/{world.child_id}/requests", params={"status": "pending"}
    )
    assert [i["request_id"] for i in parent_pending.json()] == [r2]


# --------------------------------------------------------------------------- decisions
def test_approve_more_time_issues_add_time_to_requesting_device(
    world: World, fake_clock: FakeClock
) -> None:
    dev2 = _second_device(world)
    rid = _new_request(world, "more_time", auth=bearer(dev2))
    fake_clock.now = T0 + 5_000
    r = _decide(world, rid, "approved", minutes=30, note="ok")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == REQUEST_KEYS
    assert body["request_id"] == rid and body["status"] == "approved"
    assert body["decided_at"] == T0 + 5_000 and body["decided_by"] == world.parent_id
    assert body["response_note"] == "ok" and body["device_id"] == dev2["device_id"]

    (cmd,) = _commands(world)
    assert cmd.device_id == dev2["device_id"] and cmd.type == "add_time" and cmd.status == "pending"
    signed = json.loads(cmd.body_json)
    assert signed["params"] == {"minutes": 30} and signed["issued_by"] == world.parent_id
    assert verify(signed, world.public_key)
    assert _versions(world) == [1]

    (audit,) = _audit(world, "request_decided")
    assert audit.actor_id == world.parent_id and audit.target_id == rid
    assert json.loads(audit.new_value_json or "{}")["status"] == "approved"


def test_approve_more_time_default_minutes_is_15(world: World) -> None:
    rid = _new_request(world, "more_time")
    assert _decide(world, rid, "approved").status_code == 200
    (cmd,) = _commands(world)
    assert json.loads(cmd.body_json)["params"] == {"minutes": 15}


@pytest.mark.parametrize("minutes", [0, 121, -5, 1.5, "10"])
def test_approve_more_time_invalid_minutes_is_422_and_nothing_changes(
    world: World, minutes: Any
) -> None:
    rid = _new_request(world, "more_time")
    r = _decide(world, rid, "approved", minutes=minutes)
    assert r.status_code == 422 and _code(r) == "validation_error"
    assert _request_row(world, rid).status == "pending" and _commands(world) == []


def test_approve_more_time_for_revoked_device_is_409(world: World) -> None:
    rid = _new_request(world, "more_time")
    assert world.client.delete(f"{API}/devices/{world.device_id}", headers=world.h).status_code == 204
    r = _decide(world, rid, "approved")
    assert r.status_code == 409 and _code(r) == "device_revoked"
    assert _request_row(world, rid).status == "pending" and _commands(world) == []
    assert _decide(world, rid, "denied").status_code == 200  # can still be denied


def test_approve_unblock_domain_adds_rule_in_new_version(
    world: World, fake_clock: FakeClock
) -> None:
    v1 = _policy(world)
    v1_parent, _ = _split_domains(v1)
    assert v1_parent == []  # version 1 carries default rows only
    rid = _new_request(world, "unblock_site", "example.com")
    fake_clock.now = T0 + 1_000
    r = _decide(world, rid, "approved", note="fine")
    assert r.status_code == 200 and r.json()["status"] == "approved"

    v2 = _policy(world)
    assert v2["version"] == 2 and verify(v2, world.public_key)
    v2_parent, _ = _split_domains(v2)
    assert v2_parent == [{"domain": "example.com", **ALLOW_RULE}]
    for key in ("time", "apps", "always_allow"):
        assert v2[key] == v1[key]
    assert {k: v for k, v in v2["web"].items() if k != "domains"} == {
        k: v for k, v in v1["web"].items() if k != "domains"
    }
    assert _versions(world) == [1, 2] and _commands(world) == []


def test_approve_unblock_domain_replaces_existing_rule(world: World) -> None:
    v1 = _policy(world)
    other = {"domain": "other.com", "category": "education", "action": "allow",
             "subdomains": True, "source": "parent"}
    blocked = {"domain": "youtube.com", "category": "entertainment", "action": "block",
               "subdomains": False, "source": "parent"}
    assert _put(world, {"web": {**v1["web"], "domains": [blocked, other]}}).status_code == 201

    rid = _new_request(world, "unblock_site", "youtube.com")
    assert _decide(world, rid, "approved").status_code == 200
    v3 = _policy(world)
    assert v3["version"] == 3
    parent, default = _split_domains(v3)
    assert parent == [{"domain": "youtube.com", **ALLOW_RULE}, other]
    youtube_rows = [d for d in v3["web"]["domains"] if d["domain"] == "youtube.com"]
    assert youtube_rows == [{"domain": "youtube.com", **ALLOW_RULE}]  # exactly one, the parent row
    assert {"youtube.com", "other.com"}.isdisjoint(d["domain"] for d in default)


def test_approve_exe_in_blocklist_mode_removes_the_rule(world: World) -> None:
    apps = {"mode": "blocklist", "rules": [_rule("game.exe"), _rule("other.exe")]}
    assert _put(world, {"apps": apps}).status_code == 201
    rid = _new_request(world, "unblock_site", "game.exe")
    assert _decide(world, rid, "approved").status_code == 200
    v3 = _policy(world)
    assert v3["version"] == 3 and verify(v3, world.public_key)
    assert v3["apps"] == {"mode": "blocklist", "rules": [_rule("other.exe")]}


def test_approve_exe_in_allowlist_mode_adds_an_allow_rule(world: World) -> None:
    apps = {"mode": "allowlist", "rules": [_rule("chrome.exe", "allow")]}
    assert _put(world, {"apps": apps}).status_code == 201
    rid = _new_request(world, "unblock_site", "game.exe")
    assert _decide(world, rid, "approved").status_code == 200
    v3 = _policy(world)
    assert v3["version"] == 3 and v3["apps"]["mode"] == "allowlist"
    first, added = v3["apps"]["rules"]
    assert first == _rule("chrome.exe", "allow")
    rule_id = added.pop("rule_id")
    assert uuid.UUID(rule_id).version == 4
    assert added == {
        "name": "game.exe", "sha256": None, "category": "uncategorized",
        "action": "allow", "source": "parent",
    }


@pytest.mark.parametrize(("kind", "subject"), [("more_time", None), ("unblock_site", "example.com")])
def test_deny_only_changes_status(world: World, fake_clock: FakeClock, kind: str, subject: str | None) -> None:
    rid = _new_request(world, kind, subject)
    fake_clock.now = T0 + 3_000
    r = _decide(world, rid, "denied", note="later")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "denied" and body["response_note"] == "later"
    assert body["decided_at"] == T0 + 3_000 and body["decided_by"] == world.parent_id
    assert _versions(world) == [1] and _commands(world) == []
    (audit,) = _audit(world, "request_decided")
    assert json.loads(audit.new_value_json or "{}")["status"] == "denied"


@pytest.mark.parametrize(("first", "second"), [("approved", "approved"), ("approved", "denied"), ("denied", "approved")])
def test_second_decision_is_409_and_has_no_effect(world: World, first: str, second: str) -> None:
    rid = _new_request(world, "more_time")
    assert _decide(world, rid, first).status_code == 200
    expected_commands = 1 if first == "approved" else 0
    r = _decide(world, rid, second, minutes=10)
    assert r.status_code == 409 and _code(r) == "already_decided"
    assert len(_commands(world)) == expected_commands
    assert _request_row(world, rid).status == first
    assert len(_audit(world, "request_decided")) == 1


@pytest.mark.parametrize("body", [{"decision": "pending"}, {"decision": "maybe"}, {}])
def test_invalid_decision_body_is_422(world: World, body: dict[str, Any]) -> None:
    rid = _new_request(world, "more_time")
    r = world.client.post(f"{API}/requests/{rid}/decision", json=body, headers=world.h)
    assert r.status_code == 422 and _code(r) == "validation_error"
    assert _request_row(world, rid).status == "pending"


# --------------------------------------------------------------------------- WebSocket pushes
def test_policy_changed_reaches_connected_devices_after_put(world: World) -> None:
    dev2 = _second_device(world)
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws1:
        with world.client.websocket_connect(WS_URL, headers=bearer(dev2)) as ws2:
            r = _put(world, {"always_allow": ["school.example.edu.vn"]})
            assert r.status_code == 201 and r.json()["version"] == 2
            assert ws1.receive_json() == {"type": "policy_changed", "version": 2}
            assert ws2.receive_json() == {"type": "policy_changed", "version": 2}


def test_policy_changed_only_goes_to_devices_of_that_child(world: World) -> None:
    child_b = create_child(world.client, world.csrf, "Bo")
    dev_b = enroll_device(world.client, world.csrf, child_b, fingerprint="c" * 64, name="PC3")
    body = {"always_allow": ["school.example.edu.vn"]}
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws_a:
        with world.client.websocket_connect(WS_URL, headers=bearer(dev_b)) as ws_b:
            assert _put(world, body, child_id=child_b).status_code == 201
            assert ws_b.receive_json() == {"type": "policy_changed", "version": 2}
            assert _put(world, body).status_code == 201
            assert _put(world, {"always_allow": []}).status_code == 201
            assert ws_a.receive_json() == {"type": "policy_changed", "version": 2}
            assert ws_a.receive_json() == {"type": "policy_changed", "version": 3}
            assert _put(world, {"always_allow": []}, child_id=child_b).status_code == 201
            # had A's pushes leaked to B, its next message would be version 2
            assert ws_b.receive_json() == {"type": "policy_changed", "version": 3}


def test_invalid_put_sends_no_push(world: World) -> None:
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert _put(world, {"always_allow": ["Not A Domain"]}).status_code == 422
        assert _put(world, {"always_allow": ["school.example.edu.vn"]}).status_code == 201
        assert ws.receive_json() == {"type": "policy_changed", "version": 2}  # first and only push


def test_approved_unblock_pushes_policy_changed(world: World) -> None:
    rid = _new_request(world, "unblock_site", "example.com")
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert _decide(world, rid, "approved").status_code == 200
        assert ws.receive_json() == {"type": "policy_changed", "version": 2}


def test_approved_more_time_pushes_command_and_marks_delivered(world: World) -> None:
    rid = _new_request(world, "more_time")
    with world.client.websocket_connect(WS_URL, headers=world.auth) as ws:
        assert _decide(world, rid, "approved", minutes=20).status_code == 200
        msg = ws.receive_json()
    (cmd,) = _commands(world)
    assert msg == {"type": "command", "command": json.loads(cmd.body_json)}
    assert cmd.status == "delivered" and cmd.delivered_at == T0