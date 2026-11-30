"""Tests for agent.core.api.

Part 1 uses httpx.MockTransport only. Part 2 runs the REAL server in-process, like
server/tests/test_e2e.py. Exception to the agent import rule (granted for this file
only): ``tests.helpers`` and ``app.*`` are imported, lazily inside the real-server
fixtures, so part 1 never needs the server on sys.path.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from email.utils import formatdate
from typing import Any

import httpx
import pytest

from agent.core.api import (
    ApiClient,
    ApiError,
    BatchRejected,
    DeviceRevoked,
    EnrollResult,
    EventsReply,
    HeartbeatReply,
    InvalidToken,
    NotEnrolled,
    RateLimited,
    ServerUnavailable,
    SignatureError,
)
from agent.core.clock import FakeClock
from agent.core.identity import Identity, Tokens
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from common.models import PolicyBody, to_wire
from common.signing import generate_keypair, sign, verify

T0 = 1_795_000_000_000
API = "/api/v1"
ACCESS_OLD = "ACCESS-OLD-TOKEN"
ACCESS_NEW = "ACCESS-NEW-TOKEN"
REFRESH = "REFRESH-SECRET-TOKEN"
ALL_SECRETS = (ACCESS_OLD, ACCESS_NEW, REFRESH)
REFRESH_OK = {
    "access_token": ACCESS_NEW,
    "access_expires_at": T0 + 1_800_000,
    "refresh_expires_at": T0 + 40 * 86_400_000,
}
DEVICE = "11111111-1111-4111-8111-111111111111"
CHILD = "22222222-2222-4222-8222-222222222222"
OTHER_CHILD = "33333333-3333-4333-8333-333333333333"
CMD = "abcdef01-2345-4678-89ab-cdef01234567"
SERVER_PRIV, SERVER_PUB = generate_keypair()


# --------------------------------------------------------------------------- #
# Part 1 helpers
# --------------------------------------------------------------------------- #


def ok(body: Any, status: int = 200, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(status, json=body, headers=headers)


def error(
    status: int, code: str, message: str = "nope", headers: dict[str, str] | None = None
) -> httpx.Response:
    return httpx.Response(
        status, json={"error": {"code": code, "message": message}}, headers=headers
    )


def scripted(*items: httpx.Response | Exception) -> Callable[[httpx.Request], httpx.Response]:
    """A handler that answers with the given items in order (an Exception is raised)."""
    queue = list(items)

    def handler(request: httpx.Request) -> httpx.Response:
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return handler


@dataclass
class Rig:
    api: ApiClient
    store: Store
    clock: FakeClock
    server_clock: ServerClock
    requests: list[httpx.Request]

    @property
    def paths(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]


@pytest.fixture
def make_rig():
    stores: list[Store] = []

    def build(
        handler: Callable[[httpx.Request], httpx.Response],
        *,
        saved: bool = True,
        access_expires_in: int = 900_000,
        base_url: str = "http://agent.test",
        **api_kwargs: Any,
    ) -> Rig:
        requests: list[httpx.Request] = []

        def recording(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return handler(request)

        http = httpx.Client(transport=httpx.MockTransport(recording), base_url=base_url)
        store = Store(":memory:")
        stores.append(store)
        clock = FakeClock(wall_ms=T0, mono_ms=0)
        if saved:
            store.save_tokens(Tokens(ACCESS_OLD, T0 + access_expires_in, REFRESH, T0 + 30 * 86_400_000))
        server_clock = ServerClock(clock)
        api = ApiClient(http, store, server_clock, clock.wall_ms, **api_kwargs)
        return Rig(api, store, clock, server_clock, requests)

    yield build
    for store in stores:
        store.close()


def heartbeat(api: ApiClient, **over: Any) -> HeartbeatReply:
    args: dict[str, Any] = {
        "policy_version": 1,
        "quota_used_sec": 0,
        "locked": False,
        "agent_version": "test-1",
        "command_results": [],
    }
    args.update(over)
    return api.heartbeat(**args)


def policy_body(child_id: str = CHILD, grace: int = 60) -> dict[str, Any]:
    issued = T0
    return {
        "policy_id": 1,
        "version": 1,
        "child_id": child_id,
        "issued_at": issued,
        "expires_at": issued + 30 * 86_400_000,
        "timezone": "Asia/Ho_Chi_Minh",
        "time": {
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": ["0" * 14 + "1" * 28 + "0" * 6] * 7,
            "group_budget_min": {"games": 45},
            "warn_before_min": [10, 5, 1],
            "grace_sec": grace,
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
            "domains": [],
            "safesearch": True,
            "doh_block": ["dns.google"],
        },
        "always_allow": [],
    }


def signed_policy(child_id: str = CHILD, priv: str = SERVER_PRIV) -> dict[str, Any]:
    return sign(to_wire(PolicyBody.model_validate(policy_body(child_id))), priv)


def enroll_reply(
    policy: Any, *, public_key: str = SERVER_PUB, child_id: str = CHILD
) -> httpx.Response:
    return ok(
        {
            "device_id": DEVICE,
            "child_id": child_id,
            "access_token": ACCESS_NEW,
            "access_expires_at": T0 + 900_000,
            "refresh_token": REFRESH,
            "refresh_expires_at": T0 + 30 * 86_400_000,
            "server_public_key": public_key,
            "policy": policy,
        },
        status=201,
    )


# --------------------------------------------------------------------------- #
# Part 1: error mapping
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("status", "kwargs", "headers", "exc_type", "code", "retry"),
    [
        (401, {"json": {"error": {"code": "device_revoked", "message": "m"}}}, {}, DeviceRevoked, "device_revoked", None),
        (429, {"json": {"error": {"code": "rate_limited", "message": "m"}}}, {"Retry-After": "17"}, RateLimited, "rate_limited", 17),
        (429, {"json": {"error": {"code": "rate_limited", "message": "m"}}}, {}, RateLimited, "rate_limited", None),
        (429, {"json": {"error": {"code": "rate_limited", "message": "m"}}}, {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, RateLimited, "rate_limited", None),
        (500, {"json": {"error": {"code": "boom", "message": "m"}}}, {}, ServerUnavailable, None, None),
        (503, {"content": b"<html>bad gateway</html>"}, {}, ServerUnavailable, None, None),
        (400, {"json": {"error": {"code": "validation_error", "message": "m"}}}, {}, ApiError, "validation_error", None),
        (403, {"content": b"forbidden"}, {}, ApiError, None, None),
        (404, {"json": {"error": "just text"}}, {}, ApiError, None, None),
        (422, {"json": {"error": {"code": 5, "message": None}}}, {}, ApiError, None, None),
    ],
)
def test_error_mapping(make_rig, status, kwargs, headers, exc_type, code, retry):
    rig = make_rig(scripted(httpx.Response(status, headers=headers, **kwargs)))
    with pytest.raises(exc_type) as info:
        rig.api.get_policy()
    assert type(info.value) is exc_type
    if isinstance(info.value, ApiError):
        assert info.value.status == status
        assert info.value.code == code
    if isinstance(info.value, RateLimited):
        assert info.value.retry_after_sec == retry
    assert len(rig.requests) == 1  # no refresh for revoked / non-401 errors


@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("boom http://agent.test/secret"),
        httpx.ReadTimeout("slow"),
        httpx.ConnectTimeout("slow"),
        httpx.RemoteProtocolError("bad"),
    ],
)
def test_transport_errors_become_server_unavailable(make_rig, exc):
    rig = make_rig(scripted(exc))
    with pytest.raises(ServerUnavailable) as info:
        rig.api.get_policy()
    assert info.value.__cause__ is None
    assert "agent.test" not in str(info.value)


def test_transport_errors_on_unauthenticated_calls(make_rig):
    rig = make_rig(scripted(httpx.ConnectError("x"), httpx.ReadTimeout("y")), saved=False)
    with pytest.raises(ServerUnavailable):
        rig.api.enroll("CODE2345", "a" * 64, "PC")
    rig = make_rig(scripted(httpx.ReadTimeout("y")))
    with pytest.raises(ServerUnavailable):
        rig.api.refresh()


@pytest.mark.parametrize(("status", "code"), [(409, "batch_conflict"), (422, "device_id_mismatch")])
def test_events_409_and_422_are_batch_rejected(make_rig, status, code):
    rig = make_rig(scripted(error(status, code, "reason")))
    with pytest.raises(BatchRejected) as info:
        rig.api.post_events({"batch_id": CMD, "events": []})
    assert isinstance(info.value, ApiError)
    assert (info.value.status, info.value.code, info.value.message) == (status, code, "reason")


def test_events_other_errors_use_the_normal_mapping(make_rig):
    rig = make_rig(scripted(error(400, "bad")))
    with pytest.raises(ApiError) as info:
        rig.api.post_events({"batch_id": CMD, "events": []})
    assert type(info.value) is ApiError
    rig = make_rig(scripted(error(500, "boom")))
    with pytest.raises(ServerUnavailable):
        rig.api.post_events({"batch_id": CMD, "events": []})
    rig = make_rig(scripted(error(429, "rate_limited", headers={"Retry-After": "3"})))
    with pytest.raises(RateLimited):
        rig.api.post_events({"batch_id": CMD, "events": []})


def test_409_is_a_plain_error_outside_events(make_rig):
    rig = make_rig(scripted(error(409, "device_revoked")))
    with pytest.raises(ApiError) as info:
        heartbeat(rig.api)
    assert not isinstance(info.value, BatchRejected)


def test_events_success_and_bad_reply(make_rig):
    batch = {"batch_id": CMD, "events": [{"ts": 1}]}
    rig = make_rig(scripted(ok({"accepted": 3, "duplicate": False})))
    assert rig.api.post_events(batch) == EventsReply(3, False)
    assert json.loads(rig.requests[0].content) == batch
    assert rig.requests[0].headers["authorization"] == f"Bearer {ACCESS_OLD}"
    rig = make_rig(scripted(ok({"accepted": "3", "duplicate": False})))
    with pytest.raises(ServerUnavailable):
        rig.api.post_events(batch)


# --------------------------------------------------------------------------- #
# Part 1: the server clock sees every response
# --------------------------------------------------------------------------- #


def test_every_response_feeds_the_server_clock(make_rig):
    first = formatdate(T0 / 1000 + 100, usegmt=True)
    second = formatdate(T0 / 1000 + 200, usegmt=True)
    rig = make_rig(
        scripted(
            ok({"policy_id": 1, "version": 1}, headers={"Date": first}),
            error(500, "boom", headers={"Date": second}),
            ok({"policy_id": 1}, headers={"Date": "garbage"}),
        )
    )
    assert rig.server_clock.now_ms() is None
    rig.api.get_policy()
    assert rig.server_clock.now_ms() == T0 + 100_000
    with pytest.raises(ServerUnavailable):
        rig.api.get_policy()
    assert rig.server_clock.now_ms() == T0 + 200_000
    rig.api.get_policy()  # a garbage Date changes nothing
    assert rig.server_clock.now_ms() == T0 + 200_000


# --------------------------------------------------------------------------- #
# Part 1: authentication and refresh
# --------------------------------------------------------------------------- #

AUTHED_CALLS: dict[str, Callable[[ApiClient], Any]] = {
    "heartbeat": heartbeat,
    "get_policy": lambda a: a.get_policy(),
    "post_events": lambda a: a.post_events({"batch_id": CMD, "events": []}),
    "post_request": lambda a: a.post_request("more_time"),
    "list_requests": lambda a: a.list_requests(),
    "ws_headers": lambda a: a.ws_headers(),
    "refresh": lambda a: a.refresh(),
}


@pytest.mark.parametrize("name", sorted(AUTHED_CALLS))
def test_not_enrolled_without_tokens(make_rig, name):
    rig = make_rig(scripted(), saved=False)
    with pytest.raises(NotEnrolled):
        AUTHED_CALLS[name](rig.api)
    assert rig.requests == []


def test_authorization_header_is_sent_and_enroll_has_none(make_rig):
    rig = make_rig(scripted(ok({"policy_id": 1})))
    rig.api.get_policy()
    assert rig.requests[0].headers["authorization"] == f"Bearer {ACCESS_OLD}"
    rig = make_rig(scripted(enroll_reply(signed_policy())), saved=False)
    rig.api.enroll("CODE2345", "a" * 64, "PC")
    assert "authorization" not in rig.requests[0].headers


def test_401_then_refresh_then_the_retry_succeeds(make_rig):
    policy = {"policy_id": 1, "version": 1}
    rig = make_rig(scripted(error(401, "invalid_token"), ok(REFRESH_OK), ok(policy)))
    assert rig.api.get_policy() == policy
    assert rig.paths == [f"GET {API}/policy", f"POST {API}/token/refresh", f"GET {API}/policy"]
    assert rig.requests[0].headers["authorization"] == f"Bearer {ACCESS_OLD}"
    assert rig.requests[2].headers["authorization"] == f"Bearer {ACCESS_NEW}"
    assert json.loads(rig.requests[1].content) == {"refresh_token": REFRESH}
    saved = rig.store.load_tokens()
    assert saved == Tokens(ACCESS_NEW, REFRESH_OK["access_expires_at"], REFRESH, REFRESH_OK["refresh_expires_at"])


def test_two_401s_give_invalid_token_after_one_refresh(make_rig):
    rig = make_rig(scripted(error(401, "invalid_token"), ok(REFRESH_OK), error(401, "invalid_token", "again")))
    with pytest.raises(InvalidToken) as info:
        rig.api.get_policy()
    assert (info.value.status, info.value.code) == (401, "invalid_token")
    assert len(rig.requests) == 3  # one refresh, one retry, no loop


def test_a_second_401_that_says_device_revoked_is_device_revoked(make_rig):
    rig = make_rig(scripted(error(401, "invalid_token"), ok(REFRESH_OK), error(401, "device_revoked")))
    with pytest.raises(DeviceRevoked):
        rig.api.get_policy()


def test_refresh_returning_device_revoked(make_rig):
    rig = make_rig(scripted(error(401, "invalid_token"), error(401, "device_revoked")))
    with pytest.raises(DeviceRevoked):
        rig.api.get_policy()
    assert rig.store.load_tokens() == Tokens(ACCESS_OLD, T0 + 900_000, REFRESH, T0 + 30 * 86_400_000)


def test_refresh_returning_invalid_token_and_other_failures(make_rig):
    rig = make_rig(scripted(error(401, "invalid_token")))
    with pytest.raises(InvalidToken):
        rig.api.refresh()
    rig = make_rig(scripted(error(500, "boom")))
    with pytest.raises(ServerUnavailable):
        rig.api.refresh()
    rig = make_rig(scripted(ok({"access_token": ACCESS_NEW})))  # fields missing
    with pytest.raises(ServerUnavailable):
        rig.api.refresh()
    assert rig.store.load_tokens().access_token == ACCESS_OLD


def test_device_revoked_on_the_first_call_never_refreshes(make_rig):
    rig = make_rig(scripted(error(401, "device_revoked")))
    with pytest.raises(DeviceRevoked):
        heartbeat(rig.api)
    assert len(rig.requests) == 1


@pytest.mark.parametrize(("expires_in", "refreshes"), [(20_000, True), (30_000, True), (30_001, False)])
def test_proactive_refresh_margin_boundary(make_rig, expires_in, refreshes):
    replies = [ok(REFRESH_OK)] if refreshes else []
    rig = make_rig(scripted(*replies, ok({"policy_id": 1})), access_expires_in=expires_in)
    rig.api.get_policy()
    if refreshes:
        assert rig.paths == [f"POST {API}/token/refresh", f"GET {API}/policy"]
        assert rig.requests[1].headers["authorization"] == f"Bearer {ACCESS_NEW}"
    else:
        assert rig.paths == [f"GET {API}/policy"]


def test_proactive_refresh_uses_the_server_estimate(make_rig):
    # The access token lives until T0+60s; the local clock stays at T0, but the server
    # says it is already T0+40s, which is inside the 30 s margin.
    date = formatdate(T0 / 1000 + 40, usegmt=True)
    rig = make_rig(
        scripted(ok({"policy_id": 1}, headers={"Date": date}), ok(REFRESH_OK), ok({"policy_id": 1})),
        access_expires_in=60_000,
    )
    rig.api.get_policy()
    assert rig.paths == [f"GET {API}/policy"]
    rig.api.get_policy()
    assert rig.paths[1:] == [f"POST {API}/token/refresh", f"GET {API}/policy"]


# --------------------------------------------------------------------------- #
# Part 1: heartbeat, requests, websocket helpers
# --------------------------------------------------------------------------- #


def test_heartbeat_sends_the_model_wire_form(make_rig):
    rig = make_rig(scripted(ok({"latest_policy_version": 3, "commands": []})))
    reply = heartbeat(
        rig.api,
        policy_version=2,
        quota_used_sec=125,
        locked=True,
        agent_version="1.2.3",
        command_results=[{"command_id": CMD.upper(), "status": "applied"}],
    )
    assert reply == HeartbeatReply(3, [])
    assert json.loads(rig.requests[0].content) == {
        "policy_version": 2,
        "quota_used_sec": 125,
        "locked": True,
        "agent_version": "1.2.3",
        "command_results": [{"command_id": CMD, "status": "applied"}],
    }


def test_heartbeat_none_values_are_sent_as_zero_and_false(make_rig):
    rig = make_rig(scripted(ok({"latest_policy_version": 1, "commands": []})))
    heartbeat(rig.api, quota_used_sec=None, locked=None)
    body = json.loads(rig.requests[0].content)
    assert body["quota_used_sec"] == 0 and body["locked"] is False


@pytest.mark.parametrize(
    "bad",
    [
        {"command_results": [{"command_id": CMD, "status": "pending"}]},
        {"command_results": [{"command_id": "not-a-uuid", "status": "applied"}]},
        {"policy_version": -1},
        {"agent_version": ""},
    ],
)
def test_heartbeat_rejects_an_invalid_request_before_sending(make_rig, bad):
    rig = make_rig(scripted())
    with pytest.raises(ValueError):
        heartbeat(rig.api, **bad)
    assert rig.requests == []


def test_forged_commands_pass_through_heartbeat_untouched(make_rig):
    forged = [
        {"command_id": "x", "type": "unlock", "signature": "AAAA"},
        "garbage",
        42,
        None,
        {"nested": [1, 2, {"a": None}]},
    ]
    rig = make_rig(scripted(ok({"latest_policy_version": 2, "commands": forged})))
    reply = heartbeat(rig.api)
    assert reply == HeartbeatReply(2, forged)
    assert isinstance(reply.commands, list)


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"commands": []},
        {"latest_policy_version": "1", "commands": []},
        {"latest_policy_version": True, "commands": []},
        {"latest_policy_version": 1},
        {"latest_policy_version": 1, "commands": {}},
    ],
)
def test_malformed_heartbeat_replies_are_server_unavailable(make_rig, body):
    rig = make_rig(scripted(ok(body)))
    with pytest.raises(ServerUnavailable):
        heartbeat(rig.api)


def test_heartbeat_non_json_reply(make_rig):
    rig = make_rig(scripted(httpx.Response(200, content=b"not json")))
    with pytest.raises(ServerUnavailable):
        heartbeat(rig.api)


def test_post_request_and_list_requests(make_rig):
    rig = make_rig(scripted(ok({"request_id": CMD}, status=201), ok([{"request_id": CMD, "status": "pending"}])))
    assert rig.api.post_request("unblock_site", "example.com") == CMD
    assert json.loads(rig.requests[0].content) == {"kind": "unblock_site", "subject": "example.com"}
    assert rig.api.list_requests("pending") == [{"request_id": CMD, "status": "pending"}]
    assert rig.requests[1].url.params["status"] == "pending"


def test_post_request_sends_a_null_subject_for_more_time(make_rig):
    rig = make_rig(scripted(ok({"request_id": CMD}, status=201), ok([])))
    rig.api.post_request("more_time")
    assert json.loads(rig.requests[0].content) == {"kind": "more_time", "subject": None}
    rig.api.list_requests()
    assert "status" not in rig.requests[1].url.params


def test_request_arguments_and_replies_are_validated(make_rig):
    rig = make_rig(scripted(ok({"request_id": CMD}, status=200), ok({"not": "a list"}), ok([1, 2])))
    with pytest.raises(ValueError):
        rig.api.post_request("free_pizza")
    with pytest.raises(ValueError):
        rig.api.list_requests("maybe")
    assert rig.requests == []
    with pytest.raises(ServerUnavailable):
        rig.api.post_request("more_time")  # 200 instead of the expected 201
    with pytest.raises(ServerUnavailable):
        rig.api.list_requests()
    with pytest.raises(ServerUnavailable):
        rig.api.list_requests()


def test_get_policy_requires_a_json_object(make_rig):
    rig = make_rig(scripted(ok([1, 2])))
    with pytest.raises(ServerUnavailable):
        rig.api.get_policy()


def test_ws_url_and_headers(make_rig):
    rig = make_rig(scripted(), base_url="https://agent.test")
    assert rig.api.ws_url() == "wss://agent.test/api/v1/ws"
    assert rig.api.ws_headers() == {"Authorization": f"Bearer {ACCESS_OLD}"}
    rig = make_rig(scripted(), base_url="http://agent.test", base_path="/api/v2/")
    assert rig.api.ws_url() == "ws://agent.test/api/v2/ws"
    assert rig.requests == []


def test_ws_headers_refreshes_an_expiring_token(make_rig):
    rig = make_rig(scripted(ok(REFRESH_OK)), access_expires_in=1_000)
    assert rig.api.ws_headers() == {"Authorization": f"Bearer {ACCESS_NEW}"}
    assert rig.paths == [f"POST {API}/token/refresh"]


def test_base_path_is_used_for_requests(make_rig):
    rig = make_rig(scripted(ok({"policy_id": 1})), base_path="/api/v2")
    rig.api.get_policy()
    assert rig.paths == ["GET /api/v2/policy"]


# --------------------------------------------------------------------------- #
# Part 1: enrollment
# --------------------------------------------------------------------------- #


def test_enroll_success_verifies_and_persists_nothing(make_rig):
    policy = signed_policy()
    rig = make_rig(scripted(enroll_reply(policy)), saved=False)
    result = rig.api.enroll("CODE2345", "a" * 64, "PC")
    assert isinstance(result, EnrollResult)
    assert (result.device_id, result.child_id, result.server_public_key) == (DEVICE, CHILD, SERVER_PUB)
    assert result.tokens == Tokens(ACCESS_NEW, T0 + 900_000, REFRESH, T0 + 30 * 86_400_000)
    assert result.policy == policy and verify(result.policy, SERVER_PUB)
    assert json.loads(rig.requests[0].content) == {
        "code": "CODE2345",
        "fingerprint_hash": "a" * 64,
        "device_name": "PC",
    }
    assert rig.requests[0].url.path == f"{API}/enroll"
    assert rig.store.load_tokens() is None


def _tampered() -> dict[str, Any]:
    policy = signed_policy()
    policy["version"] = 2
    return policy


def _wrong_key_reply() -> httpx.Response:
    return enroll_reply(signed_policy(priv=generate_keypair()[0]))


def _other_child_reply() -> httpx.Response:
    return enroll_reply(signed_policy(child_id=OTHER_CHILD))


def _invalid_model_reply() -> httpx.Response:
    return enroll_reply(sign(policy_body(grace=-1), SERVER_PRIV))  # signed but invalid


@pytest.mark.parametrize(
    "reply",
    [
        lambda: enroll_reply(_tampered()),
        _wrong_key_reply,
        _other_child_reply,
        _invalid_model_reply,
    ],
    ids=["tampered", "wrong_key", "other_child", "invalid_model"],
)
def test_enroll_signature_failures(make_rig, reply):
    rig = make_rig(scripted(reply()), saved=False)
    with pytest.raises(SignatureError):
        rig.api.enroll("CODE2345", "a" * 64, "PC")
    assert rig.store.load_tokens() is None


@pytest.mark.parametrize(
    ("response", "exc_type", "code"),
    [
        (error(400, "invalid_pairing_code"), ApiError, "invalid_pairing_code"),
        (error(401, "invalid_token"), ApiError, "invalid_token"),
        (error(429, "rate_limited", headers={"Retry-After": "9"}), RateLimited, "rate_limited"),
        (error(500, "boom"), ServerUnavailable, None),
        (ok({"device_id": DEVICE}, status=201), ServerUnavailable, None),
        (ok({"device_id": DEVICE}, status=200), ServerUnavailable, None),
    ],
    ids=["400", "401_is_plain", "429", "500", "malformed_201", "unexpected_200"],
)
def test_enroll_error_mapping(make_rig, response, exc_type, code):
    rig = make_rig(scripted(response), saved=False)
    with pytest.raises(exc_type) as info:
        rig.api.enroll("CODE2345", "a" * 64, "PC")
    assert type(info.value) is exc_type
    if isinstance(info.value, ApiError):
        assert info.value.code == code
    if isinstance(info.value, RateLimited):
        assert info.value.retry_after_sec == 9


# --------------------------------------------------------------------------- #
# Part 1: logging
# --------------------------------------------------------------------------- #


def test_tokens_never_appear_in_log_records(make_rig, caplog):
    caplog.set_level(logging.DEBUG)
    rig = make_rig(
        scripted(
            error(401, "invalid_token"),
            ok(REFRESH_OK),
            ok({"latest_policy_version": 1, "commands": []}),
            httpx.ConnectError(f"boom {ACCESS_OLD} {REFRESH} http://agent.test/x"),
            error(500, "boom", "server said something"),
        )
    )
    heartbeat(rig.api, command_results=[{"command_id": CMD, "status": "applied"}])
    for _ in range(2):
        with pytest.raises(ServerUnavailable) as info:
            rig.api.get_policy()
        assert not any(secret in str(info.value) for secret in ALL_SECRETS)
    for record in caplog.records:
        text = record.getMessage() + (record.exc_text or "") + str(record.exc_info)
        assert not any(secret in text for secret in ALL_SECRETS), text
    own = [r for r in caplog.records if r.name == "agent.core.api"]
    assert own, "the client should log its calls"
    line = re.compile(r"^(GET|POST) /[a-z/_-]+ (-> \d{3}|failed: \w+)$")
    for record in own:
        assert line.match(record.getMessage()), record.getMessage()
        assert "http" not in record.getMessage()


# --------------------------------------------------------------------------- #
# Part 2: the REAL server, in-process (like server/tests/test_e2e.py)
# --------------------------------------------------------------------------- #


@pytest.fixture
def agent_clock(monkeypatch):
    app_clock = pytest.importorskip("app.clock")
    clock = FakeClock(wall_ms=T0, mono_ms=0)
    monkeypatch.setattr(app_clock, "now_ms", clock.wall_ms)  # the server's clock
    return clock


@pytest.fixture
def parent(agent_clock):
    helpers = pytest.importorskip("tests.helpers")
    with helpers.make_client() as client:
        yield client


@dataclass
class World:
    parent: Any
    csrf: str
    child_id: str
    clock: FakeClock

    @property
    def headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self.csrf}

    @property
    def settings(self) -> Any:
        return self.parent.app.state.settings

    @property
    def access_ttl_ms(self) -> int:
        return int(self.settings.access_ttl_sec) * 1000

    def pairing_code(self) -> str:
        r = self.parent.post(f"{API}/children/{self.child_id}/pairing-codes", headers=self.headers)
        assert r.status_code == 201, r.text
        return str(r.json()["code"])

    def new_http(self) -> Any:
        testclient = pytest.importorskip("fastapi.testclient")
        return testclient.TestClient(self.parent.app)  # its own cookie jar, like a real PC


@pytest.fixture
def world(parent, agent_clock):
    helpers = pytest.importorskip("tests.helpers")
    csrf = helpers.register_login(parent)
    child_id = helpers.create_child(parent, csrf)
    return World(parent, csrf, child_id, agent_clock)


@dataclass
class Enrolled:
    world: World
    http: Any
    store: Store
    api: ApiClient
    result: EnrollResult


@pytest.fixture
def enrolled(world):
    store = Store(":memory:")
    http = world.new_http()
    api = ApiClient(http, store, ServerClock(world.clock), world.clock.wall_ms)
    result = api.enroll(world.pairing_code(), "a" * 64, "PC")
    store.save_enrollment(
        Identity(result.device_id, result.child_id, "http://testserver", result.server_public_key, "a" * 64),
        result.tokens,
    )
    yield Enrolled(world, http, store, api, result)
    store.close()


def forward(real: Any, request: httpx.Request) -> httpx.Response:
    """Replay a MockTransport request on the real in-process server."""
    keep = {"authorization", "content-type"}
    r = real.request(
        request.method,
        request.url.raw_path.decode(),
        content=request.content,
        headers={k: v for k, v in request.headers.items() if k.lower() in keep},
    )
    skip = {"content-length", "content-encoding", "transfer-encoding"}
    return httpx.Response(
        r.status_code,
        headers=[(k, v) for k, v in r.headers.items() if k.lower() not in skip],
        content=r.content,
    )


def test_real_enroll_verifies_the_policy(enrolled):
    world, result = enrolled.world, enrolled.result
    public_key = world.settings.signing_public_key_b64u
    assert result.child_id == world.child_id
    assert result.server_public_key == public_key
    assert verify(result.policy, public_key) and result.policy["version"] == 1
    assert result.tokens.access_expires_at > T0 and result.tokens.refresh_token
    assert enrolled.store.load_tokens() == result.tokens  # saved by the caller, not by enroll


def test_real_enroll_with_a_bad_code_is_an_api_error(world):
    store = Store(":memory:")
    api = ApiClient(world.new_http(), store, ServerClock(world.clock), world.clock.wall_ms)
    with pytest.raises(ApiError) as info:
        api.enroll("ZZZZZZZZ", "b" * 64, "PC")
    assert (info.value.status, info.value.code) == (400, "invalid_pairing_code")
    store.close()


def test_real_tampered_policy_is_rejected_and_nothing_is_saved(world):
    real = world.new_http()

    def handler(request: httpx.Request) -> httpx.Response:
        r = real.post(f"{API}/enroll", json=json.loads(request.content))
        data = r.json()
        data["policy"]["version"] = 2  # tampered after signing
        return httpx.Response(r.status_code, json=data)

    store = Store(":memory:")
    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://testserver")
    api = ApiClient(http, store, ServerClock(world.clock), world.clock.wall_ms)
    with pytest.raises(SignatureError):
        api.enroll(world.pairing_code(), "c" * 64, "PC")
    assert store.load_tokens() is None and store.load_identity() is None
    store.close()


def test_real_heartbeat_and_get_policy(enrolled):
    world = enrolled.world
    reply = heartbeat(enrolled.api, policy_version=1, quota_used_sec=7, locked=False)
    assert reply == HeartbeatReply(1, [])
    listing = world.parent.get(f"{API}/children").json()
    (device,) = listing[0]["devices"]
    assert device["device_id"] == enrolled.result.device_id and device["last_seen_at"] == T0
    policy = enrolled.api.get_policy()
    assert policy == enrolled.result.policy
    assert verify(policy, world.settings.signing_public_key_b64u)


def test_real_events_accepted_then_duplicate(enrolled):
    store, api = enrolled.store, enrolled.api
    policy_id = enrolled.result.policy["policy_id"]
    for i in range(2):
        assert store.enqueue_event(ts=T0 + i, type="app_start", subject="game.exe", duration_sec=0, policy_id=policy_id)
    batch_id, events = store.next_batch()
    batch = {"batch_id": batch_id, "events": events}
    assert api.post_events(batch) == EventsReply(2, False)
    assert api.post_events(batch) == EventsReply(2, True)  # same id, same content
    assert store.ack_batch(batch_id) == 2
    conflicting = {"batch_id": batch_id, "events": events[:1]}
    with pytest.raises(BatchRejected) as info:
        api.post_events(conflicting)
    assert (info.value.status, info.value.code) == (409, "batch_conflict")


def test_real_post_request_and_list_requests(enrolled):
    api = enrolled.api
    request_id = api.post_request("more_time")
    assert [r["request_id"] for r in api.list_requests()] == [request_id]
    assert [r["request_id"] for r in api.list_requests("pending")] == [request_id]
    assert api.list_requests("approved") == []
    assert api.list_requests()[0]["status"] == "pending"
    assert api.post_request("unblock_site", "example.com")


def test_real_expired_access_token_refreshes_automatically(enrolled):
    world, store = enrolled.world, enrolled.store
    before = store.load_tokens()
    world.clock.advance(world.access_ttl_ms + 1)  # the server's clock moves too
    assert heartbeat(enrolled.api).latest_policy_version == 1
    after = store.load_tokens()
    assert after.access_token != before.access_token
    assert after.refresh_token == before.refresh_token  # no rotation
    assert after.access_expires_at > before.access_expires_at


def test_real_401_triggers_one_refresh_and_a_retry(enrolled):
    world, store = enrolled.world, enrolled.store
    before = store.load_tokens()
    # This client's clock lags, so it believes the token is fresh; the server disagrees.
    lagging = ApiClient(enrolled.http, store, ServerClock(world.clock), lambda: T0)
    world.clock.advance(world.access_ttl_ms + 1)
    assert heartbeat(lagging).latest_policy_version == 1
    assert store.load_tokens().access_token != before.access_token


def test_real_two_threads_with_an_expired_token_refresh_exactly_once(enrolled):
    world, store = enrolled.world, enrolled.store
    real = world.new_http()
    refresh_calls: list[int] = []
    server_lock = threading.Lock()  # the in-process test server is used one call at a time

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token/refresh"):
            refresh_calls.append(1)
            time.sleep(0.05)  # widen the race window
        with server_lock:
            return forward(real, request)

    http = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://testserver")
    api = ApiClient(http, store, ServerClock(world.clock), world.clock.wall_ms)
    before = store.load_tokens()
    world.clock.advance(world.access_ttl_ms + 1)

    barrier = threading.Barrier(2)
    results: list[Any] = []
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait(timeout=5)
            results.append(heartbeat(api))
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert errors == []
    assert len(results) == 2 and all(r.latest_policy_version == 1 for r in results)
    assert len(refresh_calls) == 1
    assert store.load_tokens().access_token != before.access_token


def test_real_revoked_device_is_device_revoked(enrolled):
    world = enrolled.world
    device_id = enrolled.result.device_id
    r = world.parent.delete(f"{API}/devices/{device_id}", headers=world.headers)
    assert r.status_code == 204
    with pytest.raises(DeviceRevoked):
        enrolled.api.get_policy()

    # CONTRACT 7f: a revoked device's refresh answers 401 device_revoked. Ask the server
    # directly first, so a server that deviates is reported as such, not as a client bug.
    raw = enrolled.http.post(
        f"{API}/token/refresh",
        json={"refresh_token": enrolled.store.load_tokens().refresh_token},
    )
    code = None
    if raw.status_code == 401:
        body = raw.json()
        code = body.get("error", {}).get("code") if isinstance(body, dict) else None
    if code != "device_revoked":
        pytest.xfail(
            f"server answered {raw.status_code} {code!r} to a revoked device's refresh; "
            "CONTRACT 7f expects 401 device_revoked (client mapping is covered by the mock tests)"
        )
    with pytest.raises(DeviceRevoked):
        enrolled.api.refresh()