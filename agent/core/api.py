"""HTTP client for the server (CONTRACT section 8).

Behavioural reference: server/tools/fake_agent.py (enrollment signature check,
token refresh). This module is transport only: it does not persist enrollment
(the caller does), does not verify policies after enrollment and does not
validate heartbeat commands (a forged command must reach the command handler).

Logging: only ``METHOD /path-template -> status`` and the class name of a
transport error. Never tokens, bodies or full URLs.

No certificate pinning here (round 2).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import httpx
from pydantic import ValidationError

from agent.core.identity import Tokens
from agent.core.server_clock import ServerClock
from common.models import HeartbeatRequest, Policy, RequestKind, RequestStatus, to_wire
from common.signing import verify

__all__ = [
    "ApiClient",
    "ApiError",
    "BatchRejected",
    "DeviceRevoked",
    "EnrollResult",
    "EventsReply",
    "HeartbeatReply",
    "InvalidToken",
    "NotEnrolled",
    "RateLimited",
    "ServerUnavailable",
    "SignatureError",
    "TokenStore",
]

logger = logging.getLogger(__name__)

_ERROR_MESSAGE_MAX = 200


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class ApiError(Exception):
    """The server answered with an error status (4xx other than the special cases)."""

    status: int
    code: str | None
    message: str

    def __init__(self, status: int, code: str | None, message: str) -> None:
        super().__init__(f"HTTP {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class DeviceRevoked(ApiError):
    """HTTP 401 with error code ``device_revoked``."""


class InvalidToken(ApiError):
    """HTTP 401 with any other code (after one refresh attempt where applicable)."""


class RateLimited(ApiError):
    """HTTP 429; ``retry_after_sec`` comes from the Retry-After header (seconds form)."""

    def __init__(
        self,
        status: int,
        code: str | None,
        message: str,
        retry_after_sec: int | None = None,
    ) -> None:
        super().__init__(status, code, message)
        self.retry_after_sec = retry_after_sec


class BatchRejected(ApiError):
    """POST /events answered 409 or 422: the frozen batch can never succeed."""


class ServerUnavailable(Exception):
    """Transport error, timeout, HTTP 5xx or an unusable server answer."""


class NotEnrolled(Exception):
    """There are no tokens in the token store."""


class SignatureError(Exception):
    """The enrollment policy failed verification."""


# --------------------------------------------------------------------------- #
# Ports and results
# --------------------------------------------------------------------------- #


class TokenStore(Protocol):
    def load_tokens(self) -> Tokens | None: ...

    def save_tokens(self, tokens: Tokens) -> None: ...


@dataclass(frozen=True)
class EnrollResult:
    device_id: str
    child_id: str
    server_public_key: str
    tokens: Tokens
    policy: dict[str, Any]


@dataclass(frozen=True)
class HeartbeatReply:
    latest_policy_version: int
    commands: list[Any]  # RAW, unvalidated


@dataclass(frozen=True)
class EventsReply:
    accepted: int
    duplicate: bool


# --------------------------------------------------------------------------- #
# Response helpers
# --------------------------------------------------------------------------- #


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _error_info(resp: httpx.Response) -> tuple[str | None, str]:
    """(code, message) of ``{"error": {...}}``; (None, "") for anything else."""
    try:
        body = resp.json()
    except ValueError:
        return None, ""
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return None, ""
    code = error.get("code")
    message = error.get("message")
    return (
        code if isinstance(code, str) and code else None,
        message[:_ERROR_MESSAGE_MAX] if isinstance(message, str) else "",
    )


def _retry_after(resp: httpx.Response) -> int | None:
    value = resp.headers.get("retry-after")
    if value is None:
        return None
    value = value.strip()
    return int(value) if value.isascii() and value.isdigit() else None


def _json_object(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        raise ServerUnavailable("response is not valid JSON") from None
    if not isinstance(data, dict):
        raise ServerUnavailable("response is not a JSON object")
    return data


def _require_str(data: Mapping[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value:
        raise ServerUnavailable(f"response field {key} is missing or malformed")
    return value


def _require_int(data: Mapping[str, Any], key: str) -> int:
    value = data.get(key)
    if not _is_int(value):
        raise ServerUnavailable(f"response field {key} is missing or malformed")
    return int(value)


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #


class ApiClient:
    def __init__(
        self,
        http: httpx.Client,
        tokens: TokenStore,
        server_clock: ServerClock,
        now_ms: Callable[[], int],
        *,
        base_path: str = "/api/v1",
        refresh_margin_ms: int = 30_000,
    ) -> None:
        if not _is_int(refresh_margin_ms) or refresh_margin_ms < 0:
            raise ValueError("refresh_margin_ms must be an int >= 0")
        self._http = http
        self._tokens = tokens
        self._server_clock = server_clock
        self._now_ms = now_ms
        self._base = "/" + base_path.strip("/") if base_path.strip("/") else ""
        self._margin = refresh_margin_ms
        self._refresh_lock = threading.RLock()

    # ------------------------------------------------------------------ plumbing

    def _send(
        self,
        method: str,
        template: str,
        *,
        json_body: Any = None,
        params: Mapping[str, str] | None = None,
        access_token: str | None = None,
    ) -> httpx.Response:
        headers = {"Authorization": f"Bearer {access_token}"} if access_token is not None else None
        try:
            resp = self._http.request(
                method, self._base + template, json=json_body, params=params, headers=headers
            )
        except httpx.RequestError as exc:
            # Only the class name: httpx messages may contain URLs.
            logger.warning("%s %s failed: %s", method, template, type(exc).__name__)
            raise ServerUnavailable(f"{method} {template}: {type(exc).__name__}") from None
        self._server_clock.observe(resp.headers.get("date"))
        logger.debug("%s %s -> %d", method, template, resp.status_code)
        return resp

    @staticmethod
    def _raise_for_status(
        resp: httpx.Response,
        expected: tuple[int, ...],
        *,
        map_401: bool = True,
        events: bool = False,
    ) -> None:
        status = resp.status_code
        if status in expected:
            return
        if 200 <= status < 300:
            raise ServerUnavailable(f"unexpected status {status}")
        if status >= 500:
            raise ServerUnavailable(f"server error {status}")
        code, message = _error_info(resp)
        if status == 429:
            raise RateLimited(status, code, message, _retry_after(resp))
        if status == 401 and map_401:
            if code == "device_revoked":
                raise DeviceRevoked(status, code, message)
            raise InvalidToken(status, code, message)
        if events and status in (409, 422):
            raise BatchRejected(status, code, message)
        raise ApiError(status, code, message)

    def _tokens_or_raise(self) -> Tokens:
        tokens = self._tokens.load_tokens()
        if tokens is None:
            raise NotEnrolled("the device has no tokens")
        return tokens

    def _needs_refresh(self, tokens: Tokens) -> bool:
        now = self._server_clock.estimate(self._now_ms())
        return tokens.access_expires_at - self._margin <= now

    def _fresh_tokens(self) -> Tokens:
        tokens = self._tokens_or_raise()
        if not self._needs_refresh(tokens):
            return tokens
        with self._refresh_lock:
            tokens = self._tokens_or_raise()  # another thread may have refreshed meanwhile
            if not self._needs_refresh(tokens):
                return tokens
            return self.refresh()

    def _refresh_after_rejection(self, rejected_access_token: str) -> Tokens:
        with self._refresh_lock:
            current = self._tokens_or_raise()
            if current.access_token != rejected_access_token:
                return current  # someone else already refreshed
            return self.refresh()

    def _authed(
        self,
        method: str,
        template: str,
        *,
        json_body: Any = None,
        params: Mapping[str, str] | None = None,
        expected: tuple[int, ...] = (200,),
        events: bool = False,
    ) -> httpx.Response:
        tokens = self._fresh_tokens()
        resp = self._send(
            method, template, json_body=json_body, params=params, access_token=tokens.access_token
        )
        if resp.status_code == 401 and _error_info(resp)[0] != "device_revoked":
            tokens = self._refresh_after_rejection(tokens.access_token)
            resp = self._send(
                method,
                template,
                json_body=json_body,
                params=params,
                access_token=tokens.access_token,
            )
        self._raise_for_status(resp, expected, events=events)
        return resp

    # ------------------------------------------------------------------ enrollment / tokens

    def enroll(self, code: str, fingerprint_hash: str, device_name: str) -> EnrollResult:
        """POST /enroll and verify the signed policy. Persists NOTHING."""
        resp = self._send(
            "POST",
            "/enroll",
            json_body={
                "code": code,
                "fingerprint_hash": fingerprint_hash,
                "device_name": device_name,
            },
        )
        self._raise_for_status(resp, (201,), map_401=False)
        data = _json_object(resp)
        device_id = _require_str(data, "device_id")
        child_id = _require_str(data, "child_id")
        public_key = _require_str(data, "server_public_key")
        tokens = Tokens(
            _require_str(data, "access_token"),
            _require_int(data, "access_expires_at"),
            _require_str(data, "refresh_token"),
            _require_int(data, "refresh_expires_at"),
        )
        policy = data.get("policy")
        if not isinstance(policy, dict):
            raise ServerUnavailable("response field policy is missing or malformed")
        if not verify(policy, public_key):
            raise SignatureError("enrollment policy signature is invalid")
        try:
            Policy.model_validate(policy)
        except ValidationError:
            raise SignatureError("enrollment policy is malformed") from None
        if policy.get("child_id") != child_id:
            raise SignatureError("enrollment policy belongs to another child")
        return EnrollResult(device_id, child_id, public_key, tokens, policy)

    def refresh(self) -> Tokens:
        """POST /token/refresh; the refresh token is NOT rotated."""
        with self._refresh_lock:
            current = self._tokens_or_raise()
            resp = self._send(
                "POST", "/token/refresh", json_body={"refresh_token": current.refresh_token}
            )
            self._raise_for_status(resp, (200,))
            data = _json_object(resp)
            new = Tokens(
                _require_str(data, "access_token"),
                _require_int(data, "access_expires_at"),
                current.refresh_token,
                _require_int(data, "refresh_expires_at"),
            )
            self._tokens.save_tokens(new)
            return new

    # ------------------------------------------------------------------ authenticated calls

    def heartbeat(
        self,
        *,
        policy_version: int,
        quota_used_sec: int | None,
        locked: bool | None,
        agent_version: str,
        command_results: Sequence[Mapping[str, str]],
    ) -> HeartbeatReply:
        """POST /heartbeat. ``None`` for quota/locked is sent as 0 / False (the model needs both)."""
        request = HeartbeatRequest.model_validate(
            {
                "policy_version": policy_version,
                "quota_used_sec": 0 if quota_used_sec is None else quota_used_sec,
                "locked": False if locked is None else locked,
                "agent_version": agent_version,
                "command_results": [dict(r) for r in command_results],
            }
        )
        resp = self._authed("POST", "/heartbeat", json_body=to_wire(request))
        data = _json_object(resp)
        latest = _require_int(data, "latest_policy_version")
        commands = data.get("commands")
        if not isinstance(commands, list):
            raise ServerUnavailable("response field commands is missing or malformed")
        return HeartbeatReply(latest, commands)  # items stay exactly as received

    def get_policy(self) -> dict[str, Any]:
        """GET /policy. The RAW signed dict; the caller verifies it."""
        return _json_object(self._authed("GET", "/policy"))

    def post_events(self, batch: Mapping[str, Any]) -> EventsReply:
        """POST /events. 409 and 422 raise BatchRejected."""
        resp = self._authed("POST", "/events", json_body=dict(batch), events=True)
        data = _json_object(resp)
        accepted = _require_int(data, "accepted")
        duplicate = data.get("duplicate")
        if not isinstance(duplicate, bool):
            raise ServerUnavailable("response field duplicate is missing or malformed")
        return EventsReply(accepted, duplicate)

    def post_request(self, kind: str, subject: str | None = None) -> str:
        """POST /requests; returns the request_id."""
        kind_value = RequestKind(kind).value
        resp = self._authed(
            "POST",
            "/requests",
            json_body={"kind": kind_value, "subject": subject},
            expected=(201,),
        )
        return _require_str(_json_object(resp), "request_id")

    def list_requests(self, status: str | None = None) -> list[dict[str, Any]]:
        """GET /requests[?status=...]: the child's own requests."""
        params = None if status is None else {"status": RequestStatus(status).value}
        resp = self._authed("GET", "/requests", params=params)
        try:
            data = resp.json()
        except ValueError:
            raise ServerUnavailable("response is not valid JSON") from None
        if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
            raise ServerUnavailable("response is not a list of objects")
        return data

    # ------------------------------------------------------------------ websocket helpers

    def ws_url(self) -> str:
        base = str(self._http.base_url).rstrip("/")
        if base.startswith("https://"):
            base = "wss://" + base[len("https://") :]
        elif base.startswith("http://"):
            base = "ws://" + base[len("http://") :]
        else:
            raise ValueError("the HTTP client has no absolute http(s) base_url")
        return base + self._base + "/ws"

    def ws_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._fresh_tokens().access_token}"}