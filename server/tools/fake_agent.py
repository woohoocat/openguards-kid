"""Fake OpenGuard Kids agent: the EXECUTABLE SPEC of the real agent's protocol.

It speaks CONTRACT v1.3 exactly as the Windows agent must:

* enrollment pins the server public key and VERIFIES the signed policy;
* every policy and every command is verified on the RAW received dict (CONTRACT 7);
* a policy version lower than the held one is rejected;
* a command_id is never applied twice and never after ``expires_at``;
* results (applied / expired) are queued and sent with the next heartbeat (and over WS);
* an event batch keeps its membership and batch_id until the server acknowledges it.

It works with a Starlette ``TestClient`` (an ``httpx.Client``) and with a real
``httpx.Client``. ``python -m tools.fake_agent --code ABCD2345`` enrolls and heartbeats.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import queue
import ssl
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Any, Protocol

import httpx
from pydantic import ValidationError

from common.models import Command, Event, Policy
from common.signing import verify

__all__ = [
    "AGENT_VERSION",
    "AgentError",
    "ApiFailure",
    "FakeAgent",
    "PolicyRollbackError",
    "ProtocolError",
    "SignatureError",
    "main",
]

AGENT_VERSION = "fake-agent-0.1.0"
HEARTBEAT_INTERVAL_SEC = 60
BATCH_MAX_EVENTS = 500
TOKEN_REFRESH_MARGIN_MS = 30_000


class AgentError(Exception):
    """Base class of agent-side protocol errors."""


class ApiFailure(AgentError):
    """The server answered with an unexpected status; carries the contract error code."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class SignatureError(AgentError):
    """A signed object (policy / command) failed signature verification."""


class ProtocolError(AgentError):
    """The server sent something that violates the contract."""


class PolicyRollbackError(AgentError):
    """The server offered a policy version lower than the one held."""


def _wall_clock_ms() -> int:
    return int(time.time() * 1000)


def _error_info(resp: httpx.Response) -> tuple[str, str]:
    try:
        error = resp.json()["error"]
        return str(error["code"]), str(error["message"])
    except (ValueError, KeyError, TypeError):
        return "http_error", resp.text[:200]


def _error_code(resp: httpx.Response) -> str:
    return _error_info(resp)[0]


class _WsAdapter(Protocol):
    def send_json(self, obj: dict[str, Any]) -> None: ...

    def recv_json(self, timeout: float) -> dict[str, Any] | None: ...


class _TestClientWs:
    """Adapter over Starlette's WebSocketTestSession (its receive has no timeout)."""

    def __init__(self, session: Any) -> None:
        self._session = session

    def send_json(self, obj: dict[str, Any]) -> None:
        self._session.send_json(obj)

    def recv_json(self, timeout: float) -> dict[str, Any] | None:
        box: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

        def worker() -> None:
            try:
                box.put(("ok", self._session.receive_json()))
            except BaseException as exc:  # forwarded to the caller
                box.put(("err", exc))

        threading.Thread(target=worker, daemon=True).start()
        try:
            kind, value = box.get(timeout=timeout)
        except queue.Empty:
            return None
        if kind == "err":
            raise value
        return value  # type: ignore[no-any-return]


class _WebsocketsWs:
    """Adapter over ``websockets.sync.client`` connections."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def send_json(self, obj: dict[str, Any]) -> None:
        self._conn.send(json.dumps(obj))

    def recv_json(self, timeout: float) -> dict[str, Any] | None:
        try:
            raw = self._conn.recv(timeout=timeout)
        except TimeoutError:
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}


def _check_policy(
    policy: object, public_key: str, held_version: int, expected_child: str | None
) -> dict[str, Any]:
    """Verify a received policy exactly as the real agent must."""
    if not isinstance(policy, dict):
        raise ProtocolError("policy is not a JSON object")
    if not verify(policy, public_key):
        raise SignatureError("policy signature is invalid")
    try:
        Policy.model_validate(policy)
    except ValidationError as exc:
        raise ProtocolError("policy is malformed") from exc
    if expected_child is not None and policy["child_id"] != expected_child:
        raise ProtocolError("policy belongs to another child")
    if policy["version"] < held_version:
        raise PolicyRollbackError(
            f"policy version {policy['version']} is lower than the held {held_version}"
        )
    return policy


class FakeAgent:
    """Protocol-level stand-in for the Windows agent (see module docstring)."""

    def __init__(
        self,
        client: httpx.Client,
        base: str = "/api/v1",
        *,
        now_ms: Callable[[], int] | None = None,
        machine_guid: str | None = None,
        verify_tls: bool = True,
    ) -> None:
        self.client = client
        self.base = base.rstrip("/")
        self.now_ms: Callable[[], int] = now_ms or _wall_clock_ms
        self.machine_guid = machine_guid or str(uuid.uuid4())
        # CONTRACT 7b: sha256 hex of the Windows MachineGuid, computed on the agent.
        self.fingerprint_hash = hashlib.sha256(self.machine_guid.encode("utf-8")).hexdigest()
        self.verify_tls = verify_tls

        self.device_id: str | None = None
        self.child_id: str | None = None
        self.access_token: str | None = None
        self.access_expires_at = 0
        self.refresh_token: str | None = None
        self.refresh_expires_at = 0
        self.server_public_key: str | None = None

        self.policy: dict[str, Any] | None = None
        self.policy_version = 0
        self.latest_policy_version = 0
        self.policy_changed_versions: list[int] = []

        self.applied: list[dict[str, Any]] = []  # commands applied, in order, each once
        self.handled: dict[str, str] = {}  # command_id -> applied | expired
        self.invalid_commands: list[Any] = []
        self.locked = False
        self.lock_reason: str | None = None
        self.bonus_minutes = 0
        self.ws_closed = False
        self._pending_results: list[dict[str, str]] = []

        self.event_queue: list[dict[str, Any]] = []
        self._frozen_batch: dict[str, Any] | None = None

    # ------------------------------------------------------------------ state views
    @property
    def pending_results(self) -> list[dict[str, str]]:
        """Command results queued for the next heartbeat."""
        return [dict(r) for r in self._pending_results]

    @property
    def frozen_batch(self) -> dict[str, Any] | None:
        """The unacknowledged event batch (batch_id + frozen events), if any."""
        return self._frozen_batch

    # ------------------------------------------------------------------ http plumbing
    def _require_enrolled(self) -> None:
        if self.device_id is None or self.access_token is None or self.server_public_key is None:
            raise AgentError("agent is not enrolled")

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token}"}

    def _ensure_fresh_token(self) -> None:
        if self.now_ms() >= self.access_expires_at - TOKEN_REFRESH_MARGIN_MS:
            self.refresh()

    def _send(self, method: str, url: str, json_body: Any, auth: bool) -> httpx.Response:
        headers = self._auth_headers() if auth else {}
        return self.client.request(method, url, json=json_body, headers=headers)

    def _call(
        self, method: str, path: str, *, json_body: Any = None, auth: bool = True
    ) -> httpx.Response:
        url = f"{self.base}{path}"
        if auth:
            self._require_enrolled()
            self._ensure_fresh_token()
        resp = self._send(method, url, json_body, auth)
        if auth and resp.status_code == 401 and _error_code(resp) == "invalid_token":
            self.refresh()  # the token may have expired between the check and the call
            resp = self._send(method, url, json_body, auth)
        return resp

    @staticmethod
    def _json(resp: httpx.Response, ok: tuple[int, ...] = (200, 201)) -> Any:
        if resp.status_code not in ok:
            code, message = _error_info(resp)
            raise ApiFailure(resp.status_code, code, message)
        return resp.json()

    # ------------------------------------------------------------------ enrollment / tokens
    def enroll(self, code: str, name: str) -> dict[str, Any]:
        """POST /enroll. Stores identity, tokens, server key and policy.

        The policy signature is verified against the key from the same response (trust on
        first use); a bad policy is rejected and NOTHING is stored.
        """
        resp = self._call(
            "POST",
            "/enroll",
            json_body={
                "code": code,
                "fingerprint_hash": self.fingerprint_hash,
                "device_name": name,
            },
            auth=False,
        )
        data: dict[str, Any] = self._json(resp, ok=(201,))
        public_key = str(data["server_public_key"])
        policy = _check_policy(data["policy"], public_key, 0, str(data["child_id"]))

        self.device_id = str(data["device_id"])
        self.child_id = str(data["child_id"])
        self.access_token = str(data["access_token"])
        self.access_expires_at = int(data["access_expires_at"])
        self.refresh_token = str(data["refresh_token"])
        self.refresh_expires_at = int(data["refresh_expires_at"])
        self.server_public_key = public_key
        self.policy = policy
        self.policy_version = int(policy["version"])
        self.latest_policy_version = self.policy_version
        return data

    def refresh(self) -> dict[str, Any]:
        """POST /token/refresh (the refresh token is not rotated)."""
        if self.refresh_token is None:
            raise AgentError("no refresh token (not enrolled)")
        resp = self._call(
            "POST", "/token/refresh", json_body={"refresh_token": self.refresh_token}, auth=False
        )
        data: dict[str, Any] = self._json(resp, ok=(200,))
        self.access_token = str(data["access_token"])
        self.access_expires_at = int(data["access_expires_at"])
        self.refresh_expires_at = int(data["refresh_expires_at"])
        return data

    # ------------------------------------------------------------------ policy
    def fetch_policy(self) -> dict[str, Any]:
        """GET /policy; verify the signature; reject a lower version than the held one."""
        self._require_enrolled()
        assert self.server_public_key is not None
        data = self._json(self._call("GET", "/policy"), ok=(200,))
        policy = _check_policy(data, self.server_public_key, self.policy_version, self.child_id)
        self.policy = policy
        self.policy_version = int(policy["version"])
        self.latest_policy_version = max(self.latest_policy_version, self.policy_version)
        return policy

    # ------------------------------------------------------------------ commands
    def _verified_command(self, raw: object) -> dict[str, Any] | None:
        """The raw command if signature, shape and target device are right, else None."""
        assert self.server_public_key is not None
        if not isinstance(raw, dict) or not verify(raw, self.server_public_key):
            return None
        try:
            Command.model_validate(raw)
        except ValidationError:
            return None
        if raw["device_id"] != self.device_id:
            return None
        return raw

    def _queue_result(self, command_id: str, status: str) -> None:
        if not any(r["command_id"] == command_id for r in self._pending_results):
            self._pending_results.append({"command_id": command_id, "status": status})

    def _record_event(self, type_: str, subject: str | None, duration_sec: int) -> None:
        if self.policy is not None:  # an event always carries a real policy_id
            self.event_queue.append(self.make_event(type_, subject, duration_sec))

    def _apply(self, command: dict[str, Any]) -> None:
        kind = command["type"]
        if kind == "lock_now":
            self.locked, self.lock_reason = True, "manual"
            self._record_event("locked", "manual", 0)
        elif kind == "unlock":
            if self.lock_reason == "manual":  # unlock only clears a manual lock
                self.locked, self.lock_reason = False, None
        elif kind == "add_time":
            minutes = int(command["params"]["minutes"])
            self.bonus_minutes += minutes
            self._record_event("override_granted", "add_time", minutes * 60)
        elif kind == "purge_data":
            # PRIVACY.md section 4: drop the cached policy, the unsent queue, local data.
            self.policy = None
            self.policy_version = 0
            self.event_queue.clear()
            self._frozen_batch = None
            self.bonus_minutes = 0
        self.applied.append(command)

    def _handle_command(self, command: dict[str, Any]) -> str:
        """Apply (once) or expire a verified command; queue and return its result status."""
        command_id = str(command["command_id"])
        previous = self.handled.get(command_id)
        if previous is not None:  # redelivered: never apply twice, just repeat the result
            self._queue_result(command_id, previous)
            return previous
        if int(command["expires_at"]) <= self.now_ms():
            status = "expired"
        else:
            self._apply(command)
            status = "applied"
        self.handled[command_id] = status
        self._queue_result(command_id, status)
        return status

    # ------------------------------------------------------------------ heartbeat
    def heartbeat(self, quota_used_sec: int = 0) -> dict[str, Any]:
        """POST /heartbeat with the queued results; process the returned commands."""
        self._require_enrolled()
        sent = self.pending_results
        body = {
            "policy_version": self.policy_version,
            "quota_used_sec": quota_used_sec,
            "locked": self.locked,
            "agent_version": AGENT_VERSION,
            "command_results": sent,
        }
        data: dict[str, Any] = self._json(self._call("POST", "/heartbeat", json_body=body), ok=(200,))
        self._pending_results = [r for r in self._pending_results if r not in sent]

        latest = int(data["latest_policy_version"])
        if latest < self.policy_version:
            raise PolicyRollbackError(
                f"server reports policy version {latest}, lower than the held {self.policy_version}"
            )
        self.latest_policy_version = latest
        for raw in data["commands"]:
            command = self._verified_command(raw)
            if command is None:
                self.invalid_commands.append(raw)
                continue
            self._handle_command(command)
        return data

    def sync_once(self) -> dict[str, Any]:
        """One agent cycle: heartbeat, fetch a newer policy, flush queued events."""
        data = self.heartbeat()
        if self.latest_policy_version > self.policy_version:
            self.fetch_policy()
        self.send_events()
        return data

    # ------------------------------------------------------------------ events
    def make_event(
        self,
        type: str,  # noqa: A002 - mirrors the contract field name
        subject: str | None = None,
        duration_sec: int = 0,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """A valid Event dict for the held policy (validated with common.models.Event)."""
        self._require_enrolled()
        if self.policy is None:
            raise AgentError("no policy held; cannot build events")
        event = {
            "ts": self.now_ms() if ts is None else ts,
            "device_id": self.device_id,
            "child_id": self.child_id,
            "type": getattr(type, "value", type),
            "subject": subject,
            "duration_sec": duration_sec,
            "policy_id": self.policy["policy_id"],
        }
        Event.model_validate(event)  # raises pydantic.ValidationError if invalid
        return event

    def post_batch(self, batch: Mapping[str, Any]) -> httpx.Response:
        """Low-level POST /events (no freezing, no status check)."""
        return self._call("POST", "/events", json_body=dict(batch))

    def send_events(self, events: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any] | None:
        """Queue ``events`` and send one batch, keeping its membership frozen until acked.

        If a batch is still unacknowledged (e.g. the response was lost) that SAME batch,
        with the same batch_id, is sent again and new events wait in the queue. A 409 or
        422 can never succeed on retry, so the frozen batch is dropped before re-raising.
        Returns the server answer, or None if there was nothing to send.
        """
        self.event_queue.extend(dict(e) for e in events)
        if self._frozen_batch is None:
            if not self.event_queue:
                return None
            chunk = self.event_queue[:BATCH_MAX_EVENTS]
            del self.event_queue[: len(chunk)]
            self._frozen_batch = {"batch_id": str(uuid.uuid4()), "events": chunk}
        try:
            data: dict[str, Any] = self._json(self.post_batch(self._frozen_batch), ok=(200,))
        except ApiFailure as exc:
            if exc.status in (409, 422):
                self._frozen_batch = None
            raise
        self._frozen_batch = None
        return data

    # ------------------------------------------------------------------ requests
    def request(self, kind: str, subject: str | None = None) -> str:
        """POST /requests (more_time or unblock_site). Returns the request_id."""
        data = self._json(
            self._call("POST", "/requests", json_body={"kind": kind, "subject": subject}),
            ok=(201,),
        )
        return str(data["request_id"])

    # ------------------------------------------------------------------ websocket
    @contextlib.contextmanager
    def _open_ws(self) -> Iterator[_WsAdapter]:
        self._require_enrolled()
        self._ensure_fresh_token()
        headers = self._auth_headers()
        path = f"{self.base}/ws"
        connect_test = getattr(self.client, "websocket_connect", None)
        if connect_test is not None:  # Starlette TestClient
            with connect_test(path, headers=headers) as session:
                yield _TestClientWs(session)
            return

        from websockets.sync.client import connect

        url = str(self.client.base_url).rstrip("/") + path
        url = "wss://" + url[len("https://") :] if url.startswith("https://") else (
            "ws://" + url[len("http://") :] if url.startswith("http://") else url
        )
        extra: dict[str, Any] = {}
        if url.startswith("wss://") and not self.verify_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            extra["ssl"] = context
        try:
            connection = connect(url, additional_headers=headers, **extra)
        except TypeError:  # older websockets releases call it extra_headers
            connection = connect(url, extra_headers=headers, **extra)
        with connection as conn:
            yield _WebsocketsWs(conn)

    def listen_ws(
        self,
        timeout_sec: float = 5.0,
        *,
        expect: int | None = None,
        on_open: Callable[[], None] | None = None,
    ) -> list[dict[str, Any]]:
        """Open the WS channel and handle pushes until ``expect`` messages or the timeout.

        ``command`` pushes are verified, applied once and acked over the socket (the result
        also stays queued for the next heartbeat); ``policy_changed`` pushes are recorded in
        ``policy_changed_versions``. ``on_open`` runs right after the socket is open so a
        test can trigger a push. Returns every message received.
        """
        received: list[dict[str, Any]] = []
        with self._open_ws() as ws:
            if on_open is not None:
                on_open()
            deadline = time.monotonic() + timeout_sec
            while expect is None or len(received) < expect:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    message = ws.recv_json(remaining)
                except Exception:  # server closed the socket (e.g. replaced by a newer one)
                    self.ws_closed = True
                    break
                if message is None:
                    break
                received.append(message)
                self._handle_ws_message(ws, message)
        return received

    def _handle_ws_message(self, ws: _WsAdapter, message: dict[str, Any]) -> None:
        kind = message.get("type")
        if kind == "command":
            command = self._verified_command(message.get("command"))
            if command is None:
                self.invalid_commands.append(message.get("command"))
                return
            status = self._handle_command(command)
            ws.send_json(
                {"type": "ack", "command_id": command["command_id"], "status": status}
            )
        elif kind == "policy_changed" and isinstance(message.get("version"), int):
            self.policy_changed_versions.append(message["version"])


# ---------------------------------------------------------------------- CLI
def main(argv: Sequence[str] | None = None) -> int:
    """Enroll with a pairing code, then heartbeat every 60 seconds."""
    parser = argparse.ArgumentParser(description="OpenGuard Kids fake agent")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="server URL")
    parser.add_argument("--code", required=True, help="pairing code from the parent dashboard")
    parser.add_argument(
        "--insecure", action="store_true", help="do not verify TLS certificates (dev only)"
    )
    args = parser.parse_args(argv)

    with httpx.Client(base_url=args.base_url, verify=not args.insecure, timeout=30.0) as client:
        agent = FakeAgent(client, verify_tls=not args.insecure)
        try:
            agent.enroll(args.code, "fake-agent")
        except (AgentError, httpx.HTTPError) as exc:
            print(f"enrollment failed: {exc}", file=sys.stderr)
            return 1
        print(f"enrolled device {agent.device_id} for child {agent.child_id}")
        try:
            while True:
                try:
                    data = agent.sync_once()
                    print(
                        f"heartbeat ok: policy {agent.policy_version}, "
                        f"{len(data['commands'])} command(s)"
                    )
                except ApiFailure as exc:
                    print(f"heartbeat failed: {exc}", file=sys.stderr)
                    if exc.code == "device_revoked":
                        return 1
                except (AgentError, httpx.HTTPError) as exc:
                    print(f"heartbeat failed: {exc}", file=sys.stderr)
                time.sleep(HEARTBEAT_INTERVAL_SEC)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    raise SystemExit(main())