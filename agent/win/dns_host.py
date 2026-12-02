"""agent/win/dns_host.py

Local UDP DNS proxy server and lifecycle host for OpenGuard Kids.
Owns UDP socket binding, packet loop, upstream DNS forwarding, and start/stop lifecycle.
All wire parsing, response synthesis, policy classification, and event throttling
delegate to `agent.core.dns_wire` and `agent.core.dns_filter`.
"""

from __future__ import annotations

import logging
import socket
import threading
from collections.abc import Callable, Iterable, Sequence
from types import TracebackType

from agent.core.dns_filter import (
    DNS_BLOCK_EVENT_THROTTLE_MS,
    DnsDecision,
    DnsEventThrottler,
    DnsFilter,
    extract_host_from_url,
)
from agent.core.dns_wire import (
    DnsWireError,
    build_blocked_ip_response,
    build_cname_response,
    build_nxdomain_response,
    parse_dns_query,
)
from agent.core.evaluator import Notice, PendingEvent
from agent.core.runtime import Runtime
from common.models import EventType, Policy

__all__ = [
    "DEFAULT_DNS_BIND_HOST",
    "DEFAULT_DNS_BIND_PORT",
    "DEFAULT_UPSTREAM_ADDRS",
    "DEFAULT_UPSTREAM_TIMEOUT_SEC",
    "UpstreamForwarder",
    "default_udp_forwarder",
    "DnsProxyServer",
    "DnsHost",
]

_log = logging.getLogger(__name__)

DEFAULT_DNS_BIND_HOST = "127.0.0.1"
DEFAULT_DNS_BIND_PORT = 53
DEFAULT_UPSTREAM_ADDRS: tuple[tuple[str, int], ...] = (
    ("1.1.1.1", 53),
    ("8.8.8.8", 53),
)
DEFAULT_UPSTREAM_TIMEOUT_SEC = 2.0
_MAX_UDP_DNS_BYTES = 4096
_SOCKET_POLL_TIMEOUT_SEC = 0.25

UpstreamForwarder = Callable[[bytes, tuple[str, int], float], bytes | None]


def default_udp_forwarder(
    query_packet: bytes,
    upstream_addr: tuple[str, int],
    timeout_sec: float,
) -> bytes | None:
    """Forward a raw DNS query datagram over UDP to `upstream_addr` and return the reply."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout_sec)
            sock.sendto(query_packet, upstream_addr)
            data, _ = sock.recvfrom(_MAX_UDP_DNS_BYTES)
            return data if data else None
    except OSError:
        return None


class DnsProxyServer:
    """Pure-orchestration DNS packet processor backed by `Runtime`, `DnsFilter`, and `DnsEventThrottler`."""

    def __init__(
        self,
        runtime: Runtime,
        *,
        dns_filter: DnsFilter | None = None,
        throttler: DnsEventThrottler | None = None,
        upstream_forwarder: UpstreamForwarder | None = None,
        on_notice: Callable[[Notice], None] | None = None,
        upstream_addrs: Sequence[tuple[str, int]] = DEFAULT_UPSTREAM_ADDRS,
        upstream_timeout_sec: float = DEFAULT_UPSTREAM_TIMEOUT_SEC,
        sinkhole_ipv4: str = "0.0.0.0",
        sinkhole_ipv6: str = "::",
        ttl: int = 30,
        server_host: str | None = None,
        extra_exempt_hosts: Iterable[str] = (),
        is_locked_fn: Callable[[], bool] | None = None,
    ) -> None:
        self._runtime = runtime
        self._explicit_filter = dns_filter
        self._cached_policy_id: int | None = None
        self._cached_policy_version: int | None = None
        self._cached_filter: DnsFilter | None = None
        self._throttler = (
            throttler
            if throttler is not None
            else DnsEventThrottler(window_ms=DNS_BLOCK_EVENT_THROTTLE_MS)
        )
        self._forwarder: UpstreamForwarder = (
            upstream_forwarder if upstream_forwarder is not None else default_udp_forwarder
        )
        self._on_notice = on_notice
        self._upstream_addrs: tuple[tuple[str, int], ...] = tuple(upstream_addrs)
        self._upstream_timeout_sec = float(upstream_timeout_sec)
        self._sinkhole_ipv4 = sinkhole_ipv4
        self._sinkhole_ipv6 = sinkhole_ipv6
        self._ttl = int(ttl)
        self._server_host = server_host
        self._extra_exempt_hosts: tuple[str, ...] = tuple(extra_exempt_hosts)
        self._is_locked_fn = is_locked_fn

    def _resolve_server_host(self) -> str | None:
        if self._server_host is not None:
            return extract_host_from_url(self._server_host) or self._server_host
        identity = getattr(self._runtime, "identity", None)
        if identity is not None:
            return extract_host_from_url(getattr(identity, "server_url", None))
        return None

    def _active_filter(self, policy: Policy | None) -> DnsFilter:
        if self._explicit_filter is not None:
            return self._explicit_filter

        pol_id = policy.policy_id if policy is not None else None
        pol_ver = policy.version if policy is not None else None
        if (
            self._cached_filter is not None
            and self._cached_policy_id == pol_id
            and self._cached_policy_version == pol_ver
        ):
            return self._cached_filter

        flt = DnsFilter(
            policy,
            server_host=self._resolve_server_host(),
            extra_exempt_hosts=self._extra_exempt_hosts,
        )
        self._cached_policy_id = pol_id
        self._cached_policy_version = pol_ver
        self._cached_filter = flt
        return flt

    def _is_locked(self) -> bool:
        if self._is_locked_fn is not None:
            return bool(self._is_locked_fn())
        hb_fn = getattr(self._runtime, "heartbeat_info", None)
        if callable(hb_fn):
            try:
                return bool(hb_fn().locked)
            except Exception as exc:
                _log.debug("DNS lock state read failed: %s", type(exc).__name__)
        locked_attr = getattr(self._runtime, "locked", None)
        if isinstance(locked_attr, bool):
            return locked_attr
        return False

    def _current_ms(self, now_ms: int | None) -> int:
        if now_ms is not None:
            return now_ms
        return self._runtime.now_ms()

    def _emit_decision_telemetry(self, decision: DnsDecision, ts_ms: int) -> None:
        if decision.emit_event and decision.event_type and decision.event_subject:
            if self._throttler.should_emit(
                decision.event_subject,
                ts_ms,
                event_type=decision.event_type,
            ):
                try:
                    self._runtime.emit(
                        (
                            PendingEvent(
                                type=decision.event_type,
                                subject=decision.event_subject,
                                duration_sec=0,
                            ),
                        )
                    )
                except Exception as exc:
                    _log.debug("DNS event emit failed: %s", type(exc).__name__)

        if not decision.allowed and decision.reason != "device_locked" and self._on_notice is not None:
            try:
                self._on_notice(
                    Notice(
                        kind=EventType.BLOCKED_DOMAIN.value,
                        reason=decision.reason,
                    )
                )
            except Exception as exc:
                _log.debug("DNS notice sink failed: %s", type(exc).__name__)

    def _forward_upstream(self, query_packet: bytes) -> bytes:
        for addr in self._upstream_addrs:
            try:
                reply = self._forwarder(query_packet, addr, self._upstream_timeout_sec)
            except Exception as exc:
                _log.debug("Upstream DNS forward error: %s", type(exc).__name__)
                reply = None
            if reply:
                return reply
        return build_nxdomain_response(query_packet)

    def handle_query_bytes(
        self,
        query_packet: bytes,
        *,
        now_ms: int | None = None,
    ) -> bytes:
        """Parse, classify, record telemetry, and build/forward the wire response for a DNS query.

        Returns `b""` on malformed/non-query packets so the UDP loop drops invalid datagrams safely.
        """
        try:
            query = parse_dns_query(query_packet)
        except DnsWireError:
            return b""

        ts_ms = self._current_ms(now_ms)
        policy = self._runtime.policy
        locked = self._is_locked()
        flt = self._active_filter(policy)

        decision = flt.evaluate(
            query.qname,
            query.qtype,
            is_locked=locked,
            now_ms=ts_ms,
        )
        self._emit_decision_telemetry(decision, ts_ms)

        if not decision.allowed:
            if decision.action == "nxdomain":
                return build_nxdomain_response(query_packet)
            return build_blocked_ip_response(
                query_packet,
                ipv4=self._sinkhole_ipv4,
                ipv6=self._sinkhole_ipv6,
                ttl=self._ttl,
            )

        if decision.safesearch_cname:
            return build_cname_response(
                query_packet,
                decision.safesearch_cname,
                ttl=self._ttl,
            )

        return self._forward_upstream(query_packet)


class DnsHost:
    """Lifecycle host binding a local UDP socket and serving `DnsProxyServer` in a background thread."""

    def __init__(
        self,
        runtime: Runtime,
        *,
        dns_filter: DnsFilter | None = None,
        throttler: DnsEventThrottler | None = None,
        upstream_forwarder: UpstreamForwarder | None = None,
        on_notice: Callable[[Notice], None] | None = None,
        bind_host: str = DEFAULT_DNS_BIND_HOST,
        bind_port: int = DEFAULT_DNS_BIND_PORT,
        upstream_addrs: Sequence[tuple[str, int]] = DEFAULT_UPSTREAM_ADDRS,
        upstream_timeout_sec: float = DEFAULT_UPSTREAM_TIMEOUT_SEC,
        sinkhole_ipv4: str = "0.0.0.0",
        sinkhole_ipv6: str = "::",
        ttl: int = 30,
        server_host: str | None = None,
        extra_exempt_hosts: Iterable[str] = (),
        is_locked_fn: Callable[[], bool] | None = None,
        socket_factory: Callable[[], socket.socket] | None = None,
    ) -> None:
        self._bind_host = bind_host
        self._bind_port = int(bind_port)
        self._socket_factory = socket_factory
        self._server = DnsProxyServer(
            runtime,
            dns_filter=dns_filter,
            throttler=throttler,
            upstream_forwarder=upstream_forwarder,
            on_notice=on_notice,
            upstream_addrs=upstream_addrs,
            upstream_timeout_sec=upstream_timeout_sec,
            sinkhole_ipv4=sinkhole_ipv4,
            sinkhole_ipv6=sinkhole_ipv6,
            ttl=ttl,
            server_host=server_host,
            extra_exempt_hosts=extra_exempt_hosts,
            is_locked_fn=is_locked_fn,
        )
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._bound = False
        self._bound_addr: tuple[str, int] | None = None

    @property
    def bound(self) -> bool:
        with self._lock:
            return self._bound

    @property
    def bound_addr(self) -> tuple[str, int] | None:
        with self._lock:
            return self._bound_addr

    @property
    def proxy(self) -> DnsProxyServer:
        return self._server

    def handle_query_bytes(
        self,
        query_packet: bytes,
        *,
        now_ms: int | None = None,
    ) -> bytes:
        """Delegate direct packet evaluation to the underlying `DnsProxyServer`."""
        return self._server.handle_query_bytes(query_packet, now_ms=now_ms)

    def start(self) -> None:
        """Bind the UDP socket and start the listener thread.

        If binding fails (e.g., port 53 in use or permission denied), logs the exception
        class name and sets `bound = False` without raising.
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return

            self._stop_event.clear()
            sock: socket.socket | None = None
            try:
                sock = (
                    self._socket_factory()
                    if self._socket_factory is not None
                    else socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                )
                sock.bind((self._bind_host, self._bind_port))
                sock.settimeout(_SOCKET_POLL_TIMEOUT_SEC)
                actual_addr = sock.getsockname()
            except OSError as exc:
                _log.warning(
                    "DNS proxy failed to bind %s:%d (%s)",
                    self._bind_host,
                    self._bind_port,
                    type(exc).__name__,
                )
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                self._sock = None
                self._bound = False
                self._bound_addr = None
                return

            self._sock = sock
            self._bound = True
            self._bound_addr = (str(actual_addr[0]), int(actual_addr[1]))
            thread = threading.Thread(
                target=self._serve_loop,
                args=(sock,),
                name="ogk-dns-proxy",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def _serve_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                data, client_addr = sock.recvfrom(_MAX_UDP_DNS_BYTES)
            except TimeoutError:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue

            if not data:
                continue

            try:
                response = self._server.handle_query_bytes(data)
            except Exception as exc:
                _log.debug("DNS packet handler error: %s", type(exc).__name__)
                continue

            if response:
                try:
                    sock.sendto(response, client_addr)
                except OSError:
                    if self._stop_event.is_set():
                        break

    def stop(self, timeout_sec: float = 2.0) -> None:
        """Signal shutdown, close the UDP socket cleanly, and join the listener thread."""
        with self._lock:
            self._stop_event.set()
            sock = self._sock
            thread = self._thread
            self._sock = None
            self._thread = None
            self._bound = False
            self._bound_addr = None

        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout_sec)

    def __enter__(self) -> DnsHost:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()