"""agent/tests/test_win_dns_host.py

Unit and loopback UDP socket tests for `agent/win/dns_host.py` and its re-exports
in `agent/win/__init__.py`. Purely offline, deterministic, and non-privileged.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
from typing import Any

import agent.win as win_pkg
from agent.core.clock import FakeClock
from agent.core.dns_filter import DNS_BLOCK_EVENT_THROTTLE_MS, DnsEventThrottler
from agent.core.dns_wire import (
    QCLASS_IN,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_CNAME,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    build_nxdomain_response,
    decode_qname,
    encode_qname,
)
from agent.core.evaluator import Notice
from agent.core.identity import Identity, Tokens
from agent.core.ports import NullProtector
from agent.core.runtime import Activity, Runtime
from agent.core.server_clock import ServerClock
from agent.core.store import Store
from agent.win.dns_host import DnsHost, DnsProxyServer, default_udp_forwarder
from common import signing
from common.models import (
    Action,
    AppRules,
    Category,
    CommandType,
    DailyQuotaMin,
    DomainRule,
    EventType,
    Policy,
    TimeRules,
    WebRules,
)

_CHILD_ID = "11111111-1111-4111-8111-111111111111"
_DEVICE_ID = "22222222-2222-4222-8222-222222222222"
_PARENT_ID = "33333333-3333-4333-8333-333333333333"
_FINGERPRINT = "a" * 64
_BASE_MS = 1_700_000_000_000


def _make_query(
    qname: str,
    qtype: int = QTYPE_A,
    qclass: int = QCLASS_IN,
    *,
    txid: int = 0x1234,
    flags: int = 0x0100,
) -> bytes:
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    question = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
    return header + question


def _make_synthetic_a_reply(query_packet: bytes, ipv4: str = "93.184.216.34", ttl: int = 60) -> bytes:
    txid = struct.unpack("!H", query_packet[:2])[0]
    qname, after_name = decode_qname(query_packet, 12)
    question = encode_qname(qname) + query_packet[after_name : after_name + 4]
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    rdata = ipaddress.IPv4Address(ipv4).packed
    answer = struct.pack("!HHHIH", 0xC00C, QTYPE_A, QCLASS_IN, ttl, len(rdata)) + rdata
    return header + question + answer


def _signed_policy(
    priv_key: str,
    *,
    policy_id: int = 101,
    version: int = 1,
    category_actions: dict[Category, Action] | None = None,
    domains: tuple[DomainRule, ...] = (),
    safesearch: bool = True,
    doh_block: tuple[str, ...] = ("dns.google", "cloudflare-dns.com"),
    always_allow: tuple[str, ...] = ("school.example.edu.vn",),
) -> dict[str, Any]:
    cats: dict[Category, Action] = {
        Category.EDUCATION: Action.ALLOW,
        Category.ENTERTAINMENT: Action.ALLOW,
        Category.SOCIAL: Action.BLOCK,
        Category.GAMES: Action.BLOCK,
        Category.INAPPROPRIATE: Action.BLOCK,
        Category.UNCATEGORIZED: Action.ALLOW,
    }
    if category_actions:
        cats.update(category_actions)

    body = {
        "policy_id": policy_id,
        "version": version,
        "child_id": _CHILD_ID,
        "issued_at": _BASE_MS - 60_000,
        "expires_at": _BASE_MS + 30 * 86_400_000,
        "timezone": "Asia/Ho_Chi_Minh",
        "time": {
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": ["1" * 48 for _ in range(7)],
            "group_budget_min": {},
            "warn_before_min": [10, 5, 1],
            "grace_sec": 60,
            "idle_timeout_sec": 300,
        },
        "apps": {"mode": "blocklist", "rules": []},
        "web": {
            "category_actions": {k.value: v.value for k, v in cats.items()},
            "domains": [
                {
                    "domain": d.domain,
                    "category": d.category.value,
                    "action": d.action.value,
                    "subdomains": d.subdomains,
                    "source": d.source,
                }
                for d in domains
            ],
            "safesearch": safesearch,
            "doh_block": list(doh_block),
        },
        "always_allow": list(always_allow),
    }
    signed = signing.sign(body, priv_key)
    Policy.model_validate(signed)
    return signed


def _make_runtime(
    clock: FakeClock,
    *,
    policy_kwargs: dict[str, Any] | None = None,
) -> tuple[Runtime, str]:
    priv_key, pub_key = signing.generate_keypair()
    store = Store(":memory:", protector=NullProtector())
    store.save_enrollment(
        Identity(
            device_id=_DEVICE_ID,
            child_id=_CHILD_ID,
            server_url="https://parent.openguard.local:8443",
            server_public_key=pub_key,
            fingerprint_hash=_FINGERPRINT,
        ),
        Tokens(
            access_token="acc-token",
            access_expires_at=_BASE_MS + 900_000,
            refresh_token="ref-token",
            refresh_expires_at=_BASE_MS + 30 * 86_400_000,
        ),
    )
    server_clock = ServerClock(clock)
    runtime = Runtime(store, clock, server_clock, fingerprint_hash=_FINGERPRINT)
    raw_policy = _signed_policy(priv_key, **(policy_kwargs or {}))
    assert runtime.accept_policy(raw_policy) == "accepted"
    return runtime, priv_key


def _drain_events(runtime: Runtime) -> list[dict[str, Any]]:
    batch = runtime.next_batch()
    if batch is None:
        return []
    batch_id, events = batch
    runtime.ack_batch(batch_id)
    return events


# ---------------------------------------------------------------------------
# Re-export verification
# ---------------------------------------------------------------------------


def test_agent_win_package_reexports_dns_host_symbols() -> None:
    assert win_pkg.DnsHost is DnsHost
    assert win_pkg.DnsProxyServer is DnsProxyServer
    assert win_pkg.default_udp_forwarder is default_udp_forwarder


# ---------------------------------------------------------------------------
# 1. Blocked Domain Enforcement, Throttling, Notices & Lock Mode
# ---------------------------------------------------------------------------


class TestBlockedDomainAndLockEnforcement:
    def test_blocked_a_aaaa_and_doh_return_blocked_wire_emit_throttled_events_and_notices(
        self,
    ) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(
            clock,
            policy_kwargs={
                "domains": (
                    DomainRule(
                        domain="blocked-game.example",
                        category=Category.GAMES,
                        action=Action.BLOCK,
                        subdomains=True,
                        source="parent",
                    ),
                ),
                "doh_block": ("dns.google",),
            },
        )

        forwarded_calls: list[tuple[bytes, tuple[str, int], float]] = []
        notices: list[Notice] = []

        def fake_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            forwarded_calls.append((pkt, addr, timeout))
            return _make_synthetic_a_reply(pkt)

        proxy = DnsProxyServer(
            runtime,
            throttler=DnsEventThrottler(window_ms=DNS_BLOCK_EVENT_THROTTLE_MS),
            upstream_forwarder=fake_forwarder,
            on_notice=notices.append,
            sinkhole_ipv4="0.0.0.0",
            sinkhole_ipv6="::",
            ttl=30,
        )

        # 1) A query for blocked domain -> sinkhole 0.0.0.0, no upstream call, event + notice emitted
        q_a = _make_query("sub.blocked-game.example", qtype=QTYPE_A, txid=0x1001)
        resp_a = proxy.handle_query_bytes(q_a, now_ms=_BASE_MS)
        assert forwarded_calls == []

        txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp_a[:12])
        assert txid == 0x1001
        assert (flags & 0x8000) != 0
        assert (flags & 0x000F) == RCODE_NOERROR
        assert (qdcount, ancount) == (1, 1)
        _, off = decode_qname(resp_a, 12)
        ans_off = off + 4
        _, rtype, _, _, rdlen = struct.unpack("!HHHIH", resp_a[ans_off : ans_off + 12])
        assert rtype == QTYPE_A
        assert rdlen == 4
        assert ipaddress.IPv4Address(resp_a[ans_off + 12 : ans_off + 16]) == ipaddress.IPv4Address(
            "0.0.0.0"
        )

        events_first = _drain_events(runtime)
        assert len(events_first) == 1
        assert events_first[0]["type"] == EventType.BLOCKED_DOMAIN.value
        assert events_first[0]["subject"] == "blocked-game.example"
        assert events_first[0]["duration_sec"] == 0

        assert len(notices) == 1
        assert notices[0].kind == EventType.BLOCKED_DOMAIN.value

        # 2) AAAA query for same registrable domain within 60_000 ms -> sinkhole ::, event throttled
        q_aaaa = _make_query("other.blocked-game.example", qtype=QTYPE_AAAA, txid=0x1002)
        resp_aaaa = proxy.handle_query_bytes(q_aaaa, now_ms=_BASE_MS + 15_000)
        assert forwarded_calls == []

        txid6, flags6, _, ancount6, _, _ = struct.unpack("!HHHHHH", resp_aaaa[:12])
        assert txid6 == 0x1002
        assert (flags6 & 0x000F) == RCODE_NOERROR
        assert ancount6 == 1
        _, off6 = decode_qname(resp_aaaa, 12)
        ans_off6 = off6 + 4
        _, rtype6, _, _, rdlen6 = struct.unpack("!HHHIH", resp_aaaa[ans_off6 : ans_off6 + 12])
        assert rtype6 == QTYPE_AAAA
        assert rdlen6 == 16
        assert ipaddress.IPv6Address(
            resp_aaaa[ans_off6 + 12 : ans_off6 + 28]
        ) == ipaddress.IPv6Address("::")

        # Throttled within 60_000 ms window -> no new event
        assert _drain_events(runtime) == []

        # 3) After 60_000 ms window elapses -> blocked_domain event emitted again
        proxy.handle_query_bytes(q_a, now_ms=_BASE_MS + DNS_BLOCK_EVENT_THROTTLE_MS)
        events_after = _drain_events(runtime)
        assert len(events_after) == 1
        assert events_after[0]["type"] == EventType.BLOCKED_DOMAIN.value
        assert events_after[0]["subject"] == "blocked-game.example"

        # 4) DoH block query -> NXDOMAIN + blocked_domain event & notice
        q_doh = _make_query("dns.google", qtype=QTYPE_A, txid=0x1003)
        resp_doh = proxy.handle_query_bytes(q_doh, now_ms=_BASE_MS + 5_000)
        assert forwarded_calls == []
        txid_d, flags_d, _, ancount_d, _, _ = struct.unpack("!HHHHHH", resp_doh[:12])
        assert txid_d == 0x1003
        assert (flags_d & 0x000F) == RCODE_NXDOMAIN
        assert ancount_d == 0

        events_doh = _drain_events(runtime)
        assert len(events_doh) == 1
        assert events_doh[0]["type"] == EventType.BLOCKED_DOMAIN.value
        assert events_doh[0]["subject"] == "dns.google"

    def test_locked_runtime_blocks_non_exempt_and_allows_always_allow(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, priv_key = _make_runtime(
            clock,
            policy_kwargs={
                "domains": (
                    DomainRule(
                        domain="khanacademy.org",
                        category=Category.EDUCATION,
                        action=Action.ALLOW,
                        subdomains=True,
                        source="default",
                    ),
                ),
                "always_allow": ("school.example.edu.vn",),
            },
        )

        # Put Runtime into EngineState.LOCKED via signed lock_now command
        lock_cmd = signing.sign(
            {
                "command_id": "44444444-4444-4444-8444-444444444444",
                "device_id": _DEVICE_ID,
                "type": CommandType.LOCK_NOW.value,
                "params": {},
                "issued_at": _BASE_MS - 1_000,
                "expires_at": _BASE_MS + 600_000,
                "issued_by": _PARENT_ID,
            },
            priv_key,
        )
        assert runtime.handle_command(lock_cmd).outcome == "applied"
        runtime.tick(
            Activity(
                idle_sec=0,
                session_active=True,
                workstation_locked=False,
                foreground_exe=None,
                foreground_sha256=None,
            )
        )
        assert runtime.heartbeat_info().locked is True

        forwarded: list[bytes] = []

        def fake_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            forwarded.append(pkt)
            return _make_synthetic_a_reply(pkt)

        proxy = DnsProxyServer(runtime, upstream_forwarder=fake_forwarder)

        # Non-exempt domain is blocked with NXDOMAIN while locked
        q_blocked = _make_query("www.khanacademy.org", qtype=QTYPE_A, txid=0x2001)
        resp_blocked = proxy.handle_query_bytes(q_blocked, now_ms=_BASE_MS + 1_000)
        assert forwarded == []
        txid_b, flags_b, _, an_b, _, _ = struct.unpack("!HHHHHH", resp_blocked[:12])
        assert txid_b == 0x2001
        assert (flags_b & 0x000F) == RCODE_NXDOMAIN
        assert an_b == 0

        # always_allow domain remains allowed and forwards upstream while locked
        q_exempt = _make_query("portal.school.example.edu.vn", qtype=QTYPE_A, txid=0x2002)
        resp_exempt = proxy.handle_query_bytes(q_exempt, now_ms=_BASE_MS + 1_000)
        assert len(forwarded) == 1
        txid_e, flags_e, _, an_e, _, _ = struct.unpack("!HHHHHH", resp_exempt[:12])
        assert txid_e == 0x2002
        assert (flags_e & 0x000F) == RCODE_NOERROR
        assert an_e == 1


# ---------------------------------------------------------------------------
# 2. SafeSearch CNAME, Upstream Forwarding, Fallback & domain_query Throttling
# ---------------------------------------------------------------------------


class TestSafeSearchAndAllowedForwarding:
    def test_safesearch_returns_cname_without_calling_upstream(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(clock, policy_kwargs={"safesearch": True})

        forwarded: list[bytes] = []

        def fake_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            forwarded.append(pkt)
            return _make_synthetic_a_reply(pkt)

        proxy = DnsProxyServer(runtime, upstream_forwarder=fake_forwarder, ttl=90)

        q = _make_query("www.google.com", qtype=QTYPE_A, txid=0x3001)
        resp = proxy.handle_query_bytes(q, now_ms=_BASE_MS)
        assert forwarded == []

        txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        assert txid == 0x3001
        assert (flags & 0x8000) != 0
        assert (flags & 0x000F) == RCODE_NOERROR
        assert (qdcount, ancount) == (1, 1)

        qname, off = decode_qname(resp, 12)
        assert qname == "www.google.com"
        ans_off = off + 4
        _, rtype, _, ttl, rdlen = struct.unpack("!HHHIH", resp[ans_off : ans_off + 12])
        assert rtype == QTYPE_CNAME
        assert ttl == 90
        cname_target, end_off = decode_qname(resp, ans_off + 12)
        assert cname_target == "forcesafesearch.google.com"
        assert end_off == ans_off + 12 + rdlen

        events = _drain_events(runtime)
        assert len(events) == 1
        assert events[0]["type"] == EventType.DOMAIN_QUERY.value
        assert events[0]["subject"] == "google.com"

    def test_allowed_forwarding_upstream_fallback_and_domain_query_throttling(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(
            clock,
            policy_kwargs={
                "safesearch": False,
                "always_allow": ("school.example.edu.vn",),
            },
        )

        attempts: list[tuple[str, int]] = []

        def flaky_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            attempts.append(addr)
            if addr == ("1.1.1.1", 53):
                return None  # first upstream times out / fails
            return _make_synthetic_a_reply(pkt, ipv4="198.51.100.10")

        proxy = DnsProxyServer(
            runtime,
            upstream_forwarder=flaky_forwarder,
            upstream_addrs=(("1.1.1.1", 53), ("8.8.8.8", 53)),
        )

        # First query for allowed domain -> tries 1.1.1.1, succeeds on 8.8.8.8, emits domain_query
        q1 = _make_query("docs.python.org", qtype=QTYPE_A, txid=0x4001)
        resp1 = proxy.handle_query_bytes(q1, now_ms=_BASE_MS)
        assert attempts == [("1.1.1.1", 53), ("8.8.8.8", 53)]
        txid1, flags1, _, an1, _, _ = struct.unpack("!HHHHHH", resp1[:12])
        assert txid1 == 0x4001
        assert (flags1 & 0x000F) == RCODE_NOERROR
        assert an1 == 1

        ev1 = _drain_events(runtime)
        assert len(ev1) == 1
        assert ev1[0]["type"] == EventType.DOMAIN_QUERY.value
        assert ev1[0]["subject"] == "python.org"

        # Repeated query within 60_000 ms -> throttled (no duplicate domain_query event)
        q2 = _make_query("peps.python.org", qtype=QTYPE_A, txid=0x4002)
        proxy.handle_query_bytes(q2, now_ms=_BASE_MS + 10_000)
        assert _drain_events(runtime) == []

        # After 60_000 ms window -> emits domain_query again
        proxy.handle_query_bytes(q2, now_ms=_BASE_MS + DNS_BLOCK_EVENT_THROTTLE_MS)
        ev2 = _drain_events(runtime)
        assert len(ev2) == 1
        assert ev2[0]["type"] == EventType.DOMAIN_QUERY.value
        assert ev2[0]["subject"] == "python.org"

        # Exempt domain -> forwarded upstream, emits NO domain_query event
        q_exempt = _make_query("school.example.edu.vn", qtype=QTYPE_A, txid=0x4003)
        proxy.handle_query_bytes(q_exempt, now_ms=_BASE_MS + 70_000)
        assert _drain_events(runtime) == []

        # Noise / non-registrable host (e.g. .local) -> forwarded upstream, emits NO event
        q_noise = _make_query("printer.local", qtype=QTYPE_A, txid=0x4004)
        proxy.handle_query_bytes(q_noise, now_ms=_BASE_MS + 70_000)
        assert _drain_events(runtime) == []

        # When all upstreams fail or raise -> clean NXDOMAIN fallback without hanging
        def failing_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            raise OSError("upstream unreachable")

        failing_proxy = DnsProxyServer(
            runtime,
            upstream_forwarder=failing_forwarder,
            upstream_addrs=(("1.1.1.1", 53), ("8.8.8.8", 53)),
        )
        q_fail = _make_query("unreachable.example.net", qtype=QTYPE_A, txid=0x4005)
        resp_fail = failing_proxy.handle_query_bytes(q_fail, now_ms=_BASE_MS + 80_000)
        txid_f, flags_f, _, an_f, _, _ = struct.unpack("!HHHHHH", resp_fail[:12])
        assert txid_f == 0x4005
        assert (flags_f & 0x8000) != 0
        assert (flags_f & 0x000F) == RCODE_NXDOMAIN
        assert an_f == 0


# ---------------------------------------------------------------------------
# 3. Malformed Packet Safety & UDP Lifecycle (Loopback & Bind Failure)
# ---------------------------------------------------------------------------


class TestDnsHostUdpLifecycle:
    def test_malformed_packet_returns_empty_bytes_without_crashing_or_emitting(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(clock)
        host = DnsHost(
            runtime,
            upstream_forwarder=lambda pkt, addr, timeout: _make_synthetic_a_reply(pkt),
        )

        assert host.handle_query_bytes(b"") == b""
        assert host.handle_query_bytes(b"\x12\x34\x01") == b""
        # Cyclic compression pointer packet
        cyclic = struct.pack("!HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        assert host.handle_query_bytes(cyclic) == b""
        assert _drain_events(runtime) == []

    def test_loopback_udp_roundtrip_on_ephemeral_port(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(
            clock,
            policy_kwargs={
                "domains": (
                    DomainRule(
                        domain="blocked.test",
                        category=Category.GAMES,
                        action=Action.BLOCK,
                        subdomains=True,
                        source="parent",
                    ),
                ),
                "safesearch": False,
            },
        )

        def fake_forwarder(pkt: bytes, addr: tuple[str, int], timeout: float) -> bytes | None:
            return _make_synthetic_a_reply(pkt, ipv4="203.0.113.55")

        host = DnsHost(
            runtime,
            bind_host="127.0.0.1",
            bind_port=0,
            upstream_forwarder=fake_forwarder,
        )

        with host:
            assert host.bound is True
            assert host.bound_addr is not None
            bind_ip, bind_port = host.bound_addr
            assert bind_ip == "127.0.0.1"
            assert bind_port > 0

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2.0)

                # Send malformed datagram first (should be ignored silently without breaking loop)
                client.sendto(b"\x00\x01", (bind_ip, bind_port))

                # Send allowed query -> receives synthetic upstream reply over UDP
                q_ok = _make_query("allowed.example.org", qtype=QTYPE_A, txid=0x5151)
                client.sendto(q_ok, (bind_ip, bind_port))
                resp_ok, _ = client.recvfrom(4096)
                txid_ok, flags_ok, _, an_ok, _, _ = struct.unpack("!HHHHHH", resp_ok[:12])
                assert txid_ok == 0x5151
                assert (flags_ok & 0x000F) == RCODE_NOERROR
                assert an_ok == 1

                # Send blocked query -> receives 0.0.0.0 sinkhole over UDP
                q_blk = _make_query("blocked.test", qtype=QTYPE_A, txid=0x6262)
                client.sendto(q_blk, (bind_ip, bind_port))
                resp_blk, _ = client.recvfrom(4096)
                txid_blk, flags_blk, _, an_blk, _, _ = struct.unpack("!HHHHHH", resp_blk[:12])
                assert txid_blk == 0x6262
                assert (flags_blk & 0x000F) == RCODE_NOERROR
                assert an_blk == 1
                _, off_b = decode_qname(resp_blk, 12)
                ans_off_b = off_b + 4
                assert ipaddress.IPv4Address(
                    resp_blk[ans_off_b + 12 : ans_off_b + 16]
                ) == ipaddress.IPv4Address("0.0.0.0")

        assert host.bound is False
        assert host.bound_addr is None

    def test_bind_failure_degrades_gracefully_without_raising(self) -> None:
        clock = FakeClock(wall_ms=_BASE_MS, mono_ms=10_000)
        runtime, _ = _make_runtime(clock)

        class _FailingSocket:
            def bind(self, addr: tuple[str, int]) -> None:
                raise PermissionError("access denied on port 53")

            def close(self) -> None:
                pass

        host = DnsHost(
            runtime,
            bind_host="127.0.0.1",
            bind_port=53,
            socket_factory=lambda: _FailingSocket(),  # type: ignore[return-value]
        )

        # Must not raise on start() or stop()
        host.start()
        assert host.bound is False
        assert host.bound_addr is None
        host.stop()