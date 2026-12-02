"""agent/tests/test_dns_core.py

Pure unit tests for `agent/core/dns_wire.py` and `agent/core/dns_filter.py`.
No live sockets, no Windows imports, no wall-clock calls.
"""

from __future__ import annotations

import ipaddress
import struct

import pytest

from agent.core.dns_filter import (
    ALWAYS_BLOCKED_DOH_HOSTS,
    DNS_BLOCK_EVENT_THROTTLE_MS,
    DnsEventThrottler,
    DnsFilter,
    evaluate_dns_query,
    extract_host_from_url,
    matches_domain,
    normalize_domain,
)
from agent.core.dns_wire import (
    QCLASS_IN,
    QTYPE_A,
    QTYPE_AAAA,
    QTYPE_CNAME,
    QTYPE_HTTPS,
    QTYPE_TXT,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    DnsWireError,
    build_blocked_ip_response,
    build_cname_response,
    build_nxdomain_response,
    decode_qname,
    encode_qname,
    parse_dns_query,
)
from common.models import (
    Action,
    AppRules,
    Category,
    DailyQuotaMin,
    DomainRule,
    EventType,
    Policy,
    TimeRules,
    WebRules,
)

_CHILD_ID = "11111111-1111-4111-8111-111111111111"
_SIG = "A" * 86


def _make_query(
    qname: str,
    qtype: int = QTYPE_A,
    qclass: int = QCLASS_IN,
    *,
    txid: int = 0x1234,
    flags: int = 0x0100,  # RD=1
    qdcount: int = 1,
    ancount: int = 0,
    nscount: int = 0,
    arcount: int = 0,
) -> bytes:
    header = struct.pack("!HHHHHH", txid, flags, qdcount, ancount, nscount, arcount)
    question = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
    return header + question


def _make_policy(
    *,
    category_actions: dict[Category, Action] | None = None,
    domains: tuple[DomainRule, ...] = (),
    safesearch: bool = True,
    doh_block: tuple[str, ...] = ("dns.google", "cloudflare-dns.com"),
    always_allow: tuple[str, ...] = ("school.example.edu.vn",),
) -> Policy:
    default_cats: dict[Category, Action] = {
        Category.EDUCATION: Action.ALLOW,
        Category.ENTERTAINMENT: Action.ALLOW,
        Category.SOCIAL: Action.BLOCK,
        Category.GAMES: Action.BLOCK,
        Category.INAPPROPRIATE: Action.BLOCK,
        Category.UNCATEGORIZED: Action.ALLOW,
    }
    if category_actions:
        default_cats.update(category_actions)

    return Policy(
        policy_id=101,
        version=1,
        child_id=_CHILD_ID,
        issued_at=1_700_000_000_000,
        expires_at=1_702_592_000_000,
        timezone="Asia/Ho_Chi_Minh",
        time=TimeRules(
            daily_quota_min=DailyQuotaMin(weekday=90, weekend=120),
            schedule=("1" * 48,) * 7,
            group_budget_min={},
            warn_before_min=(10, 5, 1),
            grace_sec=60,
            idle_timeout_sec=300,
        ),
        apps=AppRules(mode="blocklist", rules=()),
        web=WebRules(
            category_actions=default_cats,
            domains=domains,
            safesearch=safesearch,
            doh_block=doh_block,
        ),
        always_allow=always_allow,
        signature=_SIG,
    )


# ---------------------------------------------------------------------------
# 1. DNS Wire Parser & Response Builders
# ---------------------------------------------------------------------------


class TestDnsWireParser:
    def test_parse_standard_a_query_normalizes_case_and_extracts_fields(self) -> None:
        raw = _make_query("WwW.ExAmPlE.CoM", qtype=QTYPE_A, qclass=QCLASS_IN, txid=0xABCD)
        parsed = parse_dns_query(raw)

        assert parsed.txid == 0xABCD
        assert parsed.opcode == 0
        assert parsed.rd is True
        assert parsed.qdcount == 1
        assert parsed.qname == "www.example.com"
        assert parsed.qtype == QTYPE_A
        assert parsed.qclass == QCLASS_IN

    def test_parse_aaaa_and_https_queries(self) -> None:
        aaaa_pkt = _make_query("sub.domain.vn", qtype=QTYPE_AAAA, txid=0x0042)
        parsed_aaaa = parse_dns_query(aaaa_pkt)
        assert parsed_aaaa.txid == 0x0042
        assert parsed_aaaa.qname == "sub.domain.vn"
        assert parsed_aaaa.qtype == QTYPE_AAAA

        https_pkt = _make_query("example.org", qtype=QTYPE_HTTPS, txid=0x9988)
        parsed_https = parse_dns_query(https_pkt)
        assert parsed_https.qtype == QTYPE_HTTPS

    def test_decode_qname_supports_backward_and_forward_compression_pointers(self) -> None:
        # Build a buffer with:
        # offset 12: "\x03com\x00" (5 bytes -> offset 17)
        # offset 17: "\x07example" + ptr(12) (8 + 2 = 10 bytes -> offset 27)
        # offset 27: "\x03www" + ptr(17) (4 + 2 = 6 bytes -> offset 33)
        buf = bytearray(b"\x00" * 12)
        buf.extend(b"\x03com\x00")
        buf.extend(b"\x07example\xc0\x0c")
        buf.extend(b"\x03www\xc0\x11")

        name, next_off = decode_qname(bytes(buf), 27)
        assert name == "www.example.com"
        assert next_off == 33

        # Forward pointer: offset 12 jumps forward to offset 18 ("\x04test\x00")
        fwd_buf = bytearray(b"\x00" * 12)
        fwd_buf.extend(b"\x03sub\xc0\x12")  # 12..17 (6 bytes)
        fwd_buf.extend(b"\x04test\x00")  # 18..23
        fwd_name, fwd_next = decode_qname(bytes(fwd_buf), 12)
        assert fwd_name == "sub.test"
        assert fwd_next == 18

    @pytest.mark.parametrize(
        "bad_packet",
        [
            b"",  # empty
            b"\x12\x34\x01\x00",  # truncated header (< 12 bytes)
            struct.pack("!HHHHHH", 1, 0x8100, 1, 0, 0, 0) + encode_qname("a.com") + b"\x00\x01\x00\x01",  # QR=1 response
            struct.pack("!HHHHHH", 1, 0x2800, 1, 0, 0, 0) + encode_qname("a.com") + b"\x00\x01\x00\x01",  # non-zero opcode
            struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0),  # QDCOUNT=0
            struct.pack("!HHHHHH", 1, 0x0100, 1, 1, 0, 0) + encode_qname("a.com") + b"\x00\x01\x00\x01",  # ANCOUNT != 0
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x07example",  # truncated label
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + encode_qname("a.com") + b"\x00\x01",  # missing QCLASS
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x40" + b"a" * 64 + b"\x00\x00\x01\x00\x01",  # invalid label tag 0x40
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01",  # direct self-loop pointer at 12
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0e\xc0\x0c\x00\x01\x00\x01",  # mutual 2-node pointer cycle
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\xff\x00\x01\x00\x01",  # out-of-bounds pointer
        ],
    )
    def test_parse_dns_query_rejects_malformed_or_cyclic_packets(self, bad_packet: bytes) -> None:
        with pytest.raises(DnsWireError):
            parse_dns_query(bad_packet)


class TestDnsWireBuilders:
    def test_build_nxdomain_response_preserves_txid_and_question(self) -> None:
        query = _make_query("blocked.example.com", qtype=QTYPE_A, txid=0x55AA)
        resp = build_nxdomain_response(query)

        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", resp[:12])
        assert txid == 0x55AA
        assert (flags & 0x8000) != 0  # QR = 1
        assert (flags & 0x000F) == RCODE_NXDOMAIN
        assert qdcount == 1
        assert ancount == 0
        assert nscount == 0
        assert arcount == 0

        qname, after_qname = decode_qname(resp, 12)
        assert qname == "blocked.example.com"
        qtype, qclass = struct.unpack("!HH", resp[after_qname : after_qname + 4])
        assert qtype == QTYPE_A
        assert qclass == QCLASS_IN
        assert after_qname + 4 == len(resp)

    def test_build_blocked_ip_response_for_a_aaaa_and_other_qtypes(self) -> None:
        # 1. A query -> 0.0.0.0
        q_a = _make_query("ads.example.com", qtype=QTYPE_A, txid=0x1111)
        resp_a = build_blocked_ip_response(q_a, ttl=45)
        txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp_a[:12])
        assert txid == 0x1111
        assert (flags & 0x8000) != 0
        assert (flags & 0x000F) == RCODE_NOERROR
        assert qdcount == 1
        assert ancount == 1

        qname, off = decode_qname(resp_a, 12)
        assert qname == "ads.example.com"
        ans_off = off + 4
        ptr, rtype, rclass, ttl, rdlen = struct.unpack("!HHHIH", resp_a[ans_off : ans_off + 12])
        assert ptr == 0xC00C
        assert rtype == QTYPE_A
        assert rclass == QCLASS_IN
        assert ttl == 45
        assert rdlen == 4
        assert ipaddress.IPv4Address(resp_a[ans_off + 12 : ans_off + 16]) == ipaddress.IPv4Address("0.0.0.0")

        # 2. AAAA query -> ::
        q_aaaa = _make_query("ads.example.com", qtype=QTYPE_AAAA, txid=0x2222)
        resp_aaaa = build_blocked_ip_response(q_aaaa, ttl=60)
        txid6, flags6, _, ancount6, _, _ = struct.unpack("!HHHHHH", resp_aaaa[:12])
        assert txid6 == 0x2222
        assert (flags6 & 0x000F) == RCODE_NOERROR
        assert ancount6 == 1
        _, off6 = decode_qname(resp_aaaa, 12)
        ans_off6 = off6 + 4
        _, rtype6, _, ttl6, rdlen6 = struct.unpack("!HHHIH", resp_aaaa[ans_off6 : ans_off6 + 12])
        assert rtype6 == QTYPE_AAAA
        assert ttl6 == 60
        assert rdlen6 == 16
        assert ipaddress.IPv6Address(resp_aaaa[ans_off6 + 12 : ans_off6 + 28]) == ipaddress.IPv6Address("::")

        # 3. Non-A/AAAA query (e.g. TXT) -> NXDOMAIN cleanly preserving txid & question
        q_txt = _make_query("ads.example.com", qtype=QTYPE_TXT, txid=0x3333)
        resp_txt = build_blocked_ip_response(q_txt)
        txid_t, flags_t, qd_t, an_t, _, _ = struct.unpack("!HHHHHH", resp_txt[:12])
        assert txid_t == 0x3333
        assert (flags_t & 0x8000) != 0
        assert (flags_t & 0x000F) == RCODE_NXDOMAIN
        assert qd_t == 1
        assert an_t == 0

    def test_build_cname_response_encodes_target_and_preserves_question(self) -> None:
        q = _make_query("www.google.com", qtype=QTYPE_A, txid=0x7788)
        resp = build_cname_response(q, "forcesafesearch.google.com", ttl=120)

        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", resp[:12])
        assert txid == 0x7788
        assert (flags & 0x8000) != 0  # QR = 1
        assert (flags & 0x000F) == RCODE_NOERROR
        assert (qdcount, ancount, nscount, arcount) == (1, 1, 0, 0)

        qname, off = decode_qname(resp, 12)
        assert qname == "www.google.com"
        qtype, qclass = struct.unpack("!HH", resp[off : off + 4])
        assert (qtype, qclass) == (QTYPE_A, QCLASS_IN)

        ans_off = off + 4
        ptr, rtype, rclass, ttl, rdlen = struct.unpack("!HHHIH", resp[ans_off : ans_off + 12])
        assert ptr == 0xC00C
        assert rtype == QTYPE_CNAME
        assert rclass == QCLASS_IN
        assert ttl == 120

        rdata_start = ans_off + 12
        assert rdata_start + rdlen == len(resp)
        cname_decoded, after_cname = decode_qname(resp, rdata_start)
        assert cname_decoded == "forcesafesearch.google.com"
        assert after_cname == len(resp)


# ---------------------------------------------------------------------------
# 2. Domain Normalization & Suffix / Wildcard Matching
# ---------------------------------------------------------------------------


class TestDomainNormalizationAndMatching:
    def test_normalize_domain_handles_case_dots_whitespace_and_idna(self) -> None:
        assert normalize_domain("  .WwW.ExAmPlE.CoM..  ") == "www.example.com"
        assert normalize_domain("") == ""
        assert normalize_domain("...") == ""

        # Unicode IDNA domain -> deterministic punycode ASCII
        idna_norm = normalize_domain("  TiếngViệt.VN. ")
        assert idna_norm == "tiếngviệt.vn".encode("idna").decode("ascii")
        assert normalize_domain(idna_norm) == idna_norm

    def test_matches_domain_exact_wildcard_and_rejects_lookalikes(self) -> None:
        assert matches_domain("example.com", "example.com") is True
        assert matches_domain("sub.example.com", "example.com") is True
        assert matches_domain("deep.sub.example.com", "*.example.com") is True
        assert matches_domain("example.com", "*.example.com") is True

        # Non-suffix lookalikes must NOT match
        assert matches_domain("notexample.com", "example.com") is False
        assert matches_domain("notexample.com", "*.example.com") is False
        assert matches_domain("", "example.com") is False
        assert matches_domain("example.com", "") is False

    def test_extract_host_from_url(self) -> None:
        assert extract_host_from_url("https://Parent.OpenGuard.VN:8443/api/v1") == "parent.openguard.vn"
        assert extract_host_from_url("https://127.0.0.1:8000") is None
        assert extract_host_from_url(None) is None


# ---------------------------------------------------------------------------
# 3. Policy Precedence, Lock Mode, SafeSearch & Throttling
# ---------------------------------------------------------------------------


class TestDnsFilterPrecedenceAndSafeSearch:
    def test_always_allow_beats_locked_doh_and_block_rules(self) -> None:
        policy = _make_policy(
            domains=(
                DomainRule(
                    domain="school.example.edu.vn",
                    category=Category.INAPPROPRIATE,
                    action=Action.BLOCK,
                    subdomains=True,
                    source="parent",
                ),
                DomainRule(
                    domain="tongdai111.vn",
                    category=Category.INAPPROPRIATE,
                    action=Action.BLOCK,
                    subdomains=True,
                    source="parent",
                ),
            ),
            doh_block=("school.example.edu.vn", "dns.google"),
            always_allow=("school.example.edu.vn",),
        )
        flt = DnsFilter(policy, server_host="api.openguard.local")

        # Hard-exempt host (CONTRACT 7S5) allowed even when locked
        d_hard = flt.evaluate("www.tongdai111.vn", QTYPE_A, is_locked=True)
        assert d_hard.allowed is True
        assert d_hard.action == "allow"
        assert d_hard.reason == "always_allow"
        assert d_hard.emit_event is False

        # Policy always_allow beats is_locked, doh_block, and domain block rule
        d_school = flt.evaluate("portal.school.example.edu.vn", QTYPE_A, is_locked=True)
        assert d_school.allowed is True
        assert d_school.action == "allow"
        assert d_school.reason == "always_allow"
        assert d_school.emit_event is False

        # Configured server_host is also exempt even when locked
        d_srv = flt.evaluate("api.openguard.local", QTYPE_A, is_locked=True)
        assert d_srv.allowed is True
        assert d_srv.reason == "always_allow"

    def test_is_locked_blocks_non_exempt_with_nxdomain_and_no_event(self) -> None:
        policy = _make_policy(
            domains=(
                DomainRule(
                    domain="khanacademy.org",
                    category=Category.EDUCATION,
                    action=Action.ALLOW,
                    subdomains=True,
                    source="default",
                ),
            )
        )
        flt = DnsFilter(policy)

        dec = flt.evaluate("www.khanacademy.org", QTYPE_A, is_locked=True)
        assert dec.allowed is False
        assert dec.action == "nxdomain"
        assert dec.reason == "device_locked"
        assert dec.emit_event is False

    def test_doh_block_beats_explicit_domain_allow_rules(self) -> None:
        policy = _make_policy(
            domains=(
                DomainRule(
                    domain="dns.google",
                    category=Category.EDUCATION,
                    action=Action.ALLOW,
                    subdomains=True,
                    source="parent",
                ),
                DomainRule(
                    domain="use-application-dns.net",
                    category=Category.EDUCATION,
                    action=Action.ALLOW,
                    subdomains=True,
                    source="parent",
                ),
            ),
            doh_block=("dns.google",),
        )
        flt = DnsFilter(policy)

        # Configured doh_block beats parent allow rule
        d_doh = flt.evaluate("dns.google", QTYPE_A)
        assert d_doh.allowed is False
        assert d_doh.action == "nxdomain"
        assert d_doh.reason == "doh_block"
        assert d_doh.emit_event is True
        assert d_doh.event_type == EventType.BLOCKED_DOMAIN.value
        assert d_doh.event_subject == "dns.google"

        # Built-in Firefox DoH canary ALWAYS_BLOCKED_DOH_HOSTS beats parent allow rule
        assert "use-application-dns.net" in ALWAYS_BLOCKED_DOH_HOSTS
        d_canary = flt.evaluate("use-application-dns.net", QTYPE_A)
        assert d_canary.allowed is False
        assert d_canary.action == "nxdomain"
        assert d_canary.reason == "doh_block"

    def test_explicit_domain_rules_beat_category_actions_and_respect_subdomains_flag(self) -> None:
        policy = _make_policy(
            category_actions={
                Category.GAMES: Action.BLOCK,
                Category.EDUCATION: Action.ALLOW,
            },
            domains=(
                DomainRule(
                    domain="chess.com",
                    category=Category.GAMES,
                    action=Action.ALLOW,
                    subdomains=True,
                    source="parent",
                ),
                DomainRule(
                    domain="exactonly.org",
                    category=Category.EDUCATION,
                    action=Action.BLOCK,
                    subdomains=False,
                    source="parent",
                ),
            ),
        )
        flt = DnsFilter(policy)

        # Parent allow rule for chess.com overrides category_actions[GAMES] = BLOCK
        d_game = flt.evaluate("www.chess.com", QTYPE_A)
        assert d_game.allowed is True
        assert d_game.action == "allow"
        assert d_game.matched_rule == "chess.com"
        assert d_game.rule_source == "parent"
        assert d_game.emit_event is True
        assert d_game.event_type == EventType.DOMAIN_QUERY.value
        assert d_game.event_subject == "chess.com"

        # subdomains=False blocks exact host, but does NOT match sub.exactonly.org
        d_exact = flt.evaluate("exactonly.org", QTYPE_A)
        assert d_exact.allowed is False
        assert d_exact.action == "block"
        assert d_exact.matched_rule == "exactonly.org"

        d_sub = flt.evaluate("sub.exactonly.org", QTYPE_A)
        assert d_sub.allowed is True
        assert d_sub.reason == "category:uncategorized"

    def test_category_hook_and_uncategorized_default(self) -> None:
        policy = _make_policy(
            category_actions={
                Category.SOCIAL: Action.BLOCK,
                Category.UNCATEGORIZED: Action.ALLOW,
            },
            domains=(),
        )
        flt = DnsFilter(
            policy,
            domain_categories={"socialsite.example": Category.SOCIAL},
        )

        d_social = flt.evaluate("m.socialsite.example", QTYPE_A)
        assert d_social.allowed is False
        assert d_social.action == "block"
        assert d_social.category == Category.SOCIAL.value
        assert d_social.reason == "category:social"
        assert d_social.emit_event is True
        assert d_social.event_type == EventType.BLOCKED_DOMAIN.value

        # Unmatched domain falls back to category_actions["uncategorized"]
        d_uncat = flt.evaluate("random-blog.org", QTYPE_A)
        assert d_uncat.allowed is True
        assert d_uncat.action == "allow"
        assert d_uncat.category == Category.UNCATEGORIZED.value
        assert d_uncat.reason == "category:uncategorized"

    def test_safesearch_enabled_vs_disabled(self) -> None:
        policy_on = _make_policy(safesearch=True)
        d_on = evaluate_dns_query("www.google.com", QTYPE_A, policy_on)
        assert d_on.allowed is True
        assert d_on.action == "safesearch"
        assert d_on.safesearch_cname == "forcesafesearch.google.com"
        assert d_on.emit_event is True
        assert d_on.event_type == EventType.DOMAIN_QUERY.value
        assert d_on.event_subject == "google.com"

        policy_off = _make_policy(safesearch=False)
        d_off = evaluate_dns_query("www.google.com", QTYPE_A, policy_off)
        assert d_off.allowed is True
        assert d_off.action == "allow"
        assert d_off.safesearch_cname is None

    def test_no_policy_allows_when_unlocked_and_blocks_when_locked(self) -> None:
        d_unlocked = evaluate_dns_query("example.com", QTYPE_A, None, is_locked=False)
        assert d_unlocked.allowed is True
        assert d_unlocked.reason == "no_policy"
        assert d_unlocked.emit_event is False

        d_locked = evaluate_dns_query("example.com", QTYPE_A, None, is_locked=True)
        assert d_locked.allowed is False
        assert d_locked.action == "nxdomain"
        assert d_locked.reason == "device_locked"
        assert d_locked.emit_event is False


class TestDnsEventThrottler:
    def test_throttles_repeated_domain_within_window_and_resets_after_window(self) -> None:
        assert DNS_BLOCK_EVENT_THROTTLE_MS == 60_000
        throttler = DnsEventThrottler()

        # First emission at t=1000 succeeds
        assert throttler.should_emit("Example.COM", now_ms=1_000) is True

        # Repeated queries within 60_000 ms for the same normalized domain are throttled
        assert throttler.should_emit("example.com", now_ms=1_001) is False
        assert throttler.should_emit("example.com", now_ms=60_999) is False

        # Distinct domain is not throttled
        assert throttler.should_emit("other.com", now_ms=2_000) is True

        # Distinct event_type on same domain is tracked independently
        assert (
            throttler.should_emit(
                "example.com",
                now_ms=2_000,
                event_type=EventType.DOMAIN_QUERY.value,
            )
            is True
        )

        # Once full throttle window elapses (1000 + 60_000 = 61_000), emission is allowed again
        assert throttler.should_emit("example.com", now_ms=61_000) is True

        # Prune removes expired entries cleanly
        removed = throttler.prune(now_ms=200_000)
        assert removed == 3