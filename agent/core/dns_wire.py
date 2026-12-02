"""agent/core/dns_wire.py

Pure RFC 1035 DNS wire-format packet parser and response builder.
Contains zero network/socket I/O and zero OS-specific imports.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass

__all__ = [
    "DnsWireError",
    "DnsQuestion",
    "DnsQuery",
    "QTYPE_A",
    "QTYPE_NS",
    "QTYPE_CNAME",
    "QTYPE_SOA",
    "QTYPE_PTR",
    "QTYPE_MX",
    "QTYPE_TXT",
    "QTYPE_AAAA",
    "QTYPE_SRV",
    "QTYPE_OPT",
    "QTYPE_HTTPS",
    "QTYPE_ANY",
    "QCLASS_IN",
    "RCODE_NOERROR",
    "RCODE_FORMERR",
    "RCODE_SERVFAIL",
    "RCODE_NXDOMAIN",
    "RCODE_NOTIMP",
    "RCODE_REFUSED",
    "decode_qname",
    "encode_qname",
    "parse_dns_query",
    "build_nxdomain_response",
    "build_blocked_ip_response",
    "build_nxdomain_response",
    "build_blocked_ip_response",
    "build_cname_response",
]

# Standard DNS Record Types (RFC 1035, RFC 3596, RFC 6891, RFC 9460)
QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_PTR = 12
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28
QTYPE_SRV = 33
QTYPE_OPT = 41
QTYPE_HTTPS = 65
QTYPE_ANY = 255

# Standard DNS Classes
QCLASS_IN = 1

# DNS Response Codes (RFC 1035 §4.1.1)
RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

# Wire limits (RFC 1035 §2.3.4 & §4.1.1)
_HEADER_LEN = 12
_MAX_LABEL_LEN = 63
_MAX_NAME_WIRE_LEN = 255
_MAX_COMPRESSION_JUMPS = 128

# Header flag bitmasks
_FLAG_QR = 0x8000
_FLAG_OPCODE_MASK = 0x7800
_FLAG_AA = 0x0400
_FLAG_TC = 0x0200
_FLAG_RD = 0x0100
_FLAG_RA = 0x0080
_FLAG_Z_MASK = 0x0070
_FLAG_RCODE_MASK = 0x000F


class DnsWireError(ValueError):
    """Raised when a DNS wire packet is truncated, malformed, or not a valid query."""


@dataclass(frozen=True)
class DnsQuestion:
    qname: str
    qtype: int
    qclass: int
    wire_bytes: bytes


@dataclass(frozen=True)
class DnsQuery:
    txid: int
    flags: int
    opcode: int
    rd: bool
    qdcount: int
    qname: str
    qtype: int
    qclass: int
    question_wire: bytes


def decode_qname(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a domain name starting at `offset` in `packet` per RFC 1035 §4.1.4.

    Supports label sequences and compression pointers (`0b11xxxxxx`) while
    guarding against out-of-bounds offsets, invalid label types, total wire length
    overflows, and cyclic pointer loops.

    Returns:
        (normalized_qname, next_offset_after_question_name)
    """
    if offset < 0 or offset >= len(packet):
        raise DnsWireError("DNS name offset out of bounds")

    labels: list[str] = []
    pos = offset
    end_offset: int | None = None
    visited_offsets: set[int] = set()
    jumps = 0
    wire_bytes_seen = 0

    while True:
        if pos >= len(packet):
            raise DnsWireError("Truncated DNS domain name")

        length = packet[pos]
        tag = length & 0xC0

        if length == 0:
            wire_bytes_seen += 1
            if wire_bytes_seen > _MAX_NAME_WIRE_LEN:
                raise DnsWireError("DNS domain name exceeds 255 wire octets")
            if end_offset is None:
                end_offset = pos + 1
            break

        if tag == 0xC0:
            # Compression pointer: 2 octets
            if pos + 1 >= len(packet):
                raise DnsWireError("Truncated DNS compression pointer")
            if pos in visited_offsets:
                raise DnsWireError("Cyclic DNS compression pointer detected")
            visited_offsets.add(pos)

            jumps += 1
            if jumps > _MAX_COMPRESSION_JUMPS:
                raise DnsWireError("Too many DNS compression pointer jumps")

            if end_offset is None:
                end_offset = pos + 2

            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if pointer >= len(packet):
                raise DnsWireError("DNS compression pointer target out of bounds")
            pos = pointer
            continue

        if tag != 0x00:
            # 0b01xxxxxx and 0b10xxxxxx are reserved / unsupported label types
            raise DnsWireError(f"Unsupported DNS label type bits: 0x{tag:02x}")

        # Standard label (1..63 bytes)
        if length > _MAX_LABEL_LEN:
            raise DnsWireError(f"DNS label exceeds {_MAX_LABEL_LEN} octets")

        wire_bytes_seen += 1 + length
        if wire_bytes_seen > _MAX_NAME_WIRE_LEN:
            raise DnsWireError("DNS domain name exceeds 255 wire octets")

        label_start = pos + 1
        label_end = label_start + length
        if label_end > len(packet):
            raise DnsWireError("Truncated DNS label")

        raw_label = packet[label_start:label_end]
        if b"\x00" in raw_label:
            raise DnsWireError("Null byte inside DNS label")

        try:
            label_str = raw_label.decode("ascii")
        except UnicodeDecodeError:
            label_str = raw_label.decode("latin-1")

        labels.append(label_str.lower())
        pos = label_end

    assert end_offset is not None
    qname = ".".join(labels).strip(".")
    return qname, end_offset


def encode_qname(qname: str) -> bytes:
    """Encode a normalized domain name into uncompressed RFC 1035 wire labels."""
    cleaned = qname.strip().strip(".")
    if not cleaned:
        return b"\x00"

    out = bytearray()
    for label in cleaned.split("."):
        if not label:
            raise DnsWireError("Empty label in domain name")
        encoded = label.encode("ascii")
        if len(encoded) > _MAX_LABEL_LEN:
            raise DnsWireError(f"DNS label exceeds {_MAX_LABEL_LEN} octets")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)

    if len(out) > _MAX_NAME_WIRE_LEN:
        raise DnsWireError("Encoded DNS domain name exceeds 255 octets")
    return bytes(out)


def parse_dns_query(packet: bytes) -> DnsQuery:
    """Parse and validate a standard RFC 1035 DNS query packet."""
    if not isinstance(packet, (bytes, bytearray, memoryview)):
        raise DnsWireError("DNS packet must be bytes")

    data = bytes(packet)
    if len(data) < _HEADER_LEN:
        raise DnsWireError(f"DNS packet too short ({len(data)} < {_HEADER_LEN} bytes)")

    txid, flags, qdcount, ancount, nscount, _arcount = struct.unpack(
        "!HHHHHH", data[:_HEADER_LEN]
    )

    if (flags & _FLAG_QR) != 0:
        raise DnsWireError("Expected DNS query packet (QR=0), got response (QR=1)")

    opcode = (flags & _FLAG_OPCODE_MASK) >> 11
    if opcode != 0:
        raise DnsWireError(f"Unsupported DNS opcode {opcode} (expected standard query 0)")

    if qdcount < 1:
        raise DnsWireError("DNS query must contain at least one question (QDCOUNT >= 1)")

    if ancount != 0 or nscount != 0:
        raise DnsWireError("DNS query must not contain answer or authority records")

    qname, after_name = decode_qname(data, _HEADER_LEN)
    if after_name + 4 > len(data):
        raise DnsWireError("Truncated DNS question QTYPE/QCLASS")

    qtype, qclass = struct.unpack("!HH", data[after_name : after_name + 4])
    question_wire = data[_HEADER_LEN : after_name + 4]
    rd = bool(flags & _FLAG_RD)

    return DnsQuery(
        txid=txid,
        flags=flags,
        opcode=opcode,
        rd=rd,
        qdcount=qdcount,
        qname=qname,
        qtype=qtype,
        qclass=qclass,
        question_wire=question_wire,
    )


def _build_response_header(query: DnsQuery, *, rcode: int, ancount: int) -> bytes:
    # Preserve OPCODE and RD; set QR=1, AA=1, RA=1, TC=0, Z=0, and target RCODE.
    resp_flags = (
        _FLAG_QR
        | (query.flags & _FLAG_OPCODE_MASK)
        | _FLAG_AA
        | (query.flags & _FLAG_RD)
        | _FLAG_RA
        | (rcode & _FLAG_RCODE_MASK)
    )
    return struct.pack(
        "!HHHHHH",
        query.txid,
        resp_flags,
        1,  # QDCOUNT = 1
        ancount,
        0,  # NSCOUNT = 0
        0,  # ARCOUNT = 0
    )


def _uncompressed_question_wire(query: DnsQuery) -> bytes:
    """Return canonical uncompressed question wire bytes for the first question."""
    return encode_qname(query.qname) + struct.pack("!HH", query.qtype, query.qclass)


def build_nxdomain_response(query_packet: bytes) -> bytes:
    """Build an NXDOMAIN (RCODE=3) DNS response preserving txid and question."""
    query = parse_dns_query(query_packet)
    header = _build_response_header(query, rcode=RCODE_NXDOMAIN, ancount=0)
    question = _uncompressed_question_wire(query)
    return header + question


def build_blocked_ip_response(
    query_packet: bytes,
    ipv4: str = "0.0.0.0",
    ipv6: str = "::",
    ttl: int = 30,
) -> bytes:
    """Build a sinkhole DNS response for a blocked domain query.

    - For `A` (qtype=1) in `IN` class: answers with `ipv4` (default `0.0.0.0`).
    - For `AAAA` (qtype=28) in `IN` class: answers with `ipv6` (default `::`).
    - For all other query types (e.g., `HTTPS`, `TXT`, `MX`): returns `NXDOMAIN`
      cleanly preserving `txid` and the question section.
    """
    query = parse_dns_query(query_packet)
    if ttl < 0:
        raise DnsWireError("DNS TTL must be non-negative")

    if query.qclass == QCLASS_IN and query.qtype == QTYPE_A:
        try:
            rdata = ipaddress.IPv4Address(ipv4).packed
        except ipaddress.AddressValueError as exc:
            raise DnsWireError(f"Invalid IPv4 sinkhole address: {ipv4!r}") from exc
        rtype = QTYPE_A
    elif query.qclass == QCLASS_IN and query.qtype == QTYPE_AAAA:
        try:
            rdata = ipaddress.IPv6Address(ipv6).packed
        except ipaddress.AddressValueError as exc:
            raise DnsWireError(f"Invalid IPv6 sinkhole address: {ipv6!r}") from exc
        rtype = QTYPE_AAAA
    else:
        return build_nxdomain_response(query_packet)

    header = _build_response_header(query, rcode=RCODE_NOERROR, ancount=1)
    question = _uncompressed_question_wire(query)
    # Answer RR using compression pointer 0xC00C pointing to question QNAME at offset 12
    answer = struct.pack(
        "!HHHIH",
        0xC00C,
        rtype,
        QCLASS_IN,
        ttl,
        len(rdata),
    ) + rdata
    return header + question + answer

# 2. Thêm vào cuối file agent/core/dns_wire.py:
def build_cname_response(
    query_packet: bytes,
    cname: str,
    ttl: int = 30,
) -> bytes:
    """Build a CNAME DNS response (used for SafeSearch redirection) preserving txid and question."""
    query = parse_dns_query(query_packet)
    if ttl < 0:
        raise DnsWireError("DNS TTL must be non-negative")

    cleaned_cname = cname.strip().strip(".")
    if not cleaned_cname:
        raise DnsWireError("CNAME target must be a non-empty domain")

    rdata = encode_qname(cleaned_cname)
    header = _build_response_header(query, rcode=RCODE_NOERROR, ancount=1)
    question = _uncompressed_question_wire(query)
    # Answer RR using compression pointer 0xC00C pointing to question QNAME at offset 12
    answer = struct.pack(
        "!HHHIH",
        0xC00C,
        QTYPE_CNAME,
        QCLASS_IN,
        ttl,
        len(rdata),
    ) + rdata
    return header + question + answer