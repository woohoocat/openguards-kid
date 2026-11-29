"""Domain helpers with no external dependency (AGENT_SPEC section 6).

* ``registrable_domain``: eTLD+1 using a small built-in multi-label suffix table
  (no Public Suffix List), used as the ``subject`` of domain events.
* ``is_noise_host``: hosts that never produce events (reverse DNS, mDNS, Windows
  connectivity checks, ...).
* ``safesearch_target``: exact-host SafeSearch rewrite table.

Everything is pure: no I/O, no clock, no network. Inputs are normalized with
``agent.core.matching.normalize_host`` (lowercase, one trailing dot removed), which
raises ``ValueError`` for an empty host.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from types import MappingProxyType

from agent.core.matching import normalize_host

__all__ = [
    "MULTI_LABEL_SUFFIXES",
    "NOISE_SUFFIXES",
    "SAFESEARCH_TARGETS",
    "is_ip_literal",
    "is_noise_host",
    "registrable_domain",
    "safesearch_target",
]

MULTI_LABEL_SUFFIXES: frozenset[str] = frozenset(
    {
        # Vietnam
        "com.vn",
        "net.vn",
        "org.vn",
        "edu.vn",
        "gov.vn",
        "ac.vn",
        "biz.vn",
        "info.vn",
        "name.vn",
        "pro.vn",
        "health.vn",
        "int.vn",
        # United Kingdom
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        # Australia
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        # Others
        "co.jp",
        "co.nz",
        "com.sg",
        "com.cn",
        "co.kr",
        "com.br",
        "co.in",
    }
)

NOISE_SUFFIXES: tuple[str, ...] = (
    "arpa",
    "local",
    "localhost",
    "lan",
    "windowsupdate.com",
    "msftconnecttest.com",
    "msftncsi.com",
)

_GOOGLE_SAFE = "forcesafesearch.google.com"
_BING_SAFE = "strict.bing.com"
_DDG_SAFE = "safe.duckduckgo.com"
_YOUTUBE_SAFE = "restrictmoderate.youtube.com"

# Exact-host rewrite table. www.google.<cctld> is handled in safesearch_target.
SAFESEARCH_TARGETS: Mapping[str, str] = MappingProxyType(
    {
        "google.com": _GOOGLE_SAFE,
        "www.google.com": _GOOGLE_SAFE,
        "bing.com": _BING_SAFE,
        "www.bing.com": _BING_SAFE,
        "duckduckgo.com": _DDG_SAFE,
        "www.duckduckgo.com": _DDG_SAFE,
        "youtube.com": _YOUTUBE_SAFE,
        "www.youtube.com": _YOUTUBE_SAFE,
        "m.youtube.com": _YOUTUBE_SAFE,
        "youtubei.googleapis.com": _YOUTUBE_SAFE,
        "youtube-nocookie.com": _YOUTUBE_SAFE,
        "www.youtube-nocookie.com": _YOUTUBE_SAFE,
    }
)

_GOOGLE_WWW_PREFIX = "www.google."
_CCTLD_RE = re.compile(r"[a-z]{2}")
_SECOND_LEVEL_PREFIXES = frozenset({"com", "co"})


def is_ip_literal(host: str) -> bool:
    """True if ``host`` is IPv4 or IPv6 text (``ipaddress`` rules, no brackets)."""
    if not isinstance(host, str):
        raise TypeError("host must be a str")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def registrable_domain(host: str) -> str | None:
    """Return the eTLD+1 of ``host`` or ``None``.

    Uses ``MULTI_LABEL_SUFFIXES`` for suffixes such as ``edu.vn`` / ``co.uk`` and
    otherwise the last two labels. ``None`` for IP literals (or any host whose last
    label is all digits), single-label names, hosts with an empty label, and a host
    that is itself a suffix (``"edu.vn"``). Raises ``ValueError`` for an empty host.
    """
    normalized = normalize_host(host)
    if is_ip_literal(normalized):
        return None
    labels = normalized.split(".")
    if len(labels) < 2 or any(not label for label in labels):
        return None
    if labels[-1].isdigit():
        return None  # IP-like text such as "01.2.3.4" is never a registrable domain
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        if len(labels) < 3:
            return None
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_noise_host(host: str) -> bool:
    """True if ``host`` equals or is a subdomain of an entry of ``NOISE_SUFFIXES``."""
    normalized = normalize_host(host)
    return any(
        normalized == suffix or normalized.endswith("." + suffix) for suffix in NOISE_SUFFIXES
    )


def _is_google_cctld_suffix(rest: str) -> bool:
    labels = rest.split(".")
    if len(labels) == 1:
        return bool(_CCTLD_RE.fullmatch(labels[0]))
    if len(labels) == 2:
        return labels[0] in _SECOND_LEVEL_PREFIXES and bool(_CCTLD_RE.fullmatch(labels[1]))
    return False


def safesearch_target(host: str) -> str | None:
    """Return the SafeSearch host to answer with, or ``None`` (exact-host matching only).

    ``www.google.<cctld>`` means a two-letter country code (``de``) or ``com.xx`` /
    ``co.xx`` (``com.vn``, ``co.uk``); anything else, including look-alikes such as
    ``notgoogle.com`` or ``google.evil.com``, returns ``None``.
    """
    normalized = normalize_host(host)
    target = SAFESEARCH_TARGETS.get(normalized)
    if target is not None:
        return target
    if normalized.startswith(_GOOGLE_WWW_PREFIX) and _is_google_cctld_suffix(
        normalized[len(_GOOGLE_WWW_PREFIX) :]
    ):
        return _GOOGLE_SAFE
    return None