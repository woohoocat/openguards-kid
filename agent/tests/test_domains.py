"""Offline tests for agent.core.domains (pure helpers, no network, no clock)."""

from __future__ import annotations

import pytest

from agent.core.domains import (
    MULTI_LABEL_SUFFIXES,
    NOISE_SUFFIXES,
    SAFESEARCH_TARGETS,
    is_ip_literal,
    is_noise_host,
    registrable_domain,
    safesearch_target,
)

REQUIRED_SUFFIXES = {
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "biz.vn", "info.vn",
    "name.vn", "pro.vn", "health.vn", "int.vn", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.jp", "co.nz", "com.sg",
    "com.cn", "co.kr", "com.br", "co.in",
}  # fmt: skip


def test_multi_label_suffix_table_contains_required_entries() -> None:
    assert REQUIRED_SUFFIXES <= MULTI_LABEL_SUFFIXES
    assert isinstance(MULTI_LABEL_SUFFIXES, frozenset)


def test_noise_suffix_table_is_exact() -> None:
    assert NOISE_SUFFIXES == (
        "arpa", "local", "localhost", "lan",
        "windowsupdate.com", "msftconnecttest.com", "msftncsi.com",
    )  # fmt: skip


# --------------------------------------------------------------------------- #
# is_ip_literal
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "host",
    ["1.2.3.4", "127.0.0.1", "255.255.255.255", "::1", "2001:db8::1", "::ffff:1.2.3.4", "fe80::1"],
)
def test_is_ip_literal_true(host: str) -> None:
    assert is_ip_literal(host) is True


@pytest.mark.parametrize(
    "host",
    ["example.com", "1.2.3", "1.2.3.4.5", "256.1.1.1", "", "1.2.3.4.com", "1234", "a.b", "::g"],
)
def test_is_ip_literal_false(host: str) -> None:
    assert is_ip_literal(host) is False


def test_is_ip_literal_rejects_non_str() -> None:
    with pytest.raises(TypeError):
        is_ip_literal(None)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# registrable_domain
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "host,expected",
    [
        ("www.youtube.com", "youtube.com"),
        ("youtube.com", "youtube.com"),
        ("a.b.c.example.org", "example.org"),
        ("a.b.hcmus.edu.vn", "hcmus.edu.vn"),
        ("hcmus.edu.vn", "hcmus.edu.vn"),
        ("www.hcmus.edu.vn", "hcmus.edu.vn"),
        ("portal.school.gov.vn", "school.gov.vn"),
        ("shop.example.com.vn", "example.com.vn"),
        ("vnexpress.net", "vnexpress.net"),
        ("tuoitre.vn", "tuoitre.vn"),
        ("www.tuoitre.vn", "tuoitre.vn"),
        ("news.bbc.co.uk", "bbc.co.uk"),
        ("www.abc.net.au", "abc.net.au"),
        ("a.b.example.com.au", "example.com.au"),
        ("www.example.co.jp", "example.co.jp"),
        # case and trailing dot
        ("WWW.YouTube.COM", "youtube.com"),
        ("www.youtube.com.", "youtube.com"),
        ("A.B.HCMUS.EDU.VN.", "hcmus.edu.vn"),
        # look-alikes of suffix names are ordinary registrable domains
        ("notedu.vn", "notedu.vn"),
        ("xedu.vn", "xedu.vn"),
        ("edu.vn.evil.com", "evil.com"),
        ("hcmus.edu.vn.evil.com", "evil.com"),
        ("co.uk.example.com", "example.com"),
    ],
)
def test_registrable_domain_values(host: str, expected: str) -> None:
    assert registrable_domain(host) == expected


@pytest.mark.parametrize("suffix", sorted(MULTI_LABEL_SUFFIXES))
def test_every_multi_label_suffix_is_handled(suffix: str) -> None:
    assert registrable_domain(f"school.{suffix}") == f"school.{suffix}"
    assert registrable_domain(f"www.a.school.{suffix}") == f"school.{suffix}"
    assert registrable_domain(suffix) is None  # a bare suffix has no registrable domain
    assert registrable_domain(suffix.upper() + ".") is None


@pytest.mark.parametrize(
    "host",
    [
        "192.168.1.1",
        "8.8.8.8",
        "8.8.8.8.",
        "::1",
        "2001:db8::1",
        "01.02.03.04",
        "1.2.3.999",
        "localhost",
        "com",
        "vn",
        "singlelabel",
        "edu.vn",
        "EDU.VN.",
        "co.uk",
        "com.au",
        "a..b.com",
    ],
)
def test_registrable_domain_none_cases(host: str) -> None:
    assert registrable_domain(host) is None


@pytest.mark.parametrize("host", ["", "."])
def test_registrable_domain_empty_host_raises(host: str) -> None:
    with pytest.raises(ValueError):
        registrable_domain(host)


def test_registrable_domain_result_is_a_suffix_of_the_normalized_host() -> None:
    host = "Deep.Sub.Example.CO.UK."
    result = registrable_domain(host)
    assert result == "example.co.uk"
    assert host.lower().removesuffix(".").endswith(result)


# --------------------------------------------------------------------------- #
# is_noise_host
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "host",
    [
        "arpa",
        "1.0.0.127.in-addr.arpa",
        "ip6.arpa",
        "printer.local",
        "_dns-sd._udp.local",
        "local",
        "localhost",
        "foo.localhost",
        "router.lan",
        "lan",
        "windowsupdate.com",
        "download.windowsupdate.com",
        "a.b.msftconnecttest.com",
        "www.msftncsi.com",
        "msftncsi.com",
        "WINDOWSUPDATE.COM.",
        "Printer.LOCAL.",
    ],
)
def test_is_noise_host_true(host: str) -> None:
    assert is_noise_host(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "example.com",
        "notlocal",
        "mylocal",
        "evil-localhost",
        "notarpa",
        "xlan",
        "evil-windowsupdate.com",
        "notwindowsupdate.com",
        "windowsupdate.com.evil.com",
        "msftncsi.com.evil.org",
        "msftconnecttest.com.example.net",
        "lan.example.com",
        "example.local.com",
        "localhost.example.com",
        "arpa.example.com",
        "update.microsoft.com",
        "8.8.8.8",
    ],
)
def test_is_noise_host_false_including_lookalikes(host: str) -> None:
    assert is_noise_host(host) is False


def test_is_noise_host_empty_host_raises() -> None:
    with pytest.raises(ValueError):
        is_noise_host("")


# --------------------------------------------------------------------------- #
# safesearch_target
# --------------------------------------------------------------------------- #

GOOGLE = "forcesafesearch.google.com"
BING = "strict.bing.com"
DDG = "safe.duckduckgo.com"
YOUTUBE = "restrictmoderate.youtube.com"


@pytest.mark.parametrize(
    "host,expected",
    [
        ("google.com", GOOGLE),
        ("www.google.com", GOOGLE),
        ("www.google.com.vn", GOOGLE),
        ("www.google.co.uk", GOOGLE),
        ("www.google.com.au", GOOGLE),
        ("www.google.co.jp", GOOGLE),
        ("www.google.com.br", GOOGLE),
        ("www.google.de", GOOGLE),
        ("www.google.fr", GOOGLE),
        ("www.google.it", GOOGLE),
        ("bing.com", BING),
        ("www.bing.com", BING),
        ("duckduckgo.com", DDG),
        ("www.duckduckgo.com", DDG),
        ("youtube.com", YOUTUBE),
        ("www.youtube.com", YOUTUBE),
        ("m.youtube.com", YOUTUBE),
        ("youtubei.googleapis.com", YOUTUBE),
        ("youtube-nocookie.com", YOUTUBE),
        ("www.youtube-nocookie.com", YOUTUBE),
        # case and trailing dot
        ("WWW.Google.COM.", GOOGLE),
        ("WWW.GOOGLE.COM.VN", GOOGLE),
        ("Bing.Com", BING),
        ("M.YouTube.com.", YOUTUBE),
    ],
)
def test_safesearch_target_values(host: str, expected: str) -> None:
    assert safesearch_target(host) == expected


@pytest.mark.parametrize(
    "host",
    [
        "notgoogle.com",
        "google.evil.com",
        "www.google.evil.com",
        "www.google.com.evil.com",
        "www.google.co.uk.evil.com",
        "www.notgoogle.com",
        "wwwgoogle.com",
        "evil.www.google.com",
        "maps.google.com",
        "mail.google.com",
        "google.de",
        "www.google.net",
        "www.google.org",
        "www.google.xyz",
        "www.google.co.evil",
        "www.google.",
        "evilbing.com",
        "notbing.com",
        "bing.com.evil.com",
        "api.bing.com",
        "notduckduckgo.com",
        "duckduckgo.com.evil.com",
        "youtube.com.evil.com",
        "notyoutube.com",
        "music.youtube.com",
        "youtu.be",
        "googlevideo.com",
        "googleapis.com",
        "youtubei.googleapis.com.evil.com",
        "forcesafesearch.google.com",
        "restrictmoderate.youtube.com",
        "example.com",
    ],
)
def test_safesearch_target_none_for_everything_else(host: str) -> None:
    assert safesearch_target(host) is None


def test_safesearch_table_is_read_only_and_consistent() -> None:
    assert set(SAFESEARCH_TARGETS.values()) == {GOOGLE, BING, DDG, YOUTUBE}
    assert all(key == key.lower() and not key.endswith(".") for key in SAFESEARCH_TARGETS)
    with pytest.raises(TypeError):
        SAFESEARCH_TARGETS["example.com"] = "x"  # type: ignore[index]
    for host, target in SAFESEARCH_TARGETS.items():
        assert safesearch_target(host) == target


def test_safesearch_target_empty_host_raises() -> None:
    with pytest.raises(ValueError):
        safesearch_target("")