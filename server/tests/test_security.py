"""Offline tests for app.clock/config/security."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from app import clock, config, security

SECRET = b"s" * 32
DEVICE = "6f1c1c1e-3b0e-4a43-9d57-2f4f6e1d7a10"


# --------------------------------------------------------------------------- clock
def test_clock_now_ms_is_int_milliseconds() -> None:
    value = clock.now_ms()
    assert isinstance(value, int)
    assert value > 1_700_000_000_000


# --------------------------------------------------------------------------- passwords
def test_password_round_trip_and_wrong_password() -> None:
    stored = security.hash_password("correct horse battery")
    assert stored.startswith("$argon2id$")
    assert security.verify_password(stored, "correct horse battery") is True
    assert security.verify_password(stored, "wrong password!!") is False


@pytest.mark.parametrize("garbage", ["", "not-a-hash", "$argon2id$broken", "\x00\x01"])
def test_verify_password_garbage_hash_returns_false(garbage: str) -> None:
    assert security.verify_password(garbage, "whatever-password") is False


def test_weak_password_rejected() -> None:
    with pytest.raises(ValueError):
        security.validate_password_strength("short")
    with pytest.raises(ValueError):
        security.validate_password_strength("123456789")  # 9 chars
    security.validate_password_strength("1234567890")  # exactly 10: ok
    security.validate_password_strength("abcdef", min_len=6)
    with pytest.raises(ValueError):
        security.validate_password_strength("abcde", min_len=6)


# --------------------------------------------------------------------------- hashing / opaque
def test_sha256_hex_known_value() -> None:
    assert security.sha256_hex("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_new_opaque_token_format() -> None:
    a, b = security.new_opaque_token(), security.new_opaque_token()
    assert a != b
    assert "=" not in a
    assert len(base64.urlsafe_b64decode(a + "=")) == 32


# --------------------------------------------------------------------------- access token
def test_access_token_round_trip() -> None:
    token = security.make_access_token(DEVICE, 2_000, SECRET)
    assert security.parse_access_token(token, SECRET, 1_000) == DEVICE


def test_access_token_expired() -> None:
    token = security.make_access_token(DEVICE, 2_000, SECRET)
    assert security.parse_access_token(token, SECRET, 2_000) is None
    assert security.parse_access_token(token, SECRET, 5_000) is None


def test_access_token_wrong_secret() -> None:
    token = security.make_access_token(DEVICE, 2_000, SECRET)
    assert security.parse_access_token(token, b"x" * 32, 1_000) is None


def test_access_token_tampered() -> None:
    token = security.make_access_token(DEVICE, 2_000, SECRET)
    first, sig = token.split(".")
    forged_payload = base64.urlsafe_b64encode(
        json.dumps({"d": "other", "exp": 9_999_999}).encode()
    ).rstrip(b"=").decode()
    assert security.parse_access_token(f"{forged_payload}.{sig}", SECRET, 1_000) is None
    flipped = sig[:-1] + ("A" if sig[-1] != "A" else "B")
    assert security.parse_access_token(f"{first}.{flipped}", SECRET, 1_000) is None


@pytest.mark.parametrize("bad", ["", "abc", "a.b.c", ".", "é.é", "....", "a."])
def test_access_token_malformed(bad: str) -> None:
    assert security.parse_access_token(bad, SECRET, 1_000) is None


# --------------------------------------------------------------------------- csrf
def test_csrf_valid_and_invalid() -> None:
    session = security.new_opaque_token()
    csrf = security.make_csrf_token(session, SECRET)
    assert security.check_csrf(session, csrf, SECRET) is True
    assert security.check_csrf(session, csrf + "x", SECRET) is False
    assert security.check_csrf(session, "", SECRET) is False
    assert security.check_csrf(security.new_opaque_token(), csrf, SECRET) is False
    assert security.check_csrf(session, csrf, b"y" * 32) is False
    assert security.check_csrf(session, "é", SECRET) is False


# --------------------------------------------------------------------------- pairing codes
def test_pairing_code_length_and_alphabet() -> None:
    for _ in range(200):
        code = security.new_pairing_code()
        assert len(code) == 8
        assert set(code) <= set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")


def test_pairing_code_normalization() -> None:
    assert security.normalize_pairing_code(" abcd-efgh ") == "ABCDEFGH"
    assert security.normalize_pairing_code("ab cd-23 xy") == "ABCD23XY"
    code = security.new_pairing_code()
    assert security.normalize_pairing_code(code.lower()) == code


# --------------------------------------------------------------------------- rate limiter
def test_rate_limiter_blocks_then_allows_after_window(monkeypatch: pytest.MonkeyPatch) -> None:
    now = {"t": 1_000_000}
    monkeypatch.setattr(clock, "now_ms", lambda: now["t"])
    limiter = security.RateLimiter(3, 60)

    assert [limiter.allow("ip1") for _ in range(3)] == [True, True, True]
    assert limiter.allow("ip1") is False
    assert limiter.allow("ip2") is True  # independent key

    now["t"] += 59_999
    assert limiter.allow("ip1") is False
    now["t"] += 1  # a full 60 s since the first hits
    assert limiter.allow("ip1") is True


def test_rate_limiter_rejects_bad_arguments() -> None:
    with pytest.raises(ValueError):
        security.RateLimiter(0, 60)
    with pytest.raises(ValueError):
        security.RateLimiter(1, 0)


# --------------------------------------------------------------------------- settings
@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for name in (
        "OGK_DB_URL",
        "OGK_TOKEN_SECRET",
        "OGK_SIGNING_PRIVATE_KEY",
        "OGK_SIGNING_PUBLIC_KEY",
        "OGK_COOKIE_SECURE",
        "OGK_ENV",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    config.get_settings.cache_clear()
    return tmp_path


def test_load_settings_dev_creates_and_reuses_key_file(
    clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OGK_ENV", "dev")
    first = config.load_settings()
    key_file = clean_env / "server" / "dev_keys.json"
    assert key_file.exists()
    assert len(first.token_secret) == 32
    assert first.signing_private_key_b64u and first.signing_public_key_b64u
    assert first.signing_private_key_b64u != first.signing_public_key_b64u
    assert first.db_url == "sqlite:///./ogk.db"
    assert first.cookie_secure is True

    second = config.load_settings()
    assert second == first


def test_get_settings_is_cached(clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OGK_ENV", "dev")
    assert config.get_settings() is config.get_settings()
    config.get_settings.cache_clear()


def test_load_settings_outside_dev_requires_secrets(clean_env: Path) -> None:
    with pytest.raises(RuntimeError):
        config.load_settings()
    assert not (clean_env / "server" / "dev_keys.json").exists()


def test_load_settings_from_env(clean_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = base64.urlsafe_b64encode(b"k" * 32).rstrip(b"=").decode()
    monkeypatch.setenv("OGK_TOKEN_SECRET", secret)
    monkeypatch.setenv("OGK_SIGNING_PRIVATE_KEY", "priv")
    monkeypatch.setenv("OGK_SIGNING_PUBLIC_KEY", "pub")
    monkeypatch.setenv("OGK_DB_URL", "sqlite://")
    monkeypatch.setenv("OGK_COOKIE_SECURE", "false")
    settings = config.load_settings()
    assert settings.token_secret == b"k" * 32
    assert settings.signing_private_key_b64u == "priv"
    assert settings.signing_public_key_b64u == "pub"
    assert settings.db_url == "sqlite://"
    assert settings.cookie_secure is False
    assert settings.login_rate == (10, 60)
    assert settings.enroll_rate == (10, 60)


def test_load_settings_half_keypair_is_error(
    clean_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OGK_ENV", "dev")
    monkeypatch.setenv("OGK_SIGNING_PRIVATE_KEY", "priv")
    with pytest.raises(RuntimeError):
        config.load_settings()