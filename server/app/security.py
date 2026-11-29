"""Security primitives: passwords, opaque/access/CSRF tokens, pairing codes, rate limiting.

Formats follow CONTRACT §8. All base64url values are WITHOUT padding.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
from collections import deque

from argon2 import PasswordHasher

from app import clock

PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PAIRING_CODE_LENGTH = 8

_hasher = PasswordHasher()  # argon2-cffi default type is Argon2id


# --------------------------------------------------------------------------- helpers
def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _mac(secret: bytes, message: str) -> str:
    return _b64u_encode(hmac.new(secret, message.encode("utf-8"), hashlib.sha256).digest())


def _safe_equal(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except (UnicodeEncodeError, AttributeError):
        return False


# --------------------------------------------------------------------------- passwords
def hash_password(pw: str) -> str:
    """Hash a password with Argon2id."""
    return _hasher.hash(pw)


def verify_password(stored: str, pw: str) -> bool:
    """Verify a password against a stored hash. Never raises."""
    try:
        return bool(_hasher.verify(stored, pw))
    except Exception:  # mismatch, invalid hash, bad types, ...
        return False


def validate_password_strength(pw: str, min_len: int = 10) -> None:
    """Raise ValueError if the password is shorter than ``min_len`` characters."""
    if len(pw) < min_len:
        raise ValueError(f"password must be at least {min_len} characters")


# --------------------------------------------------------------------------- tokens
def sha256_hex(s: str) -> str:
    """Lowercase sha256 hex of the UTF-8 encoding of ``s``."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def new_opaque_token() -> str:
    """32 random bytes, base64url without padding."""
    return _b64u_encode(secrets.token_bytes(32))


def make_access_token(device_id: str, exp_ms: int, secret: bytes) -> str:
    """``b64u(json{"d":device_id,"exp":ms}) + "." + b64u(HMAC-SHA256(secret, first_part))``."""
    payload = json.dumps(
        {"d": device_id, "exp": exp_ms}, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    first = _b64u_encode(payload)
    return f"{first}.{_mac(secret, first)}"


def parse_access_token(token: str, secret: bytes, now_ms: int) -> str | None:
    """Return the device_id, or None if malformed, bad MAC or expired."""
    try:
        parts = token.split(".")
        if len(parts) != 2:
            return None
        first, sig = parts
        if not _safe_equal(sig, _mac(secret, first)):
            return None
        data = json.loads(_b64u_decode(first).decode("utf-8"))
        if not isinstance(data, dict):
            return None
        device_id = data.get("d")
        exp = data.get("exp")
        if not isinstance(device_id, str) or isinstance(exp, bool) or not isinstance(exp, int):
            return None
        if now_ms >= exp:
            return None
        return device_id
    except Exception:
        return None


def make_csrf_token(session_token: str, secret: bytes) -> str:
    """``base64url(HMAC-SHA256(secret, raw_session_token))``."""
    return _mac(secret, session_token)


def check_csrf(session_token: str, csrf: str, secret: bytes) -> bool:
    """Constant-time CSRF check. Never raises."""
    try:
        return _safe_equal(csrf, make_csrf_token(session_token, secret))
    except Exception:
        return False


# --------------------------------------------------------------------------- pairing codes
def new_pairing_code() -> str:
    """8 characters from the CONTRACT §8 alphabet, drawn with ``secrets``."""
    return "".join(secrets.choice(PAIRING_ALPHABET) for _ in range(PAIRING_CODE_LENGTH))


def normalize_pairing_code(s: str) -> str:
    """Strip whitespace and hyphens, then uppercase."""
    return "".join(s.split()).replace("-", "").upper()


# --------------------------------------------------------------------------- rate limiting
class RateLimiter:
    """In-memory, thread-safe sliding-window limiter (time from ``clock.now_ms()``)."""

    def __init__(self, max_calls: int, window_sec: int) -> None:
        if max_calls < 1 or window_sec < 1:
            raise ValueError("max_calls and window_sec must be >= 1")
        self._max_calls = max_calls
        self._window_ms = window_sec * 1000
        self._hits: dict[str, deque[int]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Record a call and return True if it is within the limit; rejected calls are not recorded."""
        now = clock.now_ms()
        cutoff = now - self._window_ms
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= self._max_calls:
                return False
            hits.append(now)
            return True