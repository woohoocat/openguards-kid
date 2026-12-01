"""Server settings (CONTRACT §7b, §8). No secret is ever hard-coded."""

from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from common.signing import generate_keypair

DEV_KEYS_PATH = Path("server") / "dev_keys.json"

_FALSE_VALUES = frozenset({"0", "false", "no", "off", ""})


@dataclass(frozen=True, kw_only=True)
class Settings:
    """Immutable server configuration."""

    db_url: str = "sqlite:///./ogk.db"
    token_secret: bytes
    signing_private_key_b64u: str
    signing_public_key_b64u: str
    access_ttl_sec: int = 900
    refresh_ttl_sec: int = 2_592_000
    session_ttl_sec: int = 43_200
    pairing_ttl_sec: int = 600
    lockout_threshold: int = 5
    lockout_sec: int = 900
    min_password_len: int = 10
    login_rate: tuple[int, int] = (10, 60)  # (max_calls, window_sec)
    enroll_rate: tuple[int, int] = (10, 60)  # (max_calls, window_sec)
    cookie_secure: bool = True
    public_base_url: str = "https://localhost:8000"  # CONTRACT 7S8


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _parse_bool(value: str) -> bool:
    return value.strip().lower() not in _FALSE_VALUES


def _load_dev_file() -> dict[str, str]:
    if not DEV_KEYS_PATH.exists():
        return {}
    try:
        data = json.loads(DEV_KEYS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def _write_dev_file(data: dict[str, str]) -> None:
    DEV_KEYS_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEV_KEYS_PATH.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    try:
        os.chmod(DEV_KEYS_PATH, 0o600)
    except OSError:  # best effort (e.g. Windows)
        pass


def load_settings() -> Settings:
    """Build Settings from the environment.

    Env: OGK_DB_URL, OGK_TOKEN_SECRET (base64url), OGK_SIGNING_PRIVATE_KEY,
    OGK_SIGNING_PUBLIC_KEY, OGK_COOKIE_SECURE, OGK_PUBLIC_BASE_URL, OGK_ENV.
    With OGK_ENV=dev, missing secrets are loaded from / created in
    ``server/dev_keys.json`` (relative to the current working directory).
    Outside dev, missing secrets raise RuntimeError.
    """
    env = os.environ
    is_dev = env.get("OGK_ENV", "").strip().lower() == "dev"

    secret_text = env.get("OGK_TOKEN_SECRET") or ""
    private_key = env.get("OGK_SIGNING_PRIVATE_KEY") or ""
    public_key = env.get("OGK_SIGNING_PUBLIC_KEY") or ""

    if bool(private_key) != bool(public_key):
        raise RuntimeError(
            "OGK_SIGNING_PRIVATE_KEY and OGK_SIGNING_PUBLIC_KEY must be set together"
        )

    if not (secret_text and private_key and public_key):
        if not is_dev:
            raise RuntimeError(
                "missing secrets: set OGK_TOKEN_SECRET, OGK_SIGNING_PRIVATE_KEY and "
                "OGK_SIGNING_PUBLIC_KEY (or OGK_ENV=dev for local development)"
            )
        stored = _load_dev_file()
        updated = dict(stored)
        if not secret_text:
            if not stored.get("token_secret"):
                updated["token_secret"] = _b64u_encode(secrets.token_bytes(32))
            secret_text = updated["token_secret"]
        if not private_key:
            if not (stored.get("signing_private_key") and stored.get("signing_public_key")):
                new_private, new_public = generate_keypair()
                updated["signing_private_key"] = new_private
                updated["signing_public_key"] = new_public
            private_key = updated["signing_private_key"]
            public_key = updated["signing_public_key"]
        if updated != stored:
            _write_dev_file(updated)

    try:
        token_secret = _b64u_decode(secret_text)
    except ValueError as exc:
        raise RuntimeError("OGK_TOKEN_SECRET is not valid base64url") from exc
    if not token_secret:
        raise RuntimeError("token secret must not be empty")

    kwargs: dict[str, object] = {}
    db_url = env.get("OGK_DB_URL")
    if db_url:
        kwargs["db_url"] = db_url
    cookie_secure = env.get("OGK_COOKIE_SECURE")
    if cookie_secure is not None:
        kwargs["cookie_secure"] = _parse_bool(cookie_secure)
    public_base_url = (env.get("OGK_PUBLIC_BASE_URL") or "").strip()
    if public_base_url:
        kwargs["public_base_url"] = public_base_url

    return Settings(
        token_secret=token_secret,
        signing_private_key_b64u=private_key,
        signing_public_key_b64u=public_key,
        **kwargs,  # type: ignore[arg-type]
    )


@lru_cache
def get_settings() -> Settings:
    """Process-wide cached settings."""
    return load_settings()