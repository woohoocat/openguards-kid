"""Plain value objects describing an enrolled device and its tokens."""

from dataclasses import dataclass, field

__all__ = ["Identity", "Tokens"]


@dataclass(frozen=True)
class Identity:
    device_id: str
    child_id: str
    server_url: str
    server_public_key: str
    fingerprint_hash: str


@dataclass(frozen=True)
class Tokens:
    # repr=False keeps secrets out of accidental log lines and tracebacks.
    access_token: str = field(repr=False)
    access_expires_at: int
    refresh_token: str = field(repr=False)
    refresh_expires_at: int