"""Ed25519 signing and idempotency hashing for OpenGuard Kids CONTRACT v1.0.

Implements:
* section 5: ``canonical_bytes``, ``generate_keypair``, ``sign``, ``verify``;
* section 2: ``batch_content_hash`` (sha256 hex of ``canonical_bytes(events)``).

Design notes:
* ``canonical_bytes`` is a strict superset check of the contract formula: the
  payload must consist only of dict/list/str/int/bool/None. Floats (including
  NaN and infinity) raise ``ValueError`` wherever they appear.
* Only the TOP-LEVEL ``"signature"`` key is stripped. Nested keys named
  ``signature`` are part of the payload.
* Keys and signatures are base64url WITHOUT padding. Decoding is strict:
  padding, characters outside the alphabet and non-canonical trailing bits are
  rejected, so every signature has exactly one valid text form.
* ``verify`` never raises: any malformed input yields ``False``.
"""

import base64
import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

__all__ = [
    "batch_content_hash",
    "canonical_bytes",
    "generate_keypair",
    "sign",
    "verify",
]

_SIGNATURE_FIELD = "signature"
_KEY_BYTES = 32
_SIGNATURE_BYTES = 64
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


# --------------------------------------------------------------------------- #
# base64url (no padding) helpers
# --------------------------------------------------------------------------- #


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    """Strictly decode unpadded base64url; raise ValueError on anything else."""
    if not isinstance(text, str) or _B64URL_RE.fullmatch(text) is None:
        raise ValueError("not base64url without padding")
    if len(text) % 4 == 1:
        raise ValueError("invalid base64url length")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64u_encode(raw) != text:
        raise ValueError("non-canonical base64url encoding")
    return raw


def _load_private_key(private_key_b64u: str) -> Ed25519PrivateKey:
    raw = _b64u_decode(private_key_b64u)
    if len(raw) != _KEY_BYTES:
        raise ValueError("private key must be 32 raw bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _load_public_key(public_key_b64u: str) -> Ed25519PublicKey:
    raw = _b64u_decode(public_key_b64u)
    if len(raw) != _KEY_BYTES:
        raise ValueError("public key must be 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


# --------------------------------------------------------------------------- #
# Section 5: canonical bytes
# --------------------------------------------------------------------------- #


def _plain(obj: Any, path: str) -> Any:
    """Return a copy made only of dict/list/str/int/bool/None; reject floats."""
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, float):
        raise ValueError(f"floats are forbidden (found at {path})")
    if isinstance(obj, int):
        return int(obj)
    if isinstance(obj, str):
        return str(obj)
    if isinstance(obj, Mapping):
        result: dict[str, Any] = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise ValueError(f"object keys must be strings (found at {path})")
            result[str(key)] = _plain(value, f"{path}.{key}")
        return result
    if isinstance(obj, (list, tuple)):
        return [_plain(item, f"{path}[{i}]") for i, item in enumerate(obj)]
    raise ValueError(f"unsupported type {type(obj).__name__} at {path}")


def canonical_bytes(obj: Any) -> bytes:
    """Canonical UTF-8 JSON bytes of ``obj`` (CONTRACT section 5).

    If ``obj`` is a mapping, its top-level ``"signature"`` key is removed first.
    Raises ``ValueError`` on floats/NaN/infinity or non-JSON types anywhere.
    """
    if isinstance(obj, Mapping):
        obj = {k: v for k, v in obj.items() if k != _SIGNATURE_FIELD}
    return json.dumps(
        _plain(obj, "$"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


# --------------------------------------------------------------------------- #
# Section 5: keys, sign, verify
# --------------------------------------------------------------------------- #


def generate_keypair() -> tuple[str, str]:
    """Return ``(private_b64u, public_b64u)``: raw 32-byte keys, unpadded base64url."""
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        Encoding.Raw, PrivateFormat.Raw, NoEncryption()
    )
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return _b64u_encode(private_raw), _b64u_encode(public_raw)


def sign(body: Mapping[str, Any], private_key_b64u: str) -> dict[str, Any]:
    """Return a NEW dict equal to ``body`` plus its Ed25519 ``signature``.

    ``body`` is not mutated. An existing ``"signature"`` key in ``body`` is
    ignored for signing and overwritten in the result. Raises ``ValueError`` for
    a malformed private key or a body containing floats.
    """
    if not isinstance(body, Mapping):
        raise ValueError("body must be a mapping")
    private_key = _load_private_key(private_key_b64u)
    signature = private_key.sign(canonical_bytes(body))
    signed: dict[str, Any] = copy.deepcopy(dict(body))
    signed[_SIGNATURE_FIELD] = _b64u_encode(signature)
    return signed


def verify(signed: Mapping[str, Any], public_key_b64u: str) -> bool:
    """Return True iff ``signed['signature']`` is valid for the body. Never raises."""
    try:
        if not isinstance(signed, Mapping):
            return False
        signature = signed.get(_SIGNATURE_FIELD)
        if not isinstance(signature, str):
            return False
        signature_raw = _b64u_decode(signature)
        if len(signature_raw) != _SIGNATURE_BYTES:
            return False
        public_key = _load_public_key(public_key_b64u)
        public_key.verify(signature_raw, canonical_bytes(signed))
        return True
    except Exception:  # noqa: BLE001 - contract: bad input must yield False
        return False


# --------------------------------------------------------------------------- #
# Section 2: idempotency hash
# --------------------------------------------------------------------------- #


def batch_content_hash(events: Sequence[Mapping[str, Any]]) -> str:
    """sha256 hex of ``canonical_bytes(list(events))``; list order is preserved."""
    if isinstance(events, (str, bytes, bytearray)) or not isinstance(events, Sequence):
        raise ValueError("events must be a sequence of mappings")
    return hashlib.sha256(canonical_bytes(list(events))).hexdigest()