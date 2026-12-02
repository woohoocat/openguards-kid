"""Agent config loader and SPKI-pinned TLS helpers (AGENT_SPEC §21, CONTRACT §7S5)."""

from __future__ import annotations

import hashlib
import json
import re
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

__all__ = [
    "AgentConfig",
    "PinnedHTTPTransport",
    "build_pinned_http_client",
    "build_pinned_ssl_context",
    "load_agent_config",
    "spki_sha256_from_der",
    "verify_peer_spki",
    "verify_spki_pins",
]

_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def _validate_pins(pins: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for raw_pin in pins:
        if not isinstance(raw_pin, str) or not _SHA256_HEX_RE.fullmatch(raw_pin):
            raise ValueError(f"Invalid SPKI pin (expected 64 lowercase hex chars): {raw_pin!r}")
        normalized.append(raw_pin)
    return tuple(normalized)


@dataclass(frozen=True)
class AgentConfig:
    """Installer-provisioned bootstrap configuration from ``config.json``."""

    server_url: str
    ca_file: str | None = None
    pins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.server_url, str) or not self.server_url.strip():
            raise ValueError("server_url must be a non-empty string")
        object.__setattr__(self, "server_url", self.server_url.strip().rstrip("/"))

        if self.ca_file is not None:
            if not isinstance(self.ca_file, str) or not self.ca_file.strip():
                raise ValueError("ca_file must be a non-empty string or null")
            object.__setattr__(self, "ca_file", self.ca_file.strip())

        object.__setattr__(self, "pins", _validate_pins(self.pins))


def load_agent_config(config_path: Path) -> AgentConfig:
    """Load and validate ``config.json`` written by the installer."""
    raw_text = config_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    if not isinstance(data, dict):
        raise ValueError("config.json root must be a JSON object")

    server_url = data.get("server_url")
    if not isinstance(server_url, str) or not server_url.strip():
        raise ValueError("config.json requires a non-empty string 'server_url'")

    ca_file = data.get("ca_file")
    if ca_file is not None and (not isinstance(ca_file, str) or not ca_file.strip()):
        raise ValueError("config.json 'ca_file' must be a non-empty string or null")

    raw_pins = data.get("pins", [])
    if raw_pins is None:
        raw_pins = []
    if not isinstance(raw_pins, list):
        raise ValueError("config.json 'pins' must be a list of hex strings")

    return AgentConfig(
        server_url=server_url,
        ca_file=ca_file,
        pins=_validate_pins(raw_pins),
    )


def spki_sha256_from_der(der_cert: bytes) -> str:
    """Compute lowercase SHA-256 hex digest of the leaf certificate's DER SPKI."""
    if not der_cert:
        raise ValueError("der_cert must be non-empty bytes")
    cert = x509.load_der_x509_certificate(der_cert)
    spki_der = cert.public_key().public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest().lower()


def verify_spki_pins(der_cert: bytes, pins: Sequence[str]) -> bool:
    """Return True if ``pins`` is empty or ``der_cert`` SPKI SHA-256 matches one of ``pins``."""
    validated = _validate_pins(pins)
    if not validated:
        return True
    digest = spki_sha256_from_der(der_cert)
    return digest in validated


def _extract_peer_der_cert(peer: Any) -> bytes | None:
    if peer is None:
        return None
    if isinstance(peer, (bytes, bytearray)):
        return bytes(peer)
    getpeercert = getattr(peer, "getpeercert", None)
    if callable(getpeercert):
        der = getpeercert(binary_form=True)
        return bytes(der) if der else None
    get_extra_info = getattr(peer, "get_extra_info", None)
    if callable(get_extra_info):
        ssl_obj = get_extra_info("ssl_object")
        if ssl_obj is not None:
            return _extract_peer_der_cert(ssl_obj)
    sock = getattr(peer, "socket", None)
    if sock is not None and sock is not peer:
        return _extract_peer_der_cert(sock)
    return None


def verify_peer_spki(peer: Any, pins: Sequence[str]) -> None:
    """Verify the peer leaf certificate's SPKI against ``pins``; raise on mismatch."""
    validated = _validate_pins(pins)
    if not validated:
        return
    der_cert = _extract_peer_der_cert(peer)
    if not der_cert:
        raise ssl.SSLCertVerificationError("Unable to inspect peer leaf certificate for SPKI pinning")
    if not verify_spki_pins(der_cert, validated):
        raise ssl.SSLCertVerificationError("Leaf certificate SPKI did not match any configured pin")


def build_pinned_ssl_context(
    ca_file: str | None,
    pins: Sequence[str] = (),
) -> ssl.SSLContext:
    """Create a TLS 1.2+ ``ssl.SSLContext`` trusting ``ca_file`` and validating ``pins``."""
    _validate_pins(pins)
    ctx = ssl.create_default_context(cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


if httpx is not None:

    class PinnedHTTPTransport(httpx.HTTPTransport):
        """``httpx.HTTPTransport`` enforcing leaf SPKI pinning on every TLS connection."""

        def __init__(
            self,
            *,
            ca_file: str | None = None,
            pins: Sequence[str] = (),
            ssl_context: ssl.SSLContext | None = None,
            **kwargs: Any,
        ) -> None:
            self._pins = _validate_pins(pins)
            ctx = ssl_context or build_pinned_ssl_context(ca_file, self._pins)
            super().__init__(verify=ctx, **kwargs)

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            response = super().handle_request(request)
            if self._pins and request.url.scheme == "https":
                stream = response.extensions.get("network_stream")
                try:
                    verify_peer_spki(stream, self._pins)
                except Exception:
                    response.close()
                    raise
            return response

else:  # pragma: no cover

    class PinnedHTTPTransport:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise RuntimeError("httpx is required for PinnedHTTPTransport")


def build_pinned_http_client(
    config: AgentConfig,
    *,
    timeout: float = 15.0,
    ssl_context: ssl.SSLContext | None = None,
) -> Any:
    """Build an ``httpx.Client`` configured with ``config.server_url``, CA trust, and SPKI pins."""
    if httpx is None:
        raise RuntimeError("httpx is required for build_pinned_http_client")
    transport = PinnedHTTPTransport(
        ca_file=config.ca_file,
        pins=config.pins,
        ssl_context=ssl_context,
    )
    return httpx.Client(
        base_url=config.server_url,
        transport=transport,
        timeout=timeout,
    )