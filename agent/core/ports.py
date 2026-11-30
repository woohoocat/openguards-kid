"""Ports (Protocols) through which the pure agent core talks to the OS.

Only the pieces needed by the local store are defined here.
"""

from typing import Protocol, runtime_checkable

__all__ = ["NullProtector", "Protector"]


@runtime_checkable
class Protector(Protocol):
    """Reversible protection of small secrets at rest (production: DPAPI machine scope)."""

    def protect(self, data: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


class NullProtector:
    """Identity transform: used in tests and as the default."""

    def protect(self, data: bytes) -> bytes:
        return bytes(data)

    def unprotect(self, blob: bytes) -> bytes:
        return bytes(blob)