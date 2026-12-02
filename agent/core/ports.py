"""Ports (Protocols) and OS-boundary data models for the pure agent core.

Must remain 100% pure Python (stdlib + ``agent.core.evaluator.Notice`` only) with
zero Windows or third-party OS imports.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from agent.core.evaluator import Notice

__all__ = [
    "ActivitySource",
    "Enforcer",
    "ForegroundApp",
    "NullProtector",
    "ProcInfo",
    "Protector",
    "SessionInfo",
]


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


@dataclass(frozen=True)
class SessionInfo:
    """Interactive user session and workstation lock state."""

    active: bool
    workstation_locked: bool


@dataclass(frozen=True)
class ForegroundApp:
    """Currently focused desktop application (metadata only; never window titles)."""

    exe_name: str
    pid: int
    path: str | None

    def __post_init__(self) -> None:
        object.__setattr__(self, "exe_name", self.exe_name.lower())


@dataclass(frozen=True)
class ProcInfo:
    """Running process snapshot for app enforcement."""

    pid: int
    exe_name: str
    path: str | None
    user_is_child: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "exe_name", self.exe_name.lower())


@runtime_checkable
class ActivitySource(Protocol):
    """Read-only OS telemetry port for idle time, session, foreground, and processes."""

    def idle_sec(self) -> int: ...

    def session(self) -> SessionInfo: ...

    def foreground(self) -> ForegroundApp | None: ...

    def processes(self) -> list[ProcInfo]: ...

    def sha256_of(self, path: str) -> str | None: ...


@runtime_checkable
class Enforcer(Protocol):
    """OS enforcement port for workstation locking, process termination, and tray notices."""

    def lock_workstation(self) -> bool: ...

    def kill(self, pid: int) -> bool: ...

    def notify(self, notice: Notice) -> None: ...