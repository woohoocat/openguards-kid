"""Windows MachineGuid discovery and fingerprint hashing (CONTRACT §7b, AGENT_SPEC §16)."""

from __future__ import annotations

import hashlib

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows CI
    winreg = None  # type: ignore[assignment]

__all__ = [
    "CRYPTOGRAPHY_REG_PATH",
    "MACHINE_GUID_VALUE_NAME",
    "compute_fingerprint_hash",
    "read_machine_guid",
]

CRYPTOGRAPHY_REG_PATH = r"SOFTWARE\Microsoft\Cryptography"
MACHINE_GUID_VALUE_NAME = "MachineGuid"


def read_machine_guid() -> str:
    """Read ``MachineGuid`` from the 64-bit HKLM Cryptography registry key."""
    if winreg is None:
        raise RuntimeError("Windows registry access is only available on Windows")

    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, CRYPTOGRAPHY_REG_PATH, 0, access) as key:
        value, _reg_type = winreg.QueryValueEx(key, MACHINE_GUID_VALUE_NAME)

    if not isinstance(value, str) or not value.strip():
        raise ValueError("MachineGuid registry value is empty or invalid")
    return value.strip()


def compute_fingerprint_hash(machine_guid: str | None = None) -> str:
    """Return the lowercase SHA-256 hex digest of the stripped ``MachineGuid``."""
    raw_guid = read_machine_guid() if machine_guid is None else machine_guid
    if not isinstance(raw_guid, str) or not raw_guid.strip():
        raise ValueError("machine_guid must be a non-empty string")
    return hashlib.sha256(raw_guid.strip().encode("utf-8")).hexdigest().lower()