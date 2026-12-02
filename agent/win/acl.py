"""Windows data directory ACLs and service logging setup (AGENT_SPEC §3, §11; CONTRACT §0)."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path

try:
    import ntsecuritycon
    import win32security
except ImportError:  # pragma: no cover - non-Windows CI
    ntsecuritycon = None  # type: ignore[assignment]
    win32security = None  # type: ignore[assignment]

__all__ = [
    "ADMINISTRATORS_SID",
    "AGENT_DB_FILENAME",
    "APP_DIR_NAME",
    "LOG_DIR_NAME",
    "LOG_FILE_NAME",
    "SYSTEM_SID",
    "USERS_SID",
    "apply_secure_file_acl",
    "configure_service_logging",
    "default_data_dir",
    "ensure_secure_data_dir",
]

APP_DIR_NAME = "OpenGuardKids"
LOG_DIR_NAME = "logs"
LOG_FILE_NAME = "agent.log"
AGENT_DB_FILENAME = "agent.db"

SYSTEM_SID = "S-1-5-18"
ADMINISTRATORS_SID = "S-1-5-32-544"
USERS_SID = "S-1-5-32-545"

_LOG_MAX_BYTES = 5 * 1024 * 1024
_LOG_BACKUP_COUNT = 5
_LOGGER_NAME = "openguardkids.agent"


def default_data_dir() -> Path:
    """Return ``%ProgramData%\\OpenGuardKids``."""
    program_data = os.environ.get("ProgramData") or os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(program_data) / APP_DIR_NAME


def _apply_windows_dacl(target: Path, *, is_directory: bool) -> None:
    """Apply protected DACL: SYSTEM & Administrators Full Control; Users read-only."""
    if win32security is None or ntsecuritycon is None:
        return

    sd = win32security.SECURITY_DESCRIPTOR()
    dacl = win32security.ACL()

    sid_system = win32security.ConvertStringSidToSid(SYSTEM_SID)
    sid_admins = win32security.ConvertStringSidToSid(ADMINISTRATORS_SID)
    sid_users = win32security.ConvertStringSidToSid(USERS_SID)

    full_access = ntsecuritycon.FILE_ALL_ACCESS
    users_access = (
        ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_EXECUTE
        if is_directory
        else ntsecuritycon.FILE_GENERIC_READ
    )

    if is_directory:
        inherit_flags = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit_flags, full_access, sid_system)
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit_flags, full_access, sid_admins)
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit_flags, users_access, sid_users)
    else:
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, full_access, sid_system)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, full_access, sid_admins)
        dacl.AddAccessAllowedAce(win32security.ACL_REVISION, users_access, sid_users)

    sd.SetSecurityDescriptorDacl(1, dacl, 0)
    sec_info = (
        win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION
    )
    win32security.SetFileSecurity(os.fspath(target), sec_info, sd)


def apply_secure_file_acl(
    file_path: Path,
    *,
    acl_applier: Callable[[Path, bool], None] | None = None,
) -> None:
    """Apply restrictive read-only-for-Users DACL to an existing file (e.g., ``agent.db``)."""
    applier = acl_applier if acl_applier is not None else (
        lambda p, is_dir: _apply_windows_dacl(p, is_directory=is_dir)
    )
    applier(file_path, False)


def ensure_secure_data_dir(
    data_dir: Path | None = None,
    *,
    acl_applier: Callable[[Path, bool], None] | None = None,
) -> Path:
    """Create ``data_dir`` and ``data_dir / 'logs'`` and apply protective Windows DACLs."""
    root = data_dir if data_dir is not None else default_data_dir()
    logs_dir = root / LOG_DIR_NAME
    root.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    applier = acl_applier if acl_applier is not None else (
        lambda p, is_dir: _apply_windows_dacl(p, is_directory=is_dir)
    )
    applier(root, True)
    applier(logs_dir, True)

    db_path = root / AGENT_DB_FILENAME
    if db_path.exists():
        applier(db_path, False)

    return root


def configure_service_logging(
    log_dir: Path,
    level: int = logging.INFO,
    *,
    logger_name: str = _LOGGER_NAME,
    max_bytes: int = _LOG_MAX_BYTES,
    backup_count: int = _LOG_BACKUP_COUNT,
) -> logging.Logger:
    """Configure rotating UTF-8 file logging under ``log_dir / 'agent.log'``."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = (log_dir / LOG_FILE_NAME).resolve()

    target_logger = logging.getLogger(logger_name)
    target_logger.setLevel(level)

    for existing in list(target_logger.handlers):
        if isinstance(existing, RotatingFileHandler):
            existing_path = Path(existing.baseFilename).resolve()
            if existing_path == log_file:
                existing.setLevel(level)
                return target_logger

    handler = RotatingFileHandler(
        os.fspath(log_file),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    handler.setLevel(level)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    target_logger.addHandler(handler)
    return target_logger