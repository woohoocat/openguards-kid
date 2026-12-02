"""Windows implementation of ``Enforcer`` (AGENT_SPEC §2, §4.4, §5)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import logging
import os
import threading
from collections.abc import Callable

from agent.core.evaluator import Notice

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = ["WindowsEnforcer"]

logger = logging.getLogger(__name__)

# Win32 constants
_PROCESS_TERMINATE = 0x0001
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259
_ERROR_ACCESS_DENIED = 5
_ERROR_INVALID_PARAMETER = 87
_INVALID_SESSION_ID = 0xFFFFFFFF
_CREATE_NO_WINDOW = 0x08000000
_CREATE_UNICODE_ENVIRONMENT = 0x00000400


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _win32_apis() -> tuple[ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL] | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    return windll.kernel32, windll.user32, windll.advapi32, windll.wtsapi32


def _current_session_id(kernel32: ctypes.WinDLL) -> int | None:
    sid = wintypes.DWORD(0)
    if not kernel32.ProcessIdToSessionId(wintypes.DWORD(os.getpid()), ctypes.byref(sid)):
        return None
    return int(sid.value)


def _lock_active_console_session() -> bool:
    """Lock the workstation either directly (interactive) or via session launch (LocalSystem service)."""
    apis = _win32_apis()
    if apis is None:
        return False
    kernel32, user32, advapi32, wtsapi32 = apis

    if user32.LockWorkStation():
        return True

    # In Session 0 (Windows service running as LocalSystem), LockWorkStation() fails because
    # Session 0 has no interactive window station. Delegate to the active console session.
    if _current_session_id(kernel32) != 0:
        return False

    active_sid = int(kernel32.WTSGetActiveConsoleSessionId())
    if active_sid == _INVALID_SESSION_ID:
        return False

    user_token = wintypes.HANDLE()
    if not wtsapi32.WTSQueryUserToken(wintypes.DWORD(active_sid), ctypes.byref(user_token)):
        return False

    try:
        sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        rundll_path = os.path.join(sys_root, "System32", "rundll32.exe")
        cmd_line = ctypes.create_unicode_buffer(f'"{rundll_path}" user32.dll,LockWorkStation')

        startup = _STARTUPINFOW()
        startup.cb = ctypes.sizeof(_STARTUPINFOW)
        startup.lpDesktop = "winsta0\\default"
        proc_info = _PROCESS_INFORMATION()

        created = advapi32.CreateProcessAsUserW(
            user_token,
            rundll_path,
            cmd_line,
            None,
            None,
            False,
            _CREATE_NO_WINDOW | _CREATE_UNICODE_ENVIRONMENT,
            None,
            None,
            ctypes.byref(startup),
            ctypes.byref(proc_info),
        )
        if not created:
            return False
        kernel32.CloseHandle(proc_info.hThread)
        kernel32.CloseHandle(proc_info.hProcess)
        return True
    finally:
        kernel32.CloseHandle(user_token)


class WindowsEnforcer:
    """Concrete Windows implementation of ``Enforcer``."""

    def __init__(
        self,
        *,
        sink: Callable[[Notice], None] | None = None,
        lock_fn: Callable[[], bool] | None = None,
        kill_fn: Callable[[int], bool] | None = None,
    ) -> None:
        self._sink = sink
        self._sink_lock = threading.Lock()
        self._lock_fn = lock_fn
        self._kill_fn = kill_fn

    def set_sink(self, sink: Callable[[Notice], None] | None) -> None:
        """Attach or detach the IPC notice sink (wired by the IPC server in A5)."""
        with self._sink_lock:
            self._sink = sink

    def lock_workstation(self) -> bool:
        try:
            if self._lock_fn is not None:
                return bool(self._lock_fn())
            return _lock_active_console_session()
        except Exception as exc:
            logger.warning("lock_workstation failed: %s", type(exc).__name__)
            return False

    def kill(self, pid: int) -> bool:
        if pid <= 0:
            return False
        try:
            if self._kill_fn is not None:
                return bool(self._kill_fn(pid))

            apis = _win32_apis()
            if apis is not None:
                kernel32, _, _, _ = apis
                handle = kernel32.OpenProcess(
                    _PROCESS_TERMINATE | _SYNCHRONIZE, False, wintypes.DWORD(pid)
                )
                if not handle:
                    err = int(kernel32.GetLastError())
                    if err == _ERROR_INVALID_PARAMETER:
                        return True
                    if err == _ERROR_ACCESS_DENIED:
                        return False
                else:
                    try:
                        if kernel32.TerminateProcess(handle, 1):
                            kernel32.WaitForSingleObject(handle, 200)
                            return True
                        exit_code = wintypes.DWORD(0)
                        if (
                            kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                            and int(exit_code.value) != _STILL_ACTIVE
                        ):
                            return True
                    finally:
                        kernel32.CloseHandle(handle)

            if psutil is not None:
                try:
                    proc = psutil.Process(pid)
                    proc.kill()
                    return True
                except psutil.NoSuchProcess:
                    return True
                except psutil.Error:
                    return False

            return False
        except Exception as exc:
            logger.warning("kill failed for pid=%d: %s", pid, type(exc).__name__)
            return False

    def notify(self, notice: Notice) -> None:
        with self._sink_lock:
            sink = self._sink
        if sink is None:
            return
        try:
            sink(notice)
        except Exception as exc:
            logger.warning("notify sink failed: %s", type(exc).__name__)