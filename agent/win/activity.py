"""Windows implementation of ``ActivitySource`` and protected-process rules (AGENT_SPEC §2, §5)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import logging
import os
import sys
import threading
from collections import OrderedDict
from collections.abc import Collection

from agent.core.ports import ForegroundApp, ProcInfo, SessionInfo

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

__all__ = [
    "DEFAULT_ADMIN_SIDS",
    "DEFAULT_SYSTEM_SIDS",
    "WindowsActivitySource",
    "is_protected_process",
]

logger = logging.getLogger(__name__)

DEFAULT_SYSTEM_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-18",  # LocalSystem
        "S-1-5-19",  # LocalService
        "S-1-5-20",  # NetworkService
    }
)
DEFAULT_ADMIN_SIDS: frozenset[str] = frozenset(
    {
        "S-1-5-32-544",  # BUILTIN\Administrators
    }
)
_SERVICE_SID_PREFIXES: tuple[str, ...] = ("S-1-5-80-", "S-1-5-90-")

# Win32 constants
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_TOKEN_GROUPS = 2
_SE_GROUP_ENABLED = 0x00000004
_WTS_CURRENT_SERVER_HANDLE = wintypes.HANDLE(0)
_WTS_SESSION_INFO_EX = 25
_WTS_ACTIVE = 0
_WTS_SESSIONSTATE_LOCK = 0
_WTS_SESSIONSTATE_UNLOCK = 1
_INVALID_SESSION_ID = 0xFFFFFFFF
_DESKTOP_SWITCHDESKTOP = 0x0100
_UOI_NAME = 2
_TH32CS_SNAPPROCESS = 0x00000002
_INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
_DEFAULT_CACHE_SIZE = 1024


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_USER_STRUCT(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


class _WTSINFOEX_LEVEL1_W(ctypes.Structure):
    _fields_ = [
        ("SessionId", wintypes.ULONG),
        ("SessionState", wintypes.DWORD),
        ("SessionFlags", wintypes.LONG),
        ("WinStationName", wintypes.WCHAR * 33),
        ("UserName", wintypes.WCHAR * 21),
        ("DomainName", wintypes.WCHAR * 18),
        ("LogonTime", ctypes.c_int64),
        ("ConnectTime", ctypes.c_int64),
        ("DisconnectTime", ctypes.c_int64),
        ("LastInputTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("IncomingBytes", wintypes.DWORD),
        ("OutgoingBytes", wintypes.DWORD),
        ("IncomingFrames", wintypes.DWORD),
        ("OutgoingFrames", wintypes.DWORD),
        ("IncomingCompressedBytes", wintypes.DWORD),
        ("OutgoingCompressedBytes", wintypes.DWORD),
    ]


class _WTSINFOEX_DATA(ctypes.Union):
    _fields_ = [
        ("WTSInfoExLevel1", _WTSINFOEX_LEVEL1_W),
    ]


class _WTSINFOEXW(ctypes.Structure):
    _fields_ = [
        ("Level", wintypes.DWORD),
        ("Data", _WTSINFOEX_DATA),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _norm_win_path(path: str) -> str:
    """Normalize a Windows path without relying on host OS path semantics."""
    normalized = path.strip().replace("/", "\\").lower()
    if len(normalized) > 3 and normalized.endswith("\\"):
        normalized = normalized.rstrip("\\")
    return normalized


def _default_own_paths() -> frozenset[str]:
    paths: set[str] = set()
    if getattr(sys, "frozen", False) and sys.executable:
        paths.add(_norm_win_path(sys.executable))
    return frozenset(paths)


def is_protected_process(
    proc: ProcInfo,
    *,
    allowlist_mode: bool,
    own_pids: Collection[int] = (),
    own_paths: Collection[str] = (),
    session_id: int | None = None,
    system_root: str | None = None,
) -> bool:
    """Return True if ``proc`` must never be terminated (AGENT_SPEC §5).

    Protected targets:
    - Kernel/system pseudo-PIDs (<= 4) and the agent's own PIDs
    - Anything running in Session 0
    - ``explorer.exe``
    - Any executable inside ``%SystemRoot%``
    - The agent's own executable paths
    - In allowlist mode, any process not owned by the child user
    """
    if proc.pid <= 4 or proc.pid in own_pids:
        return True
    if session_id == 0:
        return True
    if proc.exe_name.lower() == "explorer.exe":
        return True
    if allowlist_mode and not proc.user_is_child:
        return True

    if proc.path:
        norm_path = _norm_win_path(proc.path)
        root = system_root or os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
        norm_root = _norm_win_path(root)
        if norm_path == norm_root or norm_path.startswith(norm_root + "\\"):
            return True

        protected_bins = {_norm_win_path(p) for p in own_paths} | set(_default_own_paths())
        if norm_path in protected_bins:
            return True

    return False


def _win32_apis() -> tuple[ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL, ctypes.WinDLL] | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    return windll.kernel32, windll.user32, windll.advapi32, windll.wtsapi32


def _pid_session_id(pid: int) -> int | None:
    apis = _win32_apis()
    if apis is None:
        return None
    kernel32, _, _, _ = apis
    sid = wintypes.DWORD(0)
    if not kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(sid)):
        return None
    return int(sid.value)


def _query_process_path(pid: int) -> str | None:
    apis = _win32_apis()
    if apis is None:
        return None
    kernel32, _, _, _ = apis
    handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid))
    if not handle:
        return None
    try:
        buf_len = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(buf_len.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
            return buf.value or None
        return None
    finally:
        kernel32.CloseHandle(handle)


def _sid_ptr_to_str(sid_ptr: ctypes.c_void_p | int) -> str | None:
    apis = _win32_apis()
    if apis is None or not sid_ptr:
        return None
    kernel32, _, advapi32, _ = apis
    str_ptr = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(str_ptr)):
        return None
    try:
        return str_ptr.value
    finally:
        kernel32.LocalFree(str_ptr)


def _query_process_sid_and_admin(pid: int, admin_sids: Collection[str]) -> tuple[str | None, bool]:
    """Return ``(user_sid_str, has_enabled_admin_group)`` for ``pid``."""
    apis = _win32_apis()
    if apis is None:
        return None, False
    kernel32, _, advapi32, _ = apis
    proc_handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid))
    if not proc_handle:
        return None, False
    try:
        token_handle = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(proc_handle, _TOKEN_QUERY, ctypes.byref(token_handle)):
            return None, False
        try:
            needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(token_handle, _TOKEN_USER, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                return None, False
            user_buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(
                token_handle, _TOKEN_USER, user_buf, needed, ctypes.byref(needed)
            ):
                return None, False
            token_user = ctypes.cast(user_buf, ctypes.POINTER(_TOKEN_USER_STRUCT)).contents
            user_sid = _sid_ptr_to_str(token_user.User.Sid)

            is_admin = False
            grp_needed = wintypes.DWORD(0)
            advapi32.GetTokenInformation(
                token_handle, _TOKEN_GROUPS, None, 0, ctypes.byref(grp_needed)
            )
            if grp_needed.value > 0:
                grp_buf = ctypes.create_string_buffer(grp_needed.value)
                if advapi32.GetTokenInformation(
                    token_handle, _TOKEN_GROUPS, grp_buf, grp_needed, ctypes.byref(grp_needed)
                ):
                    group_count = ctypes.cast(grp_buf, ctypes.POINTER(wintypes.DWORD)).contents.value
                    offset = ctypes.sizeof(ctypes.c_void_p)
                    elem_size = ctypes.sizeof(_SID_AND_ATTRIBUTES)
                    base_addr = ctypes.addressof(grp_buf) + offset
                    for idx in range(group_count):
                        entry = _SID_AND_ATTRIBUTES.from_address(base_addr + idx * elem_size)
                        if entry.Attributes & _SE_GROUP_ENABLED:
                            grp_sid = _sid_ptr_to_str(entry.Sid)
                            if grp_sid in admin_sids:
                                is_admin = True
                                break
            return user_sid, is_admin
        finally:
            kernel32.CloseHandle(token_handle)
    finally:
        kernel32.CloseHandle(proc_handle)


def _query_wts_session_info(session_id: int) -> tuple[bool, bool, int | None] | None:
    """Query ``WTSSessionInfoEx`` for ``session_id``.

    Returns ``(active, workstation_locked, idle_sec_or_none)`` or ``None`` if unavailable.
    """
    apis = _win32_apis()
    if apis is None:
        return None
    _, _, _, wtsapi32 = apis
    buf_ptr = ctypes.c_void_p()
    bytes_ret = wintypes.DWORD(0)
    ok = wtsapi32.WTSQuerySessionInformationW(
        _WTS_CURRENT_SERVER_HANDLE,
        wintypes.DWORD(session_id),
        _WTS_SESSION_INFO_EX,
        ctypes.byref(buf_ptr),
        ctypes.byref(bytes_ret),
    )
    if not ok or not buf_ptr.value:
        return None
    try:
        if bytes_ret.value < ctypes.sizeof(_WTSINFOEXW):
            return None
        info = _WTSINFOEXW.from_address(buf_ptr.value)
        if info.Level != 1:
            return None
        lvl1 = info.Data.WTSInfoExLevel1
        active = lvl1.SessionState == _WTS_ACTIVE
        locked = lvl1.SessionFlags == _WTS_SESSIONSTATE_LOCK
        idle: int | None = None
        if lvl1.CurrentTime > 0 and lvl1.LastInputTime > 0:
            delta_100ns = max(0, lvl1.CurrentTime - lvl1.LastInputTime)
            idle = int(delta_100ns // 10_000_000)
        return active, locked, idle
    finally:
        wtsapi32.WTSFreeMemory(buf_ptr)


def _input_desktop_locked() -> bool:
    """Fallback workstation-lock probe using the active input desktop."""
    apis = _win32_apis()
    if apis is None:
        return False
    _, user32, _, _ = apis
    hdesk = user32.OpenInputDesktop(0, False, _DESKTOP_SWITCHDESKTOP)
    if not hdesk:
        return True
    try:
        needed = wintypes.DWORD(0)
        buf = ctypes.create_unicode_buffer(64)
        if user32.GetUserObjectInformationW(
            hdesk, _UOI_NAME, buf, ctypes.sizeof(buf), ctypes.byref(needed)
        ):
            return buf.value.lower() == "winlogon"
        return False
    finally:
        user32.CloseDesktop(hdesk)


def _snapshot_pids() -> list[tuple[int, str]]:
    """Enumerate ``(pid, exe_name)`` via Toolhelp32 snapshot."""
    apis = _win32_apis()
    if apis is None:
        return []
    kernel32, _, _, _ = apis
    snap = kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snap == _INVALID_HANDLE_VALUE or not snap:
        return []
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        out: list[tuple[int, str]] = []
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                if entry.th32ProcessID > 0:
                    out.append((int(entry.th32ProcessID), entry.szExeFile))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
        return out
    finally:
        kernel32.CloseHandle(snap)


class WindowsActivitySource:
    """Concrete Windows implementation of ``ActivitySource``."""

    def __init__(
        self,
        *,
        child_sid: str | None = None,
        system_sids: Collection[str] = DEFAULT_SYSTEM_SIDS,
        admin_sids: Collection[str] = DEFAULT_ADMIN_SIDS,
        own_pids: Collection[int] | None = None,
        own_paths: Collection[str] = (),
        hash_cache_size: int = _DEFAULT_CACHE_SIZE,
    ) -> None:
        if hash_cache_size < 1:
            raise ValueError("hash_cache_size must be >= 1")
        self._child_sid = child_sid
        self._system_sids = frozenset(system_sids)
        self._admin_sids = frozenset(admin_sids)
        self._own_pids = frozenset(own_pids) if own_pids is not None else frozenset({os.getpid()})
        self._own_paths = frozenset(_norm_win_path(p) for p in own_paths) | _default_own_paths()
        self._hash_cache_size = hash_cache_size
        self._hash_cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self._cache_lock = threading.Lock()

    @property
    def own_pids(self) -> frozenset[int]:
        return self._own_pids

    @property
    def own_paths(self) -> frozenset[str]:
        return self._own_paths

    def is_protected(
        self,
        proc: ProcInfo,
        *,
        allowlist_mode: bool,
        session_id: int | None = None,
    ) -> bool:
        """Convenience wrapper around ``is_protected_process`` using this adapter's identity."""
        return is_protected_process(
            proc,
            allowlist_mode=allowlist_mode,
            own_pids=self._own_pids,
            own_paths=self._own_paths,
            session_id=session_id,
        )

    def idle_sec(self) -> int:
        apis = _win32_apis()
        if apis is None:
            return 0
        kernel32, user32, _, _ = apis
        try:
            own_session = _pid_session_id(os.getpid())
            if own_session == 0:
                active_sid = int(kernel32.WTSGetActiveConsoleSessionId())
                if active_sid != _INVALID_SESSION_ID:
                    wts = _query_wts_session_info(active_sid)
                    if wts is not None and wts[2] is not None:
                        return max(0, wts[2])
                return 0

            lii = _LASTINPUTINFO()
            lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
            if not user32.GetLastInputInfo(ctypes.byref(lii)):
                return 0
            kernel32.GetTickCount64.restype = ctypes.c_uint64
            tick64 = int(kernel32.GetTickCount64())
            elapsed_ms = ((tick64 & 0xFFFFFFFF) - int(lii.dwTime)) & 0xFFFFFFFF
            return max(0, elapsed_ms // 1000)
        except Exception as exc:
            logger.debug("idle_sec probe failed: %s", type(exc).__name__)
            return 0

    def session(self) -> SessionInfo:
        apis = _win32_apis()
        if apis is None:
            return SessionInfo(active=False, workstation_locked=True)
        kernel32, _, _, _ = apis
        try:
            active_sid = int(kernel32.WTSGetActiveConsoleSessionId())
            if active_sid == _INVALID_SESSION_ID:
                return SessionInfo(active=False, workstation_locked=True)

            wts = _query_wts_session_info(active_sid)
            if wts is not None:
                active, locked, _ = wts
                return SessionInfo(active=active, workstation_locked=locked)

            own_session = _pid_session_id(os.getpid())
            if own_session != 0:
                locked = _input_desktop_locked()
                return SessionInfo(active=not locked, workstation_locked=locked)
            return SessionInfo(active=True, workstation_locked=False)
        except Exception as exc:
            logger.debug("session probe failed: %s", type(exc).__name__)
            return SessionInfo(active=False, workstation_locked=True)

    def foreground(self) -> ForegroundApp | None:
        apis = _win32_apis()
        if apis is None:
            return None
        _, user32, _, _ = apis
        try:
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return None
            pid_val = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
            pid = int(pid_val.value)
            if pid <= 0:
                return None

            path = _query_process_path(pid)
            exe_name = os.path.basename(path) if path else ""
            if not exe_name and psutil is not None:
                try:
                    exe_name = psutil.Process(pid).name()
                except Exception:
                    return None
            if not exe_name:
                return None
            return ForegroundApp(exe_name=exe_name.lower(), pid=pid, path=path)
        except Exception as exc:
            logger.debug("foreground probe failed: %s", type(exc).__name__)
            return None

    def _classify_user_is_child(self, pid: int, session_id: int | None) -> bool:
        if pid <= 4 or pid in self._own_pids:
            return False
        if session_id is None or session_id == 0:
            return False

        user_sid, has_admin_group = _query_process_sid_and_admin(pid, self._admin_sids)
        if not user_sid:
            return False
        if user_sid in self._system_sids or user_sid.startswith(_SERVICE_SID_PREFIXES):
            return False
        if self._child_sid is not None:
            return user_sid == self._child_sid
        if user_sid in self._admin_sids or user_sid.endswith("-500") or has_admin_group:
            return False
        return True

    def processes(self) -> list[ProcInfo]:
        result: list[ProcInfo] = []
        if psutil is not None:
            try:
                for proc in psutil.process_iter(["pid", "name", "exe"]):
                    try:
                        info = proc.info
                        pid = int(info["pid"])
                        if pid <= 0:
                            continue
                        path: str | None = info.get("exe") or _query_process_path(pid)
                        raw_name: str = info.get("name") or (os.path.basename(path) if path else "")
                        if not raw_name:
                            continue
                        sess_id = _pid_session_id(pid)
                        user_is_child = self._classify_user_is_child(pid, sess_id)
                        result.append(
                            ProcInfo(
                                pid=pid,
                                exe_name=raw_name.lower(),
                                path=path,
                                user_is_child=user_is_child,
                            )
                        )
                    except (psutil.NoSuchProcess, psutil.ZombieProcess):
                        continue
                    except psutil.AccessDenied:
                        continue
                return result
            except Exception as exc:
                logger.debug("psutil process_iter failed: %s", type(exc).__name__)

        for pid, raw_name in _snapshot_pids():
            if not raw_name:
                continue
            path = _query_process_path(pid)
            sess_id = _pid_session_id(pid)
            user_is_child = self._classify_user_is_child(pid, sess_id)
            result.append(
                ProcInfo(
                    pid=pid,
                    exe_name=raw_name.lower(),
                    path=path,
                    user_is_child=user_is_child,
                )
            )
        return result

    def sha256_of(self, path: str) -> str | None:
        if not path:
            return None
        try:
            st = os.stat(path)
            if not os.path.isfile(path):
                return None
            norm = _norm_win_path(os.path.abspath(path))
            cache_key = (norm, st.st_mtime_ns, st.st_size)

            with self._cache_lock:
                cached = self._hash_cache.get(cache_key)
                if cached is not None:
                    self._hash_cache.move_to_end(cache_key)
                    return cached

            digest = hashlib.sha256()
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    digest.update(chunk)
            hex_digest = digest.hexdigest().lower()

            with self._cache_lock:
                self._hash_cache[cache_key] = hex_digest
                self._hash_cache.move_to_end(cache_key)
                while len(self._hash_cache) > self._hash_cache_size:
                    self._hash_cache.popitem(last=False)
            return hex_digest
        except OSError as exc:
            logger.debug("sha256_of failed: %s", type(exc).__name__)
            return None