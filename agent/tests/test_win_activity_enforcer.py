"""Unit tests for OS ports and Windows adapters (ports, activity, enforcer)."""

from __future__ import annotations

import builtins
import ctypes
import ctypes.wintypes as wintypes
import dataclasses
import hashlib
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from agent.core.evaluator import Notice
from agent.core.ports import (
    ActivitySource,
    Enforcer,
    ForegroundApp,
    NullProtector,
    ProcInfo,
    Protector,
    SessionInfo,
)
from agent.win import activity as activity_mod
from agent.win import enforcer as enforcer_mod
from agent.win.activity import (
    DEFAULT_ADMIN_SIDS,
    DEFAULT_SYSTEM_SIDS,
    WindowsActivitySource,
    is_protected_process,
)
from agent.win.enforcer import WindowsEnforcer


# --------------------------------------------------------------------------- #
# 1. Protocol conformance & pure core data models
# --------------------------------------------------------------------------- #


def test_adapters_satisfy_runtime_checkable_protocols() -> None:
    source = WindowsActivitySource(own_pids={9999})
    enforcer = WindowsEnforcer()

    assert isinstance(source, ActivitySource)
    assert isinstance(enforcer, Enforcer)
    assert isinstance(NullProtector(), Protector)


def test_port_dataclasses_are_frozen_and_normalize_exe_name() -> None:
    session = SessionInfo(active=True, workstation_locked=False)
    assert dataclasses.is_dataclass(session)
    with pytest.raises(dataclasses.FrozenInstanceError):
        session.active = False  # type: ignore[misc]

    fg = ForegroundApp(exe_name="ChRoMe.EXE", pid=1234, path=r"C:\Program Files\Chrome\chrome.exe")
    assert dataclasses.is_dataclass(fg)
    assert fg.exe_name == "chrome.exe"
    assert not hasattr(fg, "title")
    assert not hasattr(fg, "window_title")
    with pytest.raises(dataclasses.FrozenInstanceError):
        fg.pid = 5678  # type: ignore[misc]

    proc = ProcInfo(pid=4321, exe_name="Game.EXE", path=r"C:\Users\Kid\Game.exe", user_is_child=True)
    assert dataclasses.is_dataclass(proc)
    assert proc.exe_name == "game.exe"
    with pytest.raises(dataclasses.FrozenInstanceError):
        proc.user_is_child = False  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# 2. SHA-256 computation & cache invalidation
# --------------------------------------------------------------------------- #


def test_sha256_of_computes_lowercase_hex_and_caches_by_stat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "sample.exe"
    payload = b"MZ-test-binary-payload-v1"
    target.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest().lower()

    src = WindowsActivitySource(hash_cache_size=4)
    open_calls = 0
    real_open = builtins.open

    def counting_open(file: object, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        nonlocal open_calls
        if os.fspath(file) == os.fspath(target):  # type: ignore[arg-type]
            open_calls += 1
        return real_open(file, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(builtins, "open", counting_open)

    first = src.sha256_of(str(target))
    second = src.sha256_of(str(target))

    assert first == expected
    assert len(first or "") == 64
    assert first == first.lower()
    assert second == expected
    assert open_calls == 1


def test_sha256_of_recomputes_on_content_or_mtime_change_and_evicts_lru(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "app.exe"
    target.write_bytes(b"version-1")
    src = WindowsActivitySource(hash_cache_size=2)

    h1 = src.sha256_of(str(target))
    assert h1 == hashlib.sha256(b"version-1").hexdigest()

    # Content + size change invalidates cache entry.
    target.write_bytes(b"version-2-longer")
    h2 = src.sha256_of(str(target))
    assert h2 == hashlib.sha256(b"version-2-longer").hexdigest()
    assert h2 != h1

    # Same size, changed mtime_ns forces re-read.
    st = target.stat()
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
    open_calls = 0
    real_open = builtins.open

    def counting_open(file: object, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        nonlocal open_calls
        if os.fspath(file) == os.fspath(target):  # type: ignore[arg-type]
            open_calls += 1
        return real_open(file, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(builtins, "open", counting_open)
    h3 = src.sha256_of(str(target))
    assert h3 == h2
    assert open_calls == 1

    # Bounded LRU cache evicts oldest entry beyond hash_cache_size=2.
    f_a = tmp_path / "a.exe"
    f_b = tmp_path / "b.exe"
    f_c = tmp_path / "c.exe"
    f_a.write_bytes(b"a")
    f_b.write_bytes(b"b")
    f_c.write_bytes(b"c")
    assert src.sha256_of(str(f_a)) == hashlib.sha256(b"a").hexdigest()
    assert src.sha256_of(str(f_b)) == hashlib.sha256(b"b").hexdigest()
    assert src.sha256_of(str(f_c)) == hashlib.sha256(b"c").hexdigest()
    assert len(src._hash_cache) == 2


def test_sha256_of_handles_missing_and_unreadable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = WindowsActivitySource()

    assert src.sha256_of("") is None
    assert src.sha256_of(str(tmp_path / "does_not_exist.exe")) is None
    assert src.sha256_of(str(tmp_path)) is None

    locked_file = tmp_path / "locked.exe"
    locked_file.write_bytes(b"secret")

    def deny_open(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        raise PermissionError("access denied")

    monkeypatch.setattr(builtins, "open", deny_open)
    assert src.sha256_of(str(locked_file)) is None


# --------------------------------------------------------------------------- #
# 3. Protected process rules (AGENT_SPEC §5)
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "path",
    [
        r"C:\Windows\System32\cmd.exe",
        r"c:\windows\notepad.exe",
        r"C:/WINDOWS/SysWOW64/rundll32.exe",
    ],
)
def test_is_protected_process_protects_system_root_case_insensitive(path: str) -> None:
    proc = ProcInfo(pid=2200, exe_name="cmd.exe", path=path, user_is_child=True)
    assert is_protected_process(proc, allowlist_mode=False, system_root=r"C:\Windows") is True


def test_is_protected_process_protects_session_0_and_kernel_pids() -> None:
    idle_proc = ProcInfo(pid=0, exe_name="System Idle Process", path=None, user_is_child=False)
    sys_proc = ProcInfo(pid=4, exe_name="System", path=None, user_is_child=False)
    svc_proc = ProcInfo(
        pid=880, exe_name="svchost.exe", path=r"D:\Custom\svchost.exe", user_is_child=True
    )

    assert is_protected_process(idle_proc, allowlist_mode=False) is True
    assert is_protected_process(sys_proc, allowlist_mode=False) is True
    assert is_protected_process(svc_proc, allowlist_mode=False, session_id=0) is True


@pytest.mark.parametrize("exe", ["explorer.exe", "EXPLORER.EXE", "Explorer.Exe"])
def test_is_protected_process_protects_explorer_case_insensitive(exe: str) -> None:
    proc = ProcInfo(pid=3100, exe_name=exe, path=r"D:\Shell\explorer.exe", user_is_child=True)
    assert is_protected_process(proc, allowlist_mode=False) is True


def test_is_protected_process_protects_own_pids_and_own_binaries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    by_pid = ProcInfo(pid=7777, exe_name="python.exe", path=r"C:\Python311\python.exe", user_is_child=True)
    assert is_protected_process(by_pid, allowlist_mode=False, own_pids={7777}) is True

    by_path = ProcInfo(
        pid=8888,
        exe_name="openguardkids-service.exe",
        path=r"C:\Program Files\OpenGuardKids\OpenGuardKids-Service.exe",
        user_is_child=True,
    )
    assert (
        is_protected_process(
            by_path,
            allowlist_mode=False,
            own_paths=[r"c:\program files\openguardkids\openguardkids-service.exe"],
        )
        is True
    )

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", r"C:\Program Files\OpenGuardKids\tray.exe")
    frozen_proc = ProcInfo(
        pid=9999,
        exe_name="tray.exe",
        path=r"c:\program files\openguardkids\tray.exe",
        user_is_child=True,
    )
    assert is_protected_process(frozen_proc, allowlist_mode=False) is True


def test_is_protected_process_allowlist_vs_blocklist_and_child_game() -> None:
    non_child_app = ProcInfo(
        pid=4500,
        exe_name="parent_tool.exe",
        path=r"C:\Tools\parent_tool.exe",
        user_is_child=False,
    )
    assert is_protected_process(non_child_app, allowlist_mode=True) is True
    assert is_protected_process(non_child_app, allowlist_mode=False) is False

    child_game = ProcInfo(
        pid=4600,
        exe_name="game.exe",
        path=r"C:\Users\Kid\Games\game.exe",
        user_is_child=True,
    )
    assert is_protected_process(child_game, allowlist_mode=False, system_root=r"C:\Windows") is False
    assert is_protected_process(child_game, allowlist_mode=True, system_root=r"C:\Windows") is False


# --------------------------------------------------------------------------- #
# 4. Idle, Session, Foreground & Process Enumeration
# --------------------------------------------------------------------------- #


def _make_win32_mocks(
    *,
    own_session: int = 1,
    active_console_session: int = 1,
    last_input_ok: bool = True,
    last_input_tick: int = 10_000,
    tick_count_64: int = 25_500,
    foreground_hwnd: int = 0x1020,
    foreground_pid: int = 5120,
) -> tuple[MagicMock, MagicMock, MagicMock, MagicMock]:
    kernel32 = MagicMock()
    user32 = MagicMock()
    advapi32 = MagicMock()
    wtsapi32 = MagicMock()

    def fake_pid_to_session(pid: wintypes.DWORD, out_sid: object) -> int:
        ctypes.cast(out_sid, ctypes.POINTER(wintypes.DWORD)).contents.value = own_session
        return 1

    kernel32.ProcessIdToSessionId.side_effect = fake_pid_to_session
    kernel32.WTSGetActiveConsoleSessionId.return_value = active_console_session
    kernel32.GetTickCount64.return_value = tick_count_64

    def fake_get_last_input(lii_ptr: object) -> int:
        if not last_input_ok:
            return 0
        lii = ctypes.cast(lii_ptr, ctypes.POINTER(activity_mod._LASTINPUTINFO)).contents
        lii.dwTime = last_input_tick
        return 1

    user32.GetLastInputInfo.side_effect = fake_get_last_input
    user32.GetForegroundWindow.return_value = foreground_hwnd

    def fake_get_window_thread_pid(hwnd: object, out_pid: object) -> int:
        ctypes.cast(out_pid, ctypes.POINTER(wintypes.DWORD)).contents.value = foreground_pid
        return 1

    user32.GetWindowThreadProcessId.side_effect = fake_get_window_thread_pid
    return kernel32, user32, advapi32, wtsapi32


def test_idle_sec_computes_elapsed_seconds_and_handles_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apis = _make_win32_mocks(own_session=1, last_input_ok=True, last_input_tick=10_000, tick_count_64=25_900)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: apis)

    src = WindowsActivitySource()
    assert src.idle_sec() == 15

    # API failure returns 0 gracefully.
    fail_apis = _make_win32_mocks(own_session=1, last_input_ok=False)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: fail_apis)
    assert src.idle_sec() == 0

    # Session 0 service uses WTS session idle delta.
    svc_apis = _make_win32_mocks(own_session=0, active_console_session=2)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: svc_apis)
    monkeypatch.setattr(activity_mod, "_query_wts_session_info", lambda sid: (True, False, 42))
    assert src.idle_sec() == 42


def test_session_reports_active_locked_and_disconnected_states(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = WindowsActivitySource()

    # Active & unlocked console session
    apis = _make_win32_mocks(own_session=0, active_console_session=1)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: apis)
    monkeypatch.setattr(activity_mod, "_query_wts_session_info", lambda sid: (True, False, 0))
    assert src.session() == SessionInfo(active=True, workstation_locked=False)

    # Workstation locked
    monkeypatch.setattr(activity_mod, "_query_wts_session_info", lambda sid: (True, True, 120))
    assert src.session() == SessionInfo(active=True, workstation_locked=True)

    # No active console session (0xFFFFFFFF)
    disconnected_apis = _make_win32_mocks(own_session=0, active_console_session=0xFFFFFFFF)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: disconnected_apis)
    assert src.session() == SessionInfo(active=False, workstation_locked=True)


def test_foreground_normalizes_exe_name_and_never_reads_window_title(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apis = _make_win32_mocks(foreground_hwnd=0xABCD, foreground_pid=5120)
    _, user32, _, _ = apis
    user32.GetWindowTextW.side_effect = AssertionError("Window titles must never be read")
    user32.GetWindowTextLengthW.side_effect = AssertionError("Window titles must never be read")

    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: apis)
    monkeypatch.setattr(
        activity_mod,
        "_query_process_path",
        lambda pid: r"C:\Program Files\Mozilla Firefox\FireFox.EXE" if pid == 5120 else None,
    )

    src = WindowsActivitySource()
    fg = src.foreground()
    assert fg == ForegroundApp(
        exe_name="firefox.exe",
        pid=5120,
        path=r"C:\Program Files\Mozilla Firefox\FireFox.EXE",
    )
    user32.GetWindowTextW.assert_not_called()
    user32.GetWindowTextLengthW.assert_not_called()

    # No foreground window -> None
    no_fg_apis = _make_win32_mocks(foreground_hwnd=0, foreground_pid=0)
    monkeypatch.setattr(activity_mod, "_win32_apis", lambda: no_fg_apis)
    assert src.foreground() is None


def test_processes_classifies_user_is_child_default_and_explicit_child_sid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    child_sid = "S-1-5-21-1000-2000-3000-1001"
    other_user_sid = "S-1-5-21-1000-2000-3000-1002"
    builtin_admin_rid_sid = "S-1-5-21-1000-2000-3000-500"

    fake_procs = [
        SimpleNamespace(info={"pid": 500, "name": "services.exe", "exe": r"C:\Windows\System32\services.exe"}),
        SimpleNamespace(info={"pid": 600, "name": "svchost.exe", "exe": r"C:\Windows\System32\svchost.exe"}),
        SimpleNamespace(info={"pid": 700, "name": "admin_elevated.exe", "exe": r"C:\Tools\admin.exe"}),
        SimpleNamespace(info={"pid": 750, "name": "builtin_admin.exe", "exe": r"C:\Tools\badmin.exe"}),
        SimpleNamespace(info={"pid": 800, "name": "RobloxPlayerBeta.EXE", "exe": r"C:\Users\Kid\Roblox.exe"}),
        SimpleNamespace(info={"pid": 900, "name": "SiblingApp.EXE", "exe": r"C:\Users\Sibling\App.exe"}),
    ]

    fake_psutil = SimpleNamespace(
        NoSuchProcess=RuntimeError,
        ZombieProcess=LookupError,
        AccessDenied=PermissionError,
        process_iter=lambda attrs: iter(fake_procs),
    )
    monkeypatch.setattr(activity_mod, "psutil", fake_psutil)

    sessions = {500: 0, 600: 1, 700: 1, 750: 1, 800: 1, 900: 1}
    sids_and_admin = {
        500: ("S-1-5-18", False),
        600: ("S-1-5-20", False),
        700: (other_user_sid, True),  # member of BUILTIN\Administrators
        750: (builtin_admin_rid_sid, False),  # -500 built-in Administrator RID
        800: (child_sid, False),
        900: (other_user_sid, False),
    }

    monkeypatch.setattr(activity_mod, "_pid_session_id", lambda pid: sessions.get(pid))
    monkeypatch.setattr(
        activity_mod,
        "_query_process_sid_and_admin",
        lambda pid, admin_sids: sids_and_admin.get(pid, (None, False)),
    )

    # 1. Default mode (child_sid=None): any non-Session-0, non-system, non-admin interactive user is child.
    default_src = WindowsActivitySource(
        system_sids=DEFAULT_SYSTEM_SIDS,
        admin_sids=DEFAULT_ADMIN_SIDS,
        own_pids={9999},
    )
    by_pid_default = {p.pid: p for p in default_src.processes()}
    assert by_pid_default[500].user_is_child is False
    assert by_pid_default[600].user_is_child is False
    assert by_pid_default[700].user_is_child is False
    assert by_pid_default[750].user_is_child is False
    assert by_pid_default[800].user_is_child is True
    assert by_pid_default[800].exe_name == "robloxplayerbeta.exe"
    assert by_pid_default[900].user_is_child is True

    # 2. Explicit child_sid mode: only matching child_sid is True.
    explicit_src = WindowsActivitySource(child_sid=child_sid, own_pids={9999})
    by_pid_explicit = {p.pid: p for p in explicit_src.processes()}
    assert by_pid_explicit[800].user_is_child is True
    assert by_pid_explicit[900].user_is_child is False


# --------------------------------------------------------------------------- #
# 5. Enforcer actions (lock_workstation, kill, notify)
# --------------------------------------------------------------------------- #


def test_enforcer_lock_workstation_calls_win32_and_handles_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kernel32 = MagicMock()
    user32 = MagicMock()
    advapi32 = MagicMock()
    wtsapi32 = MagicMock()

    def non_zero_session(pid: wintypes.DWORD, out_sid: object) -> int:
        ctypes.cast(out_sid, ctypes.POINTER(wintypes.DWORD)).contents.value = 1
        return 1

    kernel32.ProcessIdToSessionId.side_effect = non_zero_session
    user32.LockWorkStation.return_value = 1

    monkeypatch.setattr(enforcer_mod, "_win32_apis", lambda: (kernel32, user32, advapi32, wtsapi32))

    enforcer = WindowsEnforcer()
    assert enforcer.lock_workstation() is True
    user32.LockWorkStation.assert_called_once()

    # Failure returns False without raising.
    user32.LockWorkStation.return_value = 0
    assert enforcer.lock_workstation() is False


def test_enforcer_kill_handles_success_already_exited_and_access_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kernel32 = MagicMock()
    user32 = MagicMock()
    advapi32 = MagicMock()
    wtsapi32 = MagicMock()
    monkeypatch.setattr(enforcer_mod, "_win32_apis", lambda: (kernel32, user32, advapi32, wtsapi32))
    monkeypatch.setattr(enforcer_mod, "psutil", None)

    enforcer = WindowsEnforcer()

    # Invalid PIDs return False safely.
    assert enforcer.kill(0) is False
    assert enforcer.kill(-5) is False

    # Active process terminated via TerminateProcess -> True.
    kernel32.OpenProcess.return_value = 0x1234
    kernel32.TerminateProcess.return_value = 1
    assert enforcer.kill(4444) is True
    kernel32.TerminateProcess.assert_called_with(0x1234, 1)
    kernel32.CloseHandle.assert_called_with(0x1234)

    # Process already exited (ERROR_INVALID_PARAMETER = 87) -> True.
    kernel32.OpenProcess.return_value = 0
    kernel32.GetLastError.return_value = enforcer_mod._ERROR_INVALID_PARAMETER
    assert enforcer.kill(4445) is True

    # Access denied (ERROR_ACCESS_DENIED = 5) -> False without raising.
    kernel32.OpenProcess.return_value = 0
    kernel32.GetLastError.return_value = enforcer_mod._ERROR_ACCESS_DENIED
    assert enforcer.kill(4446) is False


def test_enforcer_notify_forwards_to_sink_and_is_safe_when_unset() -> None:
    notice = Notice(kind="blocked_app", reason="rule", value=None)

    # Unset sink is a safe no-op.
    enforcer = WindowsEnforcer(sink=None)
    enforcer.notify(notice)

    # Attached sink receives Notice.
    received: list[Notice] = []
    enforcer.set_sink(received.append)
    enforcer.notify(notice)
    assert received == [notice]

    # Raising sink is caught cleanly without propagating.
    def broken_sink(_notice: Notice) -> None:
        raise RuntimeError("pipe disconnected")

    enforcer.set_sink(broken_sink)
    enforcer.notify(notice)