"""Windows DPAPI machine-scope secret protection (AGENT_SPEC §2, §3)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes

__all__ = [
    "CRYPTPROTECT_LOCAL_MACHINE",
    "CRYPTPROTECT_UI_FORBIDDEN",
    "DpapiProtector",
]

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4
_DEFAULT_FLAGS = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _dpapi_apis() -> tuple[ctypes.WinDLL, ctypes.WinDLL]:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise RuntimeError("Windows DPAPI is only available on Windows")
    return windll.crypt32, windll.kernel32


def _make_blob(raw: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_ubyte] | None]:
    if not raw:
        return _DATA_BLOB(0, None), None
    buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
    return _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf


class DpapiProtector:
    """Reversible machine-scope DPAPI protector implementing ``Protector``."""

    def __init__(self, *, flags: int = _DEFAULT_FLAGS) -> None:
        self._flags = int(flags)

    def protect(self, data: bytes) -> bytes:
        raw = bytes(data)
        crypt32, kernel32 = _dpapi_apis()
        in_blob, _keepalive = _make_blob(raw)
        out_blob = _DATA_BLOB()

        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            wintypes.DWORD(self._flags),
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error() or int(kernel32.GetLastError())
            raise OSError(err, f"CryptProtectData failed (winerror={err})")

        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                return b""
            return ctypes.string_at(out_blob.pbData, int(out_blob.cbData))
        finally:
            if out_blob.pbData:
                kernel32.LocalFree(out_blob.pbData)

    def unprotect(self, blob: bytes) -> bytes:
        raw = bytes(blob)
        crypt32, kernel32 = _dpapi_apis()
        in_blob, _keepalive = _make_blob(raw)
        out_blob = _DATA_BLOB()

        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            wintypes.DWORD(self._flags),
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error() or int(kernel32.GetLastError())
            raise OSError(err, f"CryptUnprotectData failed (winerror={err})")

        try:
            if not out_blob.pbData or out_blob.cbData == 0:
                return b""
            return ctypes.string_at(out_blob.pbData, int(out_blob.cbData))
        finally:
            if out_blob.pbData:
                kernel32.LocalFree(out_blob.pbData)