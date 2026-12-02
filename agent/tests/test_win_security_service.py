"""Unit tests for Windows security primitives, TLS pinning, and service lifecycle."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import datetime as dt
import hashlib
import json
import logging
import ssl
import threading
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from agent.core.ports import Protector
from agent.service import win_service as win_service_mod
from agent.service.win_service import (
    SERVICE_NAME,
    OpenGuardKidsService,
    ServiceRunner,
    run_console,
)
from agent.win import acl as acl_mod
from agent.win import dpapi as dpapi_mod
from agent.win import machine as machine_mod
from agent.win.acl import (
    ADMINISTRATORS_SID,
    SYSTEM_SID,
    USERS_SID,
    configure_service_logging,
    default_data_dir,
    ensure_secure_data_dir,
)
from agent.win.dpapi import (
    CRYPTPROTECT_LOCAL_MACHINE,
    CRYPTPROTECT_UI_FORBIDDEN,
    DpapiProtector,
)
from agent.win.machine import (
    CRYPTOGRAPHY_REG_PATH,
    MACHINE_GUID_VALUE_NAME,
    compute_fingerprint_hash,
    read_machine_guid,
)
from agent.win.tls import (
    AgentConfig,
    build_pinned_ssl_context,
    load_agent_config,
    spki_sha256_from_der,
    verify_peer_spki,
    verify_spki_pins,
)


def _generate_ephemeral_self_signed_cert(common_name: str) -> tuple[bytes, bytes, str]:
    """Generate an ephemeral self-signed X.509 cert in-memory; return (der, pem, spki_sha256)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(Encoding.DER)
    pem = cert.public_bytes(Encoding.PEM)
    spki_der = cert.public_key().public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
    spki_hex = hashlib.sha256(spki_der).hexdigest().lower()
    return der, pem, spki_hex


# --------------------------------------------------------------------------- #
# 1. DpapiProtector (agent/win/dpapi.py)
# --------------------------------------------------------------------------- #


def test_dpapi_protector_protocol_and_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    protector = DpapiProtector()
    assert isinstance(protector, Protector)
    assert (CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN) == 0x5

    crypt32 = MagicMock()
    kernel32 = MagicMock()
    allocated_buffers: list[ctypes.Array[ctypes.c_ubyte]] = []
    seen_flags: list[int] = []

    def fake_protect(
        in_blob_ptr: object,
        _desc: object,
        _entropy: object,
        _reserved: object,
        _prompt: object,
        flags: wintypes.DWORD,
        out_blob_ptr: object,
    ) -> int:
        seen_flags.append(int(flags.value))
        in_blob = ctypes.cast(in_blob_ptr, ctypes.POINTER(dpapi_mod._DATA_BLOB)).contents
        plaintext = ctypes.string_at(in_blob.pbData, int(in_blob.cbData)) if in_blob.cbData else b""
        ciphertext = b"DPAPI:" + plaintext[::-1]

        out_buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
        allocated_buffers.append(out_buf)
        out_blob = ctypes.cast(out_blob_ptr, ctypes.POINTER(dpapi_mod._DATA_BLOB)).contents
        out_blob.cbData = len(ciphertext)
        out_blob.pbData = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    def fake_unprotect(
        in_blob_ptr: object,
        _desc: object,
        _entropy: object,
        _reserved: object,
        _prompt: object,
        flags: wintypes.DWORD,
        out_blob_ptr: object,
    ) -> int:
        seen_flags.append(int(flags.value))
        in_blob = ctypes.cast(in_blob_ptr, ctypes.POINTER(dpapi_mod._DATA_BLOB)).contents
        ciphertext = ctypes.string_at(in_blob.pbData, int(in_blob.cbData)) if in_blob.cbData else b""
        assert ciphertext.startswith(b"DPAPI:")
        plaintext = ciphertext[len(b"DPAPI:") :][::-1]

        out_buf = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext)
        allocated_buffers.append(out_buf)
        out_blob = ctypes.cast(out_blob_ptr, ctypes.POINTER(dpapi_mod._DATA_BLOB)).contents
        out_blob.cbData = len(plaintext)
        out_blob.pbData = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    crypt32.CryptProtectData.side_effect = fake_protect
    crypt32.CryptUnprotectData.side_effect = fake_unprotect
    monkeypatch.setattr(dpapi_mod, "_dpapi_apis", lambda: (crypt32, kernel32))

    secret = b'{"access_token":"tok_abc","refresh_token":"ref_xyz"}'
    protected = protector.protect(secret)
    assert protected != secret
    restored = protector.unprotect(protected)

    assert restored == secret
    assert seen_flags == [0x5, 0x5]
    assert kernel32.LocalFree.call_count == 2


def test_dpapi_protector_frees_buffer_on_exception_and_raises_on_win32_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    crypt32 = MagicMock()
    kernel32 = MagicMock()
    monkeypatch.setattr(dpapi_mod, "_dpapi_apis", lambda: (crypt32, kernel32))

    # Even if reading out_blob fails mid-try, LocalFree must still execute.
    out_buf = (ctypes.c_ubyte * 4).from_buffer_copy(b"test")

    def fake_protect_alloc(
        _in_ptr: object,
        _desc: object,
        _entropy: object,
        _reserved: object,
        _prompt: object,
        _flags: object,
        out_blob_ptr: object,
    ) -> int:
        out_blob = ctypes.cast(out_blob_ptr, ctypes.POINTER(dpapi_mod._DATA_BLOB)).contents
        out_blob.cbData = 4
        out_blob.pbData = ctypes.cast(out_buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    crypt32.CryptProtectData.side_effect = fake_protect_alloc
    monkeypatch.setattr(
        ctypes, "string_at", MagicMock(side_effect=RuntimeError("copy failure"))
    )

    protector = DpapiProtector()
    with pytest.raises(RuntimeError, match="copy failure"):
        protector.protect(b"data")
    assert kernel32.LocalFree.call_count == 1

    # Win32 API failure (return 0) raises OSError cleanly.
    crypt32.CryptProtectData.side_effect = None
    crypt32.CryptProtectData.return_value = 0
    crypt32.CryptUnprotectData.return_value = 0
    kernel32.GetLastError.return_value = 13

    with pytest.raises(OSError, match="CryptProtectData failed"):
        protector.protect(b"data")
    with pytest.raises(OSError, match="CryptUnprotectData failed"):
        protector.unprotect(b"blob")


# --------------------------------------------------------------------------- #
# 2. MachineGuid & Fingerprint (agent/win/machine.py)
# --------------------------------------------------------------------------- #


def test_compute_fingerprint_hash_strips_and_matches_sha256() -> None:
    guid = "  12345678-1234-4123-8123-123456789ABC  "
    expected = hashlib.sha256(b"12345678-1234-4123-8123-123456789ABC").hexdigest().lower()

    digest = compute_fingerprint_hash(guid)
    assert digest == expected
    assert len(digest) == 64
    assert digest == digest.lower()

    with pytest.raises(ValueError):
        compute_fingerprint_hash("   ")


def test_read_machine_guid_queries_64bit_hklm_cryptography_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opened_calls: list[tuple[object, str, int, int]] = []
    queried_values: list[str] = []

    class FakeKeyContext:
        def __enter__(self) -> "FakeKeyContext":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_open_key(hive: object, subkey: str, reserved: int, access: int) -> FakeKeyContext:
        opened_calls.append((hive, subkey, reserved, access))
        return FakeKeyContext()

    def fake_query_value_ex(_key: object, value_name: str) -> tuple[str, int]:
        queried_values.append(value_name)
        return ("  a1b2c3d4-e5f6-7890-abcd-ef1234567890\n", 1)

    fake_winreg = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE="HKLM_SENTINEL",
        KEY_READ=0x20019,
        KEY_WOW64_64KEY=0x0100,
        OpenKey=fake_open_key,
        QueryValueEx=fake_query_value_ex,
    )
    monkeypatch.setattr(machine_mod, "winreg", fake_winreg)

    guid = read_machine_guid()
    assert guid == "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    assert opened_calls == [
        ("HKLM_SENTINEL", CRYPTOGRAPHY_REG_PATH, 0, 0x20019 | 0x0100),
    ]
    assert queried_values == [MACHINE_GUID_VALUE_NAME]
    assert compute_fingerprint_hash() == hashlib.sha256(guid.encode("utf-8")).hexdigest().lower()


# --------------------------------------------------------------------------- #
# 3. Data Directory, ACLs & Logging (agent/win/acl.py)
# --------------------------------------------------------------------------- #


def test_default_data_dir_uses_programdata_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ProgramData", r"D:\CustomProgramData")
    assert default_data_dir() == Path(r"D:\CustomProgramData") / "OpenGuardKids"


def test_ensure_secure_data_dir_creates_dirs_and_applies_expected_principals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    applied_targets: list[tuple[Path, bool]] = []
    target_root = tmp_path / "OpenGuardKids"
    db_file = target_root / "agent.db"

    # Verify custom acl_applier receives root, logs, and existing agent.db
    target_root.mkdir(parents=True)
    db_file.write_bytes(b"sqlite-placeholder")

    created = ensure_secure_data_dir(
        target_root,
        acl_applier=lambda path, is_dir: applied_targets.append((path, is_dir)),
    )
    assert created == target_root
    assert target_root.is_dir()
    assert (target_root / "logs").is_dir()
    assert applied_targets == [
        (target_root, True),
        (target_root / "logs", True),
        (db_file, False),
    ]

    # Also verify _apply_windows_dacl configures SYSTEM, Administrators, and Users read-only
    added_aces: list[tuple[bool, int, str]] = []
    set_security_calls: list[tuple[str, int]] = []

    class FakeACL:
        def AddAccessAllowedAceEx(
            self, _rev: int, _flags: int, access: int, sid: str
        ) -> None:
            added_aces.append((True, access, sid))

        def AddAccessAllowedAce(self, _rev: int, access: int, sid: str) -> None:
            added_aces.append((False, access, sid))

    class FakeSD:
        def SetSecurityDescriptorDacl(self, _present: int, _dacl: object, _defaulted: int) -> None:
            pass

    fake_win32security = types.SimpleNamespace(
        SECURITY_DESCRIPTOR=FakeSD,
        ACL=FakeACL,
        ACL_REVISION=2,
        OBJECT_INHERIT_ACE=0x1,
        CONTAINER_INHERIT_ACE=0x2,
        DACL_SECURITY_INFORMATION=0x4,
        PROTECTED_DACL_SECURITY_INFORMATION=0x80000000,
        ConvertStringSidToSid=lambda sid: f"SID<{sid}>",
        SetFileSecurity=lambda path, info, _sd: set_security_calls.append((path, info)),
    )
    fake_ntsecuritycon = types.SimpleNamespace(
        FILE_ALL_ACCESS=0x1F01FF,
        FILE_GENERIC_READ=0x120089,
        FILE_GENERIC_EXECUTE=0x1200A0,
    )
    monkeypatch.setattr(acl_mod, "win32security", fake_win32security)
    monkeypatch.setattr(acl_mod, "ntsecuritycon", fake_ntsecuritycon)

    ensure_secure_data_dir(target_root)

    # Check ACEs generated for directory (root, logs) and file (agent.db)
    assert (True, 0x1F01FF, f"SID<{SYSTEM_SID}>") in added_aces
    assert (True, 0x1F01FF, f"SID<{ADMINISTRATORS_SID}>") in added_aces
    assert (True, 0x120089 | 0x1200A0, f"SID<{USERS_SID}>") in added_aces
    assert (False, 0x120089, f"SID<{USERS_SID}>") in added_aces
    assert len(set_security_calls) == 3


def test_configure_service_logging_writes_utf8_records(tmp_path: Path) -> None:
    log_dir = tmp_path / "logs"
    logger = configure_service_logging(
        log_dir, level=logging.INFO, logger_name="openguardkids.test.service"
    )
    try:
        logger.info("Service initialized: trạng thái sẵn sàng")
        for handler in logger.handlers:
            handler.flush()

        log_path = log_dir / "agent.log"
        assert log_path.is_file()
        content = log_path.read_text(encoding="utf-8")
        assert "Service initialized: trạng thái sẵn sàng" in content
    finally:
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)


# --------------------------------------------------------------------------- #
# 4. Config & SPKI Certificate Pinning (agent/win/tls.py)
# --------------------------------------------------------------------------- #


def test_load_agent_config_parses_and_validates_inputs(tmp_path: Path) -> None:
    pin_hex = "a" * 64
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "server_url": "https://parent.example.local:8443/",
                "ca_file": str(tmp_path / "ca.pem"),
                "pins": [pin_hex],
            }
        ),
        encoding="utf-8",
    )

    cfg = load_agent_config(cfg_path)
    assert cfg == AgentConfig(
        server_url="https://parent.example.local:8443",
        ca_file=str(tmp_path / "ca.pem"),
        pins=(pin_hex,),
    )

    # Missing server_url -> ValueError
    missing_url = tmp_path / "missing_url.json"
    missing_url.write_text(json.dumps({"pins": [pin_hex]}), encoding="utf-8")
    with pytest.raises(ValueError, match="server_url"):
        load_agent_config(missing_url)

    # Malformed pin (uppercase or wrong length) -> ValueError
    bad_pin = tmp_path / "bad_pin.json"
    bad_pin.write_text(
        json.dumps({"server_url": "https://parent.example.local", "pins": ["ABCDEF"]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Invalid SPKI pin"):
        load_agent_config(bad_pin)


def test_verify_spki_pins_and_build_pinned_ssl_context(tmp_path: Path) -> None:
    cert_a_der, cert_a_pem, pin_a = _generate_ephemeral_self_signed_cert("server-a.local")
    cert_b_der, _cert_b_pem, pin_b = _generate_ephemeral_self_signed_cert("server-b.local")

    assert pin_a != pin_b
    assert spki_sha256_from_der(cert_a_der) == pin_a

    # Matching pin -> True
    assert verify_spki_pins(cert_a_der, [pin_a]) is True

    # Mismatched pin -> False
    assert verify_spki_pins(cert_b_der, [pin_a]) is False

    # Empty pin list -> True (pinning disabled)
    assert verify_spki_pins(cert_b_der, []) is True

    # Peer verification helper raises SSLCertVerificationError on mismatch
    verify_peer_spki(cert_a_der, [pin_a])
    with pytest.raises(ssl.SSLCertVerificationError):
        verify_peer_spki(cert_b_der, [pin_a])

    # SSLContext enforces TLS 1.2+
    ca_path = tmp_path / "ca.pem"
    ca_path.write_bytes(cert_a_pem)
    ctx = build_pinned_ssl_context(str(ca_path), [pin_a])
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


# --------------------------------------------------------------------------- #
# 5. Windows Service Skeleton & Console Runner (agent/service/win_service.py)
# --------------------------------------------------------------------------- #


class _FakeServiceRunner:
    def __init__(self, *, fail_on_start: bool = False) -> None:
        self.fail_on_start = fail_on_start
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.start_calls = 0
        self.stop_calls = 0

    def start(self) -> None:
        self.start_calls += 1
        if self.fail_on_start:
            raise RuntimeError("boom during runner start")
        self.started.set()

    def stop(self) -> None:
        self.stop_calls += 1
        self.stopped.set()

    def wait_stopped(self, timeout_sec: float | None = None) -> bool:
        return self.stopped.wait(timeout=timeout_sec)


def test_service_name_and_lifecycle_transitions(monkeypatch: pytest.MonkeyPatch) -> None:
    assert SERVICE_NAME == "OpenGuardKids"
    assert OpenGuardKidsService._svc_name_ == "OpenGuardKids"

    runner = _FakeServiceRunner()
    assert isinstance(runner, ServiceRunner)

    reported_statuses: list[int] = []
    svc = OpenGuardKidsService(runner_factory=lambda: runner)
    monkeypatch.setattr(svc, "ReportServiceStatus", reported_statuses.append, raising=False)

    worker = threading.Thread(target=svc.SvcDoRun, daemon=True)
    worker.start()
    assert runner.started.wait(timeout=2.0)

    svc.SvcStop()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert runner.start_calls == 1
    assert runner.stop_calls >= 1

    running_code = getattr(win_service_mod.win32service, "SERVICE_RUNNING", 4)
    stop_pending_code = getattr(win_service_mod.win32service, "SERVICE_STOP_PENDING", 3)
    stopped_code = getattr(win_service_mod.win32service, "SERVICE_STOPPED", 1)
    assert reported_statuses == [running_code, stop_pending_code, stopped_code]


def test_service_handles_runner_start_exception_cleanly(monkeypatch: pytest.MonkeyPatch) -> None:
    failing_runner = _FakeServiceRunner(fail_on_start=True)
    reported_statuses: list[int] = []

    svc = OpenGuardKidsService(runner_factory=lambda: failing_runner)
    monkeypatch.setattr(svc, "ReportServiceStatus", reported_statuses.append, raising=False)

    svc.SvcDoRun()

    assert failing_runner.start_calls == 1
    assert failing_runner.stop_calls == 1
    running_code = getattr(win_service_mod.win32service, "SERVICE_RUNNING", 4)
    stopped_code = getattr(win_service_mod.win32service, "SERVICE_STOPPED", 1)
    assert reported_statuses == [running_code, stopped_code]


def test_run_console_stops_runner_on_keyboard_interrupt() -> None:
    class _InterruptingRunner(_FakeServiceRunner):
        def wait_stopped(self, timeout_sec: float | None = None) -> bool:
            if not self.stopped.is_set():
                raise KeyboardInterrupt()
            return True

    runner = _InterruptingRunner()
    exit_code = run_console(runner, poll_interval_sec=0.01)

    assert exit_code == 0
    assert runner.start_calls == 1
    assert runner.stop_calls == 1