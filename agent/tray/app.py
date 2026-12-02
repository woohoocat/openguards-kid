"""Thin desktop System Tray UI shell for OpenGuard Kids.

Wraps ``agent.win.tray.TrayController`` with Vietnamese user-facing labels,
notification formatting, and injectable icon/toast/browser adapters so the tray
runs both on Windows desktops and headlessly in automated tests.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import webbrowser
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from agent.win.acl import default_data_dir
from agent.win.ipc import (
    DEFAULT_CONNECT_TIMEOUT_SEC,
    DEFAULT_RECONNECT_INITIAL_SEC,
    DEFAULT_RECONNECT_MAX_SEC,
    PIPE_NAME,
    IpcClient,
    StatusSnapshot,
)
from agent.win.tls import load_agent_config
from agent.win.tray import (
    DEFAULT_TRAY_PING_INTERVAL_SEC,
    DEFAULT_TRAY_RECV_TIMEOUT_SEC,
    TrayController,
    TrayNoticeItem,
    TrayState,
)

_log = logging.getLogger(__name__)

APP_TITLE_VI = "OpenGuard Kids"
_CONFIG_FILENAME = "config.json"

MENU_LABELS_VI: dict[str, str] = {
    "status": "Thời gian còn lại",
    "request_time": "Xin thêm thời gian",
    "open_child_page": "Xem nhật ký & quy tắc của con",
    "ack_notice": "Đã hiểu thông báo",
    "refresh": "Cập nhật trạng thái",
}

STATE_LABELS_VI: dict[str, str] = {
    "allowed": "Đang hoạt động bình thường",
    "warning": "Sắp hết thời gian sử dụng",
    "grace": "Sắp khóa máy — hãy lưu bài làm",
    "locked": "Đã hết thời gian hoặc đang bị khóa",
}

REASON_LABELS_VI: dict[str, str] = {
    "manual": "Phụ huynh đã khóa thiết bị",
    "schedule": "Ngoài khung giờ cho phép",
    "quota": "Đã dùng hết thời lượng hôm nay",
    "clock_rollback": "Phát hiện đồng hồ hệ thống bị chỉnh lùi",
    "budget": "Đã hết thời lượng nhóm ứng dụng",
}

SOURCE_LABELS_VI: dict[str, str] = {
    "parent": "Quy tắc do phụ huynh đặt",
    "default": "Quy tắc mặc định",
    "system": "Hệ thống bảo vệ",
}


@dataclass(frozen=True)
class TrayNotification:
    """Formatted Vietnamese notification ready for desktop toast or test sink."""

    title: str
    message: str
    kind: str
    notice_id: str | None = None


@runtime_checkable
class TrayUiBackend(Protocol):
    """Injectable desktop UI adapter (pystray / Win32 toast / headless mock)."""

    def update_tooltip(self, tooltip: str) -> None: ...

    def update_status_text(self, text: str) -> None: ...

    def show_notification(self, notification: TrayNotification) -> None: ...

    def run_event_loop(self, stop_event: threading.Event) -> None: ...

    def stop_event_loop(self) -> None: ...


class HeadlessTrayUiBackend:
    """Default non-GUI backend that stores the latest tooltip/status/notifications."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.tooltip: str = APP_TITLE_VI
        self.status_text: str = STATE_LABELS_VI["allowed"]
        self.notifications: list[TrayNotification] = []

    def update_tooltip(self, tooltip: str) -> None:
        with self._lock:
            self.tooltip = tooltip

    def update_status_text(self, text: str) -> None:
        with self._lock:
            self.status_text = text

    def show_notification(self, notification: TrayNotification) -> None:
        with self._lock:
            self.notifications.append(notification)

    def run_event_loop(self, stop_event: threading.Event) -> None:
        stop_event.wait()

    def stop_event_loop(self) -> None:
        pass


def format_duration_vi(seconds: int) -> str:
    """Format a non-negative duration in seconds into concise Vietnamese text."""
    total = max(int(seconds), 0)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours} giờ {minutes} phút"
    if minutes > 0:
        return f"{minutes} phút"
    return f"{secs} giây"


def format_status_summary_vi(state: TrayState) -> str:
    """Build a human-readable Vietnamese status summary for tooltip/window."""
    if not state.connected:
        return f"{APP_TITLE_VI} — Chưa kết nối tới dịch vụ bảo vệ"

    status = state.status
    if status is None:
        return f"{APP_TITLE_VI} — Đang đồng bộ trạng thái..."

    if status.revoked:
        return f"{APP_TITLE_VI} — Thiết bị đã được phụ huynh gỡ liên kết"

    if status.needs_pairing:
        return f"{APP_TITLE_VI} — Thiết bị cần ghép nối với phụ huynh"

    state_label = STATE_LABELS_VI.get(status.state, status.state)
    parts = [state_label]

    if status.state == "grace":
        parts.append(f"Còn {format_duration_vi(status.grace_rem_sec)} để lưu công việc")
    elif status.state in ("allowed", "warning"):
        parts.append(f"Còn lại: {format_duration_vi(status.effective_rem_sec)}")
        if status.pool_left_sec > 0:
            parts.append(f"(có {format_duration_vi(status.pool_left_sec)} thưởng thêm)")

    if status.reason:
        reason_label = REASON_LABELS_VI.get(status.reason, status.reason)
        parts.append(f"Lý do: {reason_label}")

    if status.policy_stale or not status.connected:
        parts.append("Chưa kết nối tới phụ huynh")

    return " | ".join(parts)


def format_notice_vi(item: TrayNoticeItem) -> TrayNotification:
    """Translate an incoming ``TrayNoticeItem`` into Vietnamese toast copy."""
    kind = item.notice.kind
    reason_text = (
        REASON_LABELS_VI.get(item.notice.reason, item.notice.reason)
        if item.notice.reason
        else None
    )
    source_text = (
        SOURCE_LABELS_VI.get(item.source, item.source)
        if item.source
        else None
    )
    subject = item.subject

    if kind == "warning":
        rem = format_duration_vi(item.notice.value or 0)
        msg = f"Thời gian sử dụng chỉ còn {rem}. Hãy chuẩn bị lưu bài làm."
        return TrayNotification(
            title="Sắp hết thời gian sử dụng",
            message=msg,
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "locked":
        details = [reason_text or "Thiết bị đã đến giờ tạm khóa."]
        if source_text:
            details.append(source_text)
        return TrayNotification(
            title="Thiết bị đã tạm khóa",
            message=" — ".join(details),
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "unlocked":
        return TrayNotification(
            title="Thiết bị đã mở khóa",
            message="Con có thể tiếp tục sử dụng máy tính.",
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "blocked_app":
        target = subject or "Ứng dụng này"
        details = [f"{target} không được phép mở."]
        if reason_text:
            details.append(reason_text)
        if source_text:
            details.append(source_text)
        return TrayNotification(
            title="Ứng dụng bị chặn",
            message=" ".join(details),
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "blocked_domain":
        target = subject or "Trang web này"
        details = [f"{target} không nằm trong danh sách cho phép."]
        if reason_text:
            details.append(reason_text)
        if source_text:
            details.append(source_text)
        return TrayNotification(
            title="Trang web bị chặn",
            message=" ".join(details),
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "request_decided":
        return TrayNotification(
            title="Phụ huynh đã phản hồi yêu cầu",
            message="Hãy mở trang của con để xem chi tiết phản hồi.",
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "not_connected":
        return TrayNotification(
            title="Chưa kết nối tới phụ huynh",
            message="Quy tắc hiện tại vẫn được áp dụng cho tới khi kết nối lại.",
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "clock_rollback":
        return TrayNotification(
            title="Cảnh báo đồng hồ hệ thống",
            message="Đồng hồ máy tính vừa bị chỉnh lùi.",
            kind=kind,
            notice_id=item.notice_id,
        )

    if kind == "revoked":
        return TrayNotification(
            title="Thiết bị đã bị gỡ khỏi tài khoản",
            message="Máy tính này đã được phụ huynh gỡ liên kết.",
            kind=kind,
            notice_id=item.notice_id,
        )

    return TrayNotification(
        title=APP_TITLE_VI,
        message=reason_text or "Có thông báo mới từ hệ thống bảo vệ.",
        kind=kind,
        notice_id=item.notice_id,
    )


def _resolve_server_url(
    server_url: str | None,
    allowed_host: str | None,
    data_dir: Path | None,
) -> tuple[str | None, str | None]:
    if server_url is not None or allowed_host is not None:
        return server_url, allowed_host
    base = data_dir if data_dir is not None else default_data_dir()
    cfg_path = base / _CONFIG_FILENAME
    if cfg_path.is_file():
        try:
            cfg = load_agent_config(cfg_path)
            return cfg.server_url, None
        except Exception as exc:
            _log.warning("Could not load tray server_url from config: %s", type(exc).__name__)
    return None, None


class TrayApp:
    """Thin desktop tray application shell coordinating ``TrayController`` and UI."""

    def __init__(
        self,
        *,
        controller: TrayController | None = None,
        ipc_client: IpcClient | None = None,
        client_factory: Callable[[], IpcClient] | None = None,
        ui_backend: TrayUiBackend | None = None,
        browser_opener: Callable[[str], Any] | None = None,
        pipe_name: str = PIPE_NAME,
        server_url: str | None = None,
        allowed_host: str | None = None,
        data_dir: Path | None = None,
        pid: int | None = None,
        session_id: int | None = None,
        exe_name: str | None = None,
        ping_interval_sec: float = DEFAULT_TRAY_PING_INTERVAL_SEC,
        recv_timeout_sec: float = DEFAULT_TRAY_RECV_TIMEOUT_SEC,
    ) -> None:
        self._ui: TrayUiBackend = ui_backend or HeadlessTrayUiBackend()
        self._browser_opener: Callable[[str], Any] = browser_opener or webbrowser.open
        self._stop_event = threading.Event()
        self._lock = threading.RLock()

        resolved_url, resolved_host = _resolve_server_url(
            server_url, allowed_host, data_dir
        )

        if controller is not None:
            self._controller = controller
        else:
            effective_factory = client_factory
            if effective_factory is None and ipc_client is None:
                effective_factory = lambda: IpcClient(
                    pipe_name=pipe_name,
                    connect_timeout_sec=DEFAULT_CONNECT_TIMEOUT_SEC,
                    auto_reconnect=True,
                    reconnect_initial_sec=DEFAULT_RECONNECT_INITIAL_SEC,
                    reconnect_max_sec=DEFAULT_RECONNECT_MAX_SEC,
                    auto_hello=False,
                    hello_pid=os.getpid() if pid is None else pid,
                    hello_session_id=session_id,
                    hello_exe_name=exe_name,
                )
            self._controller = TrayController(
                ipc_client=ipc_client,
                client_factory=effective_factory,
                pipe_name=pipe_name,
                server_url=resolved_url,
                allowed_host=resolved_host,
                pid=pid,
                session_id=session_id,
                exe_name=exe_name,
                ping_interval_sec=ping_interval_sec,
                recv_timeout_sec=recv_timeout_sec,
                on_status_changed=self._handle_status_changed,
                on_notice=self._handle_notice,
                on_state_changed=self._handle_state_changed,
                on_child_page=self._handle_child_page,
                on_error=self._handle_error,
            )

    @property
    def controller(self) -> TrayController:
        return self._controller

    @property
    def ui_backend(self) -> TrayUiBackend:
        return self._ui

    def start(self) -> None:
        """Start the underlying ``TrayController`` and sync initial UI text."""
        self._stop_event.clear()
        self._controller.start()
        self._refresh_ui(self._controller.state)

    def stop(self, timeout_sec: float = 2.0) -> None:
        """Stop the UI loop and close the ``TrayController`` cleanly."""
        self._stop_event.set()
        try:
            self._ui.stop_event_loop()
        except Exception as exc:
            _log.warning("Tray UI backend stop failed: %s", type(exc).__name__)
        self._controller.stop(timeout_sec=timeout_sec)

    def run(self) -> int:
        """Start the tray controller and block on the UI event loop until stopped."""
        self.start()
        try:
            self._ui.run_event_loop(self._stop_event)
        finally:
            self.stop()
        return 0

    def request_more_time(
        self,
        minutes: int | None = 15,
        reason: str | None = None,
    ) -> None:
        """Trigger a Vietnamese child request for additional screen time."""
        self._controller.request_time(
            minutes=minutes,
            reason=reason,
            kind="more_time",
        )

    def request_unblock(
        self,
        subject: str,
        reason: str | None = None,
    ) -> None:
        """Request parent approval to unblock a domain or executable."""
        self._controller.request_time(
            minutes=None,
            reason=reason,
            kind="unblock_site",
            subject=subject,
        )

    def acknowledge_notice(
        self,
        notice_id: str | None = None,
        *,
        dismiss: bool = False,
        notice_version: str | None = None,
    ) -> None:
        """Acknowledge or dismiss a notice from the tray UI."""
        self._controller.ack_notice(
            notice_id=notice_id,
            action="dismissed" if dismiss else "acked",
            notice_version=notice_version,
        )

    def open_child_page(self) -> None:
        """Request a one-time child-view URL (host-validated by ``TrayController``)."""
        self._controller.open_child_page()

    def refresh_status(self) -> None:
        """Request an immediate status snapshot from the service."""
        self._controller.request_status()

    def _refresh_ui(self, state: TrayState) -> None:
        summary = format_status_summary_vi(state)
        try:
            self._ui.update_tooltip(summary[:127])
            self._ui.update_status_text(summary)
        except Exception as exc:
            _log.warning("Tray UI refresh failed: %s", type(exc).__name__)

    def _handle_status_changed(self, status: StatusSnapshot) -> None:
        del status
        self._refresh_ui(self._controller.state)

    def _handle_state_changed(self, state: TrayState) -> None:
        self._refresh_ui(state)

    def _handle_notice(self, item: TrayNoticeItem) -> None:
        notification = format_notice_vi(item)
        try:
            self._ui.show_notification(notification)
        except Exception as exc:
            _log.warning("Tray notification display failed: %s", type(exc).__name__)

    def _handle_child_page(self, page: dict[str, Any]) -> None:
        url = page.get("url")
        if not isinstance(url, str) or not url:
            return
        try:
            self._browser_opener(url)
        except Exception as exc:
            _log.warning("Tray browser launch failed: %s", type(exc).__name__)

    def _handle_error(self, error_code: str) -> None:
        if error_code == "offline":
            summary = format_status_summary_vi(self._controller.state)
            try:
                self._ui.show_notification(
                    TrayNotification(
                        title="Đang ngoại tuyến",
                        message=summary,
                        kind="not_connected",
                    )
                )
            except Exception as exc:
                _log.warning("Tray offline notice failed: %s", type(exc).__name__)


def main(
    argv: Sequence[str] | None = None,
    *,
    app: TrayApp | None = None,
) -> int:
    """Entry point for running the OpenGuard Kids desktop tray application."""
    del argv
    tray_app = app if app is not None else TrayApp()

    def _on_signal(signum: int, frame: Any) -> None:
        del signum, frame
        tray_app.stop()

    previous_handlers: dict[int, Any] = {}
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                previous_handlers[sig] = signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass

    try:
        return tray_app.run()
    finally:
        for sig, handler in previous_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


if __name__ == "__main__":
    sys.exit(main())


__all__ = [
    "APP_TITLE_VI",
    "HeadlessTrayUiBackend",
    "MENU_LABELS_VI",
    "REASON_LABELS_VI",
    "SOURCE_LABELS_VI",
    "STATE_LABELS_VI",
    "TrayApp",
    "TrayNotification",
    "TrayUiBackend",
    "format_duration_vi",
    "format_notice_vi",
    "format_status_summary_vi",
    "main",
]