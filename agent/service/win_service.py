"""Windows Service skeleton ``OpenGuardKids`` and console runner (AGENT_SPEC §1, §11)."""

from __future__ import annotations

import logging
import signal
import threading
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

try:
    import win32event
    import win32service
    import win32serviceutil
except ImportError:  # pragma: no cover - non-Windows CI
    win32event = None  # type: ignore[assignment]
    win32service = None  # type: ignore[assignment]
    win32serviceutil = None  # type: ignore[assignment]

__all__ = [
    "OpenGuardKidsService",
    "SERVICE_DESCRIPTION",
    "SERVICE_DISPLAY_NAME",
    "SERVICE_NAME",
    "ServiceRunner",
    "run_console",
]

SERVICE_NAME = "OpenGuardKids"
SERVICE_DISPLAY_NAME = "OpenGuardKids Parental Control"
SERVICE_DESCRIPTION = "OpenGuardKids parental control enforcement and sync service."

_STOP_TIMEOUT_SEC = 15.0
logger = logging.getLogger("openguardkids.service")


@runtime_checkable
class ServiceRunner(Protocol):
    """Lifecycle contract for the background agent runtime wired in A3c."""

    def start(self) -> None: ...

    def stop(self) -> None: ...

    def wait_stopped(self, timeout_sec: float | None = None) -> bool: ...


if win32serviceutil is not None:
    _ServiceFrameworkBase = win32serviceutil.ServiceFramework
else:

    class _ServiceFrameworkBase:  # pragma: no cover - exercised on non-Windows tests
        """Minimal SCM base fallback so service lifecycle can be tested off Windows."""

        def __init__(self, args: Any = ()) -> None:
            self.reported_statuses: list[int] = []

        def ReportServiceStatus(self, status: int) -> None:
            self.reported_statuses.append(status)


class OpenGuardKidsService(_ServiceFrameworkBase):
    """Windows Service wrapper hosting the ``ServiceRunner`` under LocalSystem."""

    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    runner_factory: Callable[[], ServiceRunner] | None = None

    def __init__(
        self,
        args: Any = (),
        *,
        runner_factory: Callable[[], ServiceRunner] | None = None,
    ) -> None:
        super().__init__(args)
        self._runner_factory = runner_factory or type(self).runner_factory
        self._runner: ServiceRunner | None = None
        self._stop_event = threading.Event()
        self._win_stop_handle = (
            win32event.CreateEvent(None, 0, 0, None) if win32event is not None else None
        )

    def _report_status(self, status: int) -> None:
        report = getattr(self, "ReportServiceStatus", None)
        if callable(report):
            report(status)

    def SvcStop(self) -> None:
        stop_pending = getattr(win32service, "SERVICE_STOP_PENDING", 3)
        self._report_status(stop_pending)
        self._stop_event.set()
        if win32event is not None and self._win_stop_handle is not None:
            win32event.SetEvent(self._win_stop_handle)
        runner = self._runner
        if runner is not None:
            try:
                runner.stop()
            except Exception as exc:
                logger.warning("Service stop error: %s", type(exc).__name__)

    def SvcDoRun(self) -> None:
        running = getattr(win32service, "SERVICE_RUNNING", 4)
        stopped = getattr(win32service, "SERVICE_STOPPED", 1)
        self._report_status(running)
        logger.info("Service %s starting", SERVICE_NAME)

        try:
            if self._runner_factory is None:
                raise RuntimeError("No runner_factory configured for OpenGuardKidsService")
            runner = self._runner_factory()
            self._runner = runner
            runner.start()

            while not self._stop_event.is_set():
                if runner.wait_stopped(timeout_sec=0.5):
                    break
        except Exception as exc:
            logger.error("Service %s failed: %s", SERVICE_NAME, type(exc).__name__)
        finally:
            runner = self._runner
            if runner is not None:
                try:
                    runner.stop()
                    runner.wait_stopped(timeout_sec=_STOP_TIMEOUT_SEC)
                except Exception as exc:
                    logger.warning("Service cleanup error: %s", type(exc).__name__)
            self._report_status(stopped)
            logger.info("Service %s stopped", SERVICE_NAME)


def run_console(
    runner: ServiceRunner,
    *,
    poll_interval_sec: float = 0.25,
    stop_timeout_sec: float = _STOP_TIMEOUT_SEC,
) -> int:
    """Run ``runner`` in foreground console mode until interrupted or stopped."""
    stop_requested = threading.Event()
    prev_handlers: dict[int, Any] = {}

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_requested.set()

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):
                pass

    try:
        runner.start()
        while not stop_requested.is_set():
            if runner.wait_stopped(timeout_sec=poll_interval_sec):
                return 0
    except KeyboardInterrupt:
        stop_requested.set()
    except Exception as exc:
        logger.error("Console runner failed: %s", type(exc).__name__)
        return 1
    finally:
        try:
            runner.stop()
            runner.wait_stopped(timeout_sec=stop_timeout_sec)
        except Exception as exc:
            logger.warning("Console runner stop error: %s", type(exc).__name__)
        for sig, handler in prev_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass

    return 0