"""OpenGuard Kids Windows Service package."""

from agent.service.main import (
    APP_SCAN_INTERVAL_MS,
    BLOCKED_APP_EVENT_THROTTLE_MS,
    BLOCKED_APP_NOTICE_THROTTLE_MS,
    ENGINE_TICK_INTERVAL_MS,
    HASH_WAIT_TIMEOUT_SEC,
    IGNORED_FOREGROUND_EXES,
    LOCK_RETRY_INTERVAL_MS,
    AgentServiceRunner,
    build_production_runner,
    main,
)
from agent.service.win_service import (
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME,
    SERVICE_NAME,
    OpenGuardKidsService,
    ServiceRunner,
    run_console,
)

__all__ = [
    "APP_SCAN_INTERVAL_MS",
    "AgentServiceRunner",
    "BLOCKED_APP_EVENT_THROTTLE_MS",
    "BLOCKED_APP_NOTICE_THROTTLE_MS",
    "ENGINE_TICK_INTERVAL_MS",
    "HASH_WAIT_TIMEOUT_SEC",
    "IGNORED_FOREGROUND_EXES",
    "LOCK_RETRY_INTERVAL_MS",
    "OpenGuardKidsService",
    "SERVICE_DESCRIPTION",
    "SERVICE_DISPLAY_NAME",
    "SERVICE_NAME",
    "ServiceRunner",
    "build_production_runner",
    "main",
    "run_console",
]