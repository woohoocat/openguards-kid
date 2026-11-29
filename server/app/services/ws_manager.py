"""Registry of live device WebSocket connections (CONTRACT 7c: one per device)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, WebSocket

__all__ = ["ConnectionManager", "get_manager"]


class ConnectionManager:
    """Maps ``device_id`` to its single live (already accepted) WebSocket."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}

    async def connect(self, device_id: str, ws: WebSocket) -> None:
        """Register ``ws``; a previous socket of the same device is closed (1000)."""
        old = self._connections.get(device_id)
        self._connections[device_id] = ws
        if old is not None and old is not ws:
            try:
                await old.close(code=1000)
            except Exception:  # the old socket may already be dead
                pass

    def disconnect(self, device_id: str, ws: WebSocket) -> None:
        """Unregister ``ws`` only if it is still the registered socket."""
        if self._connections.get(device_id) is ws:
            del self._connections[device_id]

    async def send_to_device(self, device_id: str, message: dict[str, Any]) -> bool:
        """Best-effort push. False if no socket is registered or the send fails."""
        ws = self._connections.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_json(message)
        except Exception:
            self.disconnect(device_id, ws)
            return False
        return True


def get_manager(app: FastAPI) -> ConnectionManager:
    """The app's ConnectionManager, created lazily in ``app.state.ws_manager``."""
    manager = getattr(app.state, "ws_manager", None)
    if not isinstance(manager, ConnectionManager):
        manager = ConnectionManager()
        app.state.ws_manager = manager
    return manager