"""Device WebSocket channel: WS /ws (CONTRACT 7c, 8)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, FastAPI, WebSocket, WebSocketDisconnect
from pydantic import ValidationError

from app import clock
from app.config import Settings
from app.models.tables import Device
from app.security import parse_access_token
from app.services.command_service import (
    apply_results,
    command_dict,
    mark_delivered,
    outstanding_commands,
)
from app.services.ws_manager import get_manager
from common.models import CommandResult

router = APIRouter()

WS_POLICY_VIOLATION = 1008


def _bearer_token(header: str) -> str | None:
    scheme, _, token = header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


def _authenticate(websocket: WebSocket) -> str | None:
    """device_id for a valid, non-revoked device token, else None.

    HTTP-only dependencies are not usable on WebSockets, so the token and the
    device row are checked by hand with ``app.state.session_factory``.
    """
    token = _bearer_token(websocket.headers.get("authorization", ""))
    if token is None:
        return None
    app: FastAPI = websocket.app
    settings: Settings = app.state.settings
    device_id = parse_access_token(token, settings.token_secret, clock.now_ms())
    if device_id is None:
        return None
    with app.state.session_factory() as db:
        device = db.get(Device, device_id)
        if device is None or device.revoked_at is not None:
            return None
    return device_id


async def _send_outstanding(app: FastAPI, device_id: str, websocket: WebSocket) -> None:
    """Send every outstanding command, then mark the sent ones delivered."""
    with app.state.session_factory() as db:
        rows = outstanding_commands(db, device_id, clock.now_ms())
        db.commit()  # persists lazy expiry
        sent = []
        for row in rows:
            try:
                await websocket.send_json({"type": "command", "command": command_dict(row)})
            except Exception:  # socket died; the receive loop will notice
                break
            sent.append(row)
        mark_delivered(db, sent, clock.now_ms())
        db.commit()


def _handle_message(app: FastAPI, device_id: str, data: Any) -> None:
    """Process one agent message; malformed or unknown ones are ignored."""
    if not isinstance(data, dict) or data.get("type") != "ack":
        return
    try:
        result = CommandResult.model_validate(
            {"command_id": data.get("command_id"), "status": data.get("status")}
        )
    except ValidationError:
        return
    with app.state.session_factory() as db:
        apply_results(db, device_id, [result], clock.now_ms())
        db.commit()


@router.websocket("/ws")
async def device_ws(websocket: WebSocket) -> None:
    device_id = _authenticate(websocket)
    if device_id is None:
        await websocket.close(code=WS_POLICY_VIOLATION)  # rejected before accept
        return

    app: FastAPI = websocket.app
    manager = get_manager(app)
    await websocket.accept()
    await manager.connect(device_id, websocket)
    try:
        await _send_outstanding(app, device_id, websocket)
        while True:
            try:
                data = await websocket.receive_json()
            except WebSocketDisconnect:
                break
            except (ValueError, KeyError, TypeError):  # bad JSON or binary frame
                continue
            _handle_message(app, device_id, data)
    finally:
        manager.disconnect(device_id, websocket)