"""POST /heartbeat and GET /policy [D] (CONTRACT sections 6, 7c, 8)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends

from app import clock
from app.deps import ApiError, DbSession, SettingsDep, get_current_device
from app.models.tables import Device
from app.services.command_service import (
    apply_results,
    command_dict,
    mark_delivered,
    outstanding_commands,
)
from app.services.policy_service import (
    get_latest_policy,
    policy_dict,
    reissue_if_expiring,
)
from common.models import HeartbeatRequest, HeartbeatResponse, to_wire

router = APIRouter(tags=["device-sync"])


@router.post("/heartbeat")
def post_heartbeat(
    body: HeartbeatRequest,
    db: DbSession,
    settings: SettingsDep,
    device: Annotated[Device, Depends(get_current_device)],
) -> dict[str, Any]:
    """Record liveness, settle command results, deliver every outstanding command."""
    now = clock.now_ms()
    device.last_seen_at = now
    device.last_policy_version_seen = body.policy_version
    # 7S4 / 7S7: every heartbeat stores these values; the commit below persists them.
    device.quota_used_sec = body.quota_used_sec
    device.locked = body.locked
    device.agent_version = body.agent_version

    apply_results(db, device.device_id, list(body.command_results), now)
    rows = outstanding_commands(db, device.device_id, now)  # also expires stale ones
    mark_delivered(db, rows, now)

    # 7S2: automatic re-issue, before the response, no push; the commit below persists it.
    reissue_if_expiring(
        db,
        child_id=device.child_id,
        private_key_b64u=settings.signing_private_key_b64u,
        now_ms=now,
    )

    latest = get_latest_policy(db, device.child_id)
    response = HeartbeatResponse.model_validate(
        {
            "latest_policy_version": 0 if latest is None else latest.version,
            "commands": [command_dict(row) for row in rows],
        }
    )
    db.commit()
    return to_wire(response)


@router.get("/policy")
def get_policy(
    db: DbSession,
    device: Annotated[Device, Depends(get_current_device)],
) -> dict[str, Any]:
    """The latest signed policy of the device's child."""
    row = get_latest_policy(db, device.child_id)
    if row is None:
        raise ApiError(404, "not_found", "no policy issued for this child")
    return policy_dict(row)