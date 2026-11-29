"""Ownership resolution (CONTRACT §7b): children.parent_id is authoritative."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import ApiError
from app.models.tables import Child, Device

__all__ = ["get_owned_child", "get_owned_device"]


def _not_found() -> ApiError:
    return ApiError(404, "not_found", "resource not found")


def get_owned_child(session: Session, parent_id: str, child_id: str) -> Child:
    """Return the child if it belongs to ``parent_id``; otherwise 404 ``not_found``."""
    child = session.scalars(
        select(Child).where(Child.child_id == child_id, Child.parent_id == parent_id)
    ).first()
    if child is None:
        raise _not_found()
    return child


def get_owned_device(session: Session, parent_id: str, device_id: str) -> Device:
    """Return the device if its child belongs to ``parent_id``; otherwise 404.

    Ownership is resolved by joining through ``children.parent_id``, never through
    the denormalised ``devices.parent_id`` copy.
    """
    device = session.scalars(
        select(Device)
        .join(Child, Device.child_id == Child.child_id)
        .where(Device.device_id == device_id, Child.parent_id == parent_id)
    ).first()
    if device is None:
        raise _not_found()
    return device