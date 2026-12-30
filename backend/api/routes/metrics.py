"""Prometheus /api/v1/metrics and global safety kill-switch status endpoints (P11-07, P11-19)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse

from backend.api.dependencies import get_task_manager, require_roles
from backend.db.models import User
from backend.safety.hardening import EmergencyKillSwitch
from backend.safety.observability import get_metrics_registry
from backend.schemas.auth import Role
from backend.schemas.common import StrictModel
from backend.services.task_manager import AsyncTaskManager

router = APIRouter(tags=["observability"])
_kill_switch = EmergencyKillSwitch()


class KillSwitchRequest(StrictModel):
    reason: str = "Operator emergency stop"


@router.get(
    "/metrics", response_class=PlainTextResponse, summary="Prometheus metrics scrape endpoint"
)
async def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        content=get_metrics_registry().render_prometheus(),
        media_type="text/plain; version=0.0.4",
    )


@router.post(
    "/safety/kill-switch/engage", summary="Engage global APATE emergency kill-switch (Admin)"
)
async def engage_kill_switch(
    body: KillSwitchRequest,
    admin_user: Annotated[User, Depends(require_roles(Role.ADMIN))],
    task_manager: Annotated[AsyncTaskManager, Depends(get_task_manager)],
) -> dict[str, Any]:
    _kill_switch.engage(actor=admin_user.email, reason=body.reason)
    cancelled = await task_manager.shutdown()
    get_metrics_registry().inc("apate_emergency_kill_switch_total")
    return {
        "engaged": _kill_switch.engaged,
        "engaged_by": _kill_switch.engaged_by,
        "reason": _kill_switch.reason,
        "cancelled_tasks": cancelled,
    }


@router.post("/safety/kill-switch/reset", summary="Reset global APATE kill-switch (Admin)")
async def reset_kill_switch(
    body: KillSwitchRequest,
    admin_user: Annotated[User, Depends(require_roles(Role.ADMIN))],
) -> dict[str, Any]:
    _kill_switch.reset(actor=admin_user.email, reason=body.reason)
    return {"engaged": _kill_switch.engaged}
