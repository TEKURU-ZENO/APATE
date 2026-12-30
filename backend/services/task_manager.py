"""Asynchronous background task manager with timeouts, limits, and cancellation (P1-08)."""

from __future__ import annotations

import asyncio
import contextlib
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from backend.config.logging import get_logger
from backend.db.base import utcnow

logger = get_logger(__name__)


@dataclass
class ManagedTaskInfo:
    """Metadata and lifecycle status of a managed background coroutine."""

    task_id: str
    name: str
    assessment_id: uuid.UUID | None
    status: str = "queued"
    created_at: datetime = field(default_factory=utcnow)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "name": self.name,
            "assessment_id": str(self.assessment_id) if self.assessment_id else None,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "error": self.error,
        }


class AsyncTaskManager:
    """Coordinates bounded asynchronous tasks with timeout enforcement and kill-switch support."""

    def __init__(self, max_concurrent: int = 10) -> None:
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._tasks: dict[str, asyncio.Task[Any]] = {}
        self._info: dict[str, ManagedTaskInfo] = {}

    def submit(
        self,
        *,
        name: str,
        coro_factory: Callable[[], Awaitable[Any]],
        assessment_id: uuid.UUID | None = None,
        timeout_seconds: float | None = None,
    ) -> ManagedTaskInfo:
        """Schedule a coroutine under concurrency and timeout guards."""
        task_id = str(uuid.uuid4())
        info = ManagedTaskInfo(task_id=task_id, name=name, assessment_id=assessment_id)
        self._info[task_id] = info

        async def _runner() -> Any:
            async with self._semaphore:
                info.status = "running"
                info.started_at = utcnow()
                try:
                    if timeout_seconds is not None:
                        result = await asyncio.wait_for(coro_factory(), timeout=timeout_seconds)
                    else:
                        result = await coro_factory()
                    info.status = "completed"
                    info.completed_at = utcnow()
                    return result
                except asyncio.CancelledError:
                    info.status = "cancelled"
                    info.completed_at = utcnow()
                    raise
                except TimeoutError:
                    info.status = "timed_out"
                    info.error = f"Task exceeded timeout of {timeout_seconds}s"
                    info.completed_at = utcnow()
                    logger.warning(
                        "Managed task timed out",
                        extra={"task_id": task_id, "task_name": name},
                    )
                    return None
                except Exception as exc:
                    info.status = "failed"
                    info.error = str(exc)
                    info.completed_at = utcnow()
                    logger.exception(
                        "Managed task failed",
                        extra={"task_id": task_id, "task_name": name},
                    )
                    return None

        task = asyncio.create_task(_runner(), name=f"apate:{name}:{task_id[:8]}")
        self._tasks[task_id] = task
        return info

    def get_info(self, task_id: str) -> ManagedTaskInfo | None:
        return self._info.get(task_id)

    def list_for_assessment(self, assessment_id: uuid.UUID) -> list[ManagedTaskInfo]:
        return [info for info in self._info.values() if info.assessment_id == assessment_id]

    async def cancel_task(self, task_id: str) -> bool:
        task = self._tasks.get(task_id)
        if task is None or task.done():
            return False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        return True

    async def cancel_assessment_tasks(self, assessment_id: uuid.UUID) -> int:
        cancelled = 0
        for info in self.list_for_assessment(assessment_id):
            if await self.cancel_task(info.task_id):
                cancelled += 1
        return cancelled

    async def shutdown(self) -> int:
        """Emergency cancel all running tasks on application shutdown."""
        cancelled = 0
        for task_id in list(self._tasks):
            if await self.cancel_task(task_id):
                cancelled += 1
        return cancelled
