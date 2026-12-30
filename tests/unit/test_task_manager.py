"""Unit tests for AsyncTaskManager timeouts and cancellation."""

from __future__ import annotations

import asyncio
import uuid

from backend.services.task_manager import AsyncTaskManager


async def test_task_completion_timeout_and_cancellation() -> None:
    manager = AsyncTaskManager(max_concurrent=2)
    assessment_id = uuid.uuid4()

    async def fast_task() -> str:
        await asyncio.sleep(0.01)
        return "done"

    async def slow_task() -> None:
        await asyncio.sleep(5.0)

    t1 = manager.submit(name="fast", coro_factory=fast_task, assessment_id=assessment_id)
    t2 = manager.submit(
        name="timeout_me",
        coro_factory=slow_task,
        assessment_id=assessment_id,
        timeout_seconds=0.05,
    )
    t3 = manager.submit(name="cancel_me", coro_factory=slow_task, assessment_id=assessment_id)

    await asyncio.sleep(0.1)
    assert manager.get_info(t1.task_id) is not None
    assert manager.get_info(t1.task_id).status == "completed"  # type: ignore[union-attr]
    assert manager.get_info(t2.task_id).status == "timed_out"  # type: ignore[union-attr]

    cancelled = await manager.cancel_assessment_tasks(assessment_id)
    assert cancelled == 1
    assert manager.get_info(t3.task_id).status == "cancelled"  # type: ignore[union-attr]
