"""Durable assessment workflow checkpointing backed by PostgreSQL/SQLAlchemy & Redis (P2-09)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.core.state.assessment_state import AssessmentStateModel
from backend.db.base import utcnow
from backend.db.models import AssessmentCheckpoint
from backend.db.redis import RedisBackend


@dataclass
class StateCheckpoint:
    """Snapshot of an assessment state at a specific orchestration superstep."""

    checkpoint_id: str
    assessment_id: uuid.UUID
    step: int
    node_name: str
    state_json: dict[str, Any]
    created_at: datetime = field(default_factory=utcnow)


class DurableCheckpointStore:
    """Persists superstep checkpoints to PostgreSQL/SQLAlchemy, Redis, and memory."""

    def __init__(
        self,
        redis_backend: RedisBackend | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._redis = redis_backend
        self._session_factory = session_factory
        self._history: dict[uuid.UUID, list[StateCheckpoint]] = {}
        self.langgraph_saver = MemorySaver()

    async def save(
        self,
        *,
        state: AssessmentStateModel,
        node_name: str,
    ) -> StateCheckpoint:
        ckpt_uuid = uuid.uuid4()
        checkpoint = StateCheckpoint(
            checkpoint_id=str(ckpt_uuid),
            assessment_id=state.assessment_id,
            step=state.budget.steps_executed,
            node_name=node_name,
            state_json=state.model_dump(mode="json"),
        )
        self._history.setdefault(state.assessment_id, []).append(checkpoint)

        if self._session_factory is not None:
            async with self._session_factory() as session:
                row = AssessmentCheckpoint(
                    id=ckpt_uuid,
                    assessment_id=state.assessment_id,
                    step=checkpoint.step,
                    node_name=node_name,
                    state_json=checkpoint.state_json,
                    created_at=checkpoint.created_at,
                )
                session.add(row)
                await session.commit()

        if self._redis is not None:
            await self._redis.set_json(
                f"apate:checkpoint:{state.assessment_id}:latest",
                {
                    "checkpoint_id": checkpoint.checkpoint_id,
                    "step": checkpoint.step,
                    "node_name": checkpoint.node_name,
                    "state": checkpoint.state_json,
                    "created_at": checkpoint.created_at.isoformat(),
                },
                ttl_seconds=86400,
            )
        return checkpoint

    async def load_latest(self, assessment_id: uuid.UUID) -> AssessmentStateModel | None:
        history = self._history.get(assessment_id)
        if history:
            return AssessmentStateModel.model_validate(history[-1].state_json)

        if self._session_factory is not None:
            async with self._session_factory() as session:
                stmt = (
                    select(AssessmentCheckpoint)
                    .where(AssessmentCheckpoint.assessment_id == assessment_id)
                    .order_by(
                        desc(AssessmentCheckpoint.step),
                        desc(AssessmentCheckpoint.created_at),
                    )
                    .limit(1)
                )
                row = (await session.execute(stmt)).scalar_one_or_none()
                if row is not None:
                    return AssessmentStateModel.model_validate(row.state_json)

        if self._redis is not None:
            stored = await self._redis.get_json(f"apate:checkpoint:{assessment_id}:latest")
            if stored and "state" in stored:
                return AssessmentStateModel.model_validate(stored["state"])
        return None

    def clear_in_memory_cache(self, assessment_id: uuid.UUID | None = None) -> None:
        """Evict local RAM cache to simulate process crash & verify DB/Redis resume."""
        if assessment_id is None:
            self._history.clear()
        else:
            self._history.pop(assessment_id, None)

    def list_checkpoints(self, assessment_id: uuid.UUID) -> list[StateCheckpoint]:
        return list(self._history.get(assessment_id, ()))
