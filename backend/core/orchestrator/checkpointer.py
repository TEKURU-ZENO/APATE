"""Durable assessment workflow checkpointing (P2-09)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from langgraph.checkpoint.memory import MemorySaver

from backend.core.state.assessment_state import AssessmentStateModel
from backend.db.base import utcnow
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
    """Persists superstep checkpoints to Redis/in-memory store alongside LangGraph MemorySaver."""

    def __init__(self, redis_backend: RedisBackend | None = None) -> None:
        self._redis = redis_backend
        self._history: dict[uuid.UUID, list[StateCheckpoint]] = {}
        self.langgraph_saver = MemorySaver()

    async def save(
        self,
        *,
        state: AssessmentStateModel,
        node_name: str,
    ) -> StateCheckpoint:
        checkpoint = StateCheckpoint(
            checkpoint_id=str(uuid.uuid4()),
            assessment_id=state.assessment_id,
            step=state.budget.steps_executed,
            node_name=node_name,
            state_json=state.model_dump(mode="json"),
        )
        self._history.setdefault(state.assessment_id, []).append(checkpoint)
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
        if self._redis is not None:
            stored = await self._redis.get_json(f"apate:checkpoint:{assessment_id}:latest")
            if stored and "state" in stored:
                return AssessmentStateModel.model_validate(stored["state"])
        return None

    def list_checkpoints(self, assessment_id: uuid.UUID) -> list[StateCheckpoint]:
        return list(self._history.get(assessment_id, ()))
