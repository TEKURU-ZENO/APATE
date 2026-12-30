"""Redis-backed Working Memory storing live assessment state and active tasks (P8-16)."""

from __future__ import annotations

import uuid
from typing import Any

from backend.db.redis import RedisBackend


class WorkingMemoryStore:
    """Short-lived active assessment context stored in Redis with TTL."""

    def __init__(self, redis_backend: RedisBackend, default_ttl_seconds: int = 3600) -> None:
        self._redis = redis_backend
        self._ttl = default_ttl_seconds

    @staticmethod
    def _key(assessment_id: uuid.UUID, slot: str) -> str:
        return f"apate:mem:working:{assessment_id}:{slot}"

    async def put(
        self, assessment_id: uuid.UUID, slot: str, data: dict[str, Any]
    ) -> None:
        await self._redis.set_json(self._key(assessment_id, slot), data, ttl_seconds=self._ttl)

    async def get(self, assessment_id: uuid.UUID, slot: str) -> dict[str, Any] | None:
        return await self._redis.get_json(self._key(assessment_id, slot))

    async def clear(self, assessment_id: uuid.UUID, slot: str) -> None:
        await self._redis.delete(self._key(assessment_id, slot))
