"""Redis Streams event bus for real-time assessment telemetry (P1-09)."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncGenerator
from datetime import datetime
from typing import Any

from backend.config.secrets import redact_secrets
from backend.db.base import utcnow
from backend.db.redis import RedisBackend
from backend.schemas.events import StreamEvent


def stream_key_for_assessment(assessment_id: uuid.UUID) -> str:
    """Return canonical Redis Streams key for an assessment session."""
    return f"apate:events:assessment:{assessment_id}"


class EventBus:
    """Publishes and streams structured assessment events over Redis Streams."""

    def __init__(self, redis_backend: RedisBackend, maxlen: int = 10000) -> None:
        self._redis = redis_backend
        self._maxlen = maxlen

    async def publish(
        self,
        *,
        assessment_id: uuid.UUID,
        event_type: str,
        source: str,
        payload: dict[str, Any] | None = None,
    ) -> StreamEvent:
        """Publish a redacted structured event to the assessment's stream."""
        timestamp = utcnow()
        safe_payload: dict[str, Any] = redact_secrets(payload or {})
        fields = {
            "event_type": event_type,
            "assessment_id": str(assessment_id),
            "source": source,
            "payload": json.dumps(safe_payload, default=str),
            "timestamp": timestamp.isoformat(),
        }
        stream_id = await self._redis.xadd(
            stream_key_for_assessment(assessment_id),
            fields,
            maxlen=self._maxlen,
        )
        return StreamEvent(
            stream_id=stream_id,
            event_type=event_type,
            assessment_id=assessment_id,
            source=source,
            payload=safe_payload,
            timestamp=timestamp,
        )

    async def get_history(
        self,
        assessment_id: uuid.UUID,
        *,
        after_id: str = "-",
        count: int = 100,
    ) -> list[StreamEvent]:
        """Fetch historical stream events for an assessment."""
        entries = await self._redis.xrange(
            stream_key_for_assessment(assessment_id),
            start=after_id,
            count=count,
        )
        return [self._deserialize(entry_id, data) for entry_id, data in entries]

    async def subscribe(
        self,
        assessment_id: uuid.UUID,
        *,
        last_id: str = "0-0",
        block_ms: int = 500,
        max_events: int | None = None,
    ) -> AsyncGenerator[StreamEvent, None]:
        """Yield StreamEvents from Redis Streams starting after `last_id`."""
        cursor = last_id
        emitted = 0
        key = stream_key_for_assessment(assessment_id)

        while True:
            entries = await self._redis.xread_next(key, cursor, block_ms=block_ms)
            for entry_id, data in entries:
                cursor = entry_id
                event = self._deserialize(entry_id, data)
                yield event
                emitted += 1
                if max_events is not None and emitted >= max_events:
                    return
            if max_events is not None and emitted >= max_events:
                return

    @staticmethod
    def _deserialize(entry_id: str, data: dict[str, str]) -> StreamEvent:
        return StreamEvent(
            stream_id=entry_id,
            event_type=data["event_type"],
            assessment_id=uuid.UUID(data["assessment_id"]),
            source=data["source"],
            payload=json.loads(data.get("payload", "{}")),
            timestamp=datetime.fromisoformat(data["timestamp"]),
        )
