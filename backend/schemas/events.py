"""Real-time event streaming schemas (P1-09)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field

from backend.schemas.common import StrictModel


class StreamEvent(StrictModel):
    """Canonical event envelope emitted over Redis Streams, SSE, and WebSockets."""

    stream_id: str | None = None
    event_type: str = Field(..., min_length=2, max_length=128)
    assessment_id: uuid.UUID
    source: str = Field(..., min_length=2, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime


class EventPublishRequest(StrictModel):
    """Internal/admin diagnostic payload for emitting a structured assessment event."""

    event_type: str = Field(..., min_length=2, max_length=128)
    source: str = Field(default="system", min_length=2, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
