"""Real-time assessment event streaming via SSE and Redis Streams (P1-09)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.dependencies import (
    get_assessment_service,
    get_current_user,
    get_event_bus,
    require_roles,
)
from backend.db.models import User
from backend.db.session import get_db_session
from backend.schemas.auth import Role
from backend.schemas.events import EventPublishRequest, StreamEvent
from backend.services.assessment_service import AssessmentService
from backend.services.auth_service import AuthService
from backend.services.event_bus import EventBus

router = APIRouter(prefix="/assessments/{assessment_id}/events", tags=["events"])


@router.get(
    "/history",
    response_model=list[StreamEvent],
    summary="Fetch historical assessment events from Redis Streams",
)
async def get_event_history(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    after_id: Annotated[str, Query()] = "-",
    count: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[StreamEvent]:
    await service.get_assessment(session, assessment_id)
    return await event_bus.get_history(assessment_id, after_id=after_id, count=count)


@router.get(
    "/stream",
    summary="Stream real-time assessment events via Server-Sent Events (SSE)",
)
async def stream_assessment_events(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    last_id: Annotated[str, Query()] = "0-0",
    max_events: Annotated[int | None, Query(ge=1, le=1000)] = None,
) -> StreamingResponse:
    await service.get_assessment(session, assessment_id)

    async def _sse_generator() -> AsyncGenerator[str, None]:
        async for event in event_bus.subscribe(
            assessment_id,
            last_id=last_id,
            block_ms=250,
            max_events=max_events,
        ):
            payload_json = event.model_dump_json()
            yield f"id: {event.stream_id}\nevent: {event.event_type}\ndata: {payload_json}\n\n"

    return StreamingResponse(
        _sse_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post(
    "",
    response_model=StreamEvent,
    status_code=status.HTTP_201_CREATED,
    summary="Publish a structured event onto an assessment stream (admin/operator)",
)
async def publish_assessment_event(
    assessment_id: uuid.UUID,
    body: EventPublishRequest,
    _current_user: Annotated[User, Depends(require_roles(Role.ADMIN, Role.OPERATOR))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
) -> StreamEvent:
    await service.get_assessment(session, assessment_id)
    return await event_bus.publish(
        assessment_id=assessment_id,
        event_type=body.event_type,
        source=body.source,
        payload=body.payload,
    )


@router.websocket("/ws")
async def websocket_assessment_events(
    websocket: WebSocket,
    assessment_id: uuid.UUID,
    token: Annotated[str | None, Query()] = None,
    last_id: Annotated[str, Query()] = "0-0",
    max_events: Annotated[int | None, Query(ge=1, le=1000)] = None,
) -> None:
    """Stream real-time assessment events over WebSocket backed by Redis Streams."""
    settings = websocket.app.state.settings
    event_bus: EventBus = websocket.app.state.event_bus

    if not token:
        await websocket.close(code=4401)
        return
    try:
        AuthService(settings).decode_access_token(token)
    except Exception:
        await websocket.close(code=4401)
        return

    await websocket.accept()
    try:
        async for event in event_bus.subscribe(
            assessment_id,
            last_id=last_id,
            block_ms=250,
            max_events=max_events,
        ):
            await websocket.send_json(event.model_dump(mode="json"))
    except WebSocketDisconnect:
        return
