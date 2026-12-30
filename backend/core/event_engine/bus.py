"""Structured observation and orchestration event publishing (P2-17)."""

from __future__ import annotations

import uuid
from typing import Any

from backend.core.state.contracts import (
    AgentMessage,
    DisagreementRecord,
    ObservationRecord,
    VerifiedFindingRecord,
)
from backend.services.event_bus import EventBus


class OrchestrationEventPublisher:
    """Bridges typed agent observations/messages/verdicts onto the assessment EventBus."""

    def __init__(self, event_bus: EventBus | None = None) -> None:
        self._event_bus = event_bus

    async def publish_observation(
        self, assessment_id: uuid.UUID, observation: ObservationRecord
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            assessment_id=assessment_id,
            event_type=f"observation.{observation.observation_type}",
            source=observation.agent_role.value,
            payload=observation.model_dump(mode="json"),
        )

    async def publish_agent_message(
        self, assessment_id: uuid.UUID, message: AgentMessage
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            assessment_id=assessment_id,
            event_type=f"agent.message.{message.message_type}",
            source=message.sender.value,
            payload=message.model_dump(mode="json"),
        )

    async def publish_finding(
        self, assessment_id: uuid.UUID, finding: VerifiedFindingRecord
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            assessment_id=assessment_id,
            event_type=f"finding.{finding.status.value}",
            source="critic",
            payload=finding.model_dump(mode="json"),
        )

    async def publish_disagreement(
        self, assessment_id: uuid.UUID, disagreement: DisagreementRecord
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            assessment_id=assessment_id,
            event_type="critic.disagreement",
            source="critic",
            payload=disagreement.model_dump(mode="json"),
        )

    async def publish_lifecycle(
        self, assessment_id: uuid.UUID, event_type: str, payload: dict[str, Any]
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish(
            assessment_id=assessment_id,
            event_type=event_type,
            source="master_orchestrator",
            payload=payload,
        )
