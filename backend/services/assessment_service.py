"""Assessment session lifecycle management service (P1-06)."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config.settings import Settings
from backend.db.base import utcnow
from backend.db.models import (
    AgentExecution,
    Assessment,
    Asset,
    AuditEvent,
    Evidence,
    User,
    Vulnerability,
)
from backend.db.redis import RedisBackend
from backend.safety.audit import record_audit_event
from backend.safety.scope_validator import ScopeValidator
from backend.schemas.assessment import AssessmentCreate, AssessmentStatus
from backend.services.event_bus import EventBus
from backend.services.task_manager import AsyncTaskManager

# Strict finite state machine transitions for assessment sessions
_ALLOWED_TRANSITIONS: dict[AssessmentStatus, set[AssessmentStatus]] = {
    AssessmentStatus.CREATED: {AssessmentStatus.RUNNING, AssessmentStatus.CANCELLED},
    AssessmentStatus.QUEUED: {AssessmentStatus.RUNNING, AssessmentStatus.CANCELLED},
    AssessmentStatus.RUNNING: {
        AssessmentStatus.PAUSED,
        AssessmentStatus.AWAITING_APPROVAL,
        AssessmentStatus.COMPLETED,
        AssessmentStatus.CANCELLED,
        AssessmentStatus.FAILED,
    },
    AssessmentStatus.PAUSED: {AssessmentStatus.RUNNING, AssessmentStatus.CANCELLED},
    AssessmentStatus.AWAITING_APPROVAL: {AssessmentStatus.RUNNING, AssessmentStatus.CANCELLED},
    AssessmentStatus.COMPLETED: set(),
    AssessmentStatus.CANCELLED: set(),
    AssessmentStatus.FAILED: set(),
}


class AssessmentNotFoundError(LookupError):
    """Raised when a requested assessment ID does not exist."""


class InvalidStateTransitionError(ValueError):
    """Raised when a requested lifecycle transition is illegal."""


class AssessmentService:
    """Coordinates assessment creation, scope validation, lifecycle state, caching, and audits."""

    def __init__(
        self,
        *,
        settings: Settings,
        redis: RedisBackend,
        event_bus: EventBus,
        task_manager: AsyncTaskManager,
    ) -> None:
        self._settings = settings
        self._redis = redis
        self._event_bus = event_bus
        self._task_manager = task_manager
        self._scope_validator = ScopeValidator(
            allow_external_targets=settings.allow_external_targets
        )

    @staticmethod
    def _working_state_key(assessment_id: uuid.UUID) -> str:
        return f"apate:working:assessment:{assessment_id}"

    async def create_assessment(
        self,
        session: AsyncSession,
        payload: AssessmentCreate,
        actor: User,
    ) -> Assessment:
        """Validate scope policy, persist assessment, cache working state, audit, and emit event."""
        self._scope_validator.validate_assessment_scope(
            scope=payload.target_scope,
            auth_record=payload.authorization_record,
            mode=payload.operating_mode,
        )

        assessment = Assessment(
            name=payload.name,
            description=payload.description,
            operating_mode=payload.operating_mode.value,
            status=AssessmentStatus.CREATED.value,
            objectives=list(payload.objectives),
            target_scope=payload.target_scope.model_dump(mode="json"),
            authorization_record=payload.authorization_record.model_dump(mode="json"),
            budget_config=payload.budget_config.model_dump(mode="json"),
            budget_usage={
                "wall_clock_seconds": 0,
                "tool_calls": 0,
                "tokens_used": 0,
                "graph_steps": 0,
            },
            created_by_id=actor.id,
        )
        session.add(assessment)
        await session.flush()

        await record_audit_event(
            session,
            assessment_id=assessment.id,
            actor_id=actor.id,
            actor_type="user",
            event_type="assessment.created",
            action="create_assessment",
            outcome="allowed",
            resource_type="assessment",
            resource_id=str(assessment.id),
            details={
                "name": assessment.name,
                "operating_mode": assessment.operating_mode,
                "allowed_targets_count": len(payload.target_scope.allowed_targets),
                "authorization_reference": payload.authorization_record.authorization_reference,
            },
        )
        await session.commit()
        await session.refresh(assessment)

        await self._sync_working_state(assessment)
        await self._event_bus.publish(
            assessment_id=assessment.id,
            event_type="assessment.created",
            source="assessment_service",
            payload={"status": assessment.status, "operating_mode": assessment.operating_mode},
        )
        return assessment

    async def get_assessment(self, session: AsyncSession, assessment_id: uuid.UUID) -> Assessment:
        stmt = select(Assessment).where(Assessment.id == assessment_id)
        assessment = (await session.execute(stmt)).scalar_one_or_none()
        if assessment is None:
            raise AssessmentNotFoundError(f"Assessment '{assessment_id}' not found.")
        return assessment

    async def list_assessments(
        self,
        session: AsyncSession,
        *,
        status: AssessmentStatus | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[Assessment], int]:
        base_query = select(Assessment)
        count_query = select(func.count()).select_from(Assessment)
        if status is not None:
            base_query = base_query.where(Assessment.status == status.value)
            count_query = count_query.where(Assessment.status == status.value)

        total = int((await session.execute(count_query)).scalar_one())
        items = list(
            (
                await session.execute(
                    base_query.order_by(desc(Assessment.created_at)).limit(limit).offset(offset)
                )
            ).scalars()
        )
        return items, total

    async def transition_assessment(
        self,
        session: AsyncSession,
        assessment_id: uuid.UUID,
        target_status: AssessmentStatus,
        actor: User,
        *,
        reason: str = "",
    ) -> Assessment:
        """Transition an assessment session through validated FSM rules with audit & events."""
        assessment = await self.get_assessment(session, assessment_id)
        current = AssessmentStatus(assessment.status)

        if target_status not in _ALLOWED_TRANSITIONS[current]:
            raise InvalidStateTransitionError(
                f"Cannot transition assessment from '{current.value}' to '{target_status.value}'."
            )

        now = utcnow()
        assessment.status = target_status.value
        if target_status == AssessmentStatus.RUNNING and assessment.started_at is None:
            assessment.started_at = now
        if target_status in {
            AssessmentStatus.COMPLETED,
            AssessmentStatus.CANCELLED,
            AssessmentStatus.FAILED,
        }:
            assessment.completed_at = now

        if target_status == AssessmentStatus.CANCELLED:
            await self._task_manager.cancel_assessment_tasks(assessment.id)

        await record_audit_event(
            session,
            assessment_id=assessment.id,
            actor_id=actor.id,
            actor_type="user",
            event_type=f"assessment.{target_status.value}",
            action=f"transition_to_{target_status.value}",
            outcome="success",
            resource_type="assessment",
            resource_id=str(assessment.id),
            details={
                "from_status": current.value,
                "to_status": target_status.value,
                "reason": reason,
            },
        )
        await session.commit()
        await session.refresh(assessment)

        await self._sync_working_state(assessment)
        await self._event_bus.publish(
            assessment_id=assessment.id,
            event_type=f"assessment.{target_status.value}",
            source="assessment_service",
            payload={
                "from_status": current.value,
                "to_status": target_status.value,
                "reason": reason,
            },
        )

        # Schedule a lightweight Phase 1 heartbeat task when transitioning to RUNNING
        # (Replaced by the LangGraph Cognitive Orchestrator in Phase 2)
        if target_status == AssessmentStatus.RUNNING:
            assessment_uuid = assessment.id

            async def _session_bootstrap_heartbeat() -> None:
                await asyncio.sleep(0.01)
                await self._event_bus.publish(
                    assessment_id=assessment_uuid,
                    event_type="orchestrator.session_initialized",
                    source="task_manager",
                    payload={"phase": "v0.1", "status": "ready_for_orchestration"},
                )

            self._task_manager.submit(
                name="session_bootstrap",
                coro_factory=_session_bootstrap_heartbeat,
                assessment_id=assessment.id,
                timeout_seconds=30.0,
            )

        return assessment

    async def list_assets(
        self, session: AsyncSession, assessment_id: uuid.UUID
    ) -> list[Asset]:
        await self.get_assessment(session, assessment_id)
        stmt = select(Asset).where(Asset.assessment_id == assessment_id).order_by(Asset.created_at)
        return list((await session.execute(stmt)).scalars())

    async def list_executions(
        self, session: AsyncSession, assessment_id: uuid.UUID
    ) -> list[AgentExecution]:
        await self.get_assessment(session, assessment_id)
        stmt = (
            select(AgentExecution)
            .where(AgentExecution.assessment_id == assessment_id)
            .order_by(AgentExecution.created_at)
        )
        return list((await session.execute(stmt)).scalars())

    async def list_vulnerabilities(
        self, session: AsyncSession, assessment_id: uuid.UUID
    ) -> list[Vulnerability]:
        await self.get_assessment(session, assessment_id)
        stmt = (
            select(Vulnerability)
            .where(Vulnerability.assessment_id == assessment_id)
            .order_by(Vulnerability.created_at)
        )
        return list((await session.execute(stmt)).scalars())

    async def list_evidence(
        self, session: AsyncSession, assessment_id: uuid.UUID
    ) -> list[Evidence]:
        await self.get_assessment(session, assessment_id)
        stmt = (
            select(Evidence)
            .where(Evidence.assessment_id == assessment_id)
            .order_by(Evidence.created_at)
        )
        return list((await session.execute(stmt)).scalars())

    async def list_audit_events(
        self, session: AsyncSession, assessment_id: uuid.UUID
    ) -> list[AuditEvent]:
        await self.get_assessment(session, assessment_id)
        stmt = (
            select(AuditEvent)
            .where(AuditEvent.assessment_id == assessment_id)
            .order_by(AuditEvent.created_at)
        )
        return list((await session.execute(stmt)).scalars())

    async def get_working_state(self, assessment_id: uuid.UUID) -> dict[str, Any] | None:
        return await self._redis.get_json(self._working_state_key(assessment_id))

    async def _sync_working_state(self, assessment: Assessment) -> None:
        await self._redis.set_json(
            self._working_state_key(assessment.id),
            {
                "assessment_id": str(assessment.id),
                "status": assessment.status,
                "operating_mode": assessment.operating_mode,
                "updated_at": assessment.updated_at.isoformat(),
            },
            ttl_seconds=86400,
        )
