"""Assessment session management & read routes (/api/v1/assessments) (P1-06)."""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.dependencies import (
    get_assessment_service,
    get_current_user,
    get_task_manager,
    require_roles,
)
from backend.db.models import User
from backend.db.session import get_db_session
from backend.schemas.assessment import (
    AssessmentCreate,
    AssessmentListResponse,
    AssessmentRead,
    AssessmentStatus,
    AssessmentSummary,
    AssessmentTransitionRequest,
)
from backend.schemas.auth import Role
from backend.schemas.domain import (
    AgentExecutionRead,
    AssetRead,
    AuditEventRead,
    EvidenceRead,
    VulnerabilityRead,
)
from backend.services.assessment_service import AssessmentService
from backend.services.task_manager import AsyncTaskManager

router = APIRouter(prefix="/assessments", tags=["assessments"])

_OPERATOR_ROLES = (Role.ADMIN, Role.AUTHORIZER, Role.OPERATOR, Role.RESEARCHER)


@router.post(
    "",
    response_model=AssessmentRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new authorized assessment session",
)
async def create_assessment(
    payload: AssessmentCreate,
    current_user: Annotated[User, Depends(require_roles(*_OPERATOR_ROLES))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> AssessmentRead:
    assessment = await service.create_assessment(session, payload, actor=current_user)
    return AssessmentRead.model_validate(assessment)


@router.get(
    "",
    response_model=AssessmentListResponse,
    summary="List assessment sessions with optional status filter",
)
async def list_assessments(
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    status_filter: Annotated[AssessmentStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AssessmentListResponse:
    items, total = await service.list_assessments(
        session, status=status_filter, limit=limit, offset=offset
    )
    return AssessmentListResponse(
        items=[AssessmentSummary.model_validate(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{assessment_id}",
    response_model=AssessmentRead,
    summary="Retrieve full assessment session details",
)
async def get_assessment(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> AssessmentRead:
    assessment = await service.get_assessment(session, assessment_id)
    return AssessmentRead.model_validate(assessment)


@router.post(
    "/{assessment_id}/start",
    response_model=AssessmentRead,
    summary="Start an authorized assessment session",
)
async def start_assessment(
    assessment_id: uuid.UUID,
    current_user: Annotated[User, Depends(require_roles(*_OPERATOR_ROLES))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    body: AssessmentTransitionRequest | None = None,
) -> AssessmentRead:
    assessment = await service.transition_assessment(
        session,
        assessment_id,
        AssessmentStatus.RUNNING,
        actor=current_user,
        reason=body.reason if body else "",
    )
    return AssessmentRead.model_validate(assessment)


@router.post(
    "/{assessment_id}/pause",
    response_model=AssessmentRead,
    summary="Pause a running assessment session",
)
async def pause_assessment(
    assessment_id: uuid.UUID,
    current_user: Annotated[User, Depends(require_roles(*_OPERATOR_ROLES))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    body: AssessmentTransitionRequest | None = None,
) -> AssessmentRead:
    assessment = await service.transition_assessment(
        session,
        assessment_id,
        AssessmentStatus.PAUSED,
        actor=current_user,
        reason=body.reason if body else "",
    )
    return AssessmentRead.model_validate(assessment)


@router.post(
    "/{assessment_id}/resume",
    response_model=AssessmentRead,
    summary="Resume a paused or approval-gated assessment session",
)
async def resume_assessment(
    assessment_id: uuid.UUID,
    current_user: Annotated[User, Depends(require_roles(*_OPERATOR_ROLES))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    body: AssessmentTransitionRequest | None = None,
) -> AssessmentRead:
    assessment = await service.transition_assessment(
        session,
        assessment_id,
        AssessmentStatus.RUNNING,
        actor=current_user,
        reason=body.reason if body else "",
    )
    return AssessmentRead.model_validate(assessment)


@router.post(
    "/{assessment_id}/cancel",
    response_model=AssessmentRead,
    summary="Cancel an assessment session and terminate active background tasks",
)
async def cancel_assessment(
    assessment_id: uuid.UUID,
    current_user: Annotated[User, Depends(require_roles(*_OPERATOR_ROLES))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    body: AssessmentTransitionRequest | None = None,
) -> AssessmentRead:
    assessment = await service.transition_assessment(
        session,
        assessment_id,
        AssessmentStatus.CANCELLED,
        actor=current_user,
        reason=body.reason if body else "",
    )
    return AssessmentRead.model_validate(assessment)


@router.get("/{assessment_id}/assets", response_model=list[AssetRead])
async def list_assessment_assets(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> list[AssetRead]:
    return [AssetRead.model_validate(a) for a in await service.list_assets(session, assessment_id)]


@router.get("/{assessment_id}/executions", response_model=list[AgentExecutionRead])
async def list_assessment_executions(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> list[AgentExecutionRead]:
    return [
        AgentExecutionRead.model_validate(e)
        for e in await service.list_executions(session, assessment_id)
    ]


@router.get("/{assessment_id}/vulnerabilities", response_model=list[VulnerabilityRead])
async def list_assessment_vulnerabilities(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> list[VulnerabilityRead]:
    return [
        VulnerabilityRead.model_validate(v)
        for v in await service.list_vulnerabilities(session, assessment_id)
    ]


@router.get("/{assessment_id}/evidence", response_model=list[EvidenceRead])
async def list_assessment_evidence(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> list[EvidenceRead]:
    return [
        EvidenceRead.model_validate(ev)
        for ev in await service.list_evidence(session, assessment_id)
    ]


@router.get("/{assessment_id}/audit-events", response_model=list[AuditEventRead])
async def list_assessment_audit_events(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> list[AuditEventRead]:
    return [
        AuditEventRead.model_validate(ev)
        for ev in await service.list_audit_events(session, assessment_id)
    ]


@router.get("/{assessment_id}/tasks", summary="List managed async tasks for an assessment")
async def list_assessment_tasks(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
    task_manager: Annotated[AsyncTaskManager, Depends(get_task_manager)],
) -> list[dict[str, Any]]:
    await service.get_assessment(session, assessment_id)
    return [info.to_dict() for info in task_manager.list_for_assessment(assessment_id)]


@router.get("/{assessment_id}/working-state", summary="Retrieve Redis working state snapshot")
async def get_assessment_working_state(
    assessment_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> dict[str, Any]:
    await service.get_assessment(session, assessment_id)
    state = await service.get_working_state(assessment_id)
    return state or {"assessment_id": str(assessment_id), "status": "unavailable"}
