"""Assessment session lifecycle schemas (P1-06)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.schemas.common import StrictModel
from backend.schemas.scope import AuthorizationRecord, BudgetConfig, OperatingMode, TargetScope


class AssessmentStatus(StrEnum):
    """Canonical lifecycle states of an APATE assessment session."""

    CREATED = "created"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class AssessmentCreate(StrictModel):
    """Request payload for creating a new authorized assessment session."""

    name: str = Field(..., min_length=3, max_length=255)
    description: str = Field(default="", max_length=2000)
    operating_mode: OperatingMode = OperatingMode.RESEARCH_SIMULATION
    objectives: list[str] = Field(..., min_length=1, max_length=25)
    target_scope: TargetScope
    authorization_record: AuthorizationRecord
    budget_config: BudgetConfig = Field(default_factory=BudgetConfig)


class AssessmentTransitionRequest(StrictModel):
    """Optional rationale accompanying a lifecycle state transition."""

    reason: str = Field(default="", max_length=500)


class AssessmentRead(StrictModel):
    """Complete assessment session record returned by API endpoints."""

    id: uuid.UUID
    name: str
    description: str
    operating_mode: OperatingMode
    status: AssessmentStatus
    objectives: list[str]
    target_scope: dict[str, Any]
    authorization_record: dict[str, Any]
    budget_config: dict[str, Any]
    budget_usage: dict[str, Any]
    created_by_id: uuid.UUID
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class AssessmentSummary(StrictModel):
    """Compact assessment entry for paginated listings."""

    id: uuid.UUID
    name: str
    operating_mode: OperatingMode
    status: AssessmentStatus
    created_by_id: uuid.UUID
    created_at: datetime
    updated_at: datetime


class AssessmentListResponse(StrictModel):
    """Paginated list of assessments."""

    items: list[AssessmentSummary]
    total: int
    limit: int
    offset: int
