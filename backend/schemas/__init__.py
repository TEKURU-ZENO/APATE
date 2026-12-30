"""Strict Pydantic v2 schemas for APATE API contracts (P1-03)."""

from backend.schemas.assessment import (
    AssessmentCreate,
    AssessmentListResponse,
    AssessmentRead,
    AssessmentStatus,
    AssessmentSummary,
    AssessmentTransitionRequest,
)
from backend.schemas.auth import (
    LoginRequest,
    Role,
    TokenResponse,
    UserCreate,
    UserRead,
)
from backend.schemas.common import ErrorDetail, ErrorEnvelope, StrictModel
from backend.schemas.domain import (
    AgentExecutionRead,
    AssetRead,
    AuditEventRead,
    EvidenceRead,
    FindingStatus,
    Severity,
    VulnerabilityRead,
)
from backend.schemas.events import EventPublishRequest, StreamEvent
from backend.schemas.scope import (
    AuthorizationRecord,
    BudgetConfig,
    OperatingMode,
    TargetScope,
)

__all__ = [
    "AgentExecutionRead",
    "AssessmentCreate",
    "AssessmentListResponse",
    "AssessmentRead",
    "AssessmentStatus",
    "AssessmentSummary",
    "AssessmentTransitionRequest",
    "AssetRead",
    "AuditEventRead",
    "AuthorizationRecord",
    "BudgetConfig",
    "ErrorDetail",
    "ErrorEnvelope",
    "EventPublishRequest",
    "EvidenceRead",
    "FindingStatus",
    "LoginRequest",
    "OperatingMode",
    "Role",
    "Severity",
    "StreamEvent",
    "StrictModel",
    "TargetScope",
    "TokenResponse",
    "UserCreate",
    "UserRead",
    "VulnerabilityRead",
]
