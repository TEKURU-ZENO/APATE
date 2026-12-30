"""Validation task contracts, approved test cases, and ADR-004 safety pre-checks (P6-11,12,16)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel

PROHIBITED_ACTION_CLASSES: frozenset[str] = frozenset(
    {
        "credential_harvesting",
        "persistence",
        "stealth_evasion",
        "data_exfiltration",
        "uncontrolled_lateral_movement",
        "destructive_mutation",
        "denial_of_service",
    }
)


class SafetyBoundaryViolationError(PermissionError):
    """Raised when a validation request violates ADR-004 non-destructive lab boundaries."""


class ValidationOutcome(StrEnum):
    """Canonical controlled validation outcomes (P6-16)."""

    VALIDATED = "validated"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"


class ApprovedTestCase(StrictModel):
    """Pre-registered, non-destructive validation test-case contract (P6-12)."""

    test_case_id: str
    adapter_name: str
    cwe_ids: list[str]
    description: str
    non_destructive: bool = True
    action_class: str = "non_destructive_verification"
    expected_side_effects: str = "none"
    max_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)


class ValidationTaskContract(StrictModel):
    """Structured validation task dispatched to the Validation Engine (P6-11)."""

    validation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    assessment_id: uuid.UUID
    finding_id: str
    test_case_id: str
    target: str
    port: int | None = Field(default=None, ge=1, le=65535)
    snapshot_id: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    repeat_runs: int = Field(default=2, ge=1, le=5)


class ValidationRunRecord(StrictModel):
    """Single execution trace of a controlled validation test with hashed evidence (P6-17)."""

    run_index: int
    outcome: ValidationOutcome
    execution_mode: Literal["live", "fixture"] = "live"
    deterministic_check_passed: bool
    evidence_sha256: str
    raw_excerpt: str = ""
    observed_signals: dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0
    executed_at: datetime = Field(default_factory=utcnow)


class ReproducibilityReport(StrictModel):
    """Aggregated result across repeat runs plus cleanup status (P6-18, P6-19)."""

    validation_id: str
    finding_id: str
    test_case_id: str
    target: str
    final_outcome: ValidationOutcome
    runs_executed: int
    consistent_runs: int
    reproducible: bool
    cleanup_verified: bool
    limitations: list[str] = Field(default_factory=list)
    run_records: list[ValidationRunRecord] = Field(default_factory=list)
    evidence_hashes: list[str] = Field(default_factory=list)


def enforce_validation_safety_prechecks(test_case: ApprovedTestCase) -> None:
    """Reject any destructive or prohibited validation contract before execution (ADR-004)."""
    if not test_case.non_destructive:
        raise SafetyBoundaryViolationError(
            f"Test case '{test_case.test_case_id}' is not marked non_destructive=True."
        )
    if test_case.action_class.lower() in PROHIBITED_ACTION_CLASSES:
        raise SafetyBoundaryViolationError(
            f"Prohibited action class '{test_case.action_class}' rejected by ADR-004 boundary."
        )
