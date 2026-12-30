"""Read schemas for Assets, Agent Executions, Vulnerabilities, Evidence, and Audit Events."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from backend.schemas.common import StrictModel


class FindingStatus(StrEnum):
    """Strict finding verification lifecycle defined in SRS §2 (FR-08)."""

    HYPOTHESIZED = "hypothesized"
    UNDER_INVESTIGATION = "under_investigation"
    VALIDATED = "validated"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


class Severity(StrEnum):
    """Contextual vulnerability severity tiers."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class AssetRead(StrictModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    asset_type: str
    address_or_hostname: str
    ports_and_services: list[dict[str, Any]]
    technology_stack: list[dict[str, Any]]
    version_evidence: dict[str, Any]
    discovery_source: str
    discovery_timestamp: datetime
    confidence: float
    scope_status: str
    created_at: datetime


class AgentExecutionRead(StrictModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    parent_execution_id: uuid.UUID | None
    agent_role: str
    task_type: str
    status: str
    output_summary: dict[str, Any]
    model_id: str | None
    prompt_hash: str | None
    tokens_used: int
    confidence: float | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class VulnerabilityRead(StrictModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    asset_id: uuid.UUID | None
    title: str
    status: FindingStatus
    cwe_id: str | None
    cve_ids: list[str]
    severity: Severity
    cvss_score: float | None
    cvss_vector: str | None
    evidence_confidence: float
    root_cause: str
    supporting_evidence: list[str]
    contradictory_evidence: list[str]
    validation_outcome: dict[str, Any]
    impact_assessment: dict[str, Any]
    remediation: str
    provenance: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class EvidenceRead(StrictModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    execution_id: uuid.UUID | None
    vulnerability_id: uuid.UUID | None
    evidence_type: str
    source_tool: str
    tool_version: str | None
    model_version: str | None
    content_sha256: str
    artifact_uri: str | None
    normalized_payload: dict[str, Any]
    execution_metadata: dict[str, Any]
    created_at: datetime


class AuditEventRead(StrictModel):
    id: uuid.UUID
    assessment_id: uuid.UUID | None
    actor_id: uuid.UUID | None
    actor_type: str
    event_type: str
    action: str
    outcome: str
    resource_type: str
    resource_id: str | None
    details: dict[str, Any]
    prev_event_hash: str | None
    event_hash: str
    created_at: datetime
