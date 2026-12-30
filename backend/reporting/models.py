"""Canonical assessment report schemas covering all 12 SRS §4.1 finding fields (P9-02..10)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel
from backend.schemas.domain import FindingStatus, Severity


class ProofOfConceptBundle(StrictModel):
    """Reproducible non-destructive evidence reference bundle for a finding (P9-06)."""

    test_case_id: str = ""
    reproducible: bool = False
    runs_executed: int = 0
    evidence_refs: list[str] = Field(default_factory=list)
    evidence_hashes: list[str] = Field(default_factory=list)
    reproduction_steps: list[str] = Field(default_factory=list)


class TechnicalFindingCard(StrictModel):
    """Standardized 12-field technical finding card required by PRD/SRS §4.1 (P9-03)."""

    finding_id: str
    title: str
    asset: str
    classification: dict[str, Any]  # cwe_id, cve_ids, category
    severity: Severity
    contextual_cvss_score: float = Field(..., ge=0.0, le=10.0)
    evidence_confidence: float = Field(..., ge=0.0, le=1.0)
    status: FindingStatus
    root_cause: str
    evidence: ProofOfConceptBundle
    validation_outcome: str
    impact: str
    remediation: str
    provenance: dict[str, Any] = Field(default_factory=dict)


class ExecutiveSummary(StrictModel):
    """Executive risk summary, scope overview, and key validated paths (P9-02)."""

    assessment_name: str
    operating_mode: str
    overall_risk_rating: Severity
    total_assets_discovered: int
    validated_findings_count: int
    inconclusive_findings_count: int
    rejected_false_positives_count: int
    severity_breakdown: dict[str, int]
    key_attack_paths: list[str] = Field(default_factory=list)
    narrative: str


class TimelineEntry(StrictModel):
    """Chronological assessment timeline milestone (P9-10)."""

    timestamp: datetime
    actor: str
    event_type: str
    summary: str


class AssessmentReport(StrictModel):
    """Complete evidence-backed APATE security assessment report."""

    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    assessment_id: uuid.UUID
    generated_at: datetime = Field(default_factory=utcnow)
    apate_version: str = "0.9.0"
    executive_summary: ExecutiveSummary
    affected_assets: list[dict[str, Any]] = Field(default_factory=list)
    technical_findings: list[TechnicalFindingCard] = Field(default_factory=list)
    attack_path_narratives: list[str] = Field(default_factory=list)
    limitations_and_assumptions: list[str] = Field(default_factory=list)
    inconclusive_disclosures: list[str] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
