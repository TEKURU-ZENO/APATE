"""Typed attack graph node, edge, and path schemas (P5-01 through P5-07)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


class NodeType(StrEnum):
    """Canonical attack graph node types required by Phase 5."""

    ASSET = "asset"
    VULNERABILITY = "vulnerability"
    IDENTITY_PRIVILEGE = "identity_privilege"
    TRUST_BOUNDARY = "trust_boundary"
    EVIDENCE = "evidence"


class EdgeType(StrEnum):
    """Canonical attack graph relationship types."""

    EXPOSES = "exposes"
    REACHES = "reaches"
    DEPENDS_ON = "depends_on"
    HAS_VULNERABILITY = "has_vulnerability"
    ENABLES_ACCESS = "enables_access"
    GRANTS_PRIVILEGE = "grants_privilege"
    CROSSES_BOUNDARY = "crosses_boundary"
    SUPPORTED_BY = "supported_by"
    CONTRADICTED_BY = "contradicted_by"


class GraphNode(StrictModel):
    """Typed node in an APATE attack graph."""

    node_id: str
    node_type: NodeType
    label: str
    severity: Severity = Severity.INFORMATIONAL
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    trust_zone: str = "internal_lab"
    validated: bool = False
    refuted: bool = False
    attributes: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(StrictModel):
    """Typed directed relationship edge with confidence and provenance."""

    edge_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str
    target_id: str
    edge_type: EdgeType
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    weight: float = Field(default=1.0, ge=0.0)
    evidence_refs: list[str] = Field(default_factory=list)
    contradictory_refs: list[str] = Field(default_factory=list)
    attributes: dict[str, Any] = Field(default_factory=dict)


class PathImpactEstimate(StrictModel):
    """Estimated security consequence of traversing an attack path."""

    confidentiality: str = "low"
    integrity: str = "low"
    availability: str = "none"
    boundaries_crossed: int = 0
    max_severity: Severity = Severity.MEDIUM
    impact_score: float = Field(default=0.5, ge=0.0, le=1.0)


class AttackPath(StrictModel):
    """Ranked multi-step compromise path with propagated confidence and explanation."""

    path_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    node_ids: list[str]
    edge_types: list[EdgeType]
    hop_count: int
    propagated_confidence: float = Field(..., ge=0.0, le=1.0)
    risk_score: float = Field(..., ge=0.0, le=1.0)
    contradiction_penalty: float = Field(default=0.0, ge=0.0, le=1.0)
    impact: PathImpactEstimate
    explanation: str
    evidence_refs: list[str] = Field(default_factory=list)


class AttackGraphSnapshot(StrictModel):
    """Serializable attack graph snapshot suitable for storage and UI rendering."""

    assessment_id: uuid.UUID
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    ranked_paths: list[AttackPath] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=utcnow)
