"""Immutable EvidenceObject, ExecutionReceipt, and ProvenanceGraph schemas (P7-01,04,06)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import ConfigDict, Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel


class ExecutionMetadata(StrictModel):
    """Complete execution context attached to every evidence artifact (P7-04)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assessment_id: uuid.UUID
    task_id: str
    agent_role: str
    tool_name: str
    tool_version: str = "1.0"
    model_version: str = "none"
    config_hash: str = ""
    captured_at: datetime = Field(default_factory=utcnow)


class EvidenceObject(StrictModel):
    """Immutable, content-addressed evidence record storing raw + normalized output (P7-01,03)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    evidence_type: str
    raw_observation: str
    normalized_record: dict[str, Any] = Field(default_factory=dict)
    metadata: ExecutionMetadata
    content_sha256: str
    artifact_uri: str


class ExecutionReceipt(StrictModel):
    """Tamper-evident hash-chained execution receipt linking artifacts (P7-05)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    assessment_id: uuid.UUID
    evidence_id: str
    content_sha256: str
    prev_receipt_hash: str | None = None
    receipt_hash: str
    issued_at: datetime = Field(default_factory=utcnow)


class ProvenanceLink(StrictModel):
    """Directed provenance edge linking finding -> validation_run -> raw_observation (P7-06)."""

    source_id: str
    source_type: str
    target_id: str
    target_type: str
    relationship: str


class ProvenanceGraph(StrictModel):
    """Traceable provenance graph for an assessment's findings and artifacts."""

    assessment_id: uuid.UUID
    links: list[ProvenanceLink] = Field(default_factory=list)
