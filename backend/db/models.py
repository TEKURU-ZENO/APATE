"""SQLAlchemy 2.0 ORM schemas for APATE Phase 1 (P1-14 through P1-19)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base, JSONVariant, TimestampMixin, UUIDPrimaryKeyMixin, utcnow


class User(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Platform user account with role-based access control."""

    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="operator", nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    assessments: Mapped[list[Assessment]] = relationship(back_populates="created_by")


class Assessment(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Authorized security assessment session (P1-14)."""

    __tablename__ = "assessments"
    __table_args__ = (
        Index("ix_assessments_status_created", "status", "created_at"),
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    operating_mode: Mapped[str] = mapped_column(
        String(32), default="research_simulation", nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), default="created", nullable=False, index=True
    )
    objectives: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    target_scope: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    authorization_record: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    budget_config: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    budget_usage: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)

    created_by_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    created_by: Mapped[User] = relationship(back_populates="assessments")
    assets: Mapped[list[Asset]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    executions: Mapped[list[AgentExecution]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )
    evidence_items: Mapped[list[Evidence]] = relationship(
        back_populates="assessment", cascade="all, delete-orphan"
    )


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Discovered in-scope asset record (P1-15)."""

    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_assessment_address", "assessment_id", "address_or_hostname"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    address_or_hostname: Mapped[str] = mapped_column(String(512), nullable=False)
    ports_and_services: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONVariant, default=list, nullable=False
    )
    technology_stack: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONVariant, default=list, nullable=False
    )
    version_evidence: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    discovery_source: Mapped[str] = mapped_column(String(128), nullable=False)
    discovery_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    scope_status: Mapped[str] = mapped_column(String(32), default="in_scope", nullable=False)

    assessment: Mapped[Assessment] = relationship(back_populates="assets")
    vulnerabilities: Mapped[list[Vulnerability]] = relationship(back_populates="asset")


class AgentExecution(UUIDPrimaryKeyMixin, Base):
    """Execution record for a single agent task step with provenance metadata (P1-16)."""

    __tablename__ = "agent_executions"
    __table_args__ = (
        Index("ix_agent_exec_assessment_status", "assessment_id", "status"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    parent_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agent_executions.id", ondelete="SET NULL"),
        nullable=True,
    )
    agent_role: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_type: Mapped[str] = mapped_column(String(128), nullable=False)
    task_payload: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False, index=True)
    output_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    model_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    prompt_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tokens_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    assessment: Mapped[Assessment] = relationship(back_populates="executions")


class Vulnerability(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Vulnerability hypothesis or verified finding enforcing the strict lifecycle (P1-17)."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        Index("ix_vulns_assessment_status", "assessment_id", "status"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="hypothesized", nullable=False, index=True
    )
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    cve_ids: Mapped[list[str]] = mapped_column(JSONVariant, default=list, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="informational", nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, default="", nullable=False)
    supporting_evidence: Mapped[list[str]] = mapped_column(
        JSONVariant, default=list, nullable=False
    )
    contradictory_evidence: Mapped[list[str]] = mapped_column(
        JSONVariant, default=list, nullable=False
    )
    validation_outcome: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    impact_assessment: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)

    assessment: Mapped[Assessment] = relationship(back_populates="vulnerabilities")
    asset: Mapped[Asset | None] = relationship(back_populates="vulnerabilities")


class Evidence(UUIDPrimaryKeyMixin, Base):
    """Immutable cryptographically hashed observation or validation receipt (P1-18)."""

    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_assessment_sha", "assessment_id", "content_sha256"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    execution_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agent_executions.id", ondelete="SET NULL"),
        nullable=True,
    )
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_tool: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    artifact_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    execution_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    assessment: Mapped[Assessment] = relationship(back_populates="evidence_items")


class AuditEvent(UUIDPrimaryKeyMixin, Base):
    """Append-only tamper-evident audit trail record (P1-19)."""

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_assessment_created", "assessment_id", "created_at"),
        Index("ix_audit_event_type_outcome", "event_type", "outcome"),
    )

    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    prev_event_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class AssessmentCheckpoint(UUIDPrimaryKeyMixin, Base):
    """Durable PostgreSQL LangGraph superstep checkpoint for crash recovery (P2-09, P11-14)."""

    __tablename__ = "assessment_checkpoints"
    __table_args__ = (
        Index("ix_checkpoints_assessment_step", "assessment_id", "step"),
    )

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("assessments.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    step: Mapped[int] = mapped_column(Integer, nullable=False)
    node_name: Mapped[str] = mapped_column(String(128), nullable=False)
    state_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class MemoryEntry(UUIDPrimaryKeyMixin, Base):
    """Durable PostgreSQL persistence for Episodic, Semantic, and Procedural memory (P8-17..20)."""

    __tablename__ = "memory_entries"
    __table_args__ = (
        Index("ix_memory_tier_hash", "tier", "content_hash", unique=True),
    )

    tier: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    key: Mapped[str] = mapped_column(String(256), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        JSONVariant, default=dict, nullable=False
    )
    confidence: Mapped[float] = mapped_column(Float, default=0.7, nullable=False)
    verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    provenance_ref: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
