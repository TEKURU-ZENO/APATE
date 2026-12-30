"""Strict Pydantic contracts for tasks, observations, messages, disagreements, and provenance."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel
from backend.schemas.domain import FindingStatus, Severity


class AgentRole(StrEnum):
    """Canonical agent roles across Layer A (Cognitive) and Layer B (Offensive Intel)."""

    MASTER_ORCHESTRATOR = "master_orchestrator"
    PLANNER = "planner"
    CRITIC = "critic"
    RECONNAISSANCE = "reconnaissance"
    ENUMERATION = "enumeration"
    VULNERABILITY_RESEARCH = "vulnerability_research"
    APPLICATION_ANALYSIS = "application_analysis"
    INFRASTRUCTURE_ANALYSIS = "infrastructure_analysis"
    ATTACK_GRAPH = "attack_graph"
    VALIDATION = "validation"
    IMPACT_ASSESSMENT = "impact_assessment"
    EVIDENCE = "evidence"
    REPORTING = "reporting"


class TaskStatus(StrEnum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ExecutionStatus(StrEnum):
    INITIALIZED = "initialized"
    PLANNING = "planning"
    EXECUTING = "executing"
    VERIFYING = "verifying"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ApprovalStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"


def compute_canonical_hash(data: Any) -> str:
    """Compute a deterministic SHA-256 hash over arbitrary JSON-serializable data."""
    serialized = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


class AgentProvenance(StrictModel):
    """Cryptographic provenance record attached to every agent execution (P2-21)."""

    agent_id: str
    agent_role: AgentRole
    model_id: str
    prompt_version: str = "v1"
    input_sha256: str
    output_sha256: str
    tokens_used: int = Field(default=0, ge=0)
    duration_ms: float = Field(default=0.0, ge=0.0)
    timestamp: datetime = Field(default_factory=utcnow)


class AgentAction(StrictModel):
    """Structured action requested by an agent."""

    action_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    capability: str = Field(..., min_length=2, max_length=128)
    target: str = Field(..., min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False


class AgentTask(StrictModel):
    """Bounded delegated task unit with explicit dependencies and completion criteria (P2-02)."""

    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    agent_role: AgentRole
    objective: str = Field(..., min_length=3, max_length=500)
    target: str = Field(..., min_length=1, max_length=512)
    parameters: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    priority: int = Field(default=50, ge=1, le=100)
    requires_approval: bool = False
    max_retries: int = Field(default=2, ge=0, le=5)
    retry_count: int = Field(default=0, ge=0)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=3600.0)
    status: TaskStatus = TaskStatus.PENDING
    dedupe_key: str = ""
    completion_criteria: list[str] = Field(default_factory=list)
    error: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None

    def compute_dedupe_key(self) -> str:
        """Deterministic fingerprint preventing duplicate agent investigations (P2-19)."""
        if self.dedupe_key:
            return self.dedupe_key
        return compute_canonical_hash(
            {
                "role": self.agent_role.value,
                "target": self.target.strip().lower(),
                "objective": self.objective.strip().lower(),
                "parameters": self.parameters,
            }
        )[:24]


class ObservationRecord(StrictModel):
    """Structured observation emitted by an agent or capability adapter."""

    observation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    task_id: str
    agent_role: AgentRole
    observation_type: str = Field(..., min_length=2, max_length=128)
    target: str
    data: dict[str, Any] = Field(default_factory=dict)
    evidence_ref: str | None = None
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=utcnow)


class HypothesisRecord(StrictModel):
    """Candidate vulnerability hypothesis awaiting independent Critic verification."""

    hypothesis_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    asset_target: str
    category: str = "security_misconfiguration"
    cwe_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    proposed_severity: Severity = Severity.MEDIUM
    evidence_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    supporting_evidence_refs: list[str] = Field(default_factory=list)
    contradictory_evidence_refs: list[str] = Field(default_factory=list)
    required_evidence: list[str] = Field(default_factory=list)
    rationale: str = ""
    proposed_by: AgentRole = AgentRole.VULNERABILITY_RESEARCH
    status: FindingStatus = FindingStatus.HYPOTHESIZED
    created_at: datetime = Field(default_factory=utcnow)


class VerifiedFindingRecord(StrictModel):
    """Critic-evaluated finding record adhering to SRS §4.1."""

    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    hypothesis_id: str
    title: str
    asset_target: str
    category: str
    cwe_id: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    severity: Severity
    evidence_confidence: float = Field(..., ge=0.0, le=1.0)
    status: FindingStatus
    root_cause: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    contradictory_refs: list[str] = Field(default_factory=list)
    critic_notes: str = ""
    remediation: str = ""
    provenance: dict[str, Any] = Field(default_factory=dict)


class CriticVerdict(StrictModel):
    """Structured Critic decision on a single hypothesis."""

    hypothesis_id: str
    approved: bool
    resulting_status: FindingStatus
    adjusted_severity: Severity
    adjusted_confidence: float = Field(..., ge=0.0, le=1.0)
    issues_detected: list[str] = Field(default_factory=list)
    rationale: str


class DisagreementRecord(StrictModel):
    """Recorded disagreement between an investigative agent and the Critic (P2-20)."""

    disagreement_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    hypothesis_id: str
    proposing_agent: AgentRole
    critic_agent: AgentRole = AgentRole.CRITIC
    reason: str
    issues: list[str] = Field(default_factory=list)
    resolution: str = "unresolved"
    resolved_by: AgentRole | None = None
    timestamp: datetime = Field(default_factory=utcnow)


class AgentMessage(StrictModel):
    """Structured agent-to-agent message contract (P2-16)."""

    message_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    sender: AgentRole
    recipient: AgentRole
    message_type: str = Field(..., min_length=2, max_length=64)
    task_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utcnow)


class ApprovalState(StrictModel):
    """Human-in-the-loop interrupt checkpoint state (P2-13)."""

    status: ApprovalStatus = ApprovalStatus.NOT_REQUIRED
    pending_task_ids: list[str] = Field(default_factory=list)
    reason: str = ""
    decided_by: str | None = None
    decided_at: datetime | None = None


class BudgetUsageState(StrictModel):
    """Live execution budget accounting enforced by Master Orchestrator (P2-12)."""

    steps_executed: int = 0
    tool_calls_executed: int = 0
    tokens_used: int = 0
    started_at: datetime = Field(default_factory=utcnow)
    max_steps: int = 50
    max_tool_calls: int = 100
    max_tokens: int = 250000
    max_wall_clock_seconds: int = 1800
