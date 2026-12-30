"""Global typed AssessmentState for LangGraph cognitive orchestration (P2-01, P2-15)."""

from __future__ import annotations

import uuid
from typing import Any, TypedDict

from pydantic import Field

from backend.core.state.contracts import (
    AgentMessage,
    AgentProvenance,
    AgentRole,
    AgentTask,
    ApprovalState,
    BudgetUsageState,
    DisagreementRecord,
    ExecutionStatus,
    HypothesisRecord,
    ObservationRecord,
    VerifiedFindingRecord,
)
from backend.schemas.common import StrictModel
from backend.schemas.scope import AuthorizationRecord, BudgetConfig, OperatingMode, TargetScope


class AssessmentStateModel(StrictModel):
    """Validated Pydantic representation of all shared state fields specified in Phase 2."""

    assessment_id: uuid.UUID
    operating_mode: OperatingMode = OperatingMode.RESEARCH_SIMULATION
    target_scope: TargetScope
    authorization_record: AuthorizationRecord
    objectives: list[str] = Field(default_factory=list)

    asset_inventory: dict[str, dict[str, Any]] = Field(default_factory=dict)
    current_agent: AgentRole = AgentRole.MASTER_ORCHESTRATOR
    active_tasks: list[AgentTask] = Field(default_factory=list)
    completed_tasks: list[AgentTask] = Field(default_factory=list)
    seen_task_keys: list[str] = Field(default_factory=list)

    observations: list[ObservationRecord] = Field(default_factory=list)
    vulnerability_hypotheses: list[HypothesisRecord] = Field(default_factory=list)
    verified_findings: list[VerifiedFindingRecord] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)

    messages: list[AgentMessage] = Field(default_factory=list)
    disagreements: list[DisagreementRecord] = Field(default_factory=list)
    provenance_log: list[AgentProvenance] = Field(default_factory=list)

    execution_status: ExecutionStatus = ExecutionStatus.INITIALIZED
    agent_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    approval_state: ApprovalState = Field(default_factory=ApprovalState)
    budget: BudgetUsageState = Field(default_factory=BudgetUsageState)
    planning_round: int = 0
    replan_requested: bool = False
    completion_reason: str = ""


class AssessmentGraphState(TypedDict, total=False):
    """LangGraph TypedDict state container holding the serialized AssessmentStateModel."""

    state: AssessmentStateModel
    next_route: str
    batch_tasks: list[AgentTask]


def create_initial_state(
    *,
    assessment_id: uuid.UUID,
    operating_mode: OperatingMode,
    target_scope: TargetScope,
    authorization_record: AuthorizationRecord,
    objectives: list[str],
    budget_config: BudgetConfig | None = None,
) -> AssessmentStateModel:
    """Create a fresh, validated global assessment state."""
    budget = budget_config or BudgetConfig()
    return AssessmentStateModel(
        assessment_id=assessment_id,
        operating_mode=operating_mode,
        target_scope=target_scope,
        authorization_record=authorization_record,
        objectives=list(objectives),
        budget=BudgetUsageState(
            max_steps=budget.max_graph_steps,
            max_tool_calls=budget.max_tool_calls,
            max_tokens=budget.max_tokens,
            max_wall_clock_seconds=budget.max_wall_clock_seconds,
        ),
    )
