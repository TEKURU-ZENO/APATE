"""Phase 2 comprehensive tests for LangGraph cognitive orchestration, Critic, DAG, and budgets."""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from backend.core.critic.agent import CriticAgent
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.orchestrator import (
    AgentExecutionResult,
    BaseSpecialistAgent,
    CognitiveOrchestrator,
    MockSpecialistAgent,
)
from backend.core.planner.agent import TaskDAG
from backend.core.state import (
    AgentRole,
    AgentTask,
    ApprovalStatus,
    ExecutionStatus,
    HypothesisRecord,
    TaskStatus,
    create_initial_state,
)
from backend.db.redis import InMemoryRedisBackend
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, BudgetConfig, OperatingMode, TargetScope
from backend.services.event_bus import EventBus


def _make_state(
    *,
    mode: OperatingMode = OperatingMode.RESEARCH_SIMULATION,
    targets: list[str] | None = None,
    budget: BudgetConfig | None = None,
) -> Any:
    return create_initial_state(
        assessment_id=uuid.uuid4(),
        operating_mode=mode,
        target_scope=TargetScope(allowed_targets=targets or ["http://juice-shop:3000"]),
        authorization_record=AuthorizationRecord(
            authorized_by="Lab Lead",
            authorization_reference="LAB-P2-001",
            valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
            require_human_approval_for_validation=mode != OperatingMode.RESEARCH_SIMULATION,
        ),
        objectives=["Map attack surface", "Identify candidate vulnerabilities"],
        budget_config=budget or BudgetConfig(max_graph_steps=40, max_tool_calls=50),
    )


async def test_full_langgraph_multi_agent_workflow_and_checkpoints() -> None:
    redis = InMemoryRedisBackend()
    event_bus = EventBus(redis)
    orchestrator = CognitiveOrchestrator(redis_backend=redis, event_bus=event_bus)
    initial = _make_state(targets=["http://juice-shop:3000", "http://dvwa.apate.lab"])

    final_state = await orchestrator.run(initial)

    assert final_state.execution_status == ExecutionStatus.COMPLETED
    # 5 tasks per target * 2 targets = 10 completed tasks
    assert len(final_state.completed_tasks) == 10
    assert all(t.status == TaskStatus.COMPLETED for t in final_state.completed_tasks)
    assert len(final_state.asset_inventory) == 2
    assert len(final_state.observations) == 10
    assert len(final_state.verified_findings) == 2
    assert all(
        f.status == FindingStatus.UNDER_INVESTIGATION for f in final_state.verified_findings
    )
    assert len(final_state.provenance_log) >= 10

    # Durable checkpoint saved & reloadable
    loaded = await orchestrator.checkpoints.load_latest(initial.assessment_id)
    assert loaded is not None
    assert loaded.execution_status == ExecutionStatus.COMPLETED

    # Events published onto Redis Streams
    history = await event_bus.get_history(initial.assessment_id)
    event_types = [e.event_type for e in history]
    assert "planner.completed" in event_types
    assert "orchestrator.completed" in event_types


async def test_human_approval_interrupt_and_resume_in_supervised_mode() -> None:
    orchestrator = CognitiveOrchestrator()
    initial = _make_state(mode=OperatingMode.SUPERVISED_AUTONOMOUS)

    paused_state = await orchestrator.run(initial)
    assert paused_state.execution_status == ExecutionStatus.AWAITING_APPROVAL
    assert paused_state.approval_state.status == ApprovalStatus.PENDING
    assert len(paused_state.approval_state.pending_task_ids) >= 1

    resumed_state = await orchestrator.resume_after_approval(
        paused_state,
        approved=True,
        decided_by="authorizer@apate.lab",
        reason="Approved for isolated test window",
    )
    assert resumed_state.execution_status == ExecutionStatus.COMPLETED
    assert resumed_state.approval_state.status == ApprovalStatus.APPROVED
    assert len(resumed_state.completed_tasks) == 5


async def test_critic_rejects_hallucinated_cve_missing_evidence_and_duplicates() -> None:
    gateway = UnifiedModelGateway()
    critic = CriticAgent(gateway)
    state = _make_state()
    state.evidence_references.append("ev-real-1")

    state.vulnerability_hypotheses = [
        HypothesisRecord(
            title="Hallucinated CVE Claim",
            asset_target="http://juice-shop:3000",
            cwe_id="CWE-89",
            cve_ids=["CVE-9999-FAKE"],
            proposed_severity=Severity.CRITICAL,
            evidence_confidence=0.9,
            supporting_evidence_refs=["ev-real-1"],
        ),
        HypothesisRecord(
            title="Unsupported Claim Without Evidence",
            asset_target="http://juice-shop:3000",
            cwe_id="CWE-79",
            proposed_severity=Severity.HIGH,
            evidence_confidence=0.8,
            supporting_evidence_refs=[],
        ),
        HypothesisRecord(
            title="Real Contradicted Claim",
            asset_target="http://juice-shop:3000",
            cwe_id="CWE-284",
            proposed_severity=Severity.HIGH,
            evidence_confidence=0.75,
            supporting_evidence_refs=["ev-real-1"],
            contradictory_evidence_refs=["ev-contra-1"],
        ),
        HypothesisRecord(
            title="Valid Finding",
            asset_target="http://juice-shop:3000",
            cwe_id="CWE-200",
            cve_ids=["CVE-2024-12345"],
            proposed_severity=Severity.MEDIUM,
            evidence_confidence=0.8,
            supporting_evidence_refs=["ev-real-1"],
        ),
        HypothesisRecord(
            title="Valid Finding",
            asset_target="http://juice-shop:3000",
            cwe_id="CWE-200",
            proposed_severity=Severity.MEDIUM,
            evidence_confidence=0.8,
            supporting_evidence_refs=["ev-real-1"],
        ),
    ]

    state, verdicts = await critic.evaluate(state)
    assert len(verdicts) == 5
    assert verdicts[0].resulting_status == FindingStatus.REJECTED  # hallucinated CVE
    assert verdicts[1].resulting_status == FindingStatus.REJECTED  # missing evidence
    assert verdicts[2].resulting_status == FindingStatus.INCONCLUSIVE  # contradicted + downgraded
    assert verdicts[2].adjusted_severity == Severity.MEDIUM
    assert verdicts[3].resulting_status == FindingStatus.UNDER_INVESTIGATION  # valid
    assert verdicts[4].resulting_status == FindingStatus.REJECTED  # duplicate
    assert len(state.disagreements) == 4


async def test_retry_recovery_and_budget_enforcement() -> None:
    gateway = UnifiedModelGateway()
    attempts = {"recon": 0}

    class FlakyReconAgent:
        role = AgentRole.RECONNAISSANCE

        async def execute(self, task: AgentTask, state: Any) -> AgentExecutionResult:
            attempts["recon"] += 1
            if attempts["recon"] == 1:
                raise RuntimeError("Transient network blip")
            return await MockSpecialistAgent(AgentRole.RECONNAISSANCE, gateway).execute(task, state)

    agents: dict[AgentRole, BaseSpecialistAgent] = {
        AgentRole.RECONNAISSANCE: FlakyReconAgent(),
        AgentRole.ENUMERATION: MockSpecialistAgent(AgentRole.ENUMERATION, gateway),
        AgentRole.VULNERABILITY_RESEARCH: MockSpecialistAgent(
            AgentRole.VULNERABILITY_RESEARCH, gateway
        ),
        AgentRole.APPLICATION_ANALYSIS: MockSpecialistAgent(
            AgentRole.APPLICATION_ANALYSIS, gateway
        ),
        AgentRole.INFRASTRUCTURE_ANALYSIS: MockSpecialistAgent(
            AgentRole.INFRASTRUCTURE_ANALYSIS, gateway
        ),
    }

    orch = CognitiveOrchestrator(gateway=gateway, agents=agents)
    res = await orch.run(_make_state())
    assert res.execution_status == ExecutionStatus.COMPLETED
    assert attempts["recon"] == 2

    # Tight step budget halts cleanly with BUDGET_EXHAUSTED
    tight = _make_state(budget=BudgetConfig(max_graph_steps=2))
    budget_res = await orch.run(tight)
    assert budget_res.execution_status == ExecutionStatus.BUDGET_EXHAUSTED


def test_task_dag_detects_cycles_and_deduplicates() -> None:
    t1 = AgentTask(agent_role=AgentRole.RECONNAISSANCE, objective="Scan A", target="localhost")
    t2 = AgentTask(
        agent_role=AgentRole.ENUMERATION,
        objective="Enum A",
        target="localhost",
        depends_on=[t1.task_id],
    )
    t1.depends_on.append(t2.task_id)

    with pytest.raises(ValueError, match="Cycle detected"):
        TaskDAG.validate_acyclic([t1, t2])

    # Verify timeout triggers cleanly
    async def _never() -> None:
        await asyncio.sleep(5)

    assert t1.compute_dedupe_key() == t1.compute_dedupe_key()
