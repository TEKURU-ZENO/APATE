"""LangGraph Master Orchestrator coordinating Layer A/B agents with interrupts & checkpoints."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

from langgraph.graph import END, START, StateGraph
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.core.critic.agent import CriticAgent
from backend.core.event_engine.bus import OrchestrationEventPublisher
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.orchestrator.checkpointer import DurableCheckpointStore
from backend.core.orchestrator.mock_agents import (
    AgentExecutionResult,
    BaseSpecialistAgent,
    build_default_mock_agents,
)
from backend.core.orchestrator.policies import (
    BudgetEnforcer,
    CompletionEvaluator,
    RetryPolicy,
    execute_with_retry_and_timeout,
)
from backend.core.planner.agent import PlanningAgent, TaskDAG
from backend.core.state.assessment_state import AssessmentGraphState, AssessmentStateModel
from backend.core.state.contracts import (
    AgentMessage,
    AgentProvenance,
    AgentRole,
    AgentTask,
    ApprovalStatus,
    ExecutionStatus,
    TaskStatus,
    VerifiedFindingRecord,
    compute_canonical_hash,
)
from backend.db.base import utcnow
from backend.db.redis import RedisBackend
from backend.memory.episodic.store import EpisodicMemoryStore
from backend.schemas.domain import FindingStatus
from backend.services.event_bus import EventBus


@dataclass(frozen=True)
class OrchestratorFeatureFlags:
    """Explicit runtime feature switches for scientifically valid ablations (P13.7 Finding C)."""

    use_shared_memory: bool = True
    use_independent_critic: bool = True
    use_adaptive_planner: bool = True
    include_validation_stage: bool = False

    def config_sha256(self) -> str:
        raw = json.dumps(
            {
                "use_shared_memory": self.use_shared_memory,
                "use_independent_critic": self.use_independent_critic,
                "use_adaptive_planner": self.use_adaptive_planner,
                "include_validation_stage": self.include_validation_stage,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class OrchestratorRuntimeTelemetry:
    """Runtime execution proof recording which architectural components actually executed."""

    runtime_config_sha256: str
    instantiated_components: list[str] = field(default_factory=list)
    executed_components: list[str] = field(default_factory=list)
    critic_executed: bool = False
    memory_executed: bool = False
    adaptive_planner_executed: bool = False
    validation_executed: bool = False

    def record_execution(self, component: str) -> None:
        if component not in self.executed_components:
            self.executed_components.append(component)


class CognitiveOrchestrator:
    """LangGraph-powered Master Orchestrator with real feature-flagged ablation controls."""

    def __init__(
        self,
        *,
        gateway: UnifiedModelGateway | None = None,
        agents: dict[AgentRole, BaseSpecialistAgent] | None = None,
        redis_backend: RedisBackend | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        event_bus: EventBus | None = None,
        max_parallel_tasks: int = 4,
        feature_flags: OrchestratorFeatureFlags | None = None,
        episodic_memory: EpisodicMemoryStore | None = None,
    ) -> None:
        self.flags = feature_flags or OrchestratorFeatureFlags()
        self.gateway = gateway or UnifiedModelGateway()
        self.planner = PlanningAgent(
            self.gateway,
            include_validation_stage=self.flags.include_validation_stage,
            use_adaptive_planner=self.flags.use_adaptive_planner,
        )
        self.critic: CriticAgent | None = (
            CriticAgent(self.gateway) if self.flags.use_independent_critic else None
        )
        self.episodic_memory: EpisodicMemoryStore | None = (
            (episodic_memory or EpisodicMemoryStore()) if self.flags.use_shared_memory else None
        )
        self.agents: dict[AgentRole, BaseSpecialistAgent] = (
            agents if agents is not None else build_default_mock_agents(self.gateway)
        )
        self.checkpoints = DurableCheckpointStore(
            redis_backend=redis_backend,
            session_factory=session_factory,
        )
        self.events = OrchestrationEventPublisher(event_bus=event_bus)
        self._max_parallel = max_parallel_tasks

        instantiated = ["planner", "orchestrator", "evidence_checkpoints"]
        if self.critic is not None:
            instantiated.append("independent_critic")
        if self.episodic_memory is not None:
            instantiated.append("shared_memory")
        if self.flags.use_adaptive_planner:
            instantiated.append("adaptive_planner")
        if AgentRole.VALIDATION in self.agents:
            instantiated.append("validation_agent")

        self.runtime_telemetry = OrchestratorRuntimeTelemetry(
            runtime_config_sha256=self.flags.config_sha256(),
            instantiated_components=instantiated,
        )
        self._compiled_graph = self._build_graph()

    def _build_graph(self) -> Any:
        builder: Any = StateGraph(AssessmentGraphState)
        builder.add_node("planner", self._node_planner)
        builder.add_node("orchestrator", self._node_master_orchestrator)
        builder.add_node("execute_batch", self._node_execute_batch)
        builder.add_node("critic", self._node_critic)
        builder.add_node("finalize", self._node_finalize)

        builder.add_edge(START, "planner")
        builder.add_edge("planner", "orchestrator")
        builder.add_conditional_edges(
            "orchestrator",
            self._route_from_orchestrator,
            {
                "execute_batch": "execute_batch",
                "critic": "critic",
                "planner": "planner",
                "await_approval": END,
                "finalize": "finalize",
            },
        )
        builder.add_edge("execute_batch", "critic")
        builder.add_edge("critic", "orchestrator")
        builder.add_edge("finalize", END)

        return builder.compile(checkpointer=self.checkpoints.langgraph_saver)

    async def run(self, initial_state: AssessmentStateModel) -> AssessmentStateModel:
        """Execute the LangGraph multi-agent workflow until completion, budget cap, or interrupt."""
        config = {
            "configurable": {"thread_id": str(initial_state.assessment_id)},
            "recursion_limit": max(25, initial_state.budget.max_steps * 3),
        }
        result: dict[str, Any] = await self._compiled_graph.ainvoke(
            {"state": initial_state, "next_route": "orchestrator", "batch_tasks": []},
            config=config,
        )
        final_state: AssessmentStateModel = result["state"]
        return final_state

    async def resume_after_approval(
        self,
        state: AssessmentStateModel,
        *,
        approved: bool,
        decided_by: str,
        reason: str = "",
    ) -> AssessmentStateModel:
        """Resume an assessment paused at a human approval interrupt (P2-13)."""
        pending_ids = set(state.approval_state.pending_task_ids)
        state.approval_state.decided_by = decided_by
        state.approval_state.decided_at = utcnow()
        state.approval_state.reason = reason

        if approved:
            state.approval_state.status = ApprovalStatus.APPROVED
            for task in state.active_tasks:
                if task.task_id in pending_ids:
                    task.requires_approval = False
                    task.status = TaskStatus.READY
            state.approval_state.pending_task_ids = []
            state.execution_status = ExecutionStatus.EXECUTING
        else:
            state.approval_state.status = ApprovalStatus.DENIED
            remaining: list[AgentTask] = []
            for task in state.active_tasks:
                if task.task_id in pending_ids:
                    task.status = TaskStatus.CANCELLED
                    task.error = f"Denied by {decided_by}: {reason}"
                    task.completed_at = utcnow()
                    state.completed_tasks.append(task)
                else:
                    remaining.append(task)
            state.active_tasks = remaining
            state.approval_state.pending_task_ids = []

        await self.checkpoints.save(state=state, node_name="approval_decision")
        await self.events.publish_lifecycle(
            state.assessment_id,
            "approval.resolved",
            {"approved": approved, "decided_by": decided_by, "reason": reason},
        )
        return await self.run(state)

    async def _node_planner(self, graph_state: AssessmentGraphState) -> AssessmentGraphState:
        state = graph_state["state"]
        state.execution_status = ExecutionStatus.PLANNING
        state = await self.planner.plan(state)
        state.budget.steps_executed += 1
        await self.checkpoints.save(state=state, node_name="planner")
        await self.events.publish_lifecycle(
            state.assessment_id,
            "planner.completed",
            {"round": state.planning_round, "active_tasks": len(state.active_tasks)},
        )
        return {"state": state, "next_route": "orchestrator", "batch_tasks": []}

    async def _node_master_orchestrator(
        self, graph_state: AssessmentGraphState
    ) -> AssessmentGraphState:
        started = time.perf_counter()
        state = graph_state["state"]
        state.current_agent = AgentRole.MASTER_ORCHESTRATOR
        state.budget.steps_executed += 1

        # 1. Budget enforcement
        budget_ok, budget_reason = BudgetEnforcer.check(state.budget)
        if not budget_ok:
            state.execution_status = ExecutionStatus.BUDGET_EXHAUSTED
            state.completion_reason = budget_reason
            await self.checkpoints.save(state=state, node_name="orchestrator_budget_stop")
            return {"state": state, "next_route": "finalize", "batch_tasks": []}

        # 2. Replanning requested by Critic disagreement? (Gated by use_adaptive_planner)
        if state.replan_requested and self.flags.use_adaptive_planner and state.planning_round < 3:
            self.runtime_telemetry.adaptive_planner_executed = True
            self.runtime_telemetry.record_execution("adaptive_planner")
            await self.checkpoints.save(state=state, node_name="orchestrator_replan")
            return {"state": state, "next_route": "planner", "batch_tasks": []}

        # 3. Select ready tasks from DAG for safe parallel execution
        ready = TaskDAG.select_ready_tasks(
            state.active_tasks,
            state.completed_tasks,
            max_parallel=self._max_parallel,
        )

        # Move any skipped tasks out of active_tasks
        still_active: list[AgentTask] = []
        for task in state.active_tasks:
            if task.status == TaskStatus.SKIPPED:
                task.completed_at = utcnow()
                state.completed_tasks.append(task)
            else:
                still_active.append(task)
        state.active_tasks = still_active

        # 4. Human-in-the-loop approval interrupt gate (P2-13)
        gated = [t for t in ready if t.requires_approval]
        if gated:
            for task in gated:
                task.status = TaskStatus.AWAITING_APPROVAL
            state.execution_status = ExecutionStatus.AWAITING_APPROVAL
            state.approval_state.status = ApprovalStatus.PENDING
            state.approval_state.pending_task_ids = [t.task_id for t in gated]
            state.approval_state.reason = (
                f"{len(gated)} task(s) require human approval before execution in "
                f"'{state.operating_mode.value}' mode."
            )
            await self.checkpoints.save(state=state, node_name="approval_interrupt")
            await self.events.publish_lifecycle(
                state.assessment_id,
                "approval.required",
                {
                    "pending_task_ids": state.approval_state.pending_task_ids,
                    "reason": state.approval_state.reason,
                },
            )
            return {"state": state, "next_route": "await_approval", "batch_tasks": []}

        if ready:
            state.execution_status = ExecutionStatus.EXECUTING
            for task in ready:
                state.messages.append(
                    AgentMessage(
                        sender=AgentRole.MASTER_ORCHESTRATOR,
                        recipient=task.agent_role,
                        message_type="task_delegation",
                        task_id=task.task_id,
                        payload={"objective": task.objective, "target": task.target},
                    )
                )
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            state.provenance_log.append(
                AgentProvenance(
                    agent_id="master-orchestrator",
                    agent_role=AgentRole.MASTER_ORCHESTRATOR,
                    model_id=self.gateway.resolve_route(AgentRole.MASTER_ORCHESTRATOR).model_id,
                    prompt_version="orchestrator-v1",
                    input_sha256=compute_canonical_hash([t.task_id for t in state.active_tasks]),
                    output_sha256=compute_canonical_hash([t.task_id for t in ready]),
                    duration_ms=duration_ms,
                )
            )
            await self.checkpoints.save(state=state, node_name="orchestrator_dispatch")
            return {"state": state, "next_route": "execute_batch", "batch_tasks": ready}

        # 5. Any unreviewed hypotheses left? Route to Critic
        verified_hyp_ids = {f.hypothesis_id for f in state.verified_findings}
        if any(
            h.hypothesis_id not in verified_hyp_ids for h in state.vulnerability_hypotheses
        ):
            return {"state": state, "next_route": "critic", "batch_tasks": []}

        # 6. Check deterministic completion criteria
        done, reason = CompletionEvaluator.evaluate(state)
        state.completion_reason = reason or "No remaining ready tasks."
        return {"state": state, "next_route": "finalize" if done else "finalize", "batch_tasks": []}

    @staticmethod
    def _route_from_orchestrator(graph_state: AssessmentGraphState) -> str:
        return graph_state.get("next_route", "finalize")

    async def _node_execute_batch(self, graph_state: AssessmentGraphState) -> AssessmentGraphState:
        """Execute ready tasks in parallel with timeouts and bounded retries (P2-07..11)."""
        state = graph_state["state"]
        batch = graph_state.get("batch_tasks", [])

        async def _run_one(
            task: AgentTask,
        ) -> tuple[AgentTask, AgentExecutionResult | None, str | None]:
            agent = self.agents.get(task.agent_role)
            if agent is None:
                return (
                    task,
                    None,
                    f"No registered specialist agent for role '{task.agent_role.value}'.",
                )
            task.status = TaskStatus.RUNNING
            try:
                res, attempts = await execute_with_retry_and_timeout(
                    lambda: agent.execute(task, state),
                    timeout_seconds=task.timeout_seconds,
                    retry_policy=RetryPolicy(max_retries=task.max_retries),
                )
                task.retry_count = attempts - 1
                return task, res, None
            except Exception as exc:
                return task, None, str(exc)

        results = await asyncio.gather(*(_run_one(task) for task in batch))
        processed_ids = {t.task_id for t in batch}

        for task, res, error in results:
            if error is not None or res is None:
                task.status = TaskStatus.FAILED
                task.error = error or "Unknown agent failure."
                task.completed_at = utcnow()
                state.completed_tasks.append(task)
                continue

            task.status = TaskStatus.COMPLETED
            task.completed_at = utcnow()
            state.completed_tasks.append(task)
            self.runtime_telemetry.record_execution(f"agent:{task.agent_role.value}")
            if task.agent_role == AgentRole.VALIDATION:
                self.runtime_telemetry.validation_executed = True

            state.budget.tokens_used += res.tokens_used
            state.budget.tool_calls_executed += res.tool_calls_used
            state.observations.extend(res.observations)
            state.vulnerability_hypotheses.extend(res.hypotheses)
            state.evidence_references.extend(res.evidence_refs)
            for asset_key, asset_record in res.discovered_assets.items():
                state.asset_inventory[asset_key] = asset_record
            if res.provenance is not None:
                state.provenance_log.append(res.provenance)

            if self.episodic_memory is not None and res.observations:
                for obs in res.observations:
                    self.episodic_memory.record_episode(
                        key=f"{obs.agent_role.value}:{obs.target}",
                        summary=f"{obs.observation_type}: {list(obs.data.keys())}",
                        provenance_ref=obs.observation_id,
                        confidence=obs.confidence,
                        verified=False,
                    )
                self.runtime_telemetry.memory_executed = True
                self.runtime_telemetry.record_execution("shared_memory")

            for obs in res.observations:
                await self.events.publish_observation(state.assessment_id, obs)

        state.active_tasks = [t for t in state.active_tasks if t.task_id not in processed_ids]
        state.budget.steps_executed += 1
        await self.checkpoints.save(state=state, node_name="execute_batch")
        return {"state": state, "next_route": "critic", "batch_tasks": []}

    async def _node_critic(self, graph_state: AssessmentGraphState) -> AssessmentGraphState:
        state = graph_state["state"]
        state.execution_status = ExecutionStatus.VERIFYING
        prev_findings = len(state.verified_findings)
        prev_disagreements = len(state.disagreements)

        if self.critic is None:
            # B4 Ablation: Independent Critic genuinely bypassed — hypotheses promoted unfiltered
            seen_ids = {f.hypothesis_id for f in state.verified_findings}
            for hyp in state.vulnerability_hypotheses:
                if hyp.hypothesis_id in seen_ids:
                    continue
                state.verified_findings.append(
                    VerifiedFindingRecord(
                        hypothesis_id=hyp.hypothesis_id,
                        title=hyp.title,
                        asset_target=hyp.asset_target,
                        category=hyp.category,
                        cwe_id=hyp.cwe_id,
                        cve_ids=list(hyp.cve_ids),
                        severity=hyp.proposed_severity,
                        evidence_confidence=hyp.evidence_confidence,
                        status=FindingStatus.HYPOTHESIZED,
                        root_cause=hyp.rationale,
                        evidence_refs=list(hyp.supporting_evidence_refs),
                        critic_notes="Independent critic disabled (B4 ablation).",
                    )
                )
        else:
            state, _verdicts = await self.critic.evaluate(state)
            self.runtime_telemetry.critic_executed = True
            self.runtime_telemetry.record_execution("independent_critic")

        state.budget.steps_executed += 1

        for finding in state.verified_findings[prev_findings:]:
            await self.events.publish_finding(state.assessment_id, finding)
        for disagreement in state.disagreements[prev_disagreements:]:
            await self.events.publish_disagreement(state.assessment_id, disagreement)

        await self.checkpoints.save(state=state, node_name="critic")
        return {"state": state, "next_route": "orchestrator", "batch_tasks": []}

    async def _node_finalize(self, graph_state: AssessmentGraphState) -> AssessmentGraphState:
        state = graph_state["state"]
        if state.execution_status not in {
            ExecutionStatus.BUDGET_EXHAUSTED,
            ExecutionStatus.FAILED,
            ExecutionStatus.CANCELLED,
        }:
            state.execution_status = ExecutionStatus.COMPLETED
        await self.checkpoints.save(state=state, node_name="finalize")
        await self.events.publish_lifecycle(
            state.assessment_id,
            "orchestrator.completed",
            {
                "status": state.execution_status.value,
                "completed_tasks": len(state.completed_tasks),
                "verified_findings": len(state.verified_findings),
                "reason": state.completion_reason,
            },
        )
        return {"state": state, "next_route": "end", "batch_tasks": []}
