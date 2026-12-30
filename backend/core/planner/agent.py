"""Planning Agent with DAG dependencies, deduplication, and replanning (P2-04, P2-08, P2-19)."""

from __future__ import annotations

import time
from typing import Any

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentMessage,
    AgentProvenance,
    AgentRole,
    AgentTask,
    TaskStatus,
    compute_canonical_hash,
)
from backend.schemas.scope import OperatingMode


class TaskDAG:
    """Directed acyclic dependency manager for bounded multi-agent tasks (P2-08)."""

    @staticmethod
    def validate_acyclic(tasks: list[AgentTask]) -> None:
        graph = {t.task_id: set(t.depends_on) for t in tasks}
        visiting: set[str] = set()
        visited: set[str] = set()

        def _dfs(node: str) -> None:
            if node in visited:
                return
            if node in visiting:
                raise ValueError(f"Cycle detected in task dependency DAG involving task '{node}'.")
            visiting.add(node)
            for dep in graph.get(node, ()):
                if dep in graph:
                    _dfs(dep)
            visiting.remove(node)
            visited.add(node)

        for tid in graph:
            _dfs(tid)

    @staticmethod
    def select_ready_tasks(
        active_tasks: list[AgentTask],
        completed_tasks: list[AgentTask],
        *,
        max_parallel: int = 4,
    ) -> list[AgentTask]:
        """Return tasks whose dependencies have all completed, ordered by priority desc."""
        completed_ids = {t.task_id for t in completed_tasks if t.status == TaskStatus.COMPLETED}
        failed_ids = {t.task_id for t in completed_tasks if t.status == TaskStatus.FAILED}

        ready: list[AgentTask] = []
        for task in active_tasks:
            if task.status not in {TaskStatus.PENDING, TaskStatus.READY}:
                continue
            if any(dep in failed_ids for dep in task.depends_on):
                task.status = TaskStatus.SKIPPED
                task.error = "Upstream dependency failed."
                continue
            if all(dep in completed_ids for dep in task.depends_on):
                task.status = TaskStatus.READY
                ready.append(task)

        ready.sort(key=lambda t: t.priority, reverse=True)
        return ready[:max_parallel]


class PlanningAgent:
    """Selects investigation strategy, builds task DAGs, deduplicates, and replans (P2-04)."""

    def __init__(
        self,
        gateway: UnifiedModelGateway,
        *,
        include_validation_stage: bool = False,
        use_adaptive_planner: bool = True,
    ) -> None:
        self._gateway = gateway
        self._include_validation_stage = include_validation_stage
        self._use_adaptive_planner = use_adaptive_planner

    async def plan(self, state: AssessmentStateModel) -> AssessmentStateModel:
        """Generate or refine bounded investigation tasks for the current assessment state."""
        started = time.perf_counter()
        state.current_agent = AgentRole.PLANNER
        state.planning_round += 1

        request = ModelRequest(
            agent_role=AgentRole.PLANNER,
            prompt=(
                f"Plan investigation round {state.planning_round} for objectives: "
                f"{', '.join(state.objectives)}"
            ),
            context={
                "targets": state.target_scope.allowed_targets,
                "assets_discovered": len(state.asset_inventory),
                "observations": len(state.observations),
                "disagreements": len(state.disagreements),
            },
        )
        model_resp = await self._gateway.invoke(request)
        state.budget.tokens_used += model_resp.total_tokens

        candidate_tasks: list[AgentTask] = []
        requires_approval = state.operating_mode in {
            OperatingMode.ASSISTED,
            OperatingMode.SUPERVISED_AUTONOMOUS,
        }

        if state.planning_round == 1:
            # Stage 1: parallel reconnaissance across authorized targets, followed by dependent
            # enumeration and vulnerability/application/infrastructure analysis
            for idx, target in enumerate(state.target_scope.allowed_targets):
                recon_task = AgentTask(
                    agent_role=AgentRole.RECONNAISSANCE,
                    objective=f"Discover authorized attack surface for {target}",
                    target=target,
                    priority=100 - idx,
                    completion_criteria=["asset_inventory_updated", "evidence_recorded"],
                )
                enum_task = AgentTask(
                    agent_role=AgentRole.ENUMERATION,
                    objective=f"Enumerate services and technologies on {target}",
                    target=target,
                    depends_on=[recon_task.task_id],
                    priority=90 - idx,
                    completion_criteria=["service_metadata_extracted"],
                )
                research_task = AgentTask(
                    agent_role=AgentRole.VULNERABILITY_RESEARCH,
                    objective=(
                        f"Correlate observed services with vulnerability intelligence for {target}"
                    ),
                    target=target,
                    depends_on=[enum_task.task_id],
                    priority=80 - idx,
                    requires_approval=requires_approval,
                    completion_criteria=["hypotheses_formulated_with_evidence_requirements"],
                )
                app_task = AgentTask(
                    agent_role=AgentRole.APPLICATION_ANALYSIS,
                    objective=f"Analyze application-level weaknesses on {target}",
                    target=target,
                    depends_on=[enum_task.task_id],
                    priority=75 - idx,
                    requires_approval=requires_approval,
                    completion_criteria=["application_hypotheses_evaluated"],
                )
                infra_task = AgentTask(
                    agent_role=AgentRole.INFRASTRUCTURE_ANALYSIS,
                    objective=f"Analyze infrastructure and configuration exposure on {target}",
                    target=target,
                    depends_on=[enum_task.task_id],
                    priority=70 - idx,
                    completion_criteria=["infrastructure_hypotheses_evaluated"],
                )
                candidate_tasks.extend(
                    [recon_task, enum_task, research_task, app_task, infra_task]
                )
                if self._include_validation_stage:
                    val_task = AgentTask(
                        agent_role=AgentRole.VALIDATION,
                        objective=f"Run controlled non-destructive validation on {target}",
                        target=target,
                        depends_on=[
                            research_task.task_id,
                            app_task.task_id,
                            infra_task.task_id,
                        ],
                        priority=65 - idx,
                        requires_approval=requires_approval,
                        completion_criteria=["validation_receipts_recorded"],
                    )
                    candidate_tasks.append(val_task)
        elif state.replan_requested and self._use_adaptive_planner:
            # Replan targeted evidence-gathering tasks for unresolved disagreements
            unresolved = [d for d in state.disagreements if d.resolution == "reinvestigate"]
            for disagreement in unresolved:
                hyp = next(
                    (
                        h
                        for h in state.vulnerability_hypotheses
                        if h.hypothesis_id == disagreement.hypothesis_id
                    ),
                    None,
                )
                if hyp is None:
                    continue
                candidate_tasks.append(
                    AgentTask(
                        agent_role=AgentRole.ENUMERATION,
                        objective=f"Collect missing version/config evidence for {hyp.title}",
                        target=hyp.asset_target,
                        parameters={
                            "replan_round": state.planning_round,
                            "hypothesis_id": hyp.hypothesis_id,
                        },
                        priority=95,
                        completion_criteria=["missing_evidence_collected"],
                    )
                )
            state.replan_requested = False

        added = self._deduplicate_and_enqueue(state, candidate_tasks)
        TaskDAG.validate_acyclic(state.active_tasks)

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        state.provenance_log.append(
            AgentProvenance(
                agent_id="planner-core",
                agent_role=AgentRole.PLANNER,
                model_id=model_resp.model_id,
                prompt_version="planner-v1",
                input_sha256=compute_canonical_hash(request.context),
                output_sha256=compute_canonical_hash([t.task_id for t in added]),
                tokens_used=model_resp.total_tokens,
                duration_ms=duration_ms,
            )
        )
        state.messages.append(
            AgentMessage(
                sender=AgentRole.PLANNER,
                recipient=AgentRole.MASTER_ORCHESTRATOR,
                message_type="plan_generated",
                payload={
                    "round": state.planning_round,
                    "tasks_added": len(added),
                    "total_active_tasks": len(state.active_tasks),
                },
            )
        )
        return state

    @staticmethod
    def _deduplicate_and_enqueue(
        state: AssessmentStateModel, candidates: list[AgentTask]
    ) -> list[AgentTask]:
        """Suppress duplicate tasks across planning rounds (P2-19)."""
        seen = set(state.seen_task_keys)
        added: list[AgentTask] = []
        id_remap: dict[str, str] = {}

        for task in candidates:
            key = task.compute_dedupe_key()
            task.dedupe_key = key
            if key in seen:
                continue
            task.depends_on = [id_remap.get(dep, dep) for dep in task.depends_on]
            seen.add(key)
            state.seen_task_keys.append(key)
            state.active_tasks.append(task)
            added.append(task)

        return added

    @staticmethod
    def summarize_plan(state: AssessmentStateModel) -> dict[str, Any]:
        return {
            "planning_round": state.planning_round,
            "active": len(state.active_tasks),
            "completed": len(state.completed_tasks),
            "unique_task_keys": len(state.seen_task_keys),
        }
