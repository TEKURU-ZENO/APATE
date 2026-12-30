"""Attack Graph Agent constructing & analyzing multi-hop compromise paths (P5-12)."""

from __future__ import annotations

import time

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.orchestrator.mock_agents import AgentExecutionResult
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentProvenance,
    AgentRole,
    AgentTask,
    ObservationRecord,
    compute_canonical_hash,
)
from backend.graph.analysis.engine import AttackGraphAnalyzer
from backend.graph.builder.builder import AttackGraphBuilder
from backend.graph.schema.models import AttackGraphSnapshot


class AttackGraphAgent:
    """Builds typed attack graphs from assessment state and ranks multi-step compromise paths."""

    role = AgentRole.ATTACK_GRAPH

    def __init__(self, *, gateway: UnifiedModelGateway) -> None:
        self._gateway = gateway
        self.last_snapshot: AttackGraphSnapshot | None = None

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        builder = AttackGraphBuilder(state.assessment_id)
        snapshot = builder.build_from_assessment_state(state)
        issues = builder.check_consistency()

        analyzer = AttackGraphAnalyzer(snapshot)
        ranked_paths = analyzer.discover_and_rank_paths()
        snapshot.ranked_paths = ranked_paths
        self.last_snapshot = snapshot

        top_path = ranked_paths[0] if ranked_paths else None
        rf_payload = analyzer.export_react_flow(highlighted_path=top_path)

        obs = ObservationRecord(
            task_id=task.task_id,
            agent_role=self.role,
            observation_type="attack_graph_analysis",
            target=task.target,
            data={
                "node_count": len(snapshot.nodes),
                "edge_count": len(snapshot.edges),
                "ranked_path_count": len(ranked_paths),
                "consistency_issues": issues,
                "top_path": top_path.model_dump(mode="json") if top_path else None,
                "react_flow_summary": {
                    "nodes": len(rf_payload["nodes"]),
                    "edges": len(rf_payload["edges"]),
                },
            },
            confidence=top_path.propagated_confidence if top_path else 0.7,
        )

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Synthesize top attack paths for assessment {state.assessment_id}",
                context={
                    "paths": len(ranked_paths),
                    "top_risk": top_path.risk_score if top_path else 0.0,
                },
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="attack-graph-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="attack-graph-v1",
            input_sha256=compute_canonical_hash(
                [f.finding_id for f in state.verified_findings]
            ),
            output_sha256=compute_canonical_hash([p.path_id for p in ranked_paths]),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=[obs],
            evidence_refs=[obs.observation_id],
            tokens_used=model_resp.total_tokens,
            tool_calls_used=1,
            provenance=provenance,
        )
