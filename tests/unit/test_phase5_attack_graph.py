"""Phase 5 tests: Attack Graph Builder, NetworkX path ranking, UI exports & GNN ablations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from backend.agents.attack_graph import AttackGraphAgent
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.state import (
    AgentRole,
    AgentTask,
    VerifiedFindingRecord,
    create_initial_state,
)
from backend.graph.analysis import AttackGraphAnalyzer
from backend.graph.builder import AttackGraphBuilder
from backend.graph.ranking import compute_node_embeddings, run_ranker_ablation
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope


def _build_rich_state() -> tuple[uuid.UUID, AttackGraphBuilder]:
    aid = uuid.uuid4()
    state = create_initial_state(
        assessment_id=aid,
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(allowed_targets=["http://juice-shop:3000", "172.20.0.20"]),
        authorization_record=AuthorizationRecord(
            authorized_by="APATE Lab",
            authorization_reference="LAB-P5-001",
            valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
        ),
        objectives=["Model multi-step compromise paths"],
    )
    state.asset_inventory = {
        "juice-shop": {
            "asset_type": "web_application",
            "confidence": 0.92,
            "ports_and_services": [{"port": 3000, "service": "http"}],
        },
        "172.20.0.20": {
            "asset_type": "database",
            "confidence": 0.88,
            "ports_and_services": [{"port": 6379, "service": "redis"}],
        },
    }
    state.verified_findings = [
        VerifiedFindingRecord(
            finding_id="f-sqli",
            hypothesis_id="h-sqli",
            title="SQL Injection in Product Search",
            asset_target="juice-shop",
            category="injection",
            cwe_id="CWE-89",
            severity=Severity.CRITICAL,
            evidence_confidence=0.88,
            status=FindingStatus.VALIDATED,
            evidence_refs=["ev-1"],
        ),
        VerifiedFindingRecord(
            finding_id="f-cors",
            hypothesis_id="h-cors",
            title="Permissive CORS Header",
            asset_target="juice-shop",
            category="security_misconfiguration",
            cwe_id="CWE-942",
            severity=Severity.MEDIUM,
            evidence_confidence=0.8,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["ev-2"],
        ),
        VerifiedFindingRecord(
            finding_id="f-refuted",
            hypothesis_id="h-refuted",
            title="False Positive Banner Match",
            asset_target="juice-shop",
            category="dependency_vulnerabilities",
            cwe_id="CWE-1395",
            severity=Severity.HIGH,
            evidence_confidence=0.2,
            status=FindingStatus.REJECTED,
            evidence_refs=["ev-3"],
        ),
        VerifiedFindingRecord(
            finding_id="f-redis",
            hypothesis_id="h-redis",
            title="Unauthenticated Redis Port Exposure",
            asset_target="172.20.0.20",
            category="network_service_exposure",
            cwe_id="CWE-668",
            severity=Severity.HIGH,
            evidence_confidence=0.85,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["ev-4"],
        ),
    ]
    builder = AttackGraphBuilder(aid)
    builder.build_from_assessment_state(state)
    return aid, builder


def test_attack_graph_builder_ranking_pruning_and_ui_exports() -> None:
    _aid, builder = _build_rich_state()
    assert builder.check_consistency() == []

    snapshot = builder.snapshot()
    analyzer = AttackGraphAnalyzer(snapshot)
    paths = analyzer.discover_and_rank_paths()

    assert len(paths) >= 3
    # Refuted finding MUST never appear on any active compromise path
    assert all("vuln:f-refuted" not in p.node_ids for p in paths)
    # Critical validated SQLi path crossing into privileged trust boundary ranks near the top
    top_nodes = [n for p in paths[:2] for n in p.node_ids]
    assert "vuln:f-sqli" in top_nodes
    assert paths[0].explanation.startswith("Attack path (")

    # Dynamic validation update refuting f-sqli removes it from future paths
    builder.apply_validation_update(
        finding_id="f-sqli",
        status=FindingStatus.REJECTED,
        confidence=0.05,
    )
    updated_paths = AttackGraphAnalyzer(builder.snapshot()).discover_and_rank_paths()
    assert all("vuln:f-sqli" not in p.node_ids for p in updated_paths)

    # React Flow and D3 visualization JSON serializers
    rf = analyzer.export_react_flow(highlighted_path=paths[0])
    assert len(rf["nodes"]) == len(snapshot.nodes)
    assert any(n["data"]["highlighted"] for n in rf["nodes"])
    d3 = analyzer.export_d3()
    assert len(d3["nodes"]) == len(snapshot.nodes)
    assert len(d3["links"]) == len(snapshot.edges)


def test_graph_embeddings_and_gnn_ablation_harness() -> None:
    _aid, builder = _build_rich_state()
    snapshot = builder.snapshot()
    paths = AttackGraphAnalyzer(snapshot).discover_and_rank_paths()

    embeddings = compute_node_embeddings(snapshot)
    assert len(embeddings) == len(snapshot.nodes)
    assert all(len(vec) == 8 for vec in embeddings.values())

    gt_relevance = {
        p.path_id: (3.0 if "vuln:f-sqli" in p.node_ids else 1.0)
        for p in paths
    }
    ablation = run_ranker_ablation(snapshot, paths, gt_relevance, k=5)
    assert 0.0 <= ablation.heuristic_ndcg <= 1.0
    assert 0.0 <= ablation.graphsage_ndcg <= 1.0
    assert 0.0 <= ablation.gat_ndcg <= 1.0
    assert ablation.best_model in {"networkx_heuristic", "graphsage", "gat"}


async def test_attack_graph_agent_execution() -> None:
    gateway = UnifiedModelGateway()
    agent = AttackGraphAgent(gateway=gateway)
    aid = uuid.uuid4()
    state = create_initial_state(
        assessment_id=aid,
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(allowed_targets=["http://juice-shop:3000"]),
        authorization_record=AuthorizationRecord(
            authorized_by="Lab",
            authorization_reference="LAB-P5-AGENT",
            valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
        ),
        objectives=["Build attack graph"],
    )
    state.asset_inventory = {"juice-shop": {"asset_type": "web_application", "confidence": 0.9}}
    state.verified_findings = [
        VerifiedFindingRecord(
            finding_id="f-1",
            hypothesis_id="h-1",
            title="Broken Access Control",
            asset_target="juice-shop",
            category="broken_access_control",
            cwe_id="CWE-284",
            severity=Severity.HIGH,
            evidence_confidence=0.85,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["ev-1"],
        )
    ]
    task = AgentTask(
        agent_role=AgentRole.ATTACK_GRAPH,
        objective="Synthesize attack graph",
        target="juice-shop",
    )
    res = await agent.execute(task, state)
    assert len(res.observations) == 1
    assert agent.last_snapshot is not None
    assert len(agent.last_snapshot.ranked_paths) >= 1
