"""Tests for APATE-GT-v2 (180 instances), ablation runner, and Phases 14-20 research modules."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from http.server import HTTPServer
from pathlib import Path
from typing import Any

from backend.agents.application_analysis.advanced_appsec import (
    EndpointAccessObservation,
    MultiStepAppSecAnalyzer,
)
from backend.capabilities.adapters import HTTPServiceAdapter, TechnologyFingerprintAdapter
from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry import CapabilityRegistry
from backend.core.planner.budget_optimizer import (
    BudgetConstrainedPlannerOptimizer,
    CandidateInvestigationAction,
)
from backend.graph.analysis.enterprise_paths import EnterpriseChokePointAnalyzer
from backend.graph.schema.models import (
    AttackGraphSnapshot,
    AttackPath,
    EdgeType,
    GraphNode,
    NodeType,
    PathImpactEstimate,
)
from backend.intelligence.advisories.freshness import (
    check_feed_freshness,
    diff_advisory_snapshots,
)
from backend.intelligence.advisories.ingestion import (
    FeedUpdateWatermark,
    VulnerabilityKnowledgeStore,
)
from backend.intelligence.cloud.iam_analyzer import CloudIAMAttackGraphAnalyzer
from backend.intelligence.cve.models import NormalizedVulnerabilityRecord
from backend.intelligence.cwe.taxonomy import WeaknessCategory
from backend.schemas.domain import Severity
from backend.schemas.scope import AuthorizationRecord, TargetScope
from backend.validation_lab.environments.orchestrator import LabSnapshot
from laboratory.vulnerable_apps.custom_api_server import VulnerableLabAPIHandler
from models.vulnerability_classifier.classifier import (
    VulnerabilityTrainingSample,
    build_curated_vulnerability_dataset,
)
from research.ecosystem.sdk import (
    ResearchEcosystemRegistry,
    export_reproducible_artifact_bundle,
)
from research.experiments.build_gt_v2 import build_apate_gt_v2_dataset
from research.experiments.cross_env_transfer import evaluate_leave_one_environment_out
from research.experiments.ground_truth_v2 import BenchmarkPartition, ReviewStatus
from research.experiments.run_live_ablation_suite import execute_ablation_suite


def test_apate_gt_v2_180_instances_zero_leakage_and_manifest() -> None:
    ds = build_apate_gt_v2_dataset()
    assert len(ds.instances) == 180
    assert ds.validate_partition_integrity() == []
    assert sum(1 for i in ds.instances if i.is_negative_control) == 40
    assert sum(1 for i in ds.instances if i.partition == BenchmarkPartition.TRAIN_DEV) == 108
    assert sum(1 for i in ds.instances if i.partition == BenchmarkPartition.VALIDATION) == 36
    assert sum(1 for i in ds.instances if i.partition == BenchmarkPartition.HELD_OUT_EVAL) == 36
    assert all(i.review_status == ReviewStatus.PENDING for i in ds.instances)

    manifest_path = Path("datasets/manifests/apate_gt_v2_manifest.json")
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["total_instances"] == 180
    assert manifest["dataset_sha256"] == ds.dataset_sha256()


async def test_live_ablation_suite_b1_to_b5_honest_provenance_and_cis() -> None:
    server = HTTPServer(("127.0.0.1", 0), VulnerableLabAPIHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        reg = CapabilityRegistry()
        reg.register(HTTPServiceAdapter())
        reg.register(TechnologyFingerprintAdapter())
        engine = CapabilityExecutionEngine(registry=reg, live_only=True)
        now = datetime.now(tz=UTC)
        scope = TargetScope(
            allowed_targets=[f"http://127.0.0.1:{port}/health"],
            allowed_ports=[port],
        )
        auth = AuthorizationRecord(
            authorized_by="Research Lead",
            authorization_reference="LAB-ABLATION-01",
            valid_until=now + timedelta(hours=2),
        )
        sim_snap = LabSnapshot(
            scenario_id="custom-api-vuln",
            seed=42,
            state_hash="abc123",
            runtime_mode="in_memory_simulation",
        )
        res = await execute_ablation_suite(
            execution_engine=engine,
            knowledge_store=VulnerabilityKnowledgeStore(),
            scope=scope,
            auth_record=auth,
            snapshots=[sim_snap],
            seeds=[42],
            record_to_live_ledger=False,
            ground_truth_binary={
                "B2_single_agent": [
                    (True, True),
                    (True, False),
                    (False, True),
                    (True, True),
                    (False, False),
                ],
                "B5_apate_full": [
                    (True, True),
                    (True, True),
                    (False, False),
                    (True, True),
                    (False, False),
                ],
            },
        )
        assert len(res["outcomes"]) == 5  # B1, B2, B3, B4, B5
        # Simulated snapshot MUST fail live Docker provenance verification
        assert res["provenance_verified"] is False
        assert "paired_B5_minus_B2" in res["bootstrap_95_cis"]
    finally:
        server.shutdown()
        server.server_close()


def test_phase14_to_phase20_research_modules(tmp_path: Path) -> None:
    # Phase 14: Advanced AppSec multi-step workflow + BOLA + BFLA
    appsec = MultiStepAppSecAnalyzer()
    bl_findings = appsec.analyze_access_matrix(
        [
            EndpointAccessObservation(
                endpoint="/api/v1/admin/settings",
                method="GET",
                workflow_stage=1,
                principal_role="user",
                required_role="admin",
                http_status=200,
                principal_id="alice",
            ),
            EndpointAccessObservation(
                endpoint="/api/v1/users/1002/profile",
                method="GET",
                workflow_stage=3,  # Skipped stage 2!
                principal_role="user",
                required_role="user",
                http_status=200,
                object_owner="bob",
                principal_id="alice",
            ),
        ]
    )
    cwes = {f.cwe_id for f in bl_findings}
    assert {"CWE-862", "CWE-639", "CWE-841"} <= cwes

    # Phase 15: Cloud IAM & Kubernetes RBAC
    cloud = CloudIAMAttackGraphAnalyzer()
    iam_findings, nodes, edges = cloud.analyze_aws_iam_policy(
        principal="ci-deploy-role",
        policy_doc={
            "Statement": [
                {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
            ]
        },
    )
    assert len(iam_findings) == 1 and len(nodes) == 2 and len(edges) == 1
    k8s_findings = cloud.analyze_k8s_rbac_role(
        role_name="overprivileged-reader",
        rules=[{"verbs": ["get", "list"], "resources": ["secrets"]}],
    )
    assert len(k8s_findings) == 1 and k8s_findings[0].cwe_id == "CWE-522"

    # Phase 16: Enterprise Choke-Point Remediation Ranking
    snap = AttackGraphSnapshot(
        assessment_id=uuid.uuid4(),
        nodes=[
            GraphNode(node_id="v1", node_type=NodeType.VULNERABILITY, label="Shared Authz Flaw"),
            GraphNode(node_id="v2", node_type=NodeType.VULNERABILITY, label="Single-Path Flaw"),
        ],
        edges=[],
        ranked_paths=[
            AttackPath(
                node_ids=["a1", "v1", "p1"],
                edge_types=[EdgeType.HAS_VULNERABILITY],
                hop_count=2,
                propagated_confidence=0.9,
                risk_score=0.85,
                impact=PathImpactEstimate(),
                explanation="p1",
            ),
            AttackPath(
                node_ids=["a2", "v1", "v2", "p2"],
                edge_types=[EdgeType.HAS_VULNERABILITY],
                hop_count=3,
                propagated_confidence=0.8,
                risk_score=0.75,
                impact=PathImpactEstimate(),
                explanation="p2",
            ),
        ],
    )
    choke = EnterpriseChokePointAnalyzer().rank_remediation_choke_points(snap)
    assert choke[0].node_id == "v1" and choke[0].paths_severed == 2

    # Phase 17: Budget-Constrained VoI Optimizer
    opt = BudgetConstrainedPlannerOptimizer()
    picked = opt.select_under_budget(
        [
            CandidateInvestigationAction("low_roi", "t1", 0.2, 0.3, 5.0),
            CandidateInvestigationAction("high_roi", "t2", 0.9, 0.9, 2.0),
            CandidateInvestigationAction("med_roi", "t3", 0.7, 0.8, 3.0),
        ],
        max_budget_units=5.0,
    )
    assert [c.action_id for c in picked] == ["high_roi", "med_roi"]

    # Phase 18: Feed Freshness & Snapshot Diff
    old_ts = datetime.now(tz=UTC) - timedelta(hours=48)
    fresh = check_feed_freshness(
        [FeedUpdateWatermark(feed_name="nvd", source_mode="live_api", last_synced_at=old_ts)],
        sla_hours=24.0,
    )
    assert fresh[0].is_stale is True
    r1 = NormalizedVulnerabilityRecord(
        canonical_id="CVE-2024-0001",
        title="t1",
        description="d1",
        category=WeaknessCategory.INJECTION,
        severity=Severity.MEDIUM,
    )
    r1_high = r1.model_copy(update={"severity": Severity.HIGH})
    r2 = NormalizedVulnerabilityRecord(
        canonical_id="CVE-2024-0002",
        title="t2",
        description="d2",
        category=WeaknessCategory.BROKEN_ACCESS_CONTROL,
        severity=Severity.HIGH,
    )
    diff = diff_advisory_snapshots([r1], [r1_high, r2])
    assert diff.added_ids == ["CVE-2024-0002"] and diff.severity_changed_ids == ["CVE-2024-0001"]

    # Phase 19: Cross-Environment Leave-One-Environment-Out Generalization
    base = build_curated_vulnerability_dataset()
    by_env: dict[str, list[VulnerabilityTrainingSample]] = {
        "env_alpha": base[:6],
        "env_beta": base[6:],
    }
    folds = evaluate_leave_one_environment_out(by_env)
    assert len(folds) == 2

    # Phase 20: Research Ecosystem Plugin Registry & Artifact Bundle Exporter
    class _DummyPlugin:
        plugin_id = "community.test_agent"
        version = "0.1.0"
        category = "agent"

        def metadata(self) -> dict[str, Any]:
            return {"author": "APATE Research Lab"}

    eco = ResearchEcosystemRegistry()
    eco.register(_DummyPlugin())
    assert len(eco.list_plugins()) == 1

    sample_file = tmp_path / "ledger.json"
    sample_file.write_text('{"ok": true}', encoding="utf-8")
    bundle = export_reproducible_artifact_bundle(
        bundle_dir=tmp_path / "bundle",
        artifact_files=[sample_file],
        experiment_id="exp-001",
        git_commit="35e1ee5",
    )
    assert "ledger.json" in bundle["files_sha256"]
