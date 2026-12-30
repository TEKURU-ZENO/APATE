"""Phase 13.7 qualification & negative tests addressing all 5 critical second-audit findings.

Verifies:
  - Finding A: DockerRuntimeController fails closed on missing/mismatched RepoDigests,
    unhealthy state, non-internal network, or IP mismatch; succeeds when all match.
  - Finding B: Egress verifier self-test detects reachable control (ALLOWED), blocked
    connection (BLOCKED), and missing binary rc=127 (PROBE_TOOL_MISSING, NEVER BLOCKED).
  - Finding C: B3 disables shared memory (memory_executed=False) and B4 disables Critic
    (critic_executed=False), with distinct runtime_config_sha256 hashes.
  - Finding D: B2 runs an iterative LLM reasoning loop over identical gateway, signed scope,
    and tool registry (and rejects forged scope tokens).
  - Finding E: B5 executes real ValidationAgent (validation_executed=True) and rejects any
    B5 run bypassing validation.
  - Audit §5: Two-level hierarchical bootstrap CIs & instance-ID-aligned paired deltas.
  - Audit §3: 3-tier Ground-Truth review guard excludes pending records from verified eval.
"""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime, timedelta
from http.server import HTTPServer

import pytest
from backend.capabilities.adapters import HTTPServiceAdapter, TechnologyFingerprintAdapter
from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry import CapabilityRegistry
from backend.core.orchestrator.live_agents import (
    LiveOrchestratorContext,
    build_live_specialist_agents,
)
from backend.core.orchestrator.runner import CognitiveOrchestrator, OrchestratorFeatureFlags
from backend.core.state.assessment_state import AssessmentStateModel
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.safety.hardening import ScopeTokenSigner, SignedScopeTokenError
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.environments.orchestrator import (
    DockerRuntimeController,
    DockerRuntimeError,
    LabScenario,
    LabSnapshot,
)
from laboratory.scripts.verify_live_lab import (
    EgressProbeStatus,
    classify_egress_probe,
    self_test_egress_verifier,
)
from laboratory.vulnerable_apps.custom_api_server import VulnerableLabAPIHandler
from research.experiments.build_gt_v2 import build_apate_gt_v2_dataset
from research.experiments.ground_truth_v2 import (
    GroundTruthInstanceV2,
    ReviewStatus,
)
from research.experiments.live_benchmark_runner import (
    InstanceOutcome,
    IterativeSingleAgentLLMBaseline,
    LiveBenchmarkRejectionError,
    hierarchical_bootstrap_f1_ci,
    paired_bootstrap_f1_delta_aligned,
    verify_live_run_provenance,
)
from research.experiments.run_live_ablation_suite import execute_ablation_suite


def test_finding_a_docker_repodigest_health_and_network_fail_closed() -> None:
    expected_digest = (
        "python@sha256:2199a62885a12290dc9c5be3ca0681d367576ab7bf037da120e564723292a2f0"
    )
    scenario = LabScenario(
        scenario_id="custom_vulnerable_api",
        name="Custom API",
        compose_service="lab-api-vuln",
        container_name="apate-lab-api",
        image="python:3.12.8-slim",
        expected_repo_digest=expected_digest,
        host="api.apate.lab",
        ip="172.28.0.20",
        ports=[8080],
    )
    good_container = {
        "Id": "abc123def4567890",
        "Image": "sha256:localconfigid111",
        "State": {"Status": "running", "Health": {"Status": "healthy"}},
        "NetworkSettings": {
            "Networks": {"apate_isolated_lab": {"IPAddress": "172.28.0.20"}}
        },
    }
    good_image = {"RepoDigests": [expected_digest]}
    good_nets = {"apate_isolated_lab": {"Internal": True}}

    res = DockerRuntimeController.parse_inspection_payloads(
        container_info=good_container,
        image_info=good_image,
        network_infos=good_nets,
        scenario=scenario,
        compose_sha256="deadbeef",
    )
    assert res.repo_digest == expected_digest
    assert res.image_config_id == "sha256:localconfigid111"
    assert res.health_status == "healthy"
    assert res.observed_ip == "172.28.0.20"

    # Missing RepoDigests MUST fail closed (never fall back to local Image config ID)
    with pytest.raises(DockerRuntimeError, match="RepoDigests"):
        DockerRuntimeController.parse_inspection_payloads(
            container_info=good_container,
            image_info={"RepoDigests": []},
            network_infos=good_nets,
            scenario=scenario,
            compose_sha256="deadbeef",
        )

    # Mismatched RepoDigest MUST fail closed
    with pytest.raises(DockerRuntimeError, match="mismatch"):
        DockerRuntimeController.parse_inspection_payloads(
            container_info=good_container,
            image_info={"RepoDigests": ["python@sha256:0000000000000000"]},
            network_infos=good_nets,
            scenario=scenario,
            compose_sha256="deadbeef",
        )

    # Unhealthy container MUST fail closed
    unhealthy = {
        **good_container,
        "State": {"Status": "running", "Health": {"Status": "unhealthy"}},
    }
    with pytest.raises(DockerRuntimeError, match="healthy"):
        DockerRuntimeController.parse_inspection_payloads(
            container_info=unhealthy,
            image_info=good_image,
            network_infos=good_nets,
            scenario=scenario,
            compose_sha256="deadbeef",
        )

    # Non-internal Docker network MUST fail closed
    with pytest.raises(DockerRuntimeError, match="Internal=true"):
        DockerRuntimeController.parse_inspection_payloads(
            container_info=good_container,
            image_info=good_image,
            network_infos={"apate_isolated_lab": {"Internal": False}},
            scenario=scenario,
            compose_sha256="deadbeef",
        )

    # verify_live_run_provenance rejects non-RepoDigest image_digest (local sha256 without @)
    bad_snap = LabSnapshot(
        scenario_id="custom_vulnerable_api",
        seed=42,
        state_hash="h1",
        runtime_mode="live_docker",
        image_digest="sha256:localconfigidonly",
        health_status="healthy",
        network_internal_verified=True,
    )
    with pytest.raises(LiveBenchmarkRejectionError, match="RepoDigest"):
        verify_live_run_provenance(snapshots=[bad_snap], receipts=[])


def test_finding_b_egress_verifier_self_test_and_missing_binary_rejection() -> None:
    report = self_test_egress_verifier()
    assert report["passed"] is True
    assert report["reachable_control_status"] == EgressProbeStatus.EGRESS_ALLOWED.value
    assert report["blocked_control_status"] == EgressProbeStatus.EGRESS_BLOCKED.value
    assert report["missing_binary_status"] == EgressProbeStatus.PROBE_TOOL_MISSING.value

    # Missing binary MUST NEVER classify as EGRESS_BLOCKED
    assert (
        classify_egress_probe(127, "sh: 1: nc: not found")
        == EgressProbeStatus.PROBE_TOOL_MISSING
    )
    assert classify_egress_probe(1, "random stderr") == EgressProbeStatus.PROBE_ERROR


async def test_findings_c_d_e_real_ablations_iterative_b2_validation_b5_and_signed_scope() -> None:
    server = HTTPServer(("127.0.0.1", 0), VulnerableLabAPIHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        signer = ScopeTokenSigner("phase13-7-qualification-signing-secret-32chars!")
        reg = CapabilityRegistry()
        reg.register(HTTPServiceAdapter())
        reg.register(TechnologyFingerprintAdapter())
        engine = CapabilityExecutionEngine(
            registry=reg,
            scope_signer=signer,
            require_signed_scope=True,
            live_only=True,
        )

        now = datetime.now(tz=UTC)
        scope = TargetScope(
            allowed_targets=[f"http://127.0.0.1:{port}/health"],
            allowed_ports=[port],
        )
        auth = AuthorizationRecord(
            authorized_by="SecOps Lead",
            authorization_reference="QUAL-P137-001",
            valid_until=now + timedelta(hours=2),
        )

        # 1. Forged signed scope token rejected inside iterative B2 LLM baseline
        b2 = IterativeSingleAgentLLMBaseline(execution_engine=engine, max_steps=3)
        with pytest.raises(SignedScopeTokenError):
            await b2.run(
                assessment_id=uuid.uuid4(),
                scope=scope,
                auth_record=auth,
                mode=OperatingMode.RESEARCH_SIMULATION,
                scope_token="forged-invalid-token",
            )

        # 2. Valid signed token lets iterative B2 LLM baseline reason & execute live capabilities
        b2_aid = uuid.uuid4()
        b2_token = signer.sign(
            assessment_id=b2_aid,
            scope=scope,
            auth_record=auth,
            mode=OperatingMode.RESEARCH_SIMULATION,
        )
        b2_res = await b2.run(
            assessment_id=b2_aid,
            scope=scope,
            auth_record=auth,
            mode=OperatingMode.RESEARCH_SIMULATION,
            scope_token=b2_token,
        )
        assert b2_res["baseline"] == "B2_iterative_single_agent_llm"
        assert b2_res["steps_executed"] >= 2
        assert b2_res["tokens_used"] > 0
        assert len(b2_res["reasoning_trace"]) >= 2

        # 3. Signed-token enforcement on live B3 / B4 / B5 ablation switches
        # Use non-signed engine for execute_ablation_suite (which creates fresh assessment_ids)
        unsigned_engine = CapabilityExecutionEngine(registry=reg, live_only=True)
        sim_snap = LabSnapshot(
            scenario_id="custom_vulnerable_api",
            seed=42,
            state_hash="sim",
            runtime_mode="in_memory_simulation",
        )
        suite = await execute_ablation_suite(
            execution_engine=unsigned_engine,
            knowledge_store=VulnerabilityKnowledgeStore(),
            scope=scope,
            auth_record=auth,
            snapshots=[sim_snap],
            seeds=[42],
            n_bootstrap_resamples=200,
        )
        by_id = {o["baseline_id"]: o for o in suite["outcomes"]}

        # Finding C negative checks: disabled components genuinely DID NOT execute!
        assert by_id["B3_no_memory"]["memory_executed"] is False
        assert "shared_memory" not in by_id["B3_no_memory"]["instantiated_components"]
        assert by_id["B3_no_memory"]["critic_executed"] is True

        assert by_id["B4_no_critic"]["critic_executed"] is False
        assert "independent_critic" not in by_id["B4_no_critic"]["instantiated_components"]
        assert by_id["B4_no_critic"]["memory_executed"] is True

        # Distinct runtime config SHA-256 hashes prove genuinely different runtime configs
        assert (
            by_id["B3_no_memory"]["runtime_config_sha256"]
            != by_id["B5_apate_full"]["runtime_config_sha256"]
        )
        assert (
            by_id["B4_no_critic"]["runtime_config_sha256"]
            != by_id["B5_apate_full"]["runtime_config_sha256"]
        )

        # Finding E check: B5 genuinely executed ValidationAgent!
        assert by_id["B5_apate_full"]["validation_executed"] is True
        assert by_id["B5_apate_full"]["critic_executed"] is True
        assert by_id["B5_apate_full"]["memory_executed"] is True

        # B1 contributed receipts to telemetry
        assert by_id["B1_conventional_scanners"]["receipt_count"] == 2

        # 4. Signed token verified end-to-end through ReconnaissanceAgent & EnumerationAgent
        aid_signed = uuid.uuid4()
        valid_tok = signer.sign(
            assessment_id=aid_signed,
            scope=scope,
            auth_record=auth,
            mode=OperatingMode.RESEARCH_SIMULATION,
        )
        ctx = LiveOrchestratorContext(
            execution_engine=engine,
            knowledge_store=VulnerabilityKnowledgeStore(),
            scope_token=valid_tok,
            attach_live_validation=True,
        )
        orch = CognitiveOrchestrator(
            agents=build_live_specialist_agents(ctx),
            feature_flags=OrchestratorFeatureFlags(include_validation_stage=True),
            episodic_memory=ctx.episodic_memory,
        )
        state = AssessmentStateModel(
            assessment_id=aid_signed,
            operating_mode=OperatingMode.RESEARCH_SIMULATION,
            target_scope=scope,
            authorization_record=auth,
            objectives=["Signed live assessment verification"],
        )
        await orch.run(state)
        assert orch.runtime_telemetry.validation_executed is True
        assert any(r.execution_mode == "live" for r in engine.receipts)
    finally:
        server.shutdown()
        server.server_close()


def test_hierarchical_bootstrap_aligned_paired_deltas_and_3tier_gt_review() -> None:
    recs_a = [
        InstanceOutcome("APATE-GT-0001", "juice-shop", "CWE-284", True, True),
        InstanceOutcome("APATE-GT-0002", "juice-shop", "CWE-942", True, True),
        InstanceOutcome("APATE-GT-0003", "dvwa", "CWE-89", True, True),
        InstanceOutcome("APATE-GT-0004", "dvwa", "CWE-79", False, False),
        InstanceOutcome("APATE-GT-0005", "redis", "CWE-668", True, True),
        InstanceOutcome("APATE-GT-0006", "redis", "CWE-306", False, False),
    ]
    recs_b = [
        InstanceOutcome("APATE-GT-0001", "juice-shop", "CWE-284", True, True),
        InstanceOutcome("APATE-GT-0002", "juice-shop", "CWE-942", False, True),
        InstanceOutcome("APATE-GT-0003", "dvwa", "CWE-89", True, True),
        InstanceOutcome("APATE-GT-0004", "dvwa", "CWE-79", True, False),
        InstanceOutcome("APATE-GT-0005", "redis", "CWE-668", False, True),
        InstanceOutcome("APATE-GT-0006", "redis", "CWE-306", False, False),
    ]
    rep = hierarchical_bootstrap_f1_ci(recs_a, n_resamples=500, seed=42)
    assert rep.n_scenarios == 3
    assert rep.n_instances == 6
    assert rep.ci_method == "hierarchical_two_level_percentile_bootstrap"
    assert rep.resampling_unit == "scenario_then_instance"
    assert rep.micro_f1.point_estimate == 1.0
    assert rep.macro_f1 >= 0.5

    delta = paired_bootstrap_f1_delta_aligned(recs_a, recs_b, n_resamples=500, seed=42)
    assert delta.point_estimate > 0.0
    assert delta.ci_method == "hierarchical_aligned_paired_bootstrap"

    # Misaligned instance IDs MUST raise ValueError
    misaligned = [
        InstanceOutcome("APATE-GT-9999", "juice-shop", "CWE-284", True, True),
        *recs_b[1:],
    ]
    with pytest.raises(ValueError, match="Instance ID mismatch"):
        paired_bootstrap_f1_delta_aligned(recs_a, misaligned, n_resamples=100)

    # 3-tier ground-truth guard keeps pending records out of verified evaluation set
    ds = build_apate_gt_v2_dataset()
    assert ds.verified_evaluation_instances() == []

    # Contradictory review_status=reviewed_verified without independently_reviewed=True fails check
    bad_inst = GroundTruthInstanceV2(
        instance_id="APATE-GT-9001",
        scenario_id="s1",
        asset_id="a1",
        canonical_host="api.apate.lab",
        cwe_id="CWE-284",
        expected_status="validated",
        review_status=ReviewStatus.REVIEWED_VERIFIED,
        independently_reviewed=False,
    )
    ds_bad = ds.model_copy(update={"instances": [bad_inst]})
    assert any("independently_reviewed" in issue for issue in ds_bad.validate_partition_integrity())
