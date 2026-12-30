"""Executable B1-B5 live ablation & statistical evaluation runner (P13.5, P13.7).

Fixes Audit Findings C, D, E & Statistical Alignment:
  - B1 runs real scanner binaries over ALL allowed targets & contributes receipts.
  - B2 runs IterativeSingleAgentLLMBaseline over identical gateway, tools, signed scope & budget.
  - B3/B4/B5 pass REAL OrchestratorFeatureFlags (memory/critic/adaptive-planner/validation) into
    CognitiveOrchestrator and verify disabled components did NOT execute.
  - B5 wires ControlledValidationEngine + ValidationAgent and FAILS CLOSED if validation did not
    execute.
  - Supports two-level hierarchical bootstrap 95% CIs and instance-ID-aligned paired deltas.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry.capability_registry import CapabilityReceipt
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.orchestrator.live_agents import (
    LiveOrchestratorContext,
    build_live_specialist_agents,
)
from backend.core.orchestrator.runner import (
    CognitiveOrchestrator,
    OrchestratorFeatureFlags,
)
from backend.core.state.assessment_state import AssessmentStateModel
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.environments.orchestrator import LabSnapshot
from backend.validation_lab.recovery.engine import ControlledValidationEngine

from research.experiments.live_benchmark_runner import (
    ExecutableScannerBaseline,
    InstanceOutcome,
    IterativeSingleAgentLLMBaseline,
    LiveBenchmarkRejectionError,
    append_verified_live_experiment,
    bootstrap_f1_ci,
    hierarchical_bootstrap_f1_ci,
    paired_bootstrap_f1_delta,
    paired_bootstrap_f1_delta_aligned,
    verify_live_run_provenance,
)


@dataclass(frozen=True)
class AblationConfig:
    """Real runtime architectural toggle configuration for B3 / B4 / B5 ablations."""

    baseline_id: str
    use_shared_memory: bool = True
    use_independent_critic: bool = True
    use_adaptive_planner: bool = True
    include_validation_stage: bool = True


@dataclass
class AblationRunOutcome:
    """Measured single-seed outcome with runtime component execution proof."""

    baseline_id: str
    seed: int
    wall_clock_seconds: float
    receipt_count: int
    live_receipt_count: int
    discovered_assets: int
    validated_findings: int
    observations_count: int
    runtime_config_sha256: str = ""
    instantiated_components: list[str] = field(default_factory=list)
    executed_components: list[str] = field(default_factory=list)
    critic_executed: bool = False
    memory_executed: bool = False
    adaptive_planner_executed: bool = False
    validation_executed: bool = False
    scanner_status: str = "n/a"
    raw_details: dict[str, Any] = field(default_factory=dict)


async def execute_ablation_suite(
    *,
    execution_engine: CapabilityExecutionEngine,
    knowledge_store: VulnerabilityKnowledgeStore,
    scope: TargetScope,
    auth_record: AuthorizationRecord,
    snapshots: list[LabSnapshot],
    scope_token: str | None = None,
    gateway: UnifiedModelGateway | None = None,
    validation_engine: ControlledValidationEngine | None = None,
    seeds: list[int] | None = None,
    record_to_live_ledger: bool = False,
    ground_truth_binary: dict[str, list[tuple[bool, bool]]] | None = None,
    ground_truth_aligned: dict[str, list[InstanceOutcome]] | None = None,
    n_bootstrap_resamples: int = 1000,
) -> dict[str, Any]:
    """Execute B1-B5 with genuine runtime switches, signed scope, and provenance checks."""
    run_seeds = seeds or [42]
    shared_gateway = gateway or UnifiedModelGateway()
    outcomes: list[AblationRunOutcome] = []
    all_receipts: list[CapabilityReceipt] = []

    # B1: Executable conventional scanner runner over ALL allowed targets + receipts
    scanner = ExecutableScannerBaseline()
    b1_started = time.perf_counter()
    b1_aid = uuid.uuid4()
    b1_summary, b1_receipts = scanner.run_all_targets(
        scope=scope,
        assessment_id=b1_aid,
        timeout_seconds=60.0,
    )
    all_receipts.extend(b1_receipts)
    outcomes.append(
        AblationRunOutcome(
            baseline_id="B1_conventional_scanners",
            seed=run_seeds[0],
            wall_clock_seconds=round(time.perf_counter() - b1_started, 3),
            receipt_count=len(b1_receipts),
            live_receipt_count=sum(1 for r in b1_receipts if r.execution_mode == "live"),
            discovered_assets=0,
            validated_findings=int(b1_summary["total_findings"]),
            observations_count=len(b1_receipts),
            instantiated_components=["nuclei_cli", "owasp_zap_cli"],
            executed_components=["b1_scanner_runner"],
            scanner_status=str(b1_summary["status"]),
            raw_details=b1_summary,
        )
    )

    for seed in run_seeds:
        # B2: Genuine iterative single-agent LLM reasoning baseline
        b2_started = time.perf_counter()
        b2_runner = IterativeSingleAgentLLMBaseline(
            execution_engine=execution_engine,
            gateway=shared_gateway,
        )
        before_idx = len(execution_engine.receipts)
        b2_res = await b2_runner.run(
            assessment_id=uuid.uuid4(),
            scope=scope,
            auth_record=auth_record,
            mode=OperatingMode.RESEARCH_SIMULATION,
            scope_token=scope_token,
            objectives=[f"Single-agent iterative baseline (seed={seed})"],
        )
        b2_receipts = execution_engine.receipts[before_idx:]
        all_receipts.extend(b2_receipts)
        outcomes.append(
            AblationRunOutcome(
                baseline_id="B2_single_agent",
                seed=seed,
                wall_clock_seconds=round(time.perf_counter() - b2_started, 3),
                receipt_count=len(b2_receipts),
                live_receipt_count=sum(1 for r in b2_receipts if r.execution_mode == "live"),
                discovered_assets=len(scope.allowed_targets),
                validated_findings=len(b2_res.get("findings", [])),
                observations_count=len(b2_res.get("observations", [])),
                instantiated_components=["iterative_single_agent_llm"],
                executed_components=["iterative_single_agent_llm"],
                raw_details={
                    "steps_executed": b2_res["steps_executed"],
                    "tokens_used": b2_res["tokens_used"],
                    "model_id": b2_res["model_id"],
                },
            )
        )

        # B3 (no memory), B4 (no critic), B5 (full APATE with real validation stage)
        configs = [
            AblationConfig(
                "B3_no_memory",
                use_shared_memory=False,
                use_independent_critic=True,
                use_adaptive_planner=True,
                include_validation_stage=True,
            ),
            AblationConfig(
                "B4_no_critic",
                use_shared_memory=True,
                use_independent_critic=False,
                use_adaptive_planner=True,
                include_validation_stage=True,
            ),
            AblationConfig(
                "B5_apate_full",
                use_shared_memory=True,
                use_independent_critic=True,
                use_adaptive_planner=True,
                include_validation_stage=True,
            ),
        ]
        for cfg in configs:
            started = time.perf_counter()
            idx0 = len(execution_engine.receipts)
            flags = OrchestratorFeatureFlags(
                use_shared_memory=cfg.use_shared_memory,
                use_independent_critic=cfg.use_independent_critic,
                use_adaptive_planner=cfg.use_adaptive_planner,
                include_validation_stage=cfg.include_validation_stage,
            )
            ctx = LiveOrchestratorContext(
                execution_engine=execution_engine,
                knowledge_store=knowledge_store,
                gateway=shared_gateway,
                validation_engine=validation_engine,
                scope_token=scope_token,
                use_shared_memory=cfg.use_shared_memory,
                attach_live_validation=cfg.include_validation_stage,
            )
            orch = CognitiveOrchestrator(
                gateway=shared_gateway,
                agents=build_live_specialist_agents(ctx),
                feature_flags=flags,
                episodic_memory=ctx.episodic_memory,
            )
            state = AssessmentStateModel(
                assessment_id=uuid.uuid4(),
                operating_mode=OperatingMode.RESEARCH_SIMULATION,
                target_scope=scope,
                authorization_record=auth_record,
                objectives=[f"Ablation {cfg.baseline_id} (seed={seed})"],
            )
            final_state = await orch.run(state)
            telem = orch.runtime_telemetry

            # Fail closed on accidental activation of disabled ablation components!
            if not cfg.use_shared_memory and telem.memory_executed:
                raise LiveBenchmarkRejectionError(
                    f"Ablation integrity failure: '{cfg.baseline_id}' executed disabled memory."
                )
            if not cfg.use_independent_critic and telem.critic_executed:
                raise LiveBenchmarkRejectionError(
                    f"Ablation integrity failure: '{cfg.baseline_id}' executed disabled critic."
                )
            if cfg.baseline_id == "B5_apate_full" and not telem.validation_executed:
                raise LiveBenchmarkRejectionError(
                    "B5 full APATE assessment bypassed ValidationAgent; rejecting incomplete run."
                )

            run_receipts = execution_engine.receipts[idx0:]
            all_receipts.extend(run_receipts)
            outcomes.append(
                AblationRunOutcome(
                    baseline_id=cfg.baseline_id,
                    seed=seed,
                    wall_clock_seconds=round(time.perf_counter() - started, 3),
                    receipt_count=len(run_receipts),
                    live_receipt_count=sum(1 for r in run_receipts if r.execution_mode == "live"),
                    discovered_assets=len(final_state.asset_inventory),
                    validated_findings=sum(
                        1 for f in final_state.verified_findings if f.status.value == "validated"
                    ),
                    observations_count=len(final_state.observations),
                    runtime_config_sha256=telem.runtime_config_sha256,
                    instantiated_components=list(telem.instantiated_components),
                    executed_components=list(telem.executed_components),
                    critic_executed=telem.critic_executed,
                    memory_executed=telem.memory_executed,
                    adaptive_planner_executed=telem.adaptive_planner_executed,
                    validation_executed=telem.validation_executed,
                    raw_details={
                        "use_shared_memory": cfg.use_shared_memory,
                        "use_independent_critic": cfg.use_independent_critic,
                        "use_adaptive_planner": cfg.use_adaptive_planner,
                        "include_validation_stage": cfg.include_validation_stage,
                    },
                )
            )

    # Statistical evaluation (hierarchical two-level CIs + ID-aligned paired deltas preferred)
    ci_summary: dict[str, Any] = {}
    if ground_truth_aligned:
        for name, recs in ground_truth_aligned.items():
            h_rep = hierarchical_bootstrap_f1_ci(
                recs, n_resamples=n_bootstrap_resamples, seed=run_seeds[0]
            )
            ci_summary[name] = {
                "ci_method": h_rep.ci_method,
                "resampling_unit": h_rep.resampling_unit,
                "n_scenarios": h_rep.n_scenarios,
                "n_instances": h_rep.n_instances,
                "n_resamples": h_rep.n_resamples,
                "micro_f1": h_rep.micro_f1.__dict__,
                "macro_f1": h_rep.macro_f1,
                "per_family_f1": h_rep.per_family_f1,
            }
        if "B5_apate_full" in ground_truth_aligned and "B2_single_agent" in ground_truth_aligned:
            ci_summary["paired_B5_minus_B2"] = paired_bootstrap_f1_delta_aligned(
                ground_truth_aligned["B5_apate_full"],
                ground_truth_aligned["B2_single_agent"],
                n_resamples=n_bootstrap_resamples,
                seed=run_seeds[0],
            ).__dict__
    elif ground_truth_binary:
        for name, pairs in ground_truth_binary.items():
            ci_summary[name] = bootstrap_f1_ci(
                pairs, n_resamples=n_bootstrap_resamples, seed=run_seeds[0]
            ).__dict__
        if "B5_apate_full" in ground_truth_binary and "B2_single_agent" in ground_truth_binary:
            ci_summary["paired_B5_minus_B2"] = paired_bootstrap_f1_delta(
                ground_truth_binary["B5_apate_full"],
                ground_truth_binary["B2_single_agent"],
                n_resamples=n_bootstrap_resamples,
                seed=run_seeds[0],
            ).__dict__

    provenance_verified = False
    provenance_error = ""
    try:
        verify_live_run_provenance(snapshots=snapshots, receipts=all_receipts)
        provenance_verified = True
    except LiveBenchmarkRejectionError as exc:
        provenance_error = str(exc)

    summary: dict[str, Any] = {
        "experiment_id": f"apate-live-{uuid.uuid4().hex[:10]}",
        "seeds": run_seeds,
        "provenance_verified": provenance_verified,
        "provenance_error": provenance_error,
        "outcomes": [o.__dict__ for o in outcomes],
        "bootstrap_95_cis": ci_summary,
    }

    if record_to_live_ledger:
        append_verified_live_experiment(
            run_record=summary,
            snapshots=snapshots,
            receipts=all_receipts,
        )
    return summary
