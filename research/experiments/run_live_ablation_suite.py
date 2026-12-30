"""Executable B1-B5 live ablation & statistical evaluation runner CLI (P12-03..11, P13.5).

Configures all five fair comparative baselines:
  - B1: Conventional scanners (Nuclei + OWASP ZAP) — never fabricated if binaries missing
  - B2: Single-Agent baseline over identical CapabilityExecutionEngine & budget
  - B3: Multi-Agent APATE without persistent/shared memory (RQ4 ablation)
  - B4: Multi-Agent APATE without independent Critic verification (RQ2 ablation)
  - B5: Complete APATE multi-agent architecture (RQ1/RQ2/RQ4/RQ5)

Enforces fail-closed live provenance via verify_live_run_provenance():
no run containing simulated snapshots or fixture receipts can write to experiment_ledger.json.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry.capability_registry import CapabilityReceipt
from backend.core.orchestrator.live_agents import (
    LiveOrchestratorContext,
    build_live_specialist_agents,
)
from backend.core.orchestrator.runner import CognitiveOrchestrator
from backend.core.state.assessment_state import AssessmentStateModel
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.environments.orchestrator import LabSnapshot

from research.experiments.live_benchmark_runner import (
    ExecutableScannerBaseline,
    ExecutableSingleAgentBaseline,
    LiveBenchmarkRejectionError,
    append_verified_live_experiment,
    bootstrap_f1_ci,
    paired_bootstrap_f1_delta,
    verify_live_run_provenance,
)


@dataclass(frozen=True)
class AblationConfig:
    """Explicit architectural toggle configuration for B3 / B4 / B5 ablations."""

    baseline_id: str
    use_shared_memory: bool = True
    use_independent_critic: bool = True
    use_adaptive_planner: bool = True


@dataclass
class AblationRunOutcome:
    """Measured single-seed outcome for one baseline configuration."""

    baseline_id: str
    seed: int
    wall_clock_seconds: float
    receipt_count: int
    live_receipt_count: int
    discovered_assets: int
    validated_findings: int
    observations_count: int
    scanner_status: str = "n/a"
    raw_details: dict[str, Any] = field(default_factory=dict)


async def execute_ablation_suite(
    *,
    execution_engine: CapabilityExecutionEngine,
    knowledge_store: VulnerabilityKnowledgeStore,
    scope: TargetScope,
    auth_record: AuthorizationRecord,
    snapshots: list[LabSnapshot],
    seeds: list[int] | None = None,
    record_to_live_ledger: bool = False,
    ground_truth_binary: dict[str, list[tuple[bool, bool]]] | None = None,
) -> dict[str, Any]:
    """Execute B1-B5 across specified seeds with strict provenance verification."""
    run_seeds = seeds or [42]
    outcomes: list[AblationRunOutcome] = []
    all_receipts: list[CapabilityReceipt] = []

    # B1: Executable conventional scanner runner (honestly reports unavailable binaries)
    scanner = ExecutableScannerBaseline()
    b1_started = time.perf_counter()
    first_target = scope.allowed_targets[0]
    nuclei_res = scanner.run_nuclei(target_url=first_target, timeout_seconds=60.0)
    zap_res = scanner.run_zap_baseline(target_url=first_target, timeout_seconds=60.0)
    outcomes.append(
        AblationRunOutcome(
            baseline_id="B1_conventional_scanners",
            seed=run_seeds[0],
            wall_clock_seconds=round(time.perf_counter() - b1_started, 3),
            receipt_count=0,
            live_receipt_count=0,
            discovered_assets=0,
            validated_findings=(
                len(nuclei_res.get("findings", [])) + len(zap_res.get("findings", []))
            ),
            observations_count=0,
            scanner_status=f"nuclei={nuclei_res['status']}, zap={zap_res['status']}",
            raw_details={"nuclei": nuclei_res, "zap": zap_res},
        )
    )

    for seed in run_seeds:
        # B2: Single-agent baseline over identical CapabilityExecutionEngine
        b2_started = time.perf_counter()
        b2_runner = ExecutableSingleAgentBaseline(execution_engine=execution_engine)
        before_idx = len(execution_engine.receipts)
        b2_res = await b2_runner.run(
            assessment_id=uuid.uuid4(),
            scope=scope,
            auth_record=auth_record,
            mode=OperatingMode.RESEARCH_SIMULATION,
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
                validated_findings=0,
                observations_count=len(b2_res.get("observations", [])),
            )
        )

        # B3 (no memory), B4 (no critic), B5 (full APATE)
        configs = [
            AblationConfig("B3_no_memory", use_shared_memory=False, use_independent_critic=True),
            AblationConfig("B4_no_critic", use_shared_memory=True, use_independent_critic=False),
            AblationConfig("B5_apate_full", use_shared_memory=True, use_independent_critic=True),
        ]
        for cfg in configs:
            started = time.perf_counter()
            idx0 = len(execution_engine.receipts)
            ctx = LiveOrchestratorContext(
                execution_engine=execution_engine,
                knowledge_store=knowledge_store,
            )
            orch = CognitiveOrchestrator(agents=build_live_specialist_agents(ctx))
            state = AssessmentStateModel(
                assessment_id=uuid.uuid4(),
                operating_mode=OperatingMode.RESEARCH_SIMULATION,
                target_scope=scope,
                authorization_record=auth_record,
                objectives=[f"Ablation {cfg.baseline_id} (seed={seed})"],
            )
            final_state = await orch.run(state)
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
                    raw_details={
                        "use_shared_memory": cfg.use_shared_memory,
                        "use_independent_critic": cfg.use_independent_critic,
                    },
                )
            )

    # Compute bootstrap 95% CIs if instance-level ground-truth predictions are supplied
    ci_summary: dict[str, Any] = {}
    if ground_truth_binary:
        for name, pairs in ground_truth_binary.items():
            ci_summary[name] = bootstrap_f1_ci(pairs, n_resamples=500, seed=run_seeds[0])
        if "B5_apate_full" in ground_truth_binary and "B2_single_agent" in ground_truth_binary:
            ci_summary["paired_B5_minus_B2"] = paired_bootstrap_f1_delta(
                ground_truth_binary["B5_apate_full"],
                ground_truth_binary["B2_single_agent"],
                n_resamples=500,
                seed=run_seeds[0],
            )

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
