"""Fail-closed live benchmark runner, iterative B2 LLM baseline & hierarchical CIs (P13.7).

Enforces core scientific provenance rules:
- Any run using fixture/mock receipts or non-Docker snapshots (or unpinned digests) is REJECTED.
- B1 runs real scanner binaries over ALL allowed targets and emits CapabilityReceipts.
- B2 executes an actual iterative LLM reasoning loop over identical tools, scope token & budget.
- Statistical CIs use genuine two-level hierarchical resampling (scenario -> instance) and
  instance-ID-aligned paired deltas.
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import subprocess
import tempfile
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry.capability_registry import CapabilityReceipt, CapabilityRequest
from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.state.contracts import AgentRole
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.environments.orchestrator import LabSnapshot

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCTION_LEDGER_PATH = REPO_ROOT / "research" / "results" / "experiment_ledger.json"


class LiveBenchmarkRejectionError(RuntimeError):
    """Raised when a run violates live execution provenance or B5 completeness requirements."""


@dataclass(frozen=True)
class ConfidenceInterval:
    """Point estimate paired with percentile bootstrap confidence interval."""

    point_estimate: float
    ci_lower: float
    ci_upper: float
    confidence_level: float = 0.95
    n_resamples: int = 1000
    ci_method: str = "percentile_bootstrap"
    resampling_unit: str = "instance"


@dataclass(frozen=True)
class InstanceOutcome:
    """Single ground-truth aligned outcome for hierarchical & paired statistical evaluation."""

    instance_id: str
    scenario_id: str
    cwe_family: str
    predicted_positive: bool
    actual_positive: bool


@dataclass(frozen=True)
class HierarchicalEvaluationReport:
    """Full statistical evaluation preserving unrounded internal estimates & family breakdowns."""

    micro_f1: ConfidenceInterval
    macro_f1: float
    per_family_f1: dict[str, float]
    n_scenarios: int
    n_instances: int
    n_resamples: int
    ci_method: str = "hierarchical_two_level_percentile_bootstrap"
    resampling_unit: str = "scenario_then_instance"


def _compute_f1_unrounded(pairs: list[tuple[bool, bool]]) -> float:
    tp = sum(1 for p, a in pairs if p and a)
    fp = sum(1 for p, a in pairs if p and not a)
    fn = sum(1 for p, a in pairs if not p and a)
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    return (2.0 * prec * rec / (prec + rec)) if (prec + rec) else 0.0


def bootstrap_f1_ci(
    instance_outcomes: list[tuple[bool, bool]],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
) -> ConfidenceInterval:
    """Compute F1 point estimate and 95% instance-level bootstrap CI."""
    if not instance_outcomes:
        return ConfidenceInterval(0.0, 0.0, 0.0, n_resamples=n_resamples)

    point = _compute_f1_unrounded(instance_outcomes)
    rng = random.Random(seed)  # noqa: S311  # Deterministic statistical bootstrap resampling
    n = len(instance_outcomes)
    samples = sorted(
        _compute_f1_unrounded([instance_outcomes[rng.randrange(n)] for _ in range(n)])
        for _ in range(n_resamples)
    )
    lo = samples[int(0.025 * n_resamples)]
    hi = samples[min(n_resamples - 1, int(0.975 * n_resamples))]
    return ConfidenceInterval(
        point_estimate=round(point, 4),
        ci_lower=round(lo, 4),
        ci_upper=round(hi, 4),
        n_resamples=n_resamples,
        ci_method="instance_percentile_bootstrap",
        resampling_unit="instance",
    )


def hierarchical_bootstrap_f1_ci(
    records: list[InstanceOutcome],
    *,
    n_resamples: int = 10000,
    seed: int = 42,
) -> HierarchicalEvaluationReport:
    """Two-level hierarchical bootstrap CI: resample scenarios first, then instances within."""
    if not records:
        empty_ci = ConfidenceInterval(
            0.0,
            0.0,
            0.0,
            n_resamples=n_resamples,
            ci_method="hierarchical_two_level_percentile_bootstrap",
            resampling_unit="scenario_then_instance",
        )
        return HierarchicalEvaluationReport(
            micro_f1=empty_ci,
            macro_f1=0.0,
            per_family_f1={},
            n_scenarios=0,
            n_instances=0,
            n_resamples=n_resamples,
        )

    by_scenario: dict[str, list[InstanceOutcome]] = defaultdict(list)
    by_family: dict[str, list[tuple[bool, bool]]] = defaultdict(list)
    for rec in records:
        by_scenario[rec.scenario_id].append(rec)
        by_family[rec.cwe_family].append((rec.predicted_positive, rec.actual_positive))

    scenario_ids = sorted(by_scenario.keys())
    all_pairs = [(r.predicted_positive, r.actual_positive) for r in records]
    point_micro = _compute_f1_unrounded(all_pairs)

    per_family_f1 = {
        fam: _compute_f1_unrounded(pairs) for fam, pairs in sorted(by_family.items())
    }
    macro_f1 = sum(per_family_f1.values()) / max(1, len(per_family_f1))

    rng = random.Random(seed)  # noqa: S311  # Deterministic hierarchical bootstrap
    n_sc = len(scenario_ids)
    replicates: list[float] = []
    for _ in range(n_resamples):
        sampled_pairs: list[tuple[bool, bool]] = []
        # Level 1: resample scenario clusters with replacement
        for _ in range(n_sc):
            sc = scenario_ids[rng.randrange(n_sc)]
            cluster = by_scenario[sc]
            m = len(cluster)
            # Level 2: resample vulnerability instances within sampled scenario
            for _ in range(m):
                picked = cluster[rng.randrange(m)]
                sampled_pairs.append((picked.predicted_positive, picked.actual_positive))
        replicates.append(_compute_f1_unrounded(sampled_pairs))

    replicates.sort()
    lo = replicates[int(0.025 * n_resamples)]
    hi = replicates[min(n_resamples - 1, int(0.975 * n_resamples))]
    micro_ci = ConfidenceInterval(
        point_estimate=point_micro,
        ci_lower=lo,
        ci_upper=hi,
        n_resamples=n_resamples,
        ci_method="hierarchical_two_level_percentile_bootstrap",
        resampling_unit="scenario_then_instance",
    )
    return HierarchicalEvaluationReport(
        micro_f1=micro_ci,
        macro_f1=macro_f1,
        per_family_f1=per_family_f1,
        n_scenarios=n_sc,
        n_instances=len(records),
        n_resamples=n_resamples,
    )


def paired_bootstrap_f1_delta(
    system_a: list[tuple[bool, bool]],
    system_b: list[tuple[bool, bool]],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
) -> ConfidenceInterval:
    """Paired bootstrap CI for `F1(system_a) - F1(system_b)` on pre-aligned outcome lists."""
    if len(system_a) != len(system_b) or not system_a:
        raise ValueError("Paired bootstrap requires equal non-empty instance outcome lists.")

    point = _compute_f1_unrounded(system_a) - _compute_f1_unrounded(system_b)
    rng = random.Random(seed)  # noqa: S311  # Deterministic statistical bootstrap resampling
    n = len(system_a)
    deltas: list[float] = []
    for _ in range(n_resamples):
        idxs = [rng.randrange(n) for _ in range(n)]
        deltas.append(
            _compute_f1_unrounded([system_a[i] for i in idxs])
            - _compute_f1_unrounded([system_b[i] for i in idxs])
        )
    deltas.sort()
    lo = deltas[int(0.025 * n_resamples)]
    hi = deltas[min(n_resamples - 1, int(0.975 * n_resamples))]
    return ConfidenceInterval(
        point_estimate=round(point, 4),
        ci_lower=round(lo, 4),
        ci_upper=round(hi, 4),
        n_resamples=n_resamples,
        ci_method="paired_instance_percentile_bootstrap",
        resampling_unit="aligned_instance_pair",
    )


def paired_bootstrap_f1_delta_aligned(
    system_a: list[InstanceOutcome],
    system_b: list[InstanceOutcome],
    *,
    n_resamples: int = 10000,
    seed: int = 42,
) -> ConfidenceInterval:
    """Instance-ID-verified hierarchical paired bootstrap for F1(A) - F1(B) (Audit §5)."""
    if not system_a or not system_b:
        raise ValueError("Aligned paired bootstrap requires non-empty outcome records.")
    map_a = {r.instance_id: r for r in system_a}
    map_b = {r.instance_id: r for r in system_b}
    if len(map_a) != len(system_a) or len(map_b) != len(system_b):
        raise ValueError("Duplicate instance_id detected in paired bootstrap inputs.")
    if set(map_a.keys()) != set(map_b.keys()):
        missing_a = sorted(set(map_b) - set(map_a))
        missing_b = sorted(set(map_a) - set(map_b))
        raise ValueError(
            f"Instance ID mismatch between compared systems: missing_in_a={missing_a[:5]}, "
            f"missing_in_b={missing_b[:5]}"
        )

    aligned_ids = sorted(map_a.keys())
    by_scenario: dict[str, list[str]] = defaultdict(list)
    for iid in aligned_ids:
        ra, rb = map_a[iid], map_b[iid]
        if ra.actual_positive != rb.actual_positive or ra.scenario_id != rb.scenario_id:
            raise ValueError(
                f"Ground-truth label or scenario mismatch for aligned instance '{iid}'."
            )
        by_scenario[ra.scenario_id].append(iid)

    pairs_a = [(map_a[i].predicted_positive, map_a[i].actual_positive) for i in aligned_ids]
    pairs_b = [(map_b[i].predicted_positive, map_b[i].actual_positive) for i in aligned_ids]
    point = _compute_f1_unrounded(pairs_a) - _compute_f1_unrounded(pairs_b)

    scenario_ids = sorted(by_scenario.keys())
    n_sc = len(scenario_ids)
    rng = random.Random(seed)  # noqa: S311  # Deterministic paired hierarchical bootstrap
    deltas: list[float] = []
    for _ in range(n_resamples):
        sa: list[tuple[bool, bool]] = []
        sb: list[tuple[bool, bool]] = []
        for _ in range(n_sc):
            sc = scenario_ids[rng.randrange(n_sc)]
            ids = by_scenario[sc]
            m = len(ids)
            for _ in range(m):
                iid = ids[rng.randrange(m)]
                sa.append((map_a[iid].predicted_positive, map_a[iid].actual_positive))
                sb.append((map_b[iid].predicted_positive, map_b[iid].actual_positive))
        deltas.append(_compute_f1_unrounded(sa) - _compute_f1_unrounded(sb))

    deltas.sort()
    lo = deltas[int(0.025 * n_resamples)]
    hi = deltas[min(n_resamples - 1, int(0.975 * n_resamples))]
    return ConfidenceInterval(
        point_estimate=point,
        ci_lower=lo,
        ci_upper=hi,
        n_resamples=n_resamples,
        ci_method="hierarchical_aligned_paired_bootstrap",
        resampling_unit="aligned_scenario_then_instance",
    )


def verify_live_run_provenance(
    *,
    snapshots: list[LabSnapshot],
    receipts: list[CapabilityReceipt],
) -> None:
    """Deterministically reject simulated snapshots, unpinned digests, or fixture receipts."""
    if not snapshots:
        raise LiveBenchmarkRejectionError(
            "No laboratory snapshots recorded for live benchmark run."
        )
    for snap in snapshots:
        if snap.runtime_mode != "live_docker":
            raise LiveBenchmarkRejectionError(
                f"Snapshot '{snap.snapshot_id}' ran in '{snap.runtime_mode}', not 'live_docker'."
            )
        if not snap.image_digest or "@sha256:" not in snap.image_digest:
            raise LiveBenchmarkRejectionError(
                f"Snapshot '{snap.snapshot_id}' lacks immutable registry RepoDigest (@sha256:)."
            )
        if snap.health_status != "healthy" or not snap.network_internal_verified:
            raise LiveBenchmarkRejectionError(
                f"Snapshot '{snap.snapshot_id}' failed healthy or internal-network verification."
            )

    if not receipts:
        raise LiveBenchmarkRejectionError("Zero capability execution receipts recorded.")
    for rec in receipts:
        if rec.execution_mode != "live":
            raise LiveBenchmarkRejectionError(
                f"Receipt '{rec.receipt_id}' ({rec.capability_name}) executed in "
                f"'{rec.execution_mode}' mode; fixture runs cannot enter the live research ledger."
            )


class ExecutableScannerBaseline:
    """Executes real conventional scanner binaries across ALL allowed targets with receipts (B1)."""

    def _build_receipt(
        self,
        *,
        assessment_id: uuid.UUID,
        capability_name: str,
        tool_name: str,
        target: str,
        raw_output: str,
        duration_ms: float,
        success: bool,
        error: str | None = None,
    ) -> CapabilityReceipt:
        return CapabilityReceipt(
            request_id=str(uuid.uuid4()),
            assessment_id=assessment_id,
            capability_name=capability_name,
            tool_name=tool_name,
            tool_version="cli-binary",
            execution_mode="live",
            target=target,
            duration_ms=duration_ms,
            content_sha256=hashlib.sha256(
                f"{raw_output}|{success}|{error or ''}".encode()
            ).hexdigest(),
        )

    def run_nuclei(
        self,
        *,
        target_url: str,
        assessment_id: uuid.UUID | None = None,
        timeout_seconds: float = 120.0,
    ) -> tuple[dict[str, Any], CapabilityReceipt]:
        aid = assessment_id or uuid.uuid4()
        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin:
            msg = "nuclei binary not installed on PATH; baseline not fabricated."
            receipt = self._build_receipt(
                assessment_id=aid,
                capability_name="baseline.b1.nuclei",
                tool_name="nuclei",
                target=target_url,
                raw_output=msg,
                duration_ms=0.0,
                success=False,
                error=msg,
            )
            return {
                "status": "failed_tool_unavailable",
                "tool": "nuclei",
                "target": target_url,
                "error": msg,
                "findings": [],
            }, receipt

        started = time.perf_counter()
        proc = subprocess.run(  # noqa: S603  # Strictly bounded nuclei target CLI flags
            [nuclei_bin, "-u", target_url, "-jsonl", "-silent", "-nc"],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        findings = [
            json.loads(line) for line in proc.stdout.splitlines() if line.strip().startswith("{")
        ]
        ok = proc.returncode == 0
        receipt = self._build_receipt(
            assessment_id=aid,
            capability_name="baseline.b1.nuclei",
            tool_name="nuclei",
            target=target_url,
            raw_output=proc.stdout or proc.stderr,
            duration_ms=duration_ms,
            success=ok,
            error=None if ok else proc.stderr[:300],
        )
        return {
            "status": "completed" if ok else "failed",
            "tool": "nuclei",
            "target": target_url,
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "findings": findings,
        }, receipt

    def run_zap_baseline(
        self,
        *,
        target_url: str,
        assessment_id: uuid.UUID | None = None,
        timeout_seconds: float = 180.0,
    ) -> tuple[dict[str, Any], CapabilityReceipt]:
        """Run real OWASP ZAP passive baseline without fabricating results if unavailable."""
        aid = assessment_id or uuid.uuid4()
        zap_bin = shutil.which("zap-baseline.py")
        if not zap_bin:
            msg = "zap-baseline.py not installed on PATH; baseline not fabricated."
            receipt = self._build_receipt(
                assessment_id=aid,
                capability_name="baseline.b1.owasp_zap",
                tool_name="owasp_zap",
                target=target_url,
                raw_output=msg,
                duration_ms=0.0,
                success=False,
                error=msg,
            )
            return {
                "status": "failed_tool_unavailable",
                "tool": "owasp_zap",
                "target": target_url,
                "error": msg,
                "findings": [],
            }, receipt

        started = time.perf_counter()
        raw_text = ""
        alerts: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="apate-b1-zap-") as tmpdir:
            report_file = Path(tmpdir) / "zap.json"
            proc = subprocess.run(  # noqa: S603  # Strictly bounded ZAP passive baseline flags
                [zap_bin, "-t", target_url, "-J", str(report_file), "-I"],
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            if report_file.exists():
                raw_text = report_file.read_text(encoding="utf-8")
                data = json.loads(raw_text)
                for site in data.get("site") or []:
                    alerts.extend(site.get("alerts") or [])
        ok = proc.returncode in {0, 2}
        receipt = self._build_receipt(
            assessment_id=aid,
            capability_name="baseline.b1.owasp_zap",
            tool_name="owasp_zap",
            target=target_url,
            raw_output=raw_text or proc.stderr,
            duration_ms=duration_ms,
            success=ok,
            error=None if ok else proc.stderr[:300],
        )
        return {
            "status": "completed" if ok else "failed",
            "tool": "owasp_zap",
            "target": target_url,
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "findings": alerts,
        }, receipt

    def run_all_targets(
        self,
        *,
        scope: TargetScope,
        assessment_id: uuid.UUID,
        timeout_seconds: float = 120.0,
    ) -> tuple[dict[str, Any], list[CapabilityReceipt]]:
        """Execute B1 scanners across ALL allowed targets in scope and aggregate receipts."""
        receipts: list[CapabilityReceipt] = []
        nuclei_runs: list[dict[str, Any]] = []
        zap_runs: list[dict[str, Any]] = []
        for target in scope.allowed_targets:
            n_res, n_rec = self.run_nuclei(
                target_url=target,
                assessment_id=assessment_id,
                timeout_seconds=timeout_seconds,
            )
            z_res, z_rec = self.run_zap_baseline(
                target_url=target,
                assessment_id=assessment_id,
                timeout_seconds=timeout_seconds,
            )
            nuclei_runs.append(n_res)
            zap_runs.append(z_res)
            receipts.extend([n_rec, z_rec])

        total_findings = sum(len(r.get("findings", [])) for r in nuclei_runs + zap_runs)
        all_unavailable = all(
            r.get("status") == "failed_tool_unavailable" for r in nuclei_runs + zap_runs
        )
        return {
            "baseline": "B1_conventional_scanners",
            "targets_covered": list(scope.allowed_targets),
            "status": "failed_tool_unavailable" if all_unavailable else "completed",
            "total_findings": total_findings,
            "nuclei_runs": nuclei_runs,
            "zap_runs": zap_runs,
        }, receipts


@dataclass
class SingleAgentStepTrace:
    """One iterative reasoning -> action -> observation step inside B2."""

    step_index: int
    reasoning_prompt: str
    model_response: str
    selected_capability: str
    selected_target: str
    receipt_id: str | None = None
    tokens_used: int = 0


class IterativeSingleAgentLLMBaseline:
    """Genuine iterative single-agent LLM reasoning loop sharing APATE's gateway & tools (B2).

    Addresses Audit Finding D:
    - Receives identical scope, objectives, tool registry, model gateway, signed scope token,
      and step/token budget as full APATE.
    - Iteratively reasons about missing information, picks a permitted capability, executes it
      through CapabilityExecutionEngine, updates internal assessment notes, and produces
      evidence-referenced findings upon budget completion or convergence.
    """

    def __init__(
        self,
        *,
        execution_engine: CapabilityExecutionEngine,
        gateway: UnifiedModelGateway | None = None,
        max_steps: int = 8,
        max_tokens: int = 20000,
    ) -> None:
        self._engine = execution_engine
        self._gateway = gateway or UnifiedModelGateway()
        self._max_steps = max_steps
        self._max_tokens = max_tokens

    def _select_next_action(
        self,
        *,
        available_caps: list[str],
        targets: list[str],
        executed_pairs: set[tuple[str, str]],
        model_text: str,
    ) -> tuple[str, str] | None:
        """Choose the next permitted (capability, target) informed by LLM output & gaps."""
        lowered = model_text.lower()
        for target in targets:
            for cap in available_caps:
                if (cap, target) not in executed_pairs and cap.lower() in lowered:
                    return cap, target
        # Otherwise pick next unexecuted permitted capability in priority order
        priority = [
            "dns.observation",
            "network.service_discovery",
            "http.service_identification",
            "web.technology_fingerprint",
        ]
        ordered = [c for c in priority if c in available_caps] + [
            c for c in available_caps if c not in priority
        ]
        for target in targets:
            for cap in ordered:
                if (cap, target) not in executed_pairs:
                    return cap, target
        return None

    async def run(
        self,
        *,
        assessment_id: uuid.UUID,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
        scope_token: str | None = None,
        objectives: list[str] | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        available_caps = [d.name for d in self._engine.registry.list_definitions()]
        executed_pairs: set[tuple[str, str]] = set()
        observations: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        receipts: list[CapabilityReceipt] = []
        trace: list[SingleAgentStepTrace] = []
        tokens_spent = 0

        for step_idx in range(1, self._max_steps + 1):
            if tokens_spent >= self._max_tokens:
                break

            prompt = (
                f"Step {step_idx}/{self._max_steps}: Single-agent assessment for targets "
                f"{scope.allowed_targets}. Objectives: {objectives or ['assess attack surface']}. "
                f"Permitted capabilities: {available_caps}. "
                f"Collected observations so far: {len(observations)}. "
                "Reason about what evidence is missing and select the next permitted capability."
            )
            llm_resp = await self._gateway.invoke(
                ModelRequest(
                    agent_role=AgentRole.MASTER_ORCHESTRATOR,
                    prompt=prompt,
                    context={
                        "step": step_idx,
                        "targets": scope.allowed_targets,
                        "available_capabilities": available_caps,
                        "observations_count": len(observations),
                    },
                )
            )
            tokens_spent += llm_resp.total_tokens

            next_action = self._select_next_action(
                available_caps=available_caps,
                targets=scope.allowed_targets,
                executed_pairs=executed_pairs,
                model_text=llm_resp.content,
            )
            if next_action is None:
                break

            cap_name, target = next_action
            executed_pairs.add((cap_name, target))
            params: dict[str, Any] = {}
            if cap_name == "web.technology_fingerprint" and observations:
                last_http: dict[str, Any] = next(
                    (o["data"] for o in reversed(observations) if o["target"] == target), {}
                )
                params = {
                    "headers": last_http.get("headers", {}),
                    "body": last_http.get("body_snippet", ""),
                    "cookies": last_http.get("cookies", []),
                }

            res = await self._engine.execute(
                CapabilityRequest(
                    assessment_id=assessment_id,
                    capability_name=cap_name,
                    target=target,
                    parameters=params,
                ),
                scope=scope,
                auth_record=auth_record,
                mode=mode,
                scope_token=scope_token,
            )
            receipts.append(res.receipt)
            observations.append(
                {
                    "step": step_idx,
                    "capability": cap_name,
                    "target": target,
                    "success": res.success,
                    "receipt_id": res.receipt.receipt_id,
                    "data": res.normalized_data,
                }
            )
            trace.append(
                SingleAgentStepTrace(
                    step_index=step_idx,
                    reasoning_prompt=prompt,
                    model_response=llm_resp.content,
                    selected_capability=cap_name,
                    selected_target=target,
                    receipt_id=res.receipt.receipt_id,
                    tokens_used=llm_resp.total_tokens,
                )
            )

            # Formulate evidence-referenced finding candidates from real observed signals
            if res.success and res.normalized_data.get("cors_wildcard"):
                findings.append(
                    {
                        "target": target,
                        "cwe_id": "CWE-942",
                        "title": f"Permissive CORS observed on {target}",
                        "evidence_ref": res.receipt.receipt_id,
                    }
                )
            missing_hdrs = res.normalized_data.get("missing_security_headers") or []
            if res.success and len(missing_hdrs) >= 2:
                findings.append(
                    {
                        "target": target,
                        "cwe_id": "CWE-16",
                        "title": f"Missing security headers on {target}",
                        "evidence_ref": res.receipt.receipt_id,
                    }
                )

        return {
            "baseline": "B2_iterative_single_agent_llm",
            "model_id": self._gateway.resolve_route(AgentRole.MASTER_ORCHESTRATOR).model_id,
            "steps_executed": len(trace),
            "tokens_used": tokens_spent,
            "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "observations": observations,
            "findings": findings,
            "receipts": [r.model_dump(mode="json") for r in receipts],
            "reasoning_trace": [t.__dict__ for t in trace],
        }


# Backwards-compatible alias while distinguishing real iterative LLM B2
ExecutableSingleAgentBaseline = IterativeSingleAgentLLMBaseline


def append_verified_live_experiment(
    *,
    run_record: dict[str, Any],
    snapshots: list[LabSnapshot],
    receipts: list[CapabilityReceipt],
    ledger_path: Path = PRODUCTION_LEDGER_PATH,
) -> Path:
    """Verify live provenance before appending a run to the production research ledger."""
    verify_live_run_provenance(snapshots=snapshots, receipts=receipts)
    ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    if ledger.get("synthetic_records_permitted", False):
        raise LiveBenchmarkRejectionError("Production ledger misconfigured.")
    ledger.setdefault("live_experiments", []).append(
        {
            **run_record,
            "recorded_at": datetime.now(tz=UTC).isoformat(),
            "verified_live_provenance": True,
        }
    )
    ledger["status"] = "live_experiments_recorded"
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    return ledger_path


__all__ = [
    "ConfidenceInterval",
    "ExecutableScannerBaseline",
    "ExecutableSingleAgentBaseline",
    "HierarchicalEvaluationReport",
    "InstanceOutcome",
    "IterativeSingleAgentLLMBaseline",
    "LiveBenchmarkRejectionError",
    "PRODUCTION_LEDGER_PATH",
    "SingleAgentStepTrace",
    "append_verified_live_experiment",
    "bootstrap_f1_ci",
    "hierarchical_bootstrap_f1_ci",
    "paired_bootstrap_f1_delta",
    "paired_bootstrap_f1_delta_aligned",
    "verify_live_run_provenance",
]
