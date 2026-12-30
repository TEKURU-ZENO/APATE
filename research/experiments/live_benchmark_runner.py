"""Fail-closed live benchmark runner, executable baselines, and bootstrap 95% CIs (P13.5).

Enforces the audit's core scientific rule:
- Any run using fixture/mock receipts or non-Docker snapshots is deterministically REJECTED.
- Competitor baselines MUST be executed rather than populated from hardcoded sets.
- Metrics are always reported with bootstrap 95% confidence intervals and paired deltas.
"""

from __future__ import annotations

import json
import random
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry.capability_registry import CapabilityReceipt, CapabilityRequest
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.environments.orchestrator import LabSnapshot

REPO_ROOT = Path(__file__).resolve().parents[2]
PRODUCTION_LEDGER_PATH = REPO_ROOT / "research" / "results" / "experiment_ledger.json"


class LiveBenchmarkRejectionError(RuntimeError):
    """Raised when a run violates live execution provenance requirements."""


@dataclass(frozen=True)
class ConfidenceInterval:
    """Point estimate paired with percentile bootstrap confidence interval."""

    point_estimate: float
    ci_lower: float
    ci_upper: float
    confidence_level: float = 0.95
    n_resamples: int = 1000


def bootstrap_f1_ci(
    instance_outcomes: list[tuple[bool, bool]],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
) -> ConfidenceInterval:
    """Compute F1 point estimate and 95% bootstrap CI over `(predicted_pos, actual_pos)` pairs."""
    if not instance_outcomes:
        return ConfidenceInterval(0.0, 0.0, 0.0, n_resamples=n_resamples)

    def _f1(pairs: list[tuple[bool, bool]]) -> float:
        tp = sum(1 for p, a in pairs if p and a)
        fp = sum(1 for p, a in pairs if p and not a)
        fn = sum(1 for p, a in pairs if not p and a)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        return (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    point = _f1(instance_outcomes)
    rng = random.Random(seed)  # noqa: S311  # Deterministic statistical bootstrap resampling
    n = len(instance_outcomes)
    samples = sorted(
        _f1([instance_outcomes[rng.randrange(n)] for _ in range(n)])
        for _ in range(n_resamples)
    )
    lo = samples[int(0.025 * n_resamples)]
    hi = samples[min(n_resamples - 1, int(0.975 * n_resamples))]
    return ConfidenceInterval(
        point_estimate=round(point, 3),
        ci_lower=round(lo, 3),
        ci_upper=round(hi, 3),
        n_resamples=n_resamples,
    )


def paired_bootstrap_f1_delta(
    system_a: list[tuple[bool, bool]],
    system_b: list[tuple[bool, bool]],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
) -> ConfidenceInterval:
    """Paired bootstrap CI for `F1(system_a) - F1(system_b)` on identical ground-truth instances."""
    if len(system_a) != len(system_b) or not system_a:
        raise ValueError("Paired bootstrap requires equal non-empty instance outcome lists.")

    def _f1(pairs: list[tuple[bool, bool]]) -> float:
        tp = sum(1 for p, a in pairs if p and a)
        fp = sum(1 for p, a in pairs if p and not a)
        fn = sum(1 for p, a in pairs if not p and a)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        return (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    point = _f1(system_a) - _f1(system_b)
    rng = random.Random(seed)  # noqa: S311  # Deterministic statistical bootstrap resampling
    n = len(system_a)
    deltas: list[float] = []
    for _ in range(n_resamples):
        idxs = [rng.randrange(n) for _ in range(n)]
        deltas.append(_f1([system_a[i] for i in idxs]) - _f1([system_b[i] for i in idxs]))
    deltas.sort()
    lo = deltas[int(0.025 * n_resamples)]
    hi = deltas[min(n_resamples - 1, int(0.975 * n_resamples))]
    return ConfidenceInterval(
        point_estimate=round(point, 3),
        ci_lower=round(lo, 3),
        ci_upper=round(hi, 3),
        n_resamples=n_resamples,
    )


def verify_live_run_provenance(
    *,
    snapshots: list[LabSnapshot],
    receipts: list[CapabilityReceipt],
) -> None:
    """Deterministically reject any run containing simulated snapshots or fixture receipts."""
    if not snapshots:
        raise LiveBenchmarkRejectionError(
            "No laboratory snapshots recorded for live benchmark run."
        )
    for snap in snapshots:
        if snap.runtime_mode != "live_docker":
            raise LiveBenchmarkRejectionError(
                f"Snapshot '{snap.snapshot_id}' ran in '{snap.runtime_mode}', not 'live_docker'."
            )
        if not snap.image_digest or not snap.network_internal_verified:
            raise LiveBenchmarkRejectionError(
                f"Snapshot '{snap.snapshot_id}' missing pinned digest or internal network check."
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
    """Executes real conventional scanner binaries (nuclei / nmap) without fabrication (B1)."""

    def run_nuclei(self, *, target_url: str, timeout_seconds: float = 120.0) -> dict[str, Any]:
        nuclei_bin = shutil.which("nuclei")
        if not nuclei_bin:
            return {
                "status": "failed_tool_unavailable",
                "tool": "nuclei",
                "error": "nuclei binary not installed on PATH; baseline not fabricated.",
                "findings": [],
            }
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
        return {
            "status": "completed" if proc.returncode == 0 else "failed",
            "tool": "nuclei",
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "findings": findings,
        }

    def run_zap_baseline(
        self, *, target_url: str, timeout_seconds: float = 180.0
    ) -> dict[str, Any]:
        """Run real OWASP ZAP passive baseline without fabricating results if unavailable."""
        zap_bin = shutil.which("zap-baseline.py")
        if not zap_bin:
            return {
                "status": "failed_tool_unavailable",
                "tool": "owasp_zap",
                "error": "zap-baseline.py not installed on PATH; baseline not fabricated.",
                "findings": [],
            }
        import tempfile

        started = time.perf_counter()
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
            alerts: list[dict[str, Any]] = []
            if report_file.exists():
                data = json.loads(report_file.read_text(encoding="utf-8"))
                for site in data.get("site") or []:
                    alerts.extend(site.get("alerts") or [])
        return {
            "status": "completed" if proc.returncode in {0, 2} else "failed",
            "tool": "owasp_zap",
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "findings": alerts,
        }


class ExecutableSingleAgentBaseline:
    """Real single-agent ReAct baseline using identical CapabilityExecutionEngine & budget (B2)."""

    def __init__(self, *, execution_engine: CapabilityExecutionEngine) -> None:
        self._engine = execution_engine

    async def run(
        self,
        *,
        assessment_id: uuid.UUID,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
        scope_token: str | None = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        observations: list[dict[str, Any]] = []
        receipts: list[CapabilityReceipt] = []

        for target in scope.allowed_targets:
            for cap_name in ("http.service_identification", "web.technology_fingerprint"):
                if cap_name not in {d.name for d in self._engine.registry.list_definitions()}:
                    continue
                res = await self._engine.execute(
                    CapabilityRequest(
                        assessment_id=assessment_id,
                        capability_name=cap_name,
                        target=target,
                    ),
                    scope=scope,
                    auth_record=auth_record,
                    mode=mode,
                    scope_token=scope_token,
                )
                receipts.append(res.receipt)
                observations.append(
                    {
                        "capability": cap_name,
                        "target": target,
                        "success": res.success,
                        "data": res.normalized_data,
                    }
                )

        return {
            "baseline": "B2_single_agent_executable",
            "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
            "observations": observations,
            "receipts": [r.model_dump(mode="json") for r in receipts],
        }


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
