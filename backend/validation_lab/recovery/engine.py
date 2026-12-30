"""Controlled Validation Engine: Policy -> Non-Destructive PoC -> Repeat-Run -> Reset (P6-18,19)."""

from __future__ import annotations

from backend.capabilities.permissions.policy_engine import ScopePolicyEngine
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.adapters.validators import ValidationAdapter
from backend.validation_lab.environments.orchestrator import LabEnvironmentOrchestrator
from backend.validation_lab.test_cases.contracts import (
    ReproducibilityReport,
    SafetyBoundaryViolationError,
    ValidationOutcome,
    ValidationRunRecord,
    ValidationTaskContract,
    enforce_validation_safety_prechecks,
)


class ControlledValidationEngine:
    """Executes approved non-destructive lab tests with repeat-run verification & cleanup."""

    def __init__(
        self,
        *,
        adapters: dict[str, ValidationAdapter],
        policy_engine: ScopePolicyEngine | None = None,
        lab_orchestrator: LabEnvironmentOrchestrator | None = None,
    ) -> None:
        self._adapters = adapters
        self._policy = policy_engine or ScopePolicyEngine(allow_external_targets=False)
        self._lab = lab_orchestrator or LabEnvironmentOrchestrator()

    async def validate(
        self,
        task: ValidationTaskContract,
        *,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
    ) -> ReproducibilityReport:
        adapter = self._adapters.get(task.test_case_id)
        if adapter is None:
            return ReproducibilityReport(
                validation_id=task.validation_id,
                finding_id=task.finding_id,
                test_case_id=task.test_case_id,
                target=task.target,
                final_outcome=ValidationOutcome.BLOCKED,
                runs_executed=0,
                consistent_runs=0,
                reproducible=False,
                cleanup_verified=True,
                limitations=[
                    f"No approved validation adapter registered for '{task.test_case_id}'."
                ],
            )

        # 1. ADR-004 non-destructive safety contract pre-check
        try:
            enforce_validation_safety_prechecks(adapter.test_case)
        except SafetyBoundaryViolationError as exc:
            return ReproducibilityReport(
                validation_id=task.validation_id,
                finding_id=task.finding_id,
                test_case_id=task.test_case_id,
                target=task.target,
                final_outcome=ValidationOutcome.BLOCKED,
                runs_executed=0,
                consistent_runs=0,
                reproducible=False,
                cleanup_verified=True,
                limitations=[str(exc)],
            )

        # 2. L1 Fail-closed scope policy check
        decision = self._policy.evaluate(
            capability=task.test_case_id,
            target=task.target,
            port=task.port,
            is_active_probe=True,
            scope=scope,
            auth_record=auth_record,
            mode=mode,
        )
        if not decision.allowed:
            return ReproducibilityReport(
                validation_id=task.validation_id,
                finding_id=task.finding_id,
                test_case_id=task.test_case_id,
                target=task.target,
                final_outcome=ValidationOutcome.BLOCKED,
                runs_executed=0,
                consistent_runs=0,
                reproducible=False,
                cleanup_verified=True,
                limitations=[f"Blocked by L1 scope policy: {decision.reason}"],
            )

        # 3. Controlled repeat-run execution for reproducibility verification (P6-19)
        runs: list[ValidationRunRecord] = []
        try:
            for idx in range(1, task.repeat_runs + 1):
                runs.append(await adapter.run_once(task, run_index=idx))
        finally:
            # 4. Post-test cleanup and laboratory state restoration (P6-18)
            cleanup_ok = True
            if task.snapshot_id:
                try:
                    self._lab.reset_snapshot(task.snapshot_id)
                except KeyError:
                    cleanup_ok = False

        outcomes = [r.outcome for r in runs]
        primary = outcomes[0] if outcomes else ValidationOutcome.INCONCLUSIVE
        consistent_count = sum(1 for o in outcomes if o == primary)
        reproducible = len(outcomes) > 0 and consistent_count == len(outcomes)

        final_outcome = primary if reproducible else ValidationOutcome.INCONCLUSIVE
        limitations: list[str] = [
            "Non-destructive laboratory verification only; destructive actions excluded (ADR-004)."
        ]
        if not reproducible:
            limitations.append(
                f"Inconsistent repeat-run outcomes ({[o.value for o in outcomes]}); "
                "marked inconclusive."
            )

        return ReproducibilityReport(
            validation_id=task.validation_id,
            finding_id=task.finding_id,
            test_case_id=task.test_case_id,
            target=task.target,
            final_outcome=final_outcome,
            runs_executed=len(runs),
            consistent_runs=consistent_count,
            reproducible=reproducible,
            cleanup_verified=cleanup_ok,
            limitations=limitations,
            run_records=runs,
            evidence_hashes=[r.evidence_sha256 for r in runs],
        )
