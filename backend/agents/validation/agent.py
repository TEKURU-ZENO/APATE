"""Validation Agent executing controlled non-destructive lab verification (P6-15)."""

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
from backend.schemas.domain import FindingStatus
from backend.validation_lab.recovery.engine import ControlledValidationEngine
from backend.validation_lab.test_cases.contracts import (
    ReproducibilityReport,
    ValidationOutcome,
    ValidationTaskContract,
)

_CWE_TO_TEST_CASE: dict[str, tuple[str, dict[str, str]]] = {
    "CWE-942": ("val.http.config_headers", {"check": "cors_wildcard"}),
    "CWE-16": ("val.http.config_headers", {"check": "missing_headers"}),
    "CWE-319": ("val.http.config_headers", {"check": "missing_hsts"}),
    "CWE-284": ("val.api.authz_boundary", {"resource_path": "/api/admin/config"}),
    "CWE-639": ("val.api.authz_boundary", {"resource_path": "/api/users/2/profile"}),
    "CWE-668": ("val.infra.service_exposure", {}),
    "CWE-285": ("val.infra.service_exposure", {}),
    "CWE-250": ("val.infra.service_exposure", {}),
}


class ValidationAgent:
    """Runs approved non-destructive validation tests and updates finding lifecycle status."""

    role = AgentRole.VALIDATION

    def __init__(
        self,
        *,
        validation_engine: ControlledValidationEngine,
        gateway: UnifiedModelGateway,
    ) -> None:
        self._engine = validation_engine
        self._gateway = gateway
        self.reports: list[ReproducibilityReport] = []

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        observations: list[ObservationRecord] = []
        evidence_refs: list[str] = []
        tool_calls = 0

        snapshot_id = task.parameters.get("snapshot_id")
        candidates = [
            f
            for f in state.verified_findings
            if f.status == FindingStatus.UNDER_INVESTIGATION
            and (not task.target or f.asset_target.lower() in task.target.lower())
        ]

        for finding in candidates:
            mapping = _CWE_TO_TEST_CASE.get(finding.cwe_id or "")
            if mapping is None:
                continue
            test_case_id, default_params = mapping
            params = dict(default_params)
            params.update(task.parameters.get("validation_params", {}))

            contract = ValidationTaskContract(
                assessment_id=state.assessment_id,
                finding_id=finding.finding_id,
                test_case_id=test_case_id,
                target=task.target or finding.asset_target,
                port=task.parameters.get("port"),
                snapshot_id=str(snapshot_id) if snapshot_id else None,
                parameters=params,
                repeat_runs=int(task.parameters.get("repeat_runs", 2)),
            )
            report = await self._engine.validate(
                contract,
                scope=state.target_scope,
                auth_record=state.authorization_record,
                mode=state.operating_mode,
            )
            tool_calls += report.runs_executed
            self.reports.append(report)

            # Update finding status deterministically from reproducible validation evidence
            if report.final_outcome == ValidationOutcome.VALIDATED and report.reproducible:
                finding.status = FindingStatus.VALIDATED
                finding.evidence_confidence = round(
                    min(0.99, finding.evidence_confidence + 0.15), 3
                )
            elif report.final_outcome == ValidationOutcome.REFUTED and report.reproducible:
                finding.status = FindingStatus.REJECTED
                finding.evidence_confidence = round(max(0.05, finding.evidence_confidence - 0.4), 3)
            else:
                finding.status = FindingStatus.INCONCLUSIVE

            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="controlled_validation_result",
                target=finding.asset_target,
                data=report.model_dump(mode="json"),
                evidence_ref=report.evidence_hashes[0] if report.evidence_hashes else None,
                confidence=0.95 if report.reproducible else 0.4,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            finding.evidence_refs.extend(report.evidence_hashes)

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Summarize controlled validation outcomes for {task.target}",
                context={"validated_count": len(observations)},
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="validation-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="validation-v1",
            input_sha256=compute_canonical_hash([f.finding_id for f in candidates]),
            output_sha256=compute_canonical_hash([r.validation_id for r in self.reports]),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=observations,
            evidence_refs=evidence_refs,
            tokens_used=model_resp.total_tokens,
            tool_calls_used=tool_calls,
            provenance=provenance,
        )
