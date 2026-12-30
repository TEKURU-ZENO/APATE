"""Impact Assessment Agent separating demonstrated vs. theoretical CIA impact (P6-20)."""

from __future__ import annotations

import time

from pydantic import Field

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.orchestrator.mock_agents import AgentExecutionResult
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentProvenance,
    AgentRole,
    AgentTask,
    ObservationRecord,
    VerifiedFindingRecord,
    compute_canonical_hash,
)
from backend.schemas.common import StrictModel
from backend.schemas.domain import FindingStatus, Severity


class ImpactReport(StrictModel):
    """Structured impact record explicitly separating demonstrated from theoretical risk."""

    finding_id: str
    title: str
    confidentiality_impact: str
    integrity_impact: str
    availability_impact: str
    demonstrated_access_boundary: str
    demonstrated_impact: str
    theoretical_impact: str
    is_demonstrated: bool
    limitations: list[str] = Field(default_factory=list)


class ImpactAssessmentAgent:
    """Evaluates security consequences for validated vs. unvalidated findings (P6-20)."""

    role = AgentRole.IMPACT_ASSESSMENT

    def __init__(self, *, gateway: UnifiedModelGateway) -> None:
        self._gateway = gateway
        self.impact_reports: list[ImpactReport] = []

    @staticmethod
    def assess_finding(finding: VerifiedFindingRecord) -> ImpactReport:
        demonstrated = finding.status == FindingStatus.VALIDATED
        cat = finding.category

        if cat in {"broken_access_control", "authentication_weaknesses"}:
            cia = ("high", "medium" if demonstrated else "low", "none")
            boundary = "Unauthenticated -> Protected Application Resource"
            theo = "Unauthorized reading or modification of cross-tenant application records."
        elif cat in {"injection", "insecure_deserialization"}:
            cia = ("high", "high", "medium")
            boundary = "Application Input -> Backend Data/Execution Plane"
            theo = "Database disclosure, data manipulation, or server-side execution."
        elif cat in {"network_service_exposure", "container_configuration_weaknesses"}:
            cia = ("high", "high", "medium")
            boundary = "Network Segment -> Internal Datastore / Container Runtime"
            theo = "Direct unauthenticated interaction with internal infrastructure services."
        elif cat == "cryptographic_weaknesses":
            cia = ("medium", "low", "none")
            boundary = "Network Observer -> Cleartext Transport Channel"
            theo = "Passive eavesdropping or downgrade of sensitive session traffic."
        else:
            conf_level = (
                "medium" if finding.severity in {Severity.HIGH, Severity.MEDIUM} else "low"
            )
            cia = (conf_level, "low", "none")
            boundary = "Untrusted Browser Origin -> Client Response Context"
            theo = "Cross-origin data exposure or weakened browser defense-in-depth."

        demo_text = (
            f"Reproducibly demonstrated via non-destructive lab validation across boundary "
            f"'{boundary}'."
            if demonstrated
            else "Not yet reproducibly demonstrated; impact remains theoretical pending validation."
        )
        limitations = [
            "Assessment constrained to non-destructive validation adapters (ADR-004).",
            "Downstream lateral impact beyond isolated laboratory scope is not executed.",
        ]
        if not demonstrated:
            limitations.append(
                f"Finding status is '{finding.status.value}'; theoretical impact only."
            )

        return ImpactReport(
            finding_id=finding.finding_id,
            title=finding.title,
            confidentiality_impact=cia[0],
            integrity_impact=cia[1],
            availability_impact=cia[2],
            demonstrated_access_boundary=boundary if demonstrated else "unverified",
            demonstrated_impact=demo_text,
            theoretical_impact=theo,
            is_demonstrated=demonstrated,
            limitations=limitations,
        )

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        reports = [
            self.assess_finding(f)
            for f in state.verified_findings
            if f.status != FindingStatus.REJECTED
        ]
        self.impact_reports = reports

        obs = ObservationRecord(
            task_id=task.task_id,
            agent_role=self.role,
            observation_type="impact_assessment_summary",
            target=task.target,
            data={
                "total_assessed": len(reports),
                "demonstrated_count": sum(1 for r in reports if r.is_demonstrated),
                "theoretical_only_count": sum(1 for r in reports if not r.is_demonstrated),
                "reports": [r.model_dump(mode="json") for r in reports],
            },
            confidence=0.9,
        )
        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Compile CIA impact assessment for {len(reports)} findings",
                context={"demonstrated": sum(1 for r in reports if r.is_demonstrated)},
            )
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="impact-assessment-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="impact-v1",
            input_sha256=compute_canonical_hash([f.finding_id for f in state.verified_findings]),
            output_sha256=compute_canonical_hash([r.finding_id for r in reports]),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=[obs],
            evidence_refs=[obs.observation_id],
            tokens_used=model_resp.total_tokens,
            tool_calls_used=0,
            provenance=provenance,
        )
