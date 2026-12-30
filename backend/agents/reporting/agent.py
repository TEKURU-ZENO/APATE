"""Reporting Agent assembling technical reports and multi-format exports (P9-01)."""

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
from backend.graph.schema.models import AttackGraphSnapshot
from backend.reporting.exporters import export_html, export_json, export_pdf
from backend.reporting.generator import ReportGenerator
from backend.reporting.models import AssessmentReport
from backend.validation_lab.test_cases.contracts import ReproducibilityReport


class ReportingAgent:
    """Generates canonical JSON, HTML, and PDF security assessment reports."""

    role = AgentRole.REPORTING

    def __init__(
        self,
        *,
        gateway: UnifiedModelGateway,
        graph_snapshot: AttackGraphSnapshot | None = None,
        validation_reports: list[ReproducibilityReport] | None = None,
    ) -> None:
        self._gateway = gateway
        self._graph_snapshot = graph_snapshot
        self._validation_reports = validation_reports
        self.last_report: AssessmentReport | None = None

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        default_name = f"APATE Assessment {state.assessment_id}"
        name = str(task.parameters.get("assessment_name", default_name))
        report = ReportGenerator.generate(
            state=state,
            assessment_name=name,
            graph_snapshot=self._graph_snapshot,
            validation_reports=self._validation_reports,
        )
        self.last_report = report

        json_out = export_json(report)
        html_out = export_html(report)
        pdf_out = export_pdf(report)

        obs = ObservationRecord(
            task_id=task.task_id,
            agent_role=self.role,
            observation_type="assessment_report_generated",
            target=task.target,
            data={
                "report_id": report.report_id,
                "findings_count": len(report.technical_findings),
                "json_bytes": len(json_out.encode("utf-8")),
                "html_bytes": len(html_out.encode("utf-8")),
                "pdf_bytes": len(pdf_out),
            },
            confidence=1.0,
        )
        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Review executive summary for report {report.report_id}",
                context={"findings": len(report.technical_findings)},
            )
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="reporting-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="reporting-v1",
            input_sha256=compute_canonical_hash([f.finding_id for f in state.verified_findings]),
            output_sha256=compute_canonical_hash(json_out),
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
