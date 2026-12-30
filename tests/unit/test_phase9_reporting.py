"""Phase 9 tests: ReportGenerator, all 12 finding fields, JSON/HTML/PDF exporters & Agent."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

from backend.agents.reporting import ReportingAgent
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.state import (
    AgentMessage,
    AgentRole,
    AgentTask,
    VerifiedFindingRecord,
    create_initial_state,
)
from backend.graph.analysis import AttackGraphAnalyzer
from backend.graph.builder import AttackGraphBuilder
from backend.reporting import ReportGenerator, export_html, export_json, export_pdf
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.test_cases import ReproducibilityReport, ValidationOutcome


async def test_report_generation_and_json_html_pdf_exports() -> None:
    aid = uuid.uuid4()
    state = create_initial_state(
        assessment_id=aid,
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(allowed_targets=["http://juice-shop:3000"]),
        authorization_record=AuthorizationRecord(
            authorized_by="APATE Lab",
            authorization_reference="LAB-P9-001",
            valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
        ),
        objectives=["Generate evidence-backed report"],
    )
    state.asset_inventory = {
        "juice-shop": {"asset_type": "web_application", "confidence": 0.92}
    }
    state.messages.append(
        AgentMessage(
            sender=AgentRole.PLANNER,
            recipient=AgentRole.MASTER_ORCHESTRATOR,
            message_type="plan_generated",
        )
    )
    state.verified_findings = [
        VerifiedFindingRecord(
            finding_id="f-1",
            hypothesis_id="h-1",
            title="Broken Access Control <script>alert(1)</script>",
            asset_target="juice-shop",
            category="broken_access_control",
            cwe_id="CWE-284",
            cve_ids=["CVE-2024-29041"],
            severity=Severity.HIGH,
            evidence_confidence=0.92,
            status=FindingStatus.VALIDATED,
            root_cause="Missing server-side authorization middleware.",
            evidence_refs=["ev-sha-1"],
            provenance={"reviewed_by": "critic"},
        ),
        VerifiedFindingRecord(
            finding_id="f-2",
            hypothesis_id="h-2",
            title="Ambiguous Header",
            asset_target="juice-shop",
            category="security_misconfiguration",
            cwe_id="CWE-16",
            severity=Severity.LOW,
            evidence_confidence=0.45,
            status=FindingStatus.INCONCLUSIVE,
            critic_notes="Needs secondary confirmation.",
            evidence_refs=["ev-sha-2"],
        ),
        VerifiedFindingRecord(
            finding_id="f-fp",
            hypothesis_id="h-fp",
            title="Rejected FP",
            asset_target="juice-shop",
            category="dependency_vulnerabilities",
            severity=Severity.INFORMATIONAL,
            evidence_confidence=0.1,
            status=FindingStatus.REJECTED,
        ),
    ]

    builder = AttackGraphBuilder(aid)
    snap = builder.build_from_assessment_state(state)
    snap.ranked_paths = AttackGraphAnalyzer(snap).discover_and_rank_paths()

    val_reports = [
        ReproducibilityReport(
            validation_id="val-1",
            finding_id="f-1",
            test_case_id="val.api.authz_boundary",
            target="juice-shop",
            final_outcome=ValidationOutcome.VALIDATED,
            runs_executed=2,
            consistent_runs=2,
            reproducible=True,
            cleanup_verified=True,
            evidence_hashes=["a" * 64],
        )
    ]

    report = ReportGenerator.generate(
        state=state,
        assessment_name="Juice Shop Research Run",
        graph_snapshot=snap,
        validation_reports=val_reports,
    )
    assert report.executive_summary.validated_findings_count == 1
    assert report.executive_summary.inconclusive_findings_count == 1
    assert report.executive_summary.rejected_false_positives_count == 1
    assert len(report.technical_findings) == 2
    assert len(report.attack_path_narratives) >= 1
    assert len(report.timeline) == 1

    # JSON export parses back cleanly
    j = json.loads(export_json(report))
    assert j["executive_summary"]["overall_risk_rating"] == "high"

    # HTML export escapes malicious script tags from hostile target titles!
    html_doc = export_html(report)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    # PDF export emits valid PDF 1.4 binary header and EOF marker
    pdf_bytes = export_pdf(report)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.endswith(b"%%EOF\n")

    # ReportingAgent executes cleanly
    agent = ReportingAgent(
        gateway=UnifiedModelGateway(),
        graph_snapshot=snap,
        validation_reports=val_reports,
    )
    res = await agent.execute(
        AgentTask(
            agent_role=AgentRole.REPORTING,
            objective="Assemble final assessment report",
            target="juice-shop",
            parameters={"assessment_name": "Juice Shop Research Run"},
        ),
        state,
    )
    assert agent.last_report is not None
    assert res.observations[0].data["pdf_bytes"] > 200
