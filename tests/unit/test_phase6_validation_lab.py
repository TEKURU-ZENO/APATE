"""Phase 6 tests: Isolated Lab Orchestrator, Non-Destructive Validation & Impact Assessment."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from backend.agents.impact_assessment import ImpactAssessmentAgent
from backend.agents.validation import ValidationAgent
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.state import (
    AgentRole,
    AgentTask,
    VerifiedFindingRecord,
    create_initial_state,
)
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from backend.validation_lab.adapters import build_default_validation_adapters
from backend.validation_lab.environments import LabEnvironmentOrchestrator
from backend.validation_lab.recovery import ControlledValidationEngine
from backend.validation_lab.test_cases import (
    ApprovedTestCase,
    SafetyBoundaryViolationError,
    ValidationOutcome,
    ValidationTaskContract,
    enforce_validation_safety_prechecks,
)


def test_lab_catalog_snapshots_reset_and_adr004_safety_boundary() -> None:
    lab = LabEnvironmentOrchestrator()
    scenario_ids = {s.scenario_id for s in lab.list_scenarios()}
    expected_scenarios = {
        "owasp_juice_shop",
        "dvwa",
        "webgoat",
        "custom_vulnerable_api",
        "infra_misconfiguration",
    }
    assert expected_scenarios <= scenario_ids
    assert lab.egress_policy == "deny_all_internal_only"

    snap1 = lab.create_snapshot("owasp_juice_shop", seed=1337)
    snap2 = lab.create_snapshot("owasp_juice_shop", seed=1337)
    assert snap1.state_hash == snap2.state_hash  # Deterministic seeding

    reset_snap = lab.reset_snapshot(snap1.snapshot_id)
    assert reset_snap.reset_count == 1
    assert reset_snap.last_reset_at is not None

    torndown = lab.teardown_snapshot(snap1.snapshot_id)
    assert torndown.status == "torn_down"

    # Prohibited destructive/persistence contracts rejected deterministically
    with pytest.raises(SafetyBoundaryViolationError):
        enforce_validation_safety_prechecks(
            ApprovedTestCase(
                test_case_id="bad.persist",
                adapter_name="bad",
                cwe_ids=["CWE-284"],
                description="Prohibited",
                non_destructive=True,
                action_class="persistence",
            )
        )


async def test_controlled_validation_reproducibility_cleanup_and_impact_agent() -> None:
    lab = LabEnvironmentOrchestrator()
    snap = lab.create_snapshot("owasp_juice_shop", seed=42)

    def mock_lab_http(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/admin/config":
            return httpx.Response(200, text='{"role":"admin","canary":"LAB_OK"}')
        return httpx.Response(
            200,
            headers={"Access-Control-Allow-Origin": "*", "Content-Type": "text/html"},
            text="<html>Juice Shop</html>",
        )

    adapters = build_default_validation_adapters(
        http_transport=httpx.MockTransport(mock_lab_http),
        service_probe_fixtures={
            "172.28.0.30:6379": {"unauthenticated_access": True, "banner": "+PONG"}
        },
    )
    engine = ControlledValidationEngine(adapters=adapters, lab_orchestrator=lab)

    scope = TargetScope(
        allowed_targets=["http://juice-shop:3000", "172.28.0.30"],
        allowed_ports=[3000, 6379],
        allow_active_validation=True,
    )
    auth = AuthorizationRecord(
        authorized_by="APATE Lab",
        authorization_reference="LAB-P6-001",
        valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
    )

    # Out-of-scope target is deterministically BLOCKED
    blocked = await engine.validate(
        ValidationTaskContract(
            assessment_id=uuid.uuid4(),
            finding_id="f-bad",
            test_case_id="val.http.config_headers",
            target="https://external-site.example.org",
        ),
        scope=scope,
        auth_record=auth,
        mode=OperatingMode.RESEARCH_SIMULATION,
    )
    assert blocked.final_outcome == ValidationOutcome.BLOCKED
    assert blocked.runs_executed == 0

    # End-to-end ValidationAgent + ImpactAssessmentAgent on 2 findings (1 validated, 1 theoretical)
    gateway = UnifiedModelGateway()
    state = create_initial_state(
        assessment_id=uuid.uuid4(),
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=scope,
        authorization_record=auth,
        objectives=["Validate CORS and Authz weaknesses reproducibly"],
    )
    state.verified_findings = [
        VerifiedFindingRecord(
            finding_id="f-authz",
            hypothesis_id="h-authz",
            title="Unauthenticated Admin Config Exposure",
            asset_target="juice-shop",
            category="broken_access_control",
            cwe_id="CWE-284",
            severity=Severity.HIGH,
            evidence_confidence=0.75,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["obs-1"],
        ),
        VerifiedFindingRecord(
            finding_id="f-unmapped",
            hypothesis_id="h-unmapped",
            title="Theoretical Deserialization Risk",
            asset_target="juice-shop",
            category="insecure_deserialization",
            cwe_id="CWE-502",
            severity=Severity.CRITICAL,
            evidence_confidence=0.65,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["obs-2"],
        ),
    ]

    val_agent = ValidationAgent(validation_engine=engine, gateway=gateway)
    val_res = await val_agent.execute(
        AgentTask(
            agent_role=AgentRole.VALIDATION,
            objective="Validate Juice Shop findings",
            target="http://juice-shop:3000",
            parameters={"snapshot_id": snap.snapshot_id, "port": 3000, "repeat_runs": 2},
        ),
        state,
    )
    assert len(val_res.observations) == 1
    assert state.verified_findings[0].status == FindingStatus.VALIDATED
    assert val_agent.reports[0].reproducible is True
    assert val_agent.reports[0].cleanup_verified is True
    assert lab.reset_snapshot(snap.snapshot_id).reset_count == 2  # 1 auto-reset + 1 manual check

    impact_agent = ImpactAssessmentAgent(gateway=gateway)
    await impact_agent.execute(
        AgentTask(
            agent_role=AgentRole.IMPACT_ASSESSMENT,
            objective="Assess CIA impact",
            target="http://juice-shop:3000",
        ),
        state,
    )
    by_id = {r.finding_id: r for r in impact_agent.impact_reports}
    assert by_id["f-authz"].is_demonstrated is True
    assert by_id["f-unmapped"].is_demonstrated is False
    assert "theoretical" in by_id["f-unmapped"].demonstrated_impact.lower()
