"""Phase 7 tests: EvidenceObjectStore, SHA-256 tamper detection, Provenance, & Verifier FSM."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from backend.agents.evidence import EvidenceCollectionAgent
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.state import (
    AgentRole,
    AgentTask,
    ObservationRecord,
    VerifiedFindingRecord,
    create_initial_state,
)
from backend.evidence import (
    EvidenceObjectStore,
    ExecutionMetadata,
    FindingStateMachine,
    IndependentVerificationPipeline,
)
from backend.evidence.verifier import InvalidFindingTransitionError
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope


def test_evidence_store_filesystem_receipt_chain_and_tamper_detection(tmp_path: Path) -> None:
    store = EvidenceObjectStore(storage_root=tmp_path)
    aid = uuid.uuid4()

    ev1, _r1 = store.store(
        evidence_type="network_service_discovery",
        raw_observation="open port 3000/tcp http Bearer secret_tok_123",
        normalized_record={"port": 3000},
        metadata=ExecutionMetadata(
            assessment_id=aid,
            task_id="t-1",
            agent_role="reconnaissance",
            tool_name="nmap",
            tool_version="7.95",
        ),
    )
    ev2, _r2 = store.store(
        evidence_type="controlled_validation_result",
        raw_observation="GET /api/admin -> 200 OK",
        normalized_record={"final_outcome": "validated", "reproducible": True},
        metadata=ExecutionMetadata(
            assessment_id=aid,
            task_id="t-2",
            agent_role="validation",
            tool_name="authz_boundary_validator",
        ),
    )

    assert "secret_tok_123" not in ev1.raw_observation
    assert store.verify_object_integrity(ev1.evidence_id) is True
    assert store.verify_object_integrity(ev2.evidence_id) is True
    assert store.verify_receipt_chain(aid) is True
    assert len(store.get_receipts(aid)) == 2

    # Tamper with artifact file on disk -> integrity check MUST fail!
    artifact_file = tmp_path / str(aid) / f"{ev1.evidence_id}.json"
    tampered = artifact_file.read_text(encoding="utf-8").replace("3000", "9999")
    artifact_file.write_text(tampered, encoding="utf-8")
    assert store.verify_object_integrity(ev1.evidence_id) is False
    assert store.verify_receipt_chain(aid) is False


async def test_evidence_agent_independent_verification_dedup_and_fsm() -> None:
    store = EvidenceObjectStore()
    gateway = UnifiedModelGateway()
    aid = uuid.uuid4()

    state = create_initial_state(
        assessment_id=aid,
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(allowed_targets=["http://juice-shop:3000"]),
        authorization_record=AuthorizationRecord(
            authorized_by="Lab",
            authorization_reference="LAB-P7-001",
            valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
        ),
        objectives=["Verify evidence provenance and finding lifecycle"],
    )

    obs_valid = ObservationRecord(
        observation_id="obs-val-1",
        task_id="t-val",
        agent_role=AgentRole.VALIDATION,
        observation_type="controlled_validation_result",
        target="juice-shop",
        data={"final_outcome": "validated", "reproducible": True},
        confidence=0.95,
    )
    obs_recon = ObservationRecord(
        observation_id="obs-rec-1",
        task_id="t-rec",
        agent_role=AgentRole.RECONNAISSANCE,
        observation_type="http_service_metadata",
        target="juice-shop",
        data={"status_code": 200},
        confidence=0.85,
    )
    state.observations = [obs_recon, obs_valid]
    state.verified_findings = [
        # Duplicate pair for same CWE + asset -> merged and promoted to VALIDATED
        VerifiedFindingRecord(
            finding_id="f-1",
            hypothesis_id="h-1",
            title="Broken Access Control",
            asset_target="juice-shop",
            category="broken_access_control",
            cwe_id="CWE-284",
            severity=Severity.HIGH,
            evidence_confidence=0.6,
            status=FindingStatus.HYPOTHESIZED,
            evidence_refs=["obs-rec-1"],
        ),
        VerifiedFindingRecord(
            finding_id="f-1-dup",
            hypothesis_id="h-1-dup",
            title="Broken Access Control",
            asset_target="juice-shop",
            category="broken_access_control",
            cwe_id="CWE-284",
            severity=Severity.HIGH,
            evidence_confidence=0.7,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["obs-val-1"],
        ),
        # Hallucinated CVE -> automatically rejected as FP
        VerifiedFindingRecord(
            finding_id="f-fake-cve",
            hypothesis_id="h-fake",
            title="Hallucinated Vulnerability",
            asset_target="juice-shop",
            category="dependency_vulnerabilities",
            cwe_id="CWE-1395",
            cve_ids=["CVE-2024-00000"],
            severity=Severity.CRITICAL,
            evidence_confidence=0.9,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["obs-rec-1"],
        ),
        # Contradicted without reproducible validation -> INCONCLUSIVE
        VerifiedFindingRecord(
            finding_id="f-contra",
            hypothesis_id="h-contra",
            title="Contradicted Misconfiguration",
            asset_target="juice-shop",
            category="security_misconfiguration",
            cwe_id="CWE-16",
            severity=Severity.MEDIUM,
            evidence_confidence=0.7,
            status=FindingStatus.UNDER_INVESTIGATION,
            evidence_refs=["obs-rec-1"],
            contradictory_refs=["contra-1"],
        ),
    ]

    ev_agent = EvidenceCollectionAgent(evidence_store=store, gateway=gateway)
    await ev_agent.execute(
        AgentTask(
            agent_role=AgentRole.EVIDENCE,
            objective="Preserve assessment evidence",
            target="juice-shop",
        ),
        state,
    )
    assert store.verify_receipt_chain(aid) is True
    assert len(store.get_provenance_graph(aid).links) >= 4

    pipeline = IndependentVerificationPipeline(
        evidence_store=store,
        known_cve_ids={"CVE-2024-29041"},
    )
    final_findings, decisions = pipeline.verify_findings(state.verified_findings)
    assert len(final_findings) == 3  # 4 -> 3 after cross-agent duplicate merge

    by_id = {d.finding_id: d for d in decisions}
    assert by_id["f-1"].final_status == FindingStatus.VALIDATED
    assert by_id["f-1"].calibrated_confidence >= 0.8
    assert by_id["f-fake-cve"].final_status == FindingStatus.REJECTED
    assert by_id["f-fake-cve"].rejected_as_false_positive is True
    assert by_id["f-contra"].final_status == FindingStatus.INCONCLUSIVE

    # Strict FSM forbids promoting directly to VALIDATED without verified validation receipt
    unbacked = VerifiedFindingRecord(
        finding_id="f-unbacked",
        hypothesis_id="h-u",
        title="Unbacked",
        asset_target="juice-shop",
        category="injection",
        severity=Severity.HIGH,
        evidence_confidence=0.5,
        status=FindingStatus.UNDER_INVESTIGATION,
    )
    with pytest.raises(InvalidFindingTransitionError):
        FindingStateMachine.transition(
            unbacked, FindingStatus.VALIDATED, has_verified_validation_receipt=False
        )
