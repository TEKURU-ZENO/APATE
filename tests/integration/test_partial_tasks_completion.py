"""Integration tests verifying completion of all previously partial APATE tasks."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime, timedelta
from http.server import HTTPServer
from pathlib import Path

import httpx
import pytest
from backend.capabilities.adapters import (
    HTTPServiceAdapter,
    NucleiTemplateAdapter,
    OWASPZAPBaselineAdapter,
    SemgrepSASTAdapter,
    SyftSBOMAdapter,
    TechnologyFingerprintAdapter,
    TrivyContainerScanAdapter,
    parse_nuclei_jsonl,
    parse_semgrep_json,
    parse_syft_cyclonedx_json,
    parse_trivy_json,
    parse_zap_report_json,
)
from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry import CapabilityRegistry
from backend.core.orchestrator.checkpointer import DurableCheckpointStore
from backend.core.orchestrator.live_agents import (
    LiveOrchestratorContext,
    build_live_specialist_agents,
)
from backend.core.orchestrator.runner import CognitiveOrchestrator
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import VerifiedFindingRecord
from backend.db.base import Base
from backend.evidence.models import ExecutionMetadata
from backend.evidence.store import (
    EvidenceObjectStore,
    LocalFileObjectStore,
    S3CompatibleObjectStore,
)
from backend.graph.builder.builder import AttackGraphBuilder
from backend.graph.persistence.neo4j_repo import Neo4jAttackGraphRepository
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.main import create_app
from backend.memory.base import MemoryWriteDeniedError
from backend.memory.episodic.store import EpisodicMemoryStore
from backend.memory.procedural.store import ProceduralMemoryStore
from backend.memory.semantic.store import SemanticMemoryStore
from backend.memory.vector_store import QdrantVectorStore
from backend.reporting.exporters import export_html, export_pdf
from backend.reporting.generator import ReportGenerator
from backend.safety.hardening import WorkerIsolationSpec
from backend.safety.observability import OTLPSpanExporter
from backend.schemas.domain import FindingStatus, Severity
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope
from laboratory.vulnerable_apps.custom_api_server import VulnerableLabAPIHandler
from models.confidence_model.calibrator import ConfidenceSample, FindingConfidenceModel
from models.evaluation.bandits import LinUCBContextualBandit
from models.vulnerability_classifier.classifier import (
    TFIDFBaselineVulnerabilityClassifier,
    build_curated_vulnerability_dataset,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine


def _sample_state(
    targets: list[str] | None = None,
    allowed_ports: list[int] | None = None,
) -> AssessmentStateModel:
    now = datetime.now(tz=UTC)
    return AssessmentStateModel(
        assessment_id=uuid.uuid4(),
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(
            allowed_targets=targets or ["http://127.0.0.1:8080"],
            allowed_ports=allowed_ports or [80, 443, 3000, 8000, 8080, 8443],
        ),
        authorization_record=AuthorizationRecord(
            authorized_by="SecOps Lead",
            authorization_reference="AUTH-PARTIAL-001",
            valid_until=now + timedelta(hours=4),
        ),
        objectives=["Discover assets and validate weaknesses safely"],
    )


async def test_sqlalchemy_durable_checkpoint_survives_ram_wipe(tmp_path: Path) -> None:
    db_file = tmp_path / "checkpoints.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory: async_sessionmaker[AsyncSession] = async_sessionmaker(engine, expire_on_commit=False)
    store = DurableCheckpointStore(session_factory=factory)
    state = _sample_state()
    state.budget.steps_executed = 7

    await store.save(state=state, node_name="planner")
    store.clear_in_memory_cache(state.assessment_id)

    recovered = await store.load_latest(state.assessment_id)
    await engine.dispose()

    assert recovered is not None
    assert recovered.assessment_id == state.assessment_id
    assert recovered.budget.steps_executed == 7


def test_evidence_local_and_s3_blob_backends_with_integrity(tmp_path: Path) -> None:
    aid = uuid.uuid4()
    local_backend = LocalFileObjectStore(tmp_path / "blobs")
    with pytest.raises(ValueError):
        local_backend.put_object("../escape.json", "{}")

    local_store = EvidenceObjectStore(blob_backend=local_backend)
    ev, _ = local_store.store(
        evidence_type="http_probe",
        raw_observation="HTTP 200 OK",
        normalized_record={"status": 200},
        metadata=ExecutionMetadata(
            assessment_id=aid,
            task_id="t1",
            agent_role="reconnaissance",
            tool_name="httpx",
        ),
    )
    assert ev.artifact_uri.startswith("file://")
    assert local_store.verify_object_integrity(ev.evidence_id)

    reloaded = EvidenceObjectStore(blob_backend=local_backend)
    assert reloaded.get(ev.evidence_id, assessment_id=aid) is not None

    s3_mem: dict[str, str] = {}

    def _s3_handler(req: httpx.Request) -> httpx.Response:
        key = req.url.path
        if req.method == "PUT":
            s3_mem[key] = req.content.decode("utf-8")
            return httpx.Response(200)
        if req.method == "GET":
            if key not in s3_mem:
                return httpx.Response(404)
            return httpx.Response(200, text=s3_mem[key])
        return httpx.Response(405)

    s3_backend = S3CompatibleObjectStore(
        endpoint_url="http://minio.local:9000",
        bucket="apate-evidence",
        transport=httpx.MockTransport(_s3_handler),
    )
    s3_store = EvidenceObjectStore(blob_backend=s3_backend)
    s3_ev, _ = s3_store.store(
        evidence_type="validation",
        raw_observation="PONG",
        normalized_record={"exposed": True},
        metadata=ExecutionMetadata(
            assessment_id=aid,
            task_id="t2",
            agent_role="validation",
            tool_name="tcp_probe",
        ),
    )
    assert s3_ev.artifact_uri.startswith("s3://apate-evidence/")
    assert s3_store.verify_object_integrity(s3_ev.evidence_id)


async def test_persistent_vector_memory_and_qdrant_client(tmp_path: Path) -> None:
    ep_path = tmp_path / "episodic.json"
    sem_path = tmp_path / "semantic.json"
    proc_path = tmp_path / "procedural.json"

    ep = EpisodicMemoryStore(storage_path=ep_path)
    ep.record_episode(
        key="api-bola",
        summary="Low-privilege bearer token read user 1002 profile",
        provenance_ref="ev-001",
        confidence=0.9,
        verified=True,
    )
    ep_reloaded = EpisodicMemoryStore(storage_path=ep_path)
    assert ep_reloaded.count() == 1
    assert ep_reloaded.retrieve("bearer token profile")[0].key == "api-bola"

    sem = SemanticMemoryStore(storage_path=sem_path)
    with pytest.raises(MemoryWriteDeniedError):
        sem.promote_verified_knowledge(
            key="unverified",
            concept="speculative",
            verified=False,
            confidence=0.9,
            provenance_ref="e1",
        )
    sem.promote_verified_knowledge(
        key="CWE-639",
        concept="Broken object level authorization permits cross-user reads",
        verified=True,
        confidence=0.92,
        provenance_ref="ev-002",
    )
    sem_reloaded = SemanticMemoryStore(storage_path=sem_path)
    assert sem_reloaded.query("cross-user authorization")[0].key == "CWE-639"

    proc = ProceduralMemoryStore(storage_path=proc_path)
    proc.register_playbook(
        playbook_name="api-authz-check",
        target_profile="REST API with bearer auth",
        steps=["discover_endpoints", "probe_low_priv", "check_403_negative_control"],
        verified=True,
        provenance_ref="ev-003",
        success_rate=0.95,
    )
    proc_reloaded = ProceduralMemoryStore(storage_path=proc_path)
    assert proc_reloaded.recommend_playbooks("REST bearer auth")[0].key == "api-authz-check"

    def _qdrant_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/points/search"):
            return httpx.Response(
                200,
                json={"result": [{"id": "pt-1", "score": 0.91, "payload": {"cwe": "CWE-639"}}]},
            )
        return httpx.Response(200, json={"status": "ok"})

    qdrant = QdrantVectorStore(transport=httpx.MockTransport(_qdrant_handler))
    await qdrant.ensure_collection()
    await qdrant.upsert("pt-1", "broken object level authorization", {"cwe": "CWE-639"})
    hits = await qdrant.search("object authorization")
    assert hits and hits[0][0] == "pt-1"


def test_five_new_security_scanner_adapters_and_worker_isolation() -> None:
    sem = parse_semgrep_json(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "python.lang.security.audit.sqli",
                        "path": "app.py",
                        "start": {"line": 42},
                        "extra": {
                            "severity": "ERROR",
                            "message": "SQL string formatting",
                            "metadata": {"cwe": ["CWE-89"]},
                        },
                    }
                ]
            }
        )
    )
    assert sem["finding_count"] == 1 and sem["findings"][0]["cwe_ids"] == ["CWE-89"]

    triv = parse_trivy_json(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-29041",
                                "PkgName": "express",
                                "InstalledVersion": "4.17.1",
                                "FixedVersion": "4.19.2",
                                "Severity": "MEDIUM",
                                "CweIDs": ["CWE-601"],
                            }
                        ],
                    }
                ]
            }
        )
    )
    assert triv["vulnerability_count"] == 1

    sbom = parse_syft_cyclonedx_json(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {"name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1"}
                ],
            }
        )
    )
    assert sbom["component_count"] == 1

    nuc = parse_nuclei_jsonl(
        json.dumps(
            {
                "template-id": "cors-misconfig",
                "matched-at": "http://api.apate.lab:8080/api/v1/account/export",
                "info": {
                    "name": "CORS Misconfiguration",
                    "severity": "medium",
                    "classification": {"cwe-id": ["CWE-942"]},
                },
            }
        )
    )
    assert nuc["finding_count"] == 1

    zap = parse_zap_report_json(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "http://api.apate.lab:8080",
                        "alerts": [
                            {
                                "pluginid": "10038",
                                "name": "CSP Header Missing",
                                "cweid": "693",
                                "count": "2",
                            }
                        ],
                    }
                ]
            }
        )
    )
    assert zap["alert_count"] == 1 and zap["alerts"][0]["cwe_id"] == "CWE-693"

    for adapter in (
        SemgrepSASTAdapter(),
        TrivyContainerScanAdapter(),
        SyftSBOMAdapter(),
        NucleiTemplateAdapter(),
        OWASPZAPBaselineAdapter(),
    ):
        assert adapter.execution_mode == "live"

    spec = WorkerIsolationSpec()
    args = spec.build_docker_run_args(image="apate/worker:1.0", command=["nmap", "-V"])
    assert "--cap-drop=ALL" in args
    assert "--read-only" in args
    assert "--security-opt=no-new-privileges:true" in args

    bad_inspect = {
        "Config": {"User": "root"},
        "HostConfig": {
            "ReadonlyRootfs": False,
            "CapDrop": [],
            "SecurityOpt": [],
            "PidsLimit": 0,
            "Memory": 0,
        },
    }
    assert len(spec.verify_docker_inspect_compliance(bad_inspect)) >= 5

    good_inspect = {
        "Config": {"User": "65532:65532"},
        "HostConfig": {
            "ReadonlyRootfs": True,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "PidsLimit": 128,
            "Memory": 512 * 1024 * 1024,
        },
    }
    assert spec.verify_docker_inspect_compliance(good_inspect) == []


async def test_feeds_cache_neo4j_and_ml_checkpoints(tmp_path: Path) -> None:
    cache_file = tmp_path / "vuln_cache.json"
    store = VulnerabilityKnowledgeStore(cache_path=cache_file)
    store.ingest_osv_payloads(
        [
            {
                "id": "GHSA-rv95-896h-c2vc",
                "aliases": ["CVE-2024-29041"],
                "summary": "Express.js open redirect vulnerability in location header",
                "affected": [
                    {
                        "package": {"name": "express", "ecosystem": "npm"},
                        "ranges": [{"events": [{"introduced": "4.0.0"}, {"fixed": "4.19.2"}]}],
                    }
                ],
            }
        ],
        source_mode="live_api",
    )
    reloaded = VulnerabilityKnowledgeStore(cache_path=cache_file)
    wm = reloaded.get_watermark("osv")
    assert wm is not None and wm.source_mode == "local_cache"
    sem_hits = reloaded.semantic_search("express open redirect")
    assert sem_hits and sem_hits[0][0].canonical_id == "CVE-2024-29041"

    state = _sample_state()
    builder = AttackGraphBuilder(state.assessment_id)
    builder.build_from_assessment_state(state)
    snap = builder.snapshot()

    def _neo4j_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        if "RETURN count(n)" in body["statements"][0]["statement"]:
            return httpx.Response(
                200,
                json={"results": [{"data": [{"row": [len(snap.nodes)]}]}], "errors": []},
            )
        return httpx.Response(200, json={"results": [], "errors": []})

    repo = Neo4jAttackGraphRepository(transport=httpx.MockTransport(_neo4j_handler))
    commit_res = await repo.persist_snapshot(snap)
    assert commit_res["statements_committed"] >= len(snap.nodes)
    assert await repo.fetch_node_count(state.assessment_id) == len(snap.nodes)

    clf = TFIDFBaselineVulnerabilityClassifier()
    clf.fit(build_curated_vulnerability_dataset())
    clf_sha = clf.save_checkpoint(tmp_path / "clf.json")
    clf2 = TFIDFBaselineVulnerabilityClassifier.load_checkpoint(tmp_path / "clf.json")
    assert len(clf_sha) == 64
    assert clf2.predict("SQL injection concatenation").suggested_cwe == "CWE-89"

    cal = FindingConfidenceModel()
    cal.fit(
        [
            ConfidenceSample(3, True, True, True, 0, 1),
            ConfidenceSample(1, False, False, False, 2, 0),
        ]
    )
    cal.save_checkpoint(tmp_path / "cal.json")
    cal2 = FindingConfidenceModel.load_checkpoint(tmp_path / "cal.json")
    assert cal2.predict_sample(ConfidenceSample(3, True, True, True, 0, 1)) > 0.7

    bandit = LinUCBContextualBandit(["recon", "validate"], dim=2)
    bandit.update("validate", (1.0, 0.5), 0.9)
    bandit.save_checkpoint(tmp_path / "bandit.json")
    bandit2 = LinUCBContextualBandit.load_checkpoint(tmp_path / "bandit.json")
    assert bandit2.select_action((1.0, 0.5)) == "validate"


async def test_live_multi_agent_orchestrator_multipage_pdf_and_endpoints() -> None:
    server = HTTPServer(("127.0.0.1", 0), VulnerableLabAPIHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        registry = CapabilityRegistry()
        registry.register(HTTPServiceAdapter())
        registry.register(TechnologyFingerprintAdapter())
        engine = CapabilityExecutionEngine(registry=registry, live_only=True)
        ctx = LiveOrchestratorContext(
            execution_engine=engine,
            knowledge_store=VulnerabilityKnowledgeStore(),
        )
        orchestrator = CognitiveOrchestrator(agents=build_live_specialist_agents(ctx))
        state = _sample_state(
            targets=[f"http://127.0.0.1:{port}/health"],
            allowed_ports=[port],
        )
        final_state = await orchestrator.run(state)

        assert final_state.asset_inventory
        assert any(r.execution_mode == "live" for r in engine.receipts)

        for i in range(12):
            final_state.verified_findings.append(
                VerifiedFindingRecord(
                    hypothesis_id=f"hyp-{i}",
                    title=f"Sample Finding #{i + 1}",
                    asset_target=f"http://127.0.0.1:{port}",
                    category=(
                        "broken_access_control"
                        if i % 2 == 0
                        else "dependency_vulnerabilities"
                    ),
                    cwe_id="CWE-284" if i % 2 == 0 else "CWE-601",
                    severity=Severity.HIGH if i % 2 == 0 else Severity.MEDIUM,
                    status=FindingStatus.VALIDATED if i % 2 == 0 else FindingStatus.INCONCLUSIVE,
                    evidence_confidence=0.92 if i % 2 == 0 else 0.45,
                    evidence_refs=[f"ev-{i}"],
                    critic_notes="Verified reproducibly" if i % 2 == 0 else "Pending active check",
                )
            )
        report = ReportGenerator.generate(
            state=final_state,
            assessment_name="APATE Live Integration Verification",
        )
        pdf_bytes = export_pdf(report)
        html_out = export_html(report)
        assert pdf_bytes.startswith(b"%PDF-1.4")
        assert b"Page 2 of" in pdf_bytes
        assert b"VERIFIED / VALIDATED FINDINGS" in pdf_bytes
        assert b"UNVERIFIED / INCONCLUSIVE FINDINGS" in pdf_bytes
        assert "Verified &amp; Reproducibly Validated Findings" in html_out
    finally:
        server.shutdown()
        server.server_close()

    app = create_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        lab_res = await client.get("/api/v1/lab/readiness")
        assert lab_res.status_code == 200
        assert lab_res.json()["network_cidr"] == "172.28.0.0/24"
        assert len(lab_res.json()["scenarios"]) == 5

        ledger_res = await client.get("/api/v1/research/ledger")
        assert ledger_res.status_code == 200
        assert ledger_res.json()["synthetic_records_permitted"] is False

    otlp_received: list[dict[str, object]] = []

    def _otlp_handler(req: httpx.Request) -> httpx.Response:
        otlp_received.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={})

    exporter = OTLPSpanExporter(transport=httpx.MockTransport(_otlp_handler))
    span = exporter.start_span("orchestrator.run", attributes={"assessment": "live-test"})
    span.finish(ok=True)
    flushed = await exporter.flush()
    assert flushed == 1 and len(otlp_received) == 1
