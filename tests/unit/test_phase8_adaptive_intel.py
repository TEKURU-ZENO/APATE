"""Phase 8 tests: Cloud/Local Providers, Schema Repair, 4-Tier Memory, Classifiers & Bandits."""

from __future__ import annotations

import uuid

import httpx
import pytest
from backend.core.model_gateway import (
    InferenceBackendType,
    ModelRequest,
    ModelRouteConfig,
    UnifiedModelGateway,
)
from backend.core.providers import (
    ModelFamilyEvalScore,
    StructuredOutputValidator,
    build_hosted_cloud_provider,
    build_local_ollama_provider,
    rank_model_families,
)
from backend.core.state.contracts import AgentRole
from backend.db.redis import InMemoryRedisBackend
from backend.intelligence.cwe.taxonomy import WeaknessCategory
from backend.memory import (
    EpisodicMemoryStore,
    MemoryWriteDeniedError,
    ProceduralMemoryStore,
    SemanticMemoryStore,
    WorkingMemoryStore,
    evaluate_retrieval_precision,
)
from backend.schemas.common import StrictModel
from models.confidence_model import (
    ConfidenceSample,
    FindingConfidenceModel,
    compute_brier_score,
    compute_ece,
)
from models.evaluation import (
    AgentPerformanceRecord,
    StrategyTelemetryAnalyzer,
    compare_adaptive_vs_static_planning,
)
from models.vulnerability_classifier import (
    TFIDFBaselineVulnerabilityClassifier,
    build_curated_vulnerability_dataset,
    evaluate_classifier_macro_f1,
)


class _SampleOutput(StrictModel):
    category: str
    confidence: float


async def test_cloud_local_providers_schema_repair_and_family_ranking() -> None:
    def mock_llm(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {"message": {"content": '{"category": "injection", "confidence": 0.9}'}}
                ],
                "usage": {"prompt_tokens": 20, "completion_tokens": 12},
            },
        )

    transport = httpx.MockTransport(mock_llm)
    local = build_local_ollama_provider(transport=transport)
    cloud = build_hosted_cloud_provider(
        base_url="https://api.example.invalid/v1", api_key="test-key", transport=transport
    )
    gateway = UnifiedModelGateway(
        routes={
            AgentRole.RECONNAISSANCE: ModelRouteConfig("qwen2.5:7b", InferenceBackendType.LOCAL),
            AgentRole.PLANNER: ModelRouteConfig("gpt-class-reasoning", InferenceBackendType.CLOUD),
        },
        providers={InferenceBackendType.LOCAL: local, InferenceBackendType.CLOUD: cloud},
    )

    r_local = await gateway.invoke(
        ModelRequest(agent_role=AgentRole.RECONNAISSANCE, prompt="Extract")
    )
    r_cloud = await gateway.invoke(ModelRequest(agent_role=AgentRole.PLANNER, prompt="Plan"))
    assert r_local.backend == InferenceBackendType.LOCAL
    assert r_cloud.backend == InferenceBackendType.CLOUD
    assert gateway.total_tokens_used == 64

    # Structured output repair strips fences, trailing commas, and extra keys
    messy = (
        'Here is output:\n```json\n'
        '{"category": "injection", "confidence": 0.85, "junk": 1,}\n```'
    )
    parsed, repaired = StructuredOutputValidator.parse_and_repair(messy, _SampleOutput)
    assert repaired is True
    assert parsed.category == "injection"

    ranked = rank_model_families(
        [
            ModelFamilyEvalScore(
                "llama", "llama-3.1-8b", InferenceBackendType.LOCAL, 0.86, 0.82, 180, 0.0
            ),
            ModelFamilyEvalScore(
                "gpt", "gpt-class", InferenceBackendType.CLOUD, 0.97, 0.95, 650, 0.01
            ),
            ModelFamilyEvalScore(
                "qwen", "qwen2.5-14b", InferenceBackendType.LOCAL, 0.94, 0.91, 240, 0.0
            ),
        ]
    )
    assert ranked[0].family == "gpt"
    assert ranked[1].family == "qwen"


async def test_four_tier_memory_and_write_gating() -> None:
    redis = InMemoryRedisBackend()
    working = WorkingMemoryStore(redis)
    aid = uuid.uuid4()
    await working.put(aid, "active_plan", {"step": 3})
    assert (await working.get(aid, "active_plan")) == {"step": 3}

    episodic = EpisodicMemoryStore()
    ep1 = episodic.record_episode(
        key="juice-shop-cors",
        summary="Express app returned wildcard CORS header Access-Control-Allow-Origin",
        provenance_ref="rec-1",
        confidence=0.9,
    )
    # Deduplication prevents duplicate episode inflation
    episodic.record_episode(
        key="juice-shop-cors",
        summary="Express app returned wildcard CORS header Access-Control-Allow-Origin",
        provenance_ref="rec-1",
        confidence=0.85,
    )
    assert episodic.count() == 1
    retrieved = episodic.retrieve("Express wildcard CORS")
    p_at_1 = evaluate_retrieval_precision([r.memory_id for r in retrieved], {ep1.memory_id}, k=1)
    assert p_at_1 == 1.0

    semantic = SemanticMemoryStore(min_confidence=0.65)
    # Unverified hypothesis MUST be blocked from polluting Semantic Memory
    with pytest.raises(MemoryWriteDeniedError):
        semantic.promote_verified_knowledge(
            key="unverified-guess",
            concept="Unverified claim",
            verified=False,
            confidence=0.9,
            provenance_ref="obs-1",
        )
    semantic.promote_verified_knowledge(
        key="cwe-942-cors",
        concept="Permissive wildcard CORS exposes responses to untrusted origins",
        verified=True,
        confidence=0.9,
        provenance_ref="receipt-1",
    )
    assert len(semantic.query("wildcard CORS untrusted origins")) == 1

    procedural = ProceduralMemoryStore()
    with pytest.raises(MemoryWriteDeniedError):
        procedural.register_playbook(
            playbook_name="bad",
            target_profile="web",
            steps=["scan"],
            verified=False,
            provenance_ref="r1",
        )
    procedural.register_playbook(
        playbook_name="web_api_authz_workflow",
        target_profile="web_application express api",
        steps=["http_id", "fingerprint", "authz_boundary_check"],
        verified=True,
        provenance_ref="eval-run-1",
        success_rate=0.92,
    )
    recs = procedural.recommend_playbooks("express web_application")
    assert recs[0].key == "web_api_authz_workflow"


def test_vulnerability_classifier_confidence_model_and_contextual_bandits() -> None:
    dataset = build_curated_vulnerability_dataset()
    clf = TFIDFBaselineVulnerabilityClassifier()
    clf.fit(dataset)
    macro_f1 = evaluate_classifier_macro_f1(clf, dataset)
    assert macro_f1 >= 0.9

    pred = clf.predict("SQL injection in unsanitized query parameter")
    assert pred.predicted_category == WeaknessCategory.INJECTION
    assert pred.suggested_cwe == "CWE-89"

    # Finding-Confidence calibrated model
    samples = [
        ConfidenceSample(3, True, True, True, 0, 1),
        ConfidenceSample(2, True, False, True, 0, 1),
        ConfidenceSample(3, False, True, True, 0, 1),
        ConfidenceSample(1, False, False, False, 2, 0),
        ConfidenceSample(1, False, False, False, 1, 0),
        ConfidenceSample(0, False, False, False, 2, 0),
    ]
    conf_model = FindingConfidenceModel()
    conf_model.fit(samples)
    preds = [conf_model.predict_sample(s) for s in samples]
    labels = [s.is_supported_ground_truth for s in samples]
    assert compute_brier_score(preds, labels) < 0.1
    assert compute_ece(preds, labels) < 0.25
    assert preds[0] > 0.8 and preds[-1] < 0.25

    # Offline LinUCB contextual bandit vs. static planning
    actions = ["authz_probe", "banner_only", "config_headers"]
    train = [
        AgentPerformanceRecord("authz_probe", "api", (1.0, 0.9, 0.1), 1, 1, 2.0, 0),
        AgentPerformanceRecord("authz_probe", "api", (1.0, 0.8, 0.2), 1, 1, 2.0, 0),
        AgentPerformanceRecord("banner_only", "api", (1.0, 0.9, 0.1), 0, 2, 1.0, 1),
        AgentPerformanceRecord("config_headers", "web", (0.1, 0.2, 1.0), 1, 1, 1.0, 0),
    ]
    analyzer = StrategyTelemetryAnalyzer()
    analyzer.add_records(train)
    assert analyzer.recommend_actions("api")[0] == "authz_probe"

    eval_eps = [
        ((1.0, 0.9, 0.1), {"authz_probe": 0.95, "banner_only": 0.05, "config_headers": 0.2}),
        ((1.0, 0.85, 0.1), {"authz_probe": 0.95, "banner_only": 0.05, "config_headers": 0.2}),
        ((0.1, 0.2, 1.0), {"authz_probe": 0.2, "banner_only": 0.05, "config_headers": 0.9}),
        ((1.0, 0.9, 0.1), {"authz_probe": 0.95, "banner_only": 0.05, "config_headers": 0.2}),
    ]
    comp = compare_adaptive_vs_static_planning(
        actions=actions, eval_episodes=eval_eps, train_records=train, budget_steps=4
    )
    assert comp.adaptive_total_reward > comp.static_total_reward
