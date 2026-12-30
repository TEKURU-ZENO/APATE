"""Application Analysis Agent for web/API configuration & weakness analysis (P4-11, P4-15)."""

from __future__ import annotations

import time

from backend.agents.asset_intelligence import SharedAssetInventory, StructuredAssetRecord
from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.orchestrator.mock_agents import AgentExecutionResult
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentProvenance,
    AgentRole,
    AgentTask,
    HypothesisRecord,
    ObservationRecord,
    compute_canonical_hash,
)
from backend.intelligence.cwe.taxonomy import WeaknessCategory, get_default_cwe_taxonomy
from backend.schemas.domain import Severity


class ApplicationAnalysisAgent:
    """Investigates application-layer misconfigurations, CORS, headers, auth, and API signals."""

    role = AgentRole.APPLICATION_ANALYSIS

    def __init__(
        self,
        *,
        gateway: UnifiedModelGateway,
        inventory: SharedAssetInventory | None = None,
    ) -> None:
        self._gateway = gateway
        self._inventory = inventory
        self._taxonomy = get_default_cwe_taxonomy()

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        asset = self._resolve_asset(task.target, state)
        if asset is None:
            return AgentExecutionResult()

        observations: list[ObservationRecord] = []
        hypotheses: list[HypothesisRecord] = []
        evidence_refs: list[str] = []
        signals = asset.security_signals

        # 1. Permissive Wildcard CORS (CWE-942)
        if signals.get("cors_wildcard"):
            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="app_config_weakness",
                target=asset.address_or_hostname,
                data={"weakness": "cors_wildcard", "header": "Access-Control-Allow-Origin: *"},
                confidence=0.88,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=f"Permissive Wildcard CORS Policy on {asset.address_or_hostname}",
                    asset_target=asset.address_or_hostname,
                    category=WeaknessCategory.SECURITY_MISCONFIGURATION.value,
                    cwe_id="CWE-942",
                    proposed_severity=Severity.MEDIUM,
                    evidence_confidence=0.85,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for("CWE-942"),
                    rationale=(
                        "HTTP response sets Access-Control-Allow-Origin: *, potentially allowing "
                        "untrusted origins to read sensitive application responses."
                    ),
                    proposed_by=self.role,
                )
            )

        # 2. Missing defensive HTTP security headers (CWE-16 / CWE-79 defense-in-depth)
        missing_headers = list(signals.get("missing_security_headers", []))
        if len(missing_headers) >= 2:
            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="app_config_weakness",
                target=asset.address_or_hostname,
                data={"weakness": "missing_security_headers", "missing": missing_headers},
                confidence=0.82,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=f"Missing HTTP Security Hardening Headers on {asset.address_or_hostname}",
                    asset_target=asset.address_or_hostname,
                    category=WeaknessCategory.SECURITY_MISCONFIGURATION.value,
                    cwe_id="CWE-16",
                    proposed_severity=Severity.LOW,
                    evidence_confidence=0.82,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for("CWE-16"),
                    rationale=f"Observed missing headers: {', '.join(missing_headers)}.",
                    proposed_by=self.role,
                )
            )

        # 3. Exposed API documentation / unauthenticated Swagger surface (CWE-284)
        tech_names = {str(t.get("name", "")).lower() for t in asset.technology_stack}
        if "swagger-ui" in tech_names:
            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="api_surface_exposure",
                target=asset.address_or_hostname,
                data={"weakness": "exposed_swagger_ui", "technologies": sorted(tech_names)},
                confidence=0.78,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=f"Exposed API Specification & Potential Access Control Surface on "
                    f"{asset.address_or_hostname}",
                    asset_target=asset.address_or_hostname,
                    category=WeaknessCategory.BROKEN_ACCESS_CONTROL.value,
                    cwe_id="CWE-284",
                    proposed_severity=Severity.MEDIUM,
                    evidence_confidence=0.72,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for("CWE-284"),
                    rationale=(
                        "Publicly reachable Swagger/OpenAPI UI exposes API routes for review."
                    ),
                    proposed_by=self.role,
                )
            )

        # 4. Cleartext HTTP transport without HSTS (CWE-319)
        if "strict-transport-security" in missing_headers and any(
            int(s.get("port", 0)) in {80, 3000, 8000, 8080} for s in asset.ports_and_services
        ):
            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="crypto_transport_weakness",
                target=asset.address_or_hostname,
                data={"weakness": "cleartext_http_no_hsts"},
                confidence=0.8,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=f"Cleartext HTTP Service Without HSTS on {asset.address_or_hostname}",
                    asset_target=asset.address_or_hostname,
                    category=WeaknessCategory.CRYPTOGRAPHIC_WEAKNESSES.value,
                    cwe_id="CWE-319",
                    proposed_severity=Severity.LOW,
                    evidence_confidence=0.78,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for("CWE-319"),
                    rationale=(
                        "Service operates over plaintext HTTP without Strict-Transport-Security."
                    ),
                    proposed_by=self.role,
                )
            )

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Evaluate web/API weakness surface for {asset.address_or_hostname}",
                context={"hypotheses_count": len(hypotheses), "signals": signals},
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="app-analysis-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="app-analysis-v1",
            input_sha256=compute_canonical_hash(asset.model_dump(mode="json")),
            output_sha256=compute_canonical_hash([h.hypothesis_id for h in hypotheses]),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=observations,
            hypotheses=hypotheses,
            evidence_refs=evidence_refs,
            tokens_used=model_resp.total_tokens,
            tool_calls_used=1,
            provenance=provenance,
        )

    def _resolve_asset(
        self, target: str, state: AssessmentStateModel
    ) -> StructuredAssetRecord | None:
        if self._inventory is not None:
            found = self._inventory.get(target)
            if found is not None:
                return found
        key = SharedAssetInventory.normalize_key(target)
        raw = state.asset_inventory.get(key) or state.asset_inventory.get(target)
        if not raw:
            return None
        try:
            return StructuredAssetRecord.model_validate(raw)
        except Exception:
            return None
