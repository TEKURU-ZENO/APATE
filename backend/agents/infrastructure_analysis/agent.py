"""Infrastructure Analysis Agent for network exposure & container config analysis (P4-12)."""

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

_SENSITIVE_NETWORK_PORTS: dict[int, tuple[str, Severity]] = {
    2375: ("Unencrypted Docker Daemon API", Severity.CRITICAL),
    6379: ("Redis In-Memory Store", Severity.HIGH),
    27017: ("MongoDB Database Service", Severity.HIGH),
    5432: ("PostgreSQL Database Service", Severity.MEDIUM),
    3306: ("MySQL Database Service", Severity.MEDIUM),
    9200: ("Elasticsearch HTTP API", Severity.HIGH),
}


class InfrastructureAnalysisAgent:
    """Investigates host, network exposure, container daemon, and banner disclosure weaknesses."""

    role = AgentRole.INFRASTRUCTURE_ANALYSIS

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

        # 1. Exposed sensitive network/database/container services
        for svc in asset.ports_and_services:
            port = int(svc.get("port", 0))
            if port not in _SENSITIVE_NETWORK_PORTS:
                continue
            label, severity = _SENSITIVE_NETWORK_PORTS[port]
            is_docker = port == 2375
            category = (
                WeaknessCategory.CONTAINER_CONFIGURATION_WEAKNESSES
                if is_docker
                else WeaknessCategory.NETWORK_SERVICE_EXPOSURE
            )
            cwe = "CWE-250" if is_docker else "CWE-668"

            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="network_service_exposure",
                target=asset.address_or_hostname,
                data={"port": port, "service": svc, "label": label},
                confidence=0.9,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=f"Exposed {label} on {asset.address_or_hostname}:{port}",
                    asset_target=asset.address_or_hostname,
                    category=category.value,
                    cwe_id=cwe,
                    proposed_severity=severity,
                    evidence_confidence=0.88,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for(cwe),
                    rationale=(
                        f"Port {port} ({label}) is reachable inside the assessment boundary; "
                        "verify authentication and network segmentation controls."
                    ),
                    proposed_by=self.role,
                )
            )

        # 2. Verbose infrastructure/server version banner disclosure (CWE-200)
        exposed_banners = asset.security_signals.get("exposed_banners", {})
        if isinstance(exposed_banners, dict) and exposed_banners:
            obs = ObservationRecord(
                task_id=task.task_id,
                agent_role=self.role,
                observation_type="banner_disclosure",
                target=asset.address_or_hostname,
                data={"exposed_banners": exposed_banners},
                confidence=0.85,
            )
            observations.append(obs)
            evidence_refs.append(obs.observation_id)
            hypotheses.append(
                HypothesisRecord(
                    title=(
                        f"Server & Runtime Version Banner Disclosure on "
                        f"{asset.address_or_hostname}"
                    ),
                    asset_target=asset.address_or_hostname,
                    category=WeaknessCategory.SECURITY_MISCONFIGURATION.value,
                    cwe_id="CWE-200",
                    proposed_severity=Severity.INFORMATIONAL,
                    evidence_confidence=0.85,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=self._taxonomy.evidence_requirements_for("CWE-200"),
                    rationale=f"Exposed software banners: {exposed_banners}.",
                    proposed_by=self.role,
                )
            )

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Evaluate infrastructure exposure for {asset.address_or_hostname}",
                context={
                    "ports": [s.get("port") for s in asset.ports_and_services],
                    "hypotheses_count": len(hypotheses),
                },
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="infra-analysis-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="infra-analysis-v1",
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
