"""Enumeration Agent performing HTTP identification & technology fingerprinting (P3-14)."""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlparse

from backend.agents.asset_intelligence import ObservationVerifier, SharedAssetInventory
from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.capabilities.registry.capability_registry import CapabilityRequest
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


class EnumerationAgent:
    """Enumerates HTTP services, banners, technology stacks, and config signals."""

    role = AgentRole.ENUMERATION

    def __init__(
        self,
        *,
        execution_engine: CapabilityExecutionEngine,
        gateway: UnifiedModelGateway,
        inventory: SharedAssetInventory | None = None,
        scope_token: str | None = None,
    ) -> None:
        self._engine = execution_engine
        self._gateway = gateway
        self._inventory = inventory or SharedAssetInventory()
        self._scope_token = scope_token

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        observations: list[ObservationRecord] = []
        evidence_refs: list[str] = []
        tool_calls = 0

        port = self._infer_http_port(task.target, state)
        http_data: dict[str, Any] = {}

        if "http.service_identification" in {
            d.name for d in self._engine.registry.list_definitions()
        }:
            http_res = await self._engine.execute(
                CapabilityRequest(
                    assessment_id=state.assessment_id,
                    capability_name="http.service_identification",
                    target=task.target,
                    port=port,
                ),
                scope=state.target_scope,
                auth_record=state.authorization_record,
                mode=state.operating_mode,
                scope_token=self._scope_token,
            )
            tool_calls += 1
            if http_res.success:
                http_data = http_res.normalized_data
                obs = ObservationRecord(
                    task_id=task.task_id,
                    agent_role=self.role,
                    observation_type="http_service_metadata",
                    target=task.target,
                    data=http_data,
                    evidence_ref=http_res.receipt.receipt_id,
                    confidence=0.9,
                )
                ok, _ = ObservationVerifier.verify(obs)
                if ok:
                    observations.append(obs)
                    evidence_refs.append(http_res.receipt.receipt_id)

        technologies: list[dict[str, Any]] = []
        security_signals: dict[str, Any] = {}
        if http_data and "web.technology_fingerprint" in {
            d.name for d in self._engine.registry.list_definitions()
        }:
            fp_res = await self._engine.execute(
                CapabilityRequest(
                    assessment_id=state.assessment_id,
                    capability_name="web.technology_fingerprint",
                    target=task.target,
                    parameters={
                        "headers": http_data.get("headers", {}),
                        "body": http_data.get("body_snippet", ""),
                        "cookies": http_data.get("cookies", []),
                    },
                ),
                scope=state.target_scope,
                auth_record=state.authorization_record,
                mode=state.operating_mode,
                scope_token=self._scope_token,
            )
            tool_calls += 1
            if fp_res.success:
                technologies = list(fp_res.normalized_data.get("technologies", []))
                security_signals = {
                    "content_type": http_data.get("content_type", ""),
                    "status_code": http_data.get("status_code"),
                    "missing_security_headers": fp_res.normalized_data.get(
                        "missing_security_headers", []
                    ),
                    "cors_wildcard": fp_res.normalized_data.get("cors_wildcard", False),
                    "exposed_banners": fp_res.normalized_data.get("exposed_banners", {}),
                }
                obs = ObservationRecord(
                    task_id=task.task_id,
                    agent_role=self.role,
                    observation_type="technology_fingerprint",
                    target=task.target,
                    data=fp_res.normalized_data,
                    evidence_ref=fp_res.receipt.receipt_id,
                    confidence=0.88,
                )
                ok, _ = ObservationVerifier.verify(obs)
                if ok:
                    observations.append(obs)
                    evidence_refs.append(fp_res.receipt.receipt_id)

        asset = self._inventory.upsert(
            address_or_hostname=task.target,
            source="enumeration_agent",
            services=(
                [{"port": port or 80, "protocol": "tcp", "service": "http"}]
                if http_data
                else None
            ),
            technologies=technologies,
            security_signals=security_signals,
        )

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Analyze enumerated stack and config metadata for {task.target}",
                context={
                    "technologies": [t.get("name") for t in asset.technology_stack],
                    "version_evidence": asset.version_evidence,
                    "missing_headers": security_signals.get("missing_security_headers", []),
                },
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="enumeration-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="enum-v1",
            input_sha256=compute_canonical_hash(task.model_dump(mode="json")),
            output_sha256=compute_canonical_hash(asset.model_dump(mode="json")),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=observations,
            discovered_assets={asset.address_or_hostname: asset.model_dump(mode="json")},
            evidence_refs=evidence_refs,
            tokens_used=model_resp.total_tokens,
            tool_calls_used=tool_calls,
            provenance=provenance,
        )

    @staticmethod
    def _infer_http_port(target: str, state: AssessmentStateModel) -> int | None:
        if "://" in target:
            parsed = urlparse(target)
            if parsed.port:
                return parsed.port
            return 443 if parsed.scheme == "https" else 80
        key = SharedAssetInventory.normalize_key(target)
        existing = state.asset_inventory.get(key)
        if existing:
            for svc in existing.get("ports_and_services", []):
                if "http" in str(svc.get("service", "")).lower() and "port" in svc:
                    return int(svc["port"])
        return None
