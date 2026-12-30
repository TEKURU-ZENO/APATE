"""Reconnaissance Agent performing scope-bounded asset discovery via L5 capabilities (P3-13)."""

from __future__ import annotations

import time
from typing import Any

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


class ReconnaissanceAgent:
    """Discovers authorized hosts, DNS records, and open ports using capability adapters."""

    role = AgentRole.RECONNAISSANCE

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

        # 1. DNS observation
        dns_ips: list[str] = []
        if "dns.observation" in {d.name for d in self._engine.registry.list_definitions()}:
            dns_res = await self._engine.execute(
                CapabilityRequest(
                    assessment_id=state.assessment_id,
                    capability_name="dns.observation",
                    target=task.target,
                ),
                scope=state.target_scope,
                auth_record=state.authorization_record,
                mode=state.operating_mode,
                scope_token=self._scope_token,
            )
            tool_calls += 1
            if dns_res.success:
                dns_ips = list(dns_res.normalized_data.get("a_records", [])) + list(
                    dns_res.normalized_data.get("aaaa_records", [])
                )
                obs = ObservationRecord(
                    task_id=task.task_id,
                    agent_role=self.role,
                    observation_type="dns_observation",
                    target=task.target,
                    data=dns_res.normalized_data,
                    evidence_ref=dns_res.receipt.receipt_id,
                    confidence=0.9,
                )
                ok, _ = ObservationVerifier.verify(obs)
                if ok:
                    observations.append(obs)
                    evidence_refs.append(dns_res.receipt.receipt_id)

        # 2. Network & service discovery via Nmap adapter
        discovered_services: list[dict[str, Any]] = []
        if "network.service_discovery" in {
            d.name for d in self._engine.registry.list_definitions()
        }:
            nmap_res = await self._engine.execute(
                CapabilityRequest(
                    assessment_id=state.assessment_id,
                    capability_name="network.service_discovery",
                    target=task.target,
                    parameters={"ports": state.target_scope.allowed_ports},
                ),
                scope=state.target_scope,
                auth_record=state.authorization_record,
                mode=state.operating_mode,
                scope_token=self._scope_token,
            )
            tool_calls += 1
            if nmap_res.success:
                for host in nmap_res.normalized_data.get("hosts", []):
                    discovered_services.extend(host.get("services", []))
                    for addr in host.get("addresses", []):
                        if addr.get("addr"):
                            dns_ips.append(str(addr["addr"]))
                obs = ObservationRecord(
                    task_id=task.task_id,
                    agent_role=self.role,
                    observation_type="network_service_discovery",
                    target=task.target,
                    data=nmap_res.normalized_data,
                    evidence_ref=nmap_res.receipt.receipt_id,
                    confidence=0.92,
                )
                ok, _ = ObservationVerifier.verify(obs)
                if ok:
                    observations.append(obs)
                    evidence_refs.append(nmap_res.receipt.receipt_id)

        asset = self._inventory.upsert(
            address_or_hostname=task.target,
            source="reconnaissance_agent",
            ip_addresses=dns_ips,
            services=discovered_services,
        )

        # Record structured reasoning summary via Unified Model Gateway
        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Summarize discovered attack surface for {task.target}",
                context={
                    "asset_type": asset.asset_type.value,
                    "services": len(asset.ports_and_services),
                    "ips": asset.ip_addresses,
                },
            )
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="recon-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="recon-v1",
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
