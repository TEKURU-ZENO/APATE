"""Specialist agent protocol and Phase 2 mock agents for orchestration verification."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentProvenance,
    AgentRole,
    AgentTask,
    HypothesisRecord,
    ObservationRecord,
    compute_canonical_hash,
)
from backend.schemas.domain import Severity


@dataclass
class AgentExecutionResult:
    """Typed output bundle returned by any specialist agent execution."""

    observations: list[ObservationRecord] = field(default_factory=list)
    hypotheses: list[HypothesisRecord] = field(default_factory=list)
    discovered_assets: dict[str, dict[str, Any]] = field(default_factory=dict)
    evidence_refs: list[str] = field(default_factory=list)
    tokens_used: int = 0
    tool_calls_used: int = 0
    provenance: AgentProvenance | None = None


class BaseSpecialistAgent(Protocol):
    """Unified specialist agent contract implemented by mock and production agents."""

    role: AgentRole

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult: ...


class MockSpecialistAgent:
    """Deterministic specialist agent enabling full Phase 2 multi-agent orchestration tests."""

    def __init__(self, role: AgentRole, gateway: UnifiedModelGateway) -> None:
        self.role = role
        self._gateway = gateway

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Execute task '{task.objective}' on {task.target}",
                context={"target": task.target, "parameters": task.parameters},
            )
        )

        obs = ObservationRecord(
            task_id=task.task_id,
            agent_role=self.role,
            observation_type=f"{self.role.value}_observation",
            target=task.target,
            data={"objective": task.objective, "summary": resp.content},
            confidence=0.82,
        )

        result = AgentExecutionResult(
            observations=[obs],
            evidence_refs=[obs.observation_id],
            tokens_used=resp.total_tokens,
            tool_calls_used=1,
        )

        if self.role == AgentRole.RECONNAISSANCE:
            result.discovered_assets[task.target] = {
                "target": task.target,
                "asset_type": "web_application",
                "services": [{"port": 3000, "protocol": "http", "service": "http"}],
                "confidence": 0.85,
            }
        elif self.role == AgentRole.VULNERABILITY_RESEARCH:
            result.hypotheses.append(
                HypothesisRecord(
                    title=f"Potential Access Control Weakness on {task.target}",
                    asset_target=task.target,
                    category="broken_access_control",
                    cwe_id="CWE-284",
                    cve_ids=[],
                    proposed_severity=Severity.HIGH,
                    evidence_confidence=0.76,
                    supporting_evidence_refs=[obs.observation_id],
                    required_evidence=["non_destructive_authz_probe"],
                    rationale="Observed unauthenticated administrative endpoint metadata.",
                    proposed_by=self.role,
                )
            )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result.provenance = AgentProvenance(
            agent_id=f"mock-{self.role.value}",
            agent_role=self.role,
            model_id=resp.model_id,
            prompt_version="mock-v1",
            input_sha256=compute_canonical_hash(task.model_dump(mode="json")),
            output_sha256=compute_canonical_hash(obs.model_dump(mode="json")),
            tokens_used=resp.total_tokens,
            duration_ms=duration_ms,
        )
        return result


def build_default_mock_agents(gateway: UnifiedModelGateway) -> dict[AgentRole, BaseSpecialistAgent]:
    """Create the default set of mock Phase 2 specialist agents."""
    roles = (
        AgentRole.RECONNAISSANCE,
        AgentRole.ENUMERATION,
        AgentRole.VULNERABILITY_RESEARCH,
        AgentRole.APPLICATION_ANALYSIS,
        AgentRole.INFRASTRUCTURE_ANALYSIS,
    )
    return {role: MockSpecialistAgent(role=role, gateway=gateway) for role in roles}
