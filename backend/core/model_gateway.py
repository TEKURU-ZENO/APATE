"""Model-Agnostic Unified Model Gateway (P2-22, ADR-002).

Decouples agent reasoning from concrete cloud or local LLM providers. Supports
role-based routing (strong reasoning models for Orchestrator/Planner, smaller
local models for structured extraction), usage tracking, and deterministic
offline stub inference for reproducible Phase 2-4 testing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from backend.core.state.contracts import AgentRole, compute_canonical_hash


class InferenceBackendType(StrEnum):
    CLOUD = "cloud"
    LOCAL = "local"
    STUB = "stub"


@dataclass(frozen=True)
class ModelRouteConfig:
    """Model routing policy for a specific agent role."""

    model_id: str
    backend: InferenceBackendType
    temperature: float = 0.0
    max_tokens: int = 2048
    privacy_restricted: bool = False


@dataclass(frozen=True)
class ModelRequest:
    """Structured inference request submitted to the Unified Model Gateway."""

    agent_role: AgentRole
    prompt: str
    system_prompt: str = ""
    response_schema_name: str | None = None
    context: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ModelResponse:
    """Normalized inference response with token accounting and hashes."""

    model_id: str
    backend: InferenceBackendType
    content: str
    structured_output: dict[str, Any]
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    prompt_hash: str

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class ModelProvider(Protocol):
    """Pluggable provider contract implemented by cloud, local (vLLM/Ollama), or stub backends."""

    async def generate(
        self, request: ModelRequest, route: ModelRouteConfig
    ) -> ModelResponse: ...


class DeterministicStubProvider:
    """Offline deterministic provider for reproducible multi-agent tests & CI."""

    async def generate(
        self, request: ModelRequest, route: ModelRouteConfig
    ) -> ModelResponse:
        started = time.perf_counter()
        prompt_hash = compute_canonical_hash(
            {"system": request.system_prompt, "prompt": request.prompt}
        )[:16]
        prompt_tokens = max(16, len(request.prompt.split()) * 2)
        completion_tokens = 32
        summary = f"Deterministic structured plan/analysis for {request.agent_role.value}"
        structured: dict[str, Any] = {
            "role": request.agent_role.value,
            "summary": summary,
            "confidence": 0.8,
            "context_keys": sorted(request.context.keys()),
        }
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return ModelResponse(
            model_id=route.model_id,
            backend=route.backend,
            content=summary,
            structured_output=structured,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=latency_ms,
            prompt_hash=prompt_hash,
        )


DEFAULT_ROLE_ROUTES: dict[AgentRole, ModelRouteConfig] = {
    AgentRole.MASTER_ORCHESTRATOR: ModelRouteConfig(
        model_id="apate-orchestrator-reasoning",
        backend=InferenceBackendType.STUB,
        max_tokens=4096,
    ),
    AgentRole.PLANNER: ModelRouteConfig(
        model_id="apate-planner-reasoning",
        backend=InferenceBackendType.STUB,
        max_tokens=4096,
    ),
    AgentRole.CRITIC: ModelRouteConfig(
        model_id="apate-critic-independent",
        backend=InferenceBackendType.STUB,
        max_tokens=2048,
    ),
    AgentRole.RECONNAISSANCE: ModelRouteConfig(
        model_id="apate-local-extract-8b",
        backend=InferenceBackendType.STUB,
        max_tokens=1024,
        privacy_restricted=True,
    ),
    AgentRole.ENUMERATION: ModelRouteConfig(
        model_id="apate-local-extract-8b",
        backend=InferenceBackendType.STUB,
        max_tokens=1024,
        privacy_restricted=True,
    ),
    AgentRole.VULNERABILITY_RESEARCH: ModelRouteConfig(
        model_id="apate-rag-security-model",
        backend=InferenceBackendType.STUB,
        max_tokens=3072,
    ),
    AgentRole.APPLICATION_ANALYSIS: ModelRouteConfig(
        model_id="apate-appsec-reasoning",
        backend=InferenceBackendType.STUB,
        max_tokens=3072,
    ),
    AgentRole.INFRASTRUCTURE_ANALYSIS: ModelRouteConfig(
        model_id="apate-infrasec-reasoning",
        backend=InferenceBackendType.STUB,
        max_tokens=3072,
    ),
}


class UnifiedModelGateway:
    """Role-aware router dispatching inference across cloud, local, and stub providers."""

    def __init__(
        self,
        *,
        routes: dict[AgentRole, ModelRouteConfig] | None = None,
        providers: dict[InferenceBackendType, ModelProvider] | None = None,
    ) -> None:
        self._routes: dict[AgentRole, ModelRouteConfig] = dict(DEFAULT_ROLE_ROUTES)
        if routes:
            self._routes.update(routes)
        stub = DeterministicStubProvider()
        self._providers: dict[InferenceBackendType, ModelProvider] = {
            InferenceBackendType.STUB: stub,
            InferenceBackendType.LOCAL: stub,
            InferenceBackendType.CLOUD: stub,
        }
        if providers:
            self._providers.update(providers)
        self.total_tokens_used: int = 0
        self.call_count: int = 0

    def resolve_route(self, role: AgentRole) -> ModelRouteConfig:
        return self._routes.get(
            role,
            ModelRouteConfig(
                model_id="apate-default-model",
                backend=InferenceBackendType.STUB,
            ),
        )

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        route = self.resolve_route(request.agent_role)
        provider = self._providers[route.backend]
        response = await provider.generate(request, route)
        self.total_tokens_used += response.total_tokens
        self.call_count += 1
        return response
