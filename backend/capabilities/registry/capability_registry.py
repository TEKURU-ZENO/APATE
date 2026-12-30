"""Typed Capability Registry decoupling agent reasoning from concrete security tools (P3-01)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel


class CapabilityDefinition(StrictModel):
    """Metadata describing a registered abstract security capability."""

    name: str = Field(..., min_length=3, max_length=128)
    tool_name: str
    tool_version: str = "1.0"
    description: str
    is_active_probe: bool = False
    default_timeout_seconds: float = Field(default=30.0, gt=0.0, le=300.0)


class CapabilityRequest(StrictModel):
    """Validated capability invocation request issued by an L6 agent."""

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    assessment_id: uuid.UUID
    capability_name: str
    target: str
    port: int | None = Field(default=None, ge=1, le=65535)
    parameters: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float | None = Field(default=None, gt=0.0, le=300.0)


class CapabilityReceipt(StrictModel):
    """Immutable SHA-256 receipt capturing raw tool execution provenance."""

    receipt_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    assessment_id: uuid.UUID
    capability_name: str
    tool_name: str
    tool_version: str
    target: str
    execution_mode: Literal["live", "fixture"] = "live"
    prompt_injection_detected: bool = False
    content_sha256: str
    duration_ms: float
    executed_at: datetime = Field(default_factory=utcnow)


class CapabilityResult(StrictModel):
    """Structured output returned from CapabilityExecutionEngine to an agent."""

    request_id: str
    capability_name: str
    target: str
    success: bool
    normalized_data: dict[str, Any] = Field(default_factory=dict)
    raw_summary: str = ""
    receipt: CapabilityReceipt
    error: str | None = None


class CapabilityAdapter(Protocol):
    """Protocol implemented by every isolated security tool adapter."""

    definition: CapabilityDefinition

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        """Run the adapter and return `(normalized_data, raw_output_text)`."""
        ...


class CapabilityRegistry:
    """Central registry mapping abstract capability names to validated tool adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, CapabilityAdapter] = {}

    def register(self, adapter: CapabilityAdapter) -> None:
        name = adapter.definition.name
        if name in self._adapters:
            raise ValueError(f"Capability '{name}' is already registered.")
        self._adapters[name] = adapter

    def get(self, name: str) -> CapabilityAdapter:
        adapter = self._adapters.get(name)
        if adapter is None:
            raise KeyError(f"Capability '{name}' is not registered in CapabilityRegistry.")
        return adapter

    def list_definitions(self) -> list[CapabilityDefinition]:
        return [adapter.definition for adapter in self._adapters.values()]
