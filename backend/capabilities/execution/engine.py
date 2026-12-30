"""Sandboxed Capability Execution Engine enforcing Policy -> Adapter -> Receipt flow (P3-01)."""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any

from backend.capabilities.permissions.policy_engine import PolicyDeniedError, ScopePolicyEngine
from backend.capabilities.registry.capability_registry import (
    CapabilityReceipt,
    CapabilityRegistry,
    CapabilityRequest,
    CapabilityResult,
)
from backend.config.secrets import redact_secrets
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope

_MAX_RAW_SUMMARY_CHARS = 8192


class CapabilityExecutionEngine:
    """Executes registered capabilities through strict scope checks and evidence receipts."""

    def __init__(
        self,
        *,
        registry: CapabilityRegistry,
        policy_engine: ScopePolicyEngine | None = None,
    ) -> None:
        self.registry = registry
        self.policy_engine = policy_engine or ScopePolicyEngine(allow_external_targets=False)
        self.receipts: list[CapabilityReceipt] = []

    async def execute(
        self,
        request: CapabilityRequest,
        *,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
    ) -> CapabilityResult:
        """Validate capability and L1 scope, execute adapter under timeout, and hash output."""
        adapter = self.registry.get(request.capability_name)
        decision = self.policy_engine.evaluate(
            capability=request.capability_name,
            target=request.target,
            port=request.port,
            is_active_probe=adapter.definition.is_active_probe,
            scope=scope,
            auth_record=auth_record,
            mode=mode,
        )
        if not decision.allowed:
            raise PolicyDeniedError(
                reason=decision.reason,
                capability=request.capability_name,
                target=request.target,
            )

        timeout = request.timeout_seconds or adapter.definition.default_timeout_seconds
        started = time.perf_counter()

        try:
            normalized_data, raw_output = await asyncio.wait_for(
                adapter.execute(request),
                timeout=timeout,
            )
            success = True
            error_msg = None
        except Exception as exc:
            normalized_data = {}
            raw_output = ""
            success = False
            error_msg = str(exc)

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        sanitized_raw = str(redact_secrets(raw_output))[:_MAX_RAW_SUMMARY_CHARS]
        sanitized_data: dict[str, Any] = redact_secrets(normalized_data)
        digest = hashlib.sha256(sanitized_raw.encode("utf-8")).hexdigest()

        receipt = CapabilityReceipt(
            request_id=request.request_id,
            assessment_id=request.assessment_id,
            capability_name=request.capability_name,
            tool_name=adapter.definition.tool_name,
            tool_version=adapter.definition.tool_version,
            target=request.target,
            content_sha256=digest,
            duration_ms=duration_ms,
        )
        self.receipts.append(receipt)

        return CapabilityResult(
            request_id=request.request_id,
            capability_name=request.capability_name,
            target=request.target,
            success=success,
            normalized_data=sanitized_data,
            raw_summary=sanitized_raw,
            receipt=receipt,
            error=error_msg,
        )
