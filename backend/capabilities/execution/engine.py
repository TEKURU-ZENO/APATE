"""Sandboxed Capability Execution Engine enforcing L1 Signed Scope, Inheritance & Sanitization."""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any, Literal

from backend.capabilities.permissions.policy_engine import PolicyDeniedError, ScopePolicyEngine
from backend.capabilities.registry.capability_registry import (
    CapabilityReceipt,
    CapabilityRegistry,
    CapabilityRequest,
    CapabilityResult,
)
from backend.config.secrets import redact_secrets
from backend.safety.hardening import (
    EmergencyKillSwitch,
    PromptInjectionAndOutputSanitizer,
    ScopeInheritanceEnforcer,
    ScopeTokenSigner,
    SignedScopeTokenError,
)
from backend.safety.scope_validator import ScopeValidationError
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope

_MAX_RAW_SUMMARY_CHARS = 8192


class LiveExecutionRequiredError(RuntimeError):
    """Raised when live_only=True rejects a fixture/mock adapter (zero silent fallback)."""


class CapabilityExecutionEngine:
    """Executes capabilities through signed scope, inheritance, kill-switch & receipts."""

    def __init__(
        self,
        *,
        registry: CapabilityRegistry,
        policy_engine: ScopePolicyEngine | None = None,
        scope_signer: ScopeTokenSigner | None = None,
        inheritance_enforcer: ScopeInheritanceEnforcer | None = None,
        output_sanitizer: PromptInjectionAndOutputSanitizer | None = None,
        kill_switch: EmergencyKillSwitch | None = None,
        require_signed_scope: bool = False,
        live_only: bool = False,
    ) -> None:
        self.registry = registry
        self.policy_engine = policy_engine or ScopePolicyEngine(allow_external_targets=False)
        self._signer = scope_signer
        self._inheritance = inheritance_enforcer or ScopeInheritanceEnforcer(
            allow_external_targets=False
        )
        self._sanitizer = output_sanitizer or PromptInjectionAndOutputSanitizer(
            max_chars=_MAX_RAW_SUMMARY_CHARS
        )
        self._kill_switch = kill_switch or EmergencyKillSwitch()
        self._require_signed_scope = require_signed_scope
        self._live_only = live_only
        self.receipts: list[CapabilityReceipt] = []

    async def execute(
        self,
        request: CapabilityRequest,
        *,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
        scope_token: str | None = None,
        resolved_ips: list[str] | None = None,
    ) -> CapabilityResult:
        """Enforce kill-switch, signed scope, inheritance, live-only mode, timeout & sanitizer."""
        # 1. Global emergency kill-switch check
        self._kill_switch.assert_not_engaged()

        adapter = self.registry.get(request.capability_name)
        adapter_mode: Literal["live", "fixture"] = getattr(adapter, "execution_mode", "live")
        if self._live_only and adapter_mode != "live":
            raise LiveExecutionRequiredError(
                f"Capability '{request.capability_name}' is configured in '{adapter_mode}' mode, "
                "which is rejected when live_only=True."
            )

        # 2. HMAC-signed scope token verification (Phase 13.3 security wiring)
        if self._require_signed_scope or scope_token is not None:
            if self._signer is None:
                raise SignedScopeTokenError(
                    "Signed scope verification required, but no ScopeTokenSigner is configured."
                )
            if not scope_token:
                raise SignedScopeTokenError("Missing HMAC-signed authorization scope token.")
            self._signer.verify(
                scope_token,
                assessment_id=request.assessment_id,
                scope=scope,
                auth_record=auth_record,
                mode=mode,
            )

        # 3. Delegated target & resolved-IP scope inheritance check
        try:
            self._inheritance.verify_delegated_target(
                parent_scope=scope,
                child_target=request.target,
                resolved_ips=resolved_ips,
            )
        except ScopeValidationError as exc:
            raise PolicyDeniedError(
                reason=str(exc),
                capability=request.capability_name,
                target=request.target,
            ) from exc

        # 4. L1 ScopePolicyEngine check (ports, active probe permissions, expiration, mode)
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

        # 5. Indirect prompt-injection neutralization & secret redaction on tool output
        sanitized = self._sanitizer.sanitize(raw_output, source=adapter.definition.tool_name)
        sanitized_data: dict[str, Any] = redact_secrets(normalized_data)
        digest = hashlib.sha256(sanitized.clean_text.encode("utf-8")).hexdigest()

        receipt = CapabilityReceipt(
            request_id=request.request_id,
            assessment_id=request.assessment_id,
            capability_name=request.capability_name,
            tool_name=adapter.definition.tool_name,
            tool_version=adapter.definition.tool_version,
            target=request.target,
            execution_mode=adapter_mode,
            prompt_injection_detected=sanitized.prompt_injection_detected,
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
            raw_summary=sanitized.clean_text,
            receipt=receipt,
            error=error_msg,
        )
