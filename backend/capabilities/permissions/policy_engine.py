"""Deterministic Scope Policy Engine mediating every L5 capability call (P3-01)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from backend.safety.scope_validator import ScopeValidator
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope


class PolicyDeniedError(PermissionError):
    """Raised when the Scope Policy Engine blocks an out-of-scope or unauthorized call."""

    def __init__(self, reason: str, capability: str, target: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.capability = capability
        self.target = target


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    checked_at: datetime = field(default_factory=lambda: datetime.now(tz=UTC))


class ScopePolicyEngine:
    """Fail-closed policy engine verifying scope, ports, expiration, and mode permissions."""

    def __init__(self, *, allow_external_targets: bool = False) -> None:
        self._validator = ScopeValidator(allow_external_targets=allow_external_targets)

    def evaluate(
        self,
        *,
        capability: str,
        target: str,
        port: int | None,
        is_active_probe: bool,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
        now: datetime | None = None,
    ) -> PolicyDecision:
        current = now or datetime.now(tz=UTC)
        valid_until = auth_record.valid_until
        if valid_until.tzinfo is None:
            valid_until = valid_until.replace(tzinfo=UTC)
        if valid_until <= current:
            return PolicyDecision(
                allowed=False,
                reason=f"Authorization expired at {valid_until.isoformat()}.",
            )

        if not self._validator.is_target_in_scope(target, scope):
            return PolicyDecision(
                allowed=False,
                reason=f"Target '{target}' is outside authorized scope for '{capability}'.",
            )

        if port is not None and scope.allowed_ports and port not in scope.allowed_ports:
            return PolicyDecision(
                allowed=False,
                reason=f"Port {port} is not in allowed_ports {scope.allowed_ports}.",
            )

        if is_active_probe and not scope.allow_active_validation:
            return PolicyDecision(
                allowed=False,
                reason=f"Capability '{capability}' requires active probing, disabled by scope.",
            )

        # Verify target passes safety class (blocks metadata / external hosts in simulation mode)
        try:
            self._validator.validate_assessment_scope(
                scope=TargetScope(
                    allowed_targets=[target],
                    excluded_targets=[],
                    allowed_ports=scope.allowed_ports,
                    allow_active_validation=scope.allow_active_validation,
                ),
                auth_record=auth_record,
                mode=mode,
                now=current,
            )
        except Exception as exc:
            return PolicyDecision(allowed=False, reason=str(exc))

        return PolicyDecision(allowed=True, reason="Target and capability authorized by L1 policy.")
