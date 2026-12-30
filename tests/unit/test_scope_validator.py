"""Unit tests for the L1 fail-closed ScopeValidator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from backend.safety.scope_validator import ScopeValidationError, ScopeValidator
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope


def _auth(hours: int = 12, require_approval: bool = False) -> AuthorizationRecord:
    return AuthorizationRecord(
        authorized_by="Lab Lead",
        authorization_reference="LAB-001",
        valid_until=datetime.now(tz=UTC) + timedelta(hours=hours),
        require_human_approval_for_validation=require_approval,
    )


def test_accepts_valid_lab_scope() -> None:
    validator = ScopeValidator(allow_external_targets=False)
    scope = TargetScope(
        allowed_targets=["http://juice-shop:3000", "dvwa.apate.lab", "10.10.0.0/24"],
        excluded_targets=["10.10.0.1"],
    )
    validator.validate_assessment_scope(scope, _auth(), OperatingMode.RESEARCH_SIMULATION)

    assert validator.is_target_in_scope("10.10.0.42", scope) is True
    assert validator.is_target_in_scope("10.10.0.1", scope) is False
    assert validator.is_target_in_scope("juice-shop", scope) is True
    assert validator.is_target_in_scope("example.com", scope) is False


def test_rejects_public_ip_and_external_hostname_in_simulation_mode() -> None:
    validator = ScopeValidator(allow_external_targets=False)
    scope = TargetScope(allowed_targets=["8.8.8.8", "https://example.com"])
    with pytest.raises(ScopeValidationError) as exc_info:
        validator.validate_assessment_scope(scope, _auth(), OperatingMode.RESEARCH_SIMULATION)
    assert len(exc_info.value.violations) == 2


def test_rejects_cloud_metadata_and_overbroad_cidr() -> None:
    validator = ScopeValidator(allow_external_targets=True)
    scope = TargetScope(allowed_targets=["169.254.169.254", "10.0.0.0/8"])
    with pytest.raises(ScopeValidationError) as exc_info:
        validator.validate_assessment_scope(scope, _auth(), OperatingMode.RESEARCH_SIMULATION)
    assert len(exc_info.value.violations) == 2


def test_rejects_expired_authorization_and_shell_metacharacters() -> None:
    validator = ScopeValidator(allow_external_targets=False)
    scope = TargetScope(allowed_targets=["localhost;rm-rf"])
    with pytest.raises(ScopeValidationError) as exc_info:
        validator.validate_assessment_scope(
            scope, _auth(hours=-1), OperatingMode.RESEARCH_SIMULATION
        )
    assert any("expired" in v.lower() for v in exc_info.value.violations)
    assert any("metacharacters" in v.lower() for v in exc_info.value.violations)


def test_requires_human_approval_in_supervised_mode_for_active_validation() -> None:
    validator = ScopeValidator(allow_external_targets=False)
    scope = TargetScope(allowed_targets=["10.20.0.10"], allow_active_validation=True)
    with pytest.raises(ScopeValidationError):
        validator.validate_assessment_scope(
            scope,
            _auth(require_approval=False),
            OperatingMode.SUPERVISED_AUTONOMOUS,
        )
    # Passes once human approval interlock is enabled
    validator.validate_assessment_scope(
        scope,
        _auth(require_approval=True),
        OperatingMode.SUPERVISED_AUTONOMOUS,
    )
