"""L1 Safety & Governance modules: fail-closed scope validation and immutable audit logging."""

from backend.safety.audit import compute_event_hash, record_audit_event, verify_audit_chain
from backend.safety.scope_validator import ScopeValidationError, ScopeValidator

__all__ = [
    "ScopeValidationError",
    "ScopeValidator",
    "compute_event_hash",
    "record_audit_event",
    "verify_audit_chain",
]
