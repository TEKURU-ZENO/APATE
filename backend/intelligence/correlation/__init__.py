"""Vulnerability-to-asset correlation, version verification, applicability, and FP triage."""

from backend.intelligence.correlation.engine import (
    CorrelationAssessment,
    VulnerabilityCorrelationEngine,
    is_version_affected,
)

__all__ = [
    "CorrelationAssessment",
    "VulnerabilityCorrelationEngine",
    "is_version_affected",
]
