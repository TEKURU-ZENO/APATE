"""Normalized CVE/OSV vulnerability models and deduplication."""

from backend.intelligence.cve.models import (
    AffectedVersionRange,
    NormalizedVulnerabilityRecord,
    deduplicate_vulnerabilities,
)

__all__ = [
    "AffectedVersionRange",
    "NormalizedVulnerabilityRecord",
    "deduplicate_vulnerabilities",
]
