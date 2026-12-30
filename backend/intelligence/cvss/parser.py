"""CVSS v3.1 and v4.0 vector parser and contextual severity mapping (P4-04)."""

from __future__ import annotations

from pydantic import Field

from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


class CVSSMetadata(StrictModel):
    """Normalized CVSS metadata supporting both v3.x and v4.0 vectors."""

    version: str
    vector: str
    base_score: float = Field(..., ge=0.0, le=10.0)
    severity: Severity
    metrics: dict[str, str] = Field(default_factory=dict)

    @property
    def is_network_accessible(self) -> bool:
        return self.metrics.get("AV") == "N"

    @property
    def requires_no_privileges(self) -> bool:
        return self.metrics.get("PR") == "N"


def score_to_severity(score: float) -> Severity:
    """Map numeric CVSS base score (0.0-10.0) to APATE Severity tier."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFORMATIONAL


def parse_cvss_vector(vector: str, base_score: float) -> CVSSMetadata:
    """Parse CVSS:3.0 / CVSS:3.1 / CVSS:4.0 vector strings into structured metrics."""
    clean = vector.strip()
    parts = clean.split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise ValueError(f"Unsupported CVSS vector format: {vector!r}")

    version = parts[0].split(":", 1)[1]
    if version not in {"3.0", "3.1", "4.0"}:
        raise ValueError(f"Unsupported CVSS version '{version}' in vector {vector!r}")

    metrics: dict[str, str] = {}
    for segment in parts[1:]:
        if ":" not in segment:
            raise ValueError(f"Malformed CVSS metric segment '{segment}' in {vector!r}")
        key, val = segment.split(":", 1)
        metrics[key] = val

    return CVSSMetadata(
        version=version,
        vector=clean,
        base_score=round(float(base_score), 1),
        severity=score_to_severity(float(base_score)),
        metrics=metrics,
    )
