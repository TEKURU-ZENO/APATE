"""Normalized vulnerability records and cross-feed deduplication (P4-02, P4-07, P4-08)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.intelligence.cvss.parser import CVSSMetadata
from backend.intelligence.cwe.taxonomy import WeaknessCategory
from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


class AffectedVersionRange(StrictModel):
    """Canonical affected software version interval."""

    product: str
    vendor: str = ""
    ecosystem: str = ""
    cpe_prefix: str = ""
    purl: str = ""
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    exact_versions: list[str] = Field(default_factory=list)


class NormalizedVulnerabilityRecord(StrictModel):
    """Unified normalized vulnerability schema across NVD, CVE, OSV, and advisories (P4-07)."""

    canonical_id: str
    aliases: list[str] = Field(default_factory=list)
    title: str
    description: str
    sources: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    category: WeaknessCategory = WeaknessCategory.DEPENDENCY_VULNERABILITIES
    cvss: CVSSMetadata | None = None
    severity: Severity = Severity.MEDIUM
    affected_ranges: list[AffectedVersionRange] = Field(default_factory=list)
    required_conditions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    published_at: datetime | None = None
    modified_at: datetime = Field(default_factory=utcnow)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


def deduplicate_vulnerabilities(
    records: list[NormalizedVulnerabilityRecord],
) -> list[NormalizedVulnerabilityRecord]:
    """Merge duplicate records across NVD/OSV/advisory feeds via CVE & alias mapping (P4-08)."""
    by_key: dict[str, NormalizedVulnerabilityRecord] = {}
    alias_to_primary: dict[str, str] = {}

    for rec in records:
        all_ids = [rec.canonical_id.upper(), *(a.upper() for a in rec.aliases)]
        # Prefer CVE-* as primary canonical identifier when available
        cve_ids = [i for i in all_ids if i.startswith("CVE-")]
        preferred_primary = cve_ids[0] if cve_ids else rec.canonical_id.upper()

        existing_primary = next(
            (alias_to_primary[ident] for ident in all_ids if ident in alias_to_primary),
            None,
        )
        primary = existing_primary or preferred_primary

        if primary not in by_key:
            merged = rec.model_copy(
                update={
                    "canonical_id": primary,
                    "aliases": sorted({i for i in all_ids if i != primary}),
                }
            )
            by_key[primary] = merged
        else:
            existing = by_key[primary]
            merged_aliases = sorted(
                (set(existing.aliases) | set(all_ids)) - {primary}
            )
            merged_sources = sorted(set(existing.sources) | set(rec.sources))
            merged_cwes = sorted(set(existing.cwe_ids) | set(rec.cwe_ids))
            merged_refs = sorted(set(existing.references) | set(rec.references))
            merged_conditions = sorted(
                set(existing.required_conditions) | set(rec.required_conditions)
            )
            merged_ranges = list(existing.affected_ranges) + [
                r for r in rec.affected_ranges if r not in existing.affected_ranges
            ]
            chosen_cvss = existing.cvss or rec.cvss
            if existing.cvss and rec.cvss and rec.cvss.version > existing.cvss.version:
                chosen_cvss = rec.cvss

            by_key[primary] = existing.model_copy(
                update={
                    "aliases": merged_aliases,
                    "sources": merged_sources,
                    "cwe_ids": merged_cwes,
                    "references": merged_refs,
                    "required_conditions": merged_conditions,
                    "affected_ranges": merged_ranges,
                    "cvss": chosen_cvss,
                    "severity": chosen_cvss.severity if chosen_cvss else existing.severity,
                    "description": (
                        rec.description
                        if len(rec.description) > len(existing.description)
                        else existing.description
                    ),
                }
            )

        for ident in all_ids:
            alias_to_primary[ident] = primary

    return list(by_key.values())
