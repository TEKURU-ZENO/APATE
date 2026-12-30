"""Vulnerability-to-asset correlation, version verification, and FP classification (P4-13..19)."""

from __future__ import annotations

import re
from typing import Any

from packaging.version import InvalidVersion, Version
from pydantic import Field

from backend.agents.asset_intelligence import StructuredAssetRecord
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.intelligence.cve.models import AffectedVersionRange, NormalizedVulnerabilityRecord
from backend.intelligence.cwe.taxonomy import get_default_cwe_taxonomy
from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")


def is_version_affected(observed_version: str, affected: AffectedVersionRange) -> tuple[bool, str]:
    """Deterministically verify whether an observed version falls inside an affected range."""
    clean = observed_version.strip()
    if not clean:
        return False, "No concrete software version observed."

    if affected.exact_versions and clean in affected.exact_versions:
        return True, f"Observed version {clean} matches exact affected version list."

    try:
        obs_v = Version(clean)
    except InvalidVersion:
        return False, f"Observed version '{clean}' is non-standard; manual verification required."

    if affected.version_start_including:
        try:
            if obs_v < Version(affected.version_start_including):
                return (
                    False,
                    f"Observed version {clean} < vulnerable start "
                    f"{affected.version_start_including}.",
                )
        except InvalidVersion:
            pass

    if affected.version_start_excluding:
        try:
            if obs_v <= Version(affected.version_start_excluding):
                return (
                    False,
                    f"Observed version {clean} <= start_excluding "
                    f"{affected.version_start_excluding}.",
                )
        except InvalidVersion:
            pass

    if affected.version_end_excluding:
        try:
            if obs_v >= Version(affected.version_end_excluding):
                return (
                    False,
                    f"Observed version {clean} >= patched version "
                    f"{affected.version_end_excluding}.",
                )
        except InvalidVersion:
            pass

    if affected.version_end_including:
        try:
            if obs_v > Version(affected.version_end_including):
                return (
                    False,
                    f"Observed version {clean} > last affected {affected.version_end_including}.",
                )
        except InvalidVersion:
            pass

    has_bounds = any(
        [
            affected.version_start_including,
            affected.version_start_excluding,
            affected.version_end_including,
            affected.version_end_excluding,
            affected.exact_versions,
        ]
    )
    if not has_bounds:
        return False, "Advisory defines no explicit version bounds; version applicability unproven."

    return True, f"Observed version {clean} falls within affected range for '{affected.product}'."


class CorrelationAssessment(StrictModel):
    """Explainable applicability result with supporting and contradictory evidence (P4-17..19)."""

    canonical_id: str
    title: str
    asset_target: str
    matched_product: str
    observed_version: str = ""
    cwe_id: str | None = None
    category: str
    severity: Severity
    applicable: bool
    likely_false_positive: bool = False
    evidence_confidence: float = Field(..., ge=0.0, le=1.0)
    supporting_reasons: list[str] = Field(default_factory=list)
    contradictory_reasons: list[str] = Field(default_factory=list)
    evidence_requirements: list[str] = Field(default_factory=list)
    semantic_score: float = Field(default=0.0, ge=0.0, le=1.0)


class VulnerabilityCorrelationEngine:
    """Correlates structured asset inventory records against normalized vulnerability feeds."""

    def __init__(self, knowledge_store: VulnerabilityKnowledgeStore) -> None:
        self._store = knowledge_store
        self._taxonomy = get_default_cwe_taxonomy()

    def correlate_asset(
        self,
        asset: StructuredAssetRecord,
        *,
        min_semantic_score: float = 0.05,
    ) -> list[CorrelationAssessment]:
        """Match vulnerabilities to an asset by product/CPE, version range, and semantic overlap."""
        observed_products = self._extract_observed_products(asset)
        asset_tokens = self._tokenize_asset(asset)
        results: list[CorrelationAssessment] = []

        for record in self._store.all_records():
            matched_range = self._find_matching_range(observed_products, record)
            sem_score = self._semantic_similarity(asset_tokens, record)

            if matched_range is None and sem_score < min_semantic_score:
                continue

            supporting: list[str] = []
            contradictory: list[str] = []
            observed_ver = ""
            matched_product = matched_range.product if matched_range else "contextual_match"
            confidence = 0.45

            if matched_range is not None:
                obs_info = observed_products.get(matched_range.product.lower(), {})
                observed_ver = str(obs_info.get("version", ""))
                supporting.append(
                    f"Matched product '{matched_range.product}' via "
                    f"{obs_info.get('source', 'inventory')}."
                )
                confidence += 0.2

                if observed_ver:
                    in_range, ver_reason = is_version_affected(observed_ver, matched_range)
                    if in_range:
                        supporting.append(ver_reason)
                        confidence += 0.22
                    else:
                        contradictory.append(ver_reason)
                        confidence -= 0.35
                else:
                    contradictory.append(
                        f"Product '{matched_range.product}' detected without version banner."
                    )
                    confidence -= 0.1
            else:
                supporting.append(
                    f"Semantic overlap score={sem_score:.2f} (no exact CPE match)."
                )
                contradictory.append("No direct product/CPE match verified in asset inventory.")

            # Contextual network/exposure checks using CVSS metrics
            if record.cvss and not record.cvss.is_network_accessible and asset.ports_and_services:
                contradictory.append(
                    "CVSS attack vector is non-network (local/physical); remote exploit unproven."
                )
                confidence -= 0.15

            # Check required configuration prerequisites if declared
            for cond in record.required_conditions:
                if cond == "cors_wildcard" and not asset.security_signals.get("cors_wildcard"):
                    contradictory.append("Required 'cors_wildcard' condition not observed.")
                    confidence -= 0.25
                elif cond == "cors_wildcard" and asset.security_signals.get("cors_wildcard"):
                    supporting.append("Observed permissive Access-Control-Allow-Origin: * header.")
                    confidence += 0.15

            clamped_conf = round(max(0.05, min(0.95, confidence)), 3)
            likely_fp = bool(contradictory) and (
                any("patched version" in c or "vulnerable start" in c for c in contradictory)
                or clamped_conf < 0.35
            )
            applicable = not likely_fp and bool(supporting)

            cwe_id = record.cwe_ids[0] if record.cwe_ids else None
            ev_reqs = self._taxonomy.evidence_requirements_for(cwe_id)
            if not observed_ver and matched_range is not None:
                ev_reqs = ["confirm_exact_software_version", *ev_reqs]

            results.append(
                CorrelationAssessment(
                    canonical_id=record.canonical_id,
                    title=record.title,
                    asset_target=asset.address_or_hostname,
                    matched_product=matched_product,
                    observed_version=observed_ver,
                    cwe_id=cwe_id,
                    category=record.category.value,
                    severity=record.severity,
                    applicable=applicable,
                    likely_false_positive=likely_fp,
                    evidence_confidence=clamped_conf,
                    supporting_reasons=supporting,
                    contradictory_reasons=contradictory,
                    evidence_requirements=ev_reqs,
                    semantic_score=round(sem_score, 3),
                )
            )

        results.sort(key=lambda r: (r.applicable, r.evidence_confidence), reverse=True)
        return results

    @staticmethod
    def _extract_observed_products(asset: StructuredAssetRecord) -> dict[str, dict[str, Any]]:
        products: dict[str, dict[str, Any]] = {}
        for name, info in asset.version_evidence.items():
            products[name.lower()] = dict(info)
        for tech in asset.technology_stack:
            tname = str(tech.get("name", "")).lower()
            if tname and tname not in products:
                products[tname] = {
                    "version": str(tech.get("version", "")),
                    "source": str(tech.get("evidence_source", "technology_stack")),
                }
        for svc in asset.ports_and_services:
            prod = str(svc.get("product", "")).lower()
            if prod and prod not in products:
                products[prod] = {
                    "version": str(svc.get("version", "")),
                    "source": "service_banner",
                }
        return products

    @staticmethod
    def _find_matching_range(
        observed_products: dict[str, dict[str, Any]],
        record: NormalizedVulnerabilityRecord,
    ) -> AffectedVersionRange | None:
        for rng in record.affected_ranges:
            prod = rng.product.lower()
            if prod in observed_products:
                return rng
            for obs_name in observed_products:
                if prod and (prod in obs_name or obs_name in prod):
                    return rng
        return None

    @staticmethod
    def _tokenize_asset(asset: StructuredAssetRecord) -> set[str]:
        parts = [asset.address_or_hostname, asset.asset_type.value]
        for tech in asset.technology_stack:
            parts.append(str(tech.get("name", "")))
        for svc in asset.ports_and_services:
            parts.append(str(svc.get("service", "")))
            parts.append(str(svc.get("product", "")))
        return set(_TOKEN_RE.findall(" ".join(parts).lower()))

    @staticmethod
    def _semantic_similarity(
        asset_tokens: set[str], record: NormalizedVulnerabilityRecord
    ) -> float:
        doc_tokens = set(_TOKEN_RE.findall(f"{record.title} {record.description}".lower()))
        if not asset_tokens or not doc_tokens:
            return 0.0
        overlap = asset_tokens & doc_tokens
        return len(overlap) / max(len(asset_tokens), 1)
