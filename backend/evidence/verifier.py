"""Independent Verification Pipeline: FSM, Calibration, Dedup, & FP Gate (P7-08..14)."""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from backend.core.state.contracts import VerifiedFindingRecord
from backend.evidence.store import EvidenceObjectStore
from backend.schemas.common import StrictModel
from backend.schemas.domain import FindingStatus, Severity

_CVE_RE = re.compile(r"^CVE-(1999|20[0-2]\d)-\d{4,7}$")

# Strict finding lifecycle transitions enforced by P7-14
_ALLOWED_FINDING_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.HYPOTHESIZED: {
        FindingStatus.UNDER_INVESTIGATION,
        FindingStatus.REJECTED,
        FindingStatus.INCONCLUSIVE,
    },
    FindingStatus.UNDER_INVESTIGATION: {
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
        FindingStatus.INCONCLUSIVE,
    },
    FindingStatus.INCONCLUSIVE: {
        FindingStatus.UNDER_INVESTIGATION,
        FindingStatus.VALIDATED,
        FindingStatus.REJECTED,
    },
    FindingStatus.VALIDATED: {FindingStatus.REJECTED},  # Only if counter-evidence refutes later
    FindingStatus.REJECTED: set(),
}


class InvalidFindingTransitionError(ValueError):
    """Raised when attempting an illegal finding status transition."""


class FindingStateMachine:
    """Enforces Hypothesized -> Under Investigation -> Validated | Rejected | Inconclusive."""

    @staticmethod
    def transition(
        finding: VerifiedFindingRecord,
        target: FindingStatus,
        *,
        has_verified_validation_receipt: bool = False,
    ) -> VerifiedFindingRecord:
        if finding.status == target:
            return finding
        if target not in _ALLOWED_FINDING_TRANSITIONS[finding.status]:
            raise InvalidFindingTransitionError(
                f"Illegal finding state transition: {finding.status.value} -> {target.value}"
            )
        if target == FindingStatus.VALIDATED and not has_verified_validation_receipt:
            raise InvalidFindingTransitionError(
                "Cannot promote finding to VALIDATED without verified validation evidence receipt."
            )
        finding.status = target
        return finding


class EvidenceConfidenceCalibrator:
    """Calibrates evidence confidence strictly separately from exploitation probability (P7-10)."""

    @staticmethod
    def calibrate(
        *,
        verified_evidence_count: int,
        has_reproducible_validation: bool,
        contradictory_evidence_count: int,
        corroborating_agents: int = 1,
    ) -> float:
        if verified_evidence_count == 0:
            return 0.05
        score = 0.35
        score += min(0.25, 0.12 * verified_evidence_count)
        score += min(0.12, 0.06 * max(0, corroborating_agents - 1))
        if has_reproducible_validation:
            score += 0.25
        score -= min(0.65, 0.28 * contradictory_evidence_count)
        return round(max(0.05, min(0.99, score)), 3)


class DuplicateFindingMerger:
    """Detects and merges cross-agent duplicate findings while preserving all evidence (P7-09)."""

    @staticmethod
    def deduplicate(
        findings: list[VerifiedFindingRecord],
    ) -> tuple[list[VerifiedFindingRecord], int]:
        merged_by_sig: dict[tuple[str, str, str], VerifiedFindingRecord] = {}
        duplicates_merged = 0

        for finding in findings:
            cve_key = ",".join(sorted(finding.cve_ids))
            sig = (
                finding.asset_target.strip().lower(),
                (finding.cwe_id or cve_key or finding.category).upper(),
                cve_key or finding.title.strip().lower()[:48],
            )
            existing = merged_by_sig.get(sig)
            if existing is None:
                merged_by_sig[sig] = finding.model_copy(deep=True)
            else:
                duplicates_merged += 1
                existing.evidence_refs = sorted(
                    set(existing.evidence_refs) | set(finding.evidence_refs)
                )
                existing.contradictory_refs = sorted(
                    set(existing.contradictory_refs) | set(finding.contradictory_refs)
                )
                existing.cve_ids = sorted(set(existing.cve_ids) | set(finding.cve_ids))
                if finding.evidence_confidence > existing.evidence_confidence:
                    existing.evidence_confidence = finding.evidence_confidence
                if finding.status == FindingStatus.VALIDATED:
                    existing.status = FindingStatus.VALIDATED

        return list(merged_by_sig.values()), duplicates_merged


class VerificationDecision(StrictModel):
    """Audit-ready verdict emitted by the IndependentVerificationPipeline."""

    finding_id: str
    previous_status: FindingStatus
    final_status: FindingStatus
    calibrated_confidence: float = Field(..., ge=0.0, le=1.0)
    verified_receipt_ids: list[str] = Field(default_factory=list)
    rejected_as_false_positive: bool = False
    issues: list[str] = Field(default_factory=list)
    rationale: str


class IndependentVerificationPipeline:
    """Deterministic + evidence-backed verification gate for all reported findings (P7-08..14)."""

    def __init__(
        self,
        *,
        evidence_store: EvidenceObjectStore,
        known_cve_ids: set[str] | None = None,
    ) -> None:
        self._store = evidence_store
        self._known_cves = {c.upper() for c in known_cve_ids} if known_cve_ids else None

    def verify_findings(
        self,
        findings: list[VerifiedFindingRecord],
    ) -> tuple[list[VerifiedFindingRecord], list[VerificationDecision]]:
        """Deduplicate, verify receipts/CVEs, resolve contradictions, calibrate, and gate FSM."""
        deduped, _merged_count = DuplicateFindingMerger.deduplicate(findings)
        decisions: list[VerificationDecision] = []

        for finding in deduped:
            prev_status = finding.status
            issues: list[str] = []

            # 1. Hallucinated CVE detection (syntax + optional knowledge-base membership) (P7-11)
            bad_cves: list[str] = []
            for cve in finding.cve_ids:
                upper = cve.upper()
                if not _CVE_RE.match(upper) or (
                    self._known_cves is not None and upper not in self._known_cves
                ):
                    bad_cves.append(cve)
            if bad_cves:
                issues.append(f"Hallucinated or unverified CVE(s): {bad_cves}")

            # 2. Cryptographic evidence receipt verification (P7-05, P7-11)
            verified_refs: list[str] = []
            has_validation_receipt = False
            for ref in finding.evidence_refs:
                if self._store.verify_object_integrity(ref):
                    verified_refs.append(ref)
                    obj = self._store.get(ref)
                    if (
                        obj
                        and obj.evidence_type == "controlled_validation_result"
                        and obj.normalized_record.get("final_outcome") == "validated"
                        and obj.normalized_record.get("reproducible")
                    ):
                        has_validation_receipt = True
                else:
                    issues.append(
                        f"Evidence reference '{ref}' missing or failed SHA-256 integrity."
                    )

            if not verified_refs:
                issues.append("No integrity-verified supporting evidence found.")

            # 3. Contradictory evidence resolution (P7-12)
            contra_count = len(finding.contradictory_refs)
            if contra_count > 0:
                issues.append(f"{contra_count} contradictory evidence signal(s) unresolved.")

            calibrated = EvidenceConfidenceCalibrator.calibrate(
                verified_evidence_count=len(verified_refs),
                has_reproducible_validation=has_validation_receipt,
                contradictory_evidence_count=contra_count,
            )
            finding.evidence_confidence = calibrated

            # 4. Automated false-positive rejection & strict FSM enforcement (P7-13, P7-14)
            rejected_fp = False
            if bad_cves or not verified_refs:
                rejected_fp = True
                target_status = FindingStatus.REJECTED
                finding.severity = Severity.INFORMATIONAL
            elif contra_count > 0 and not has_validation_receipt:
                target_status = FindingStatus.INCONCLUSIVE
            elif has_validation_receipt:
                target_status = FindingStatus.VALIDATED
            else:
                target_status = (
                    FindingStatus.UNDER_INVESTIGATION
                    if finding.status == FindingStatus.HYPOTHESIZED
                    else finding.status
                )
                if target_status == FindingStatus.VALIDATED:
                    # Downgrade unbacked VALIDATED claim lacking reproducible validation receipt
                    issues.append(
                        "Downgraded from VALIDATED to UNDER_INVESTIGATION: "
                        "missing validation receipt."
                    )
                    target_status = FindingStatus.UNDER_INVESTIGATION
                    finding.status = FindingStatus.UNDER_INVESTIGATION

            if finding.status != target_status:
                if (
                    finding.status == FindingStatus.HYPOTHESIZED
                    and target_status == FindingStatus.VALIDATED
                ):
                    FindingStateMachine.transition(finding, FindingStatus.UNDER_INVESTIGATION)
                FindingStateMachine.transition(
                    finding,
                    target_status,
                    has_verified_validation_receipt=has_validation_receipt,
                )

            rationale = (
                "; ".join(issues)
                if issues
                else f"Verified against {len(verified_refs)} integrity-checked artifact(s)."
            )
            finding.critic_notes = rationale
            finding.provenance = {
                **finding.provenance,
                "independent_verification": {
                    "verified_receipts": verified_refs,
                    "calibrated_confidence": calibrated,
                    "rejected_as_fp": rejected_fp,
                },
            }

            decisions.append(
                VerificationDecision(
                    finding_id=finding.finding_id,
                    previous_status=prev_status,
                    final_status=finding.status,
                    calibrated_confidence=calibrated,
                    verified_receipt_ids=verified_refs,
                    rejected_as_false_positive=rejected_fp,
                    issues=issues,
                    rationale=rationale,
                )
            )

        return deduped, decisions

    def summarize(self, decisions: list[VerificationDecision]) -> dict[str, Any]:
        return {
            "total_reviewed": len(decisions),
            "validated": sum(1 for d in decisions if d.final_status == FindingStatus.VALIDATED),
            "rejected_fp": sum(1 for d in decisions if d.rejected_as_false_positive),
            "inconclusive": sum(
                1 for d in decisions if d.final_status == FindingStatus.INCONCLUSIVE
            ),
        }
