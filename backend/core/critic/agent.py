"""Independent Critic / Verification Agent (P2-05, P2-20).

Unlike naive LLM-on-LLM review, the APATE Critic inspects deterministic evidence
references, validates CVE identifier syntax/presence, detects duplicate findings,
challenges inflated severity when supporting evidence is weak or contradicted,
and records structured DisagreementRecords for Orchestrator resolution.
"""

from __future__ import annotations

import re
import time

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentMessage,
    AgentProvenance,
    AgentRole,
    CriticVerdict,
    DisagreementRecord,
    HypothesisRecord,
    VerifiedFindingRecord,
    compute_canonical_hash,
)
from backend.schemas.domain import FindingStatus, Severity

_CVE_RE = re.compile(r"^CVE-(1999|20[0-2]\d)-\d{4,7}$")
_CWE_RE = re.compile(r"^CWE-\d{1,5}$")


class CriticAgent:
    """Independently inspects hypotheses against raw observations and deterministic rules."""

    def __init__(self, gateway: UnifiedModelGateway) -> None:
        self._gateway = gateway

    async def evaluate(
        self, state: AssessmentStateModel
    ) -> tuple[AssessmentStateModel, list[CriticVerdict]]:
        """Verify all unreviewed hypotheses and update findings & disagreements."""
        started = time.perf_counter()
        state.current_agent = AgentRole.CRITIC

        already_verified_ids = {f.hypothesis_id for f in state.verified_findings}
        known_evidence_ids = set(state.evidence_references) | {
            obs.observation_id for obs in state.observations
        }
        seen_signatures: set[tuple[str, str, str]] = {
            (f.asset_target.lower(), (f.cwe_id or "").upper(), f.title.strip().lower())
            for f in state.verified_findings
        }

        verdicts: list[CriticVerdict] = []
        tokens_used = 0
        model_id = self._gateway.resolve_route(AgentRole.CRITIC).model_id

        for hypothesis in state.vulnerability_hypotheses:
            if hypothesis.hypothesis_id in already_verified_ids:
                continue

            verdict = self._deterministic_review(
                hypothesis=hypothesis,
                known_evidence_ids=known_evidence_ids,
                seen_signatures=seen_signatures,
            )

            # Query independent Critic model for narrative audit trail
            resp = await self._gateway.invoke(
                ModelRequest(
                    agent_role=AgentRole.CRITIC,
                    prompt=f"Audit hypothesis '{hypothesis.title}' on {hypothesis.asset_target}",
                    context={
                        "hypothesis_id": hypothesis.hypothesis_id,
                        "issues": verdict.issues_detected,
                        "resulting_status": verdict.resulting_status.value,
                    },
                )
            )
            tokens_used += resp.total_tokens
            model_id = resp.model_id
            state.budget.tokens_used += resp.total_tokens

            hypothesis.status = verdict.resulting_status
            verdicts.append(verdict)

            if not verdict.approved:
                disagreement = DisagreementRecord(
                    hypothesis_id=hypothesis.hypothesis_id,
                    proposing_agent=hypothesis.proposed_by,
                    reason=verdict.rationale,
                    issues=verdict.issues_detected,
                    resolution=(
                        "rejected"
                        if verdict.resulting_status == FindingStatus.REJECTED
                        else "reinvestigate"
                    ),
                    resolved_by=AgentRole.CRITIC,
                )
                state.disagreements.append(disagreement)
                if disagreement.resolution == "reinvestigate" and state.planning_round < 2:
                    state.replan_requested = True

            finding = VerifiedFindingRecord(
                hypothesis_id=hypothesis.hypothesis_id,
                title=hypothesis.title,
                asset_target=hypothesis.asset_target,
                category=hypothesis.category,
                cwe_id=hypothesis.cwe_id,
                cve_ids=[c for c in hypothesis.cve_ids if _CVE_RE.match(c)],
                severity=verdict.adjusted_severity,
                evidence_confidence=verdict.adjusted_confidence,
                status=verdict.resulting_status,
                root_cause=hypothesis.rationale,
                evidence_refs=list(hypothesis.supporting_evidence_refs),
                contradictory_refs=list(hypothesis.contradictory_evidence_refs),
                critic_notes=verdict.rationale,
                provenance={
                    "proposed_by": hypothesis.proposed_by.value,
                    "reviewed_by": AgentRole.CRITIC.value,
                    "model_id": model_id,
                    "issues": verdict.issues_detected,
                },
            )
            state.verified_findings.append(finding)
            seen_signatures.add(
                (
                    finding.asset_target.lower(),
                    (finding.cwe_id or "").upper(),
                    finding.title.strip().lower(),
                )
            )

        if state.verified_findings:
            state.agent_confidence = round(
                sum(f.evidence_confidence for f in state.verified_findings)
                / len(state.verified_findings),
                3,
            )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        state.provenance_log.append(
            AgentProvenance(
                agent_id="critic-verifier",
                agent_role=AgentRole.CRITIC,
                model_id=model_id,
                prompt_version="critic-v1",
                input_sha256=compute_canonical_hash(
                    [h.hypothesis_id for h in state.vulnerability_hypotheses]
                ),
                output_sha256=compute_canonical_hash([v.model_dump(mode="json") for v in verdicts]),
                tokens_used=tokens_used,
                duration_ms=duration_ms,
            )
        )
        state.messages.append(
            AgentMessage(
                sender=AgentRole.CRITIC,
                recipient=AgentRole.MASTER_ORCHESTRATOR,
                message_type="critic_verdicts",
                payload={
                    "reviewed_count": len(verdicts),
                    "rejected_count": sum(
                        1 for v in verdicts if v.resulting_status == FindingStatus.REJECTED
                    ),
                    "inconclusive_count": sum(
                        1 for v in verdicts if v.resulting_status == FindingStatus.INCONCLUSIVE
                    ),
                },
            )
        )
        return state, verdicts

    def _deterministic_review(
        self,
        *,
        hypothesis: HypothesisRecord,
        known_evidence_ids: set[str],
        seen_signatures: set[tuple[str, str, str]],
    ) -> CriticVerdict:
        issues: list[str] = []
        severity = hypothesis.proposed_severity
        confidence = hypothesis.evidence_confidence

        # 1. Duplicate detection
        sig = (
            hypothesis.asset_target.lower(),
            (hypothesis.cwe_id or "").upper(),
            hypothesis.title.strip().lower(),
        )
        if sig in seen_signatures:
            issues.append("Duplicate finding already recorded for same asset and weakness.")
            return CriticVerdict(
                hypothesis_id=hypothesis.hypothesis_id,
                approved=False,
                resulting_status=FindingStatus.REJECTED,
                adjusted_severity=Severity.INFORMATIONAL,
                adjusted_confidence=0.0,
                issues_detected=issues,
                rationale="Rejected as duplicate of an existing verified/reviewed finding.",
            )

        # 2. Hallucinated CVE / malformed CWE check
        invalid_cves = [cve for cve in hypothesis.cve_ids if not _CVE_RE.match(cve)]
        if invalid_cves:
            issues.append(f"Hallucinated or malformed CVE identifier(s): {invalid_cves}")
        if hypothesis.cwe_id and not _CWE_RE.match(hypothesis.cwe_id):
            issues.append(f"Malformed CWE identifier: {hypothesis.cwe_id}")

        # 3. Evidence completeness & ground-truth receipt check
        missing_refs = [
            ref for ref in hypothesis.supporting_evidence_refs if ref not in known_evidence_ids
        ]
        if not hypothesis.supporting_evidence_refs:
            issues.append("Zero supporting evidence references provided.")
        elif missing_refs:
            issues.append(
                f"Referenced evidence IDs not present in assessment state: {missing_refs}"
            )

        # 4. Contradictory evidence penalty
        if hypothesis.contradictory_evidence_refs:
            issues.append(
                f"{len(hypothesis.contradictory_evidence_refs)} contradictory observation(s) "
                "detected."
            )
            confidence = max(0.1, round(confidence - 0.35, 3))

        # 5. Severity inflation challenge when confidence is low
        if severity in {Severity.CRITICAL, Severity.HIGH} and confidence < 0.65:
            issues.append(
                f"Severity '{severity.value}' challenged due to low evidence confidence "
                f"({confidence})."
            )
            severity = Severity.MEDIUM

        # Decide final lifecycle status
        if invalid_cves or not hypothesis.supporting_evidence_refs or missing_refs:
            return CriticVerdict(
                hypothesis_id=hypothesis.hypothesis_id,
                approved=False,
                resulting_status=FindingStatus.REJECTED,
                adjusted_severity=Severity.INFORMATIONAL,
                adjusted_confidence=min(confidence, 0.2),
                issues_detected=issues,
                rationale="; ".join(issues),
            )

        if hypothesis.contradictory_evidence_refs or confidence < 0.55:
            return CriticVerdict(
                hypothesis_id=hypothesis.hypothesis_id,
                approved=False,
                resulting_status=FindingStatus.INCONCLUSIVE,
                adjusted_severity=severity,
                adjusted_confidence=confidence,
                issues_detected=issues,
                rationale=(
                    "; ".join(issues)
                    if issues
                    else "Insufficient confidence; needs validation."
                ),
            )

        # Evidence-backed candidate ready for Phase 6 controlled validation
        return CriticVerdict(
            hypothesis_id=hypothesis.hypothesis_id,
            approved=True,
            resulting_status=FindingStatus.UNDER_INVESTIGATION,
            adjusted_severity=severity,
            adjusted_confidence=confidence,
            issues_detected=issues,
            rationale=(
                "Evidence references verified; promoted to under_investigation for validation."
            ),
        )
