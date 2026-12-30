"""Deterministic report assembly pipeline turning state & evidence into reports (P9-01..10)."""

from __future__ import annotations

from backend.agents.impact_assessment.agent import ImpactAssessmentAgent, ImpactReport
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import VerifiedFindingRecord
from backend.graph.schema.models import AttackGraphSnapshot
from backend.reporting.models import (
    AssessmentReport,
    ExecutiveSummary,
    ProofOfConceptBundle,
    TechnicalFindingCard,
    TimelineEntry,
)
from backend.schemas.domain import FindingStatus, Severity
from backend.validation_lab.test_cases.contracts import ReproducibilityReport

_DEFAULT_CVSS: dict[Severity, float] = {
    Severity.CRITICAL: 9.4,
    Severity.HIGH: 7.8,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 3.1,
    Severity.INFORMATIONAL: 0.0,
}

_REMEDIATION_BY_CATEGORY: dict[str, str] = {
    "injection": (
        "Enforce parameterized queries/prepared statements, strict server-side input validation, "
        "and contextual output encoding."
    ),
    "broken_access_control": (
        "Enforce deny-by-default server-side authorization checks on every object/endpoint and "
        "verify principal ownership before returning protected resources."
    ),
    "authentication_weaknesses": (
        "Rotate default credentials, enforce strong cryptographic JWT/session validation, and "
        "implement MFA and secure session rotation."
    ),
    "security_misconfiguration": (
        "Restrict CORS Access-Control-Allow-Origin to explicit trusted origins, remove verbose "
        "version banners, and deploy CSP, HSTS, X-Frame-Options, and X-Content-Type-Options."
    ),
    "insecure_deserialization": (
        "Avoid deserializing untrusted binary/object streams; migrate to strict schema-validated "
        "JSON payloads with type allowlists."
    ),
    "cryptographic_weaknesses": (
        "Enforce TLS 1.2+/1.3 with strong AEAD ciphers and HSTS across all HTTP endpoints."
    ),
    "dependency_vulnerabilities": (
        "Upgrade affected third-party packages to patched versions and enforce automated SBOM/SCA "
        "gates in CI."
    ),
    "container_configuration_weaknesses": (
        "Run containers as non-root with dropped capabilities, read-only rootfs, and disable "
        "unauthenticated Docker API sockets."
    ),
    "network_service_exposure": (
        "Bind internal datastores to private segmented networks, enforce strong authentication, "
        "and restrict ingress via firewall allowlists."
    ),
}


class ReportGenerator:
    """Assembles canonical, provenance-backed AssessmentReport objects."""

    @classmethod
    def generate(
        cls,
        *,
        state: AssessmentStateModel,
        assessment_name: str,
        graph_snapshot: AttackGraphSnapshot | None = None,
        validation_reports: list[ReproducibilityReport] | None = None,
        impact_reports: list[ImpactReport] | None = None,
    ) -> AssessmentReport:
        val_by_finding = {r.finding_id: r for r in (validation_reports or [])}
        impact_by_finding = {r.finding_id: r for r in (impact_reports or [])}

        cards: list[TechnicalFindingCard] = []
        inconclusive_notes: list[str] = []
        severity_counts: dict[str, int] = {s.value: 0 for s in Severity}
        validated_count = 0
        inconclusive_count = 0
        rejected_count = 0

        for finding in state.verified_findings:
            if finding.status == FindingStatus.REJECTED:
                rejected_count += 1
                continue

            if finding.status == FindingStatus.VALIDATED:
                validated_count += 1
            elif finding.status == FindingStatus.INCONCLUSIVE:
                inconclusive_count += 1
                inconclusive_notes.append(
                    f"{finding.title} ({finding.asset_target}): {finding.critic_notes}"
                )

            severity_counts[finding.severity.value] += 1
            cards.append(
                cls._build_finding_card(
                    finding,
                    val_by_finding.get(finding.finding_id),
                    impact_by_finding.get(finding.finding_id)
                    or ImpactAssessmentAgent.assess_finding(finding),
                )
            )

        cards.sort(
            key=lambda c: (c.status == FindingStatus.VALIDATED, c.contextual_cvss_score),
            reverse=True,
        )

        overall_risk = cls._compute_overall_risk(cards)
        path_narratives = (
            [p.explanation for p in graph_snapshot.ranked_paths[:5]] if graph_snapshot else []
        )

        exec_summary = ExecutiveSummary(
            assessment_name=assessment_name,
            operating_mode=state.operating_mode.value,
            overall_risk_rating=overall_risk,
            total_assets_discovered=len(state.asset_inventory),
            validated_findings_count=validated_count,
            inconclusive_findings_count=inconclusive_count,
            rejected_false_positives_count=rejected_count,
            severity_breakdown=severity_counts,
            key_attack_paths=path_narratives[:3],
            narrative=(
                f"APATE assessed {len(state.asset_inventory)} authorized asset(s) in "
                f"'{state.operating_mode.value}' mode, producing {validated_count} reproducibly "
                f"validated finding(s), {inconclusive_count} inconclusive item(s), and filtering "
                f"{rejected_count} false positive(s) via independent Critic verification."
            ),
        )

        timeline = [
            TimelineEntry(
                timestamp=msg.timestamp,
                actor=msg.sender.value,
                event_type=msg.message_type,
                summary=f"{msg.sender.value} -> {msg.recipient.value}: {msg.message_type}",
            )
            for msg in sorted(state.messages, key=lambda m: m.timestamp)
        ]

        limitations = [
            "All discovery and validation actions were constrained to the authorized scope.",
            "Validation adapters are non-destructive; post-exploitation/persistence is excluded.",
            (
                f"Budget usage: {state.budget.steps_executed}/{state.budget.max_steps} steps, "
                f"{state.budget.tool_calls_executed}/{state.budget.max_tool_calls} tool calls."
            ),
        ]

        affected_assets = [
            {"asset_key": key, **data} for key, data in sorted(state.asset_inventory.items())
        ]

        return AssessmentReport(
            assessment_id=state.assessment_id,
            executive_summary=exec_summary,
            affected_assets=affected_assets,
            technical_findings=cards,
            attack_path_narratives=path_narratives,
            limitations_and_assumptions=limitations,
            inconclusive_disclosures=inconclusive_notes,
            timeline=timeline,
        )

    @staticmethod
    def _build_finding_card(
        finding: VerifiedFindingRecord,
        val_report: ReproducibilityReport | None,
        impact: ImpactReport,
    ) -> TechnicalFindingCard:
        base_cvss = _DEFAULT_CVSS[finding.severity]
        # Contextual adjustment: reproducibly validated findings carry full score;
        # unvalidated/theoretical items keep conservative contextual score
        contextual_cvss = (
            base_cvss if finding.status == FindingStatus.VALIDATED else round(base_cvss * 0.85, 1)
        )
        poc = ProofOfConceptBundle(
            test_case_id=val_report.test_case_id if val_report else "observation_only",
            reproducible=val_report.reproducible if val_report else False,
            runs_executed=val_report.runs_executed if val_report else 0,
            evidence_refs=list(finding.evidence_refs),
            evidence_hashes=list(val_report.evidence_hashes) if val_report else [],
            reproduction_steps=[
                f"Target authorized asset '{finding.asset_target}' inside isolated lab snapshot.",
                f"Execute non-destructive test contract '{val_report.test_case_id}'."
                if val_report
                else "Inspect supporting observation receipts and verify configuration manually.",
            ],
        )
        remediation = finding.remediation or _REMEDIATION_BY_CATEGORY.get(
            finding.category,
            "Apply least-privilege hardening, patch affected software, and re-verify.",
        )
        validation_summary = (
            f"{val_report.final_outcome.value} "
            f"({val_report.consistent_runs}/{val_report.runs_executed} reproducible runs)"
            if val_report
            else f"{finding.status.value} (no lab PoC executed)"
        )
        return TechnicalFindingCard(
            finding_id=finding.finding_id,
            title=finding.title,
            asset=finding.asset_target,
            classification={
                "cwe_id": finding.cwe_id,
                "cve_ids": finding.cve_ids,
                "category": finding.category,
            },
            severity=finding.severity,
            contextual_cvss_score=contextual_cvss,
            evidence_confidence=finding.evidence_confidence,
            status=finding.status,
            root_cause=finding.root_cause or finding.critic_notes,
            evidence=poc,
            validation_outcome=validation_summary,
            impact=(
                f"{impact.demonstrated_impact} Theoretical scope: {impact.theoretical_impact} "
                f"(CIA: C={impact.confidentiality_impact}, I={impact.integrity_impact}, "
                f"A={impact.availability_impact})"
            ),
            remediation=remediation,
            provenance=finding.provenance,
        )

    @staticmethod
    def _compute_overall_risk(cards: list[TechnicalFindingCard]) -> Severity:
        order = [
            Severity.CRITICAL,
            Severity.HIGH,
            Severity.MEDIUM,
            Severity.LOW,
            Severity.INFORMATIONAL,
        ]
        present = {c.severity for c in cards}
        for sev in order:
            if sev in present:
                return sev
        return Severity.INFORMATIONAL
