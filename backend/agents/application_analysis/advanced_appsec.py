"""Phase 14: Advanced Application Security — multi-step workflow & authorization-matrix analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


@dataclass(frozen=True)
class EndpointAccessObservation:
    """Observed authorization response for a principal accessing an application workflow step."""

    endpoint: str
    method: str
    workflow_stage: int
    principal_role: str
    required_role: str
    http_status: int
    object_owner: str = ""
    principal_id: str = ""


class BusinessLogicFinding(StrictModel):
    """Structured multi-step application weakness hypothesis with explicit evidence."""

    title: str
    cwe_id: str
    severity: Severity
    endpoint: str
    rationale: str
    evidence_summary: list[str]


class MultiStepAppSecAnalyzer:
    """Detects broken workflow order, horizontal BOLA, and role-matrix inconsistencies."""

    _ROLE_RANK = {"anonymous": 0, "user": 1, "support": 2, "admin": 3}

    def analyze_access_matrix(
        self, observations: list[EndpointAccessObservation]
    ) -> list[BusinessLogicFinding]:
        findings: list[BusinessLogicFinding] = []
        completed_stages_by_principal: dict[str, set[int]] = {}

        for obs in observations:
            allowed = 200 <= obs.http_status < 300
            if not allowed:
                continue

            actor_rank = self._ROLE_RANK.get(obs.principal_role.lower(), 0)
            req_rank = self._ROLE_RANK.get(obs.required_role.lower(), 3)

            # 1. Vertical Broken Function-Level Authorization (CWE-285 / CWE-862)
            if actor_rank < req_rank:
                findings.append(
                    BusinessLogicFinding(
                        title=f"Broken Function-Level Authorization on {obs.method} {obs.endpoint}",
                        cwe_id="CWE-862",
                        severity=Severity.HIGH,
                        endpoint=obs.endpoint,
                        rationale=(
                            f"Principal role '{obs.principal_role}' succeeded (HTTP "
                            f"{obs.http_status}) on endpoint requiring '{obs.required_role}'."
                        ),
                        evidence_summary=[
                            f"{obs.method} {obs.endpoint} -> HTTP {obs.http_status} "
                            f"as {obs.principal_role}"
                        ],
                    )
                )

            # 2. Horizontal BOLA / IDOR (CWE-639)
            if (
                obs.object_owner
                and obs.principal_id
                and obs.object_owner != obs.principal_id
                and actor_rank < self._ROLE_RANK["admin"]
            ):
                findings.append(
                    BusinessLogicFinding(
                        title=f"Horizontal Object Authorization Bypass (BOLA) on {obs.endpoint}",
                        cwe_id="CWE-639",
                        severity=Severity.HIGH,
                        endpoint=obs.endpoint,
                        rationale=(
                            f"Non-admin principal '{obs.principal_id}' accessed object owned by "
                            f"'{obs.object_owner}'."
                        ),
                        evidence_summary=[
                            f"owner={obs.object_owner}, caller={obs.principal_id}, "
                            f"status={obs.http_status}"
                        ],
                    )
                )

            # 3. Multi-Step Workflow Bypass (CWE-841: skipped prerequisite workflow stage)
            actor_key = obs.principal_id or obs.principal_role
            seen = completed_stages_by_principal.setdefault(actor_key, set())
            if obs.workflow_stage > 1 and (obs.workflow_stage - 1) not in seen:
                findings.append(
                    BusinessLogicFinding(
                        title=(
                            f"Workflow Step-Bypass on {obs.endpoint} "
                            f"(Stage {obs.workflow_stage})"
                        ),
                        cwe_id="CWE-841",
                        severity=Severity.MEDIUM,
                        endpoint=obs.endpoint,
                        rationale=(
                            f"Workflow stage {obs.workflow_stage} succeeded without completing "
                            f"prerequisite stage {obs.workflow_stage - 1}."
                        ),
                        evidence_summary=[
                            f"Completed stages prior: {sorted(seen) or 'none'}; "
                            f"reached stage {obs.workflow_stage} (HTTP {obs.http_status})"
                        ],
                    )
                )
            seen.add(obs.workflow_stage)

        return findings
