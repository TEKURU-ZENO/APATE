"""Phase 15: Cloud configuration & IAM / Kubernetes RBAC attack-graph analyzer."""

from __future__ import annotations

from typing import Any

from backend.graph.schema.models import EdgeType, GraphEdge, GraphNode, NodeType
from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


class CloudPolicyFinding(StrictModel):
    """Detected cloud IAM or Kubernetes RBAC misconfiguration."""

    principal: str
    provider: str
    cwe_id: str
    severity: Severity
    title: str
    evidence: str


class CloudIAMAttackGraphAnalyzer:
    """Offline static analyzer for AWS IAM JSON policies & K8s RBAC manifests (Phase 15)."""

    _HIGH_RISK_AWS_ACTIONS = {
        "iam:PassRole",
        "iam:AttachUserPolicy",
        "iam:CreatePolicyVersion",
        "sts:AssumeRole",
        "*",
    }

    def analyze_aws_iam_policy(
        self,
        *,
        principal: str,
        policy_doc: dict[str, Any],
    ) -> tuple[list[CloudPolicyFinding], list[GraphNode], list[GraphEdge]]:
        findings: list[CloudPolicyFinding] = []
        nodes: list[GraphNode] = [
            GraphNode(
                node_id=f"iam:{principal}",
                node_type=NodeType.IDENTITY_PRIVILEGE,
                label=f"IAM Principal: {principal}",
                trust_zone="cloud_iam",
                confidence=0.95,
            )
        ]
        edges: list[GraphEdge] = []

        statements = policy_doc.get("Statement") or []
        if isinstance(statements, dict):
            statements = [statements]

        for idx, stmt in enumerate(statements):
            if str(stmt.get("Effect", "")).lower() != "allow":
                continue
            raw_actions = stmt.get("Action", [])
            actions = [raw_actions] if isinstance(raw_actions, str) else list(raw_actions)
            raw_res = stmt.get("Resource", [])
            resources = [raw_res] if isinstance(raw_res, str) else list(raw_res)

            wildcard_res = "*" in resources
            risky = [a for a in actions if a in self._HIGH_RISK_AWS_ACTIONS or a.endswith(":*")]

            if "*" in actions and wildcard_res:
                vuln_id = f"cloud-vuln:{principal}:admin-{idx}"
                findings.append(
                    CloudPolicyFinding(
                        principal=principal,
                        provider="aws_iam",
                        cwe_id="CWE-269",
                        severity=Severity.CRITICAL,
                        title="Wildcard Administrative IAM Policy (Action:* on Resource:*)",
                        evidence=f"Statement[{idx}] grants Effect=Allow Action=* Resource=*",
                    )
                )
                nodes.append(
                    GraphNode(
                        node_id=vuln_id,
                        node_type=NodeType.VULNERABILITY,
                        label="CWE-269 Wildcard IAM Admin",
                        severity=Severity.CRITICAL,
                        trust_zone="cloud_iam",
                        confidence=0.98,
                    )
                )
                edges.append(
                    GraphEdge(
                        source_id=f"iam:{principal}",
                        target_id=vuln_id,
                        edge_type=EdgeType.GRANTS_PRIVILEGE,
                        confidence=0.98,
                    )
                )
            elif risky and wildcard_res:
                vuln_id = f"cloud-vuln:{principal}:privesc-{idx}"
                findings.append(
                    CloudPolicyFinding(
                        principal=principal,
                        provider="aws_iam",
                        cwe_id="CWE-269",
                        severity=Severity.HIGH,
                        title=f"Privilege-Escalation IAM Actions on Wildcard Resource: {risky}",
                        evidence=f"Statement[{idx}] allows {risky} on Resource='*'",
                    )
                )
                nodes.append(
                    GraphNode(
                        node_id=vuln_id,
                        node_type=NodeType.VULNERABILITY,
                        label=f"CWE-269 IAM PrivEsc ({risky[0]})",
                        severity=Severity.HIGH,
                        trust_zone="cloud_iam",
                        confidence=0.9,
                    )
                )
                edges.append(
                    GraphEdge(
                        source_id=f"iam:{principal}",
                        target_id=vuln_id,
                        edge_type=EdgeType.GRANTS_PRIVILEGE,
                        confidence=0.9,
                    )
                )
        return findings, nodes, edges

    def analyze_k8s_rbac_role(
        self, *, role_name: str, rules: list[dict[str, Any]]
    ) -> list[CloudPolicyFinding]:
        findings: list[CloudPolicyFinding] = []
        for idx, rule in enumerate(rules):
            verbs = set(rule.get("verbs") or [])
            resources = set(rule.get("resources") or [])
            if "*" in verbs and "*" in resources:
                findings.append(
                    CloudPolicyFinding(
                        principal=role_name,
                        provider="kubernetes_rbac",
                        cwe_id="CWE-250",
                        severity=Severity.CRITICAL,
                        title=f"Wildcard Kubernetes RBAC Role '{role_name}'",
                        evidence=f"Rule[{idx}] grants verbs=['*'] on resources=['*']",
                    )
                )
            elif "secrets" in resources and (verbs & {"get", "list", "*"}):
                findings.append(
                    CloudPolicyFinding(
                        principal=role_name,
                        provider="kubernetes_rbac",
                        cwe_id="CWE-522",
                        severity=Severity.HIGH,
                        title=f"Broad Secret Read Access in K8s Role '{role_name}'",
                        evidence=f"Rule[{idx}] permits {sorted(verbs)} on secrets",
                    )
                )
        return findings
