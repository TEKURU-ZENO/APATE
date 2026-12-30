"""Incremental attack graph construction, dynamic updates, and invariant checks (P5-08..10)."""

from __future__ import annotations

import uuid
from typing import Any

from backend.core.state.assessment_state import AssessmentStateModel
from backend.graph.schema.models import (
    AttackGraphSnapshot,
    EdgeType,
    GraphEdge,
    GraphNode,
    NodeType,
)
from backend.schemas.domain import FindingStatus, Severity

_PRIVILEGE_BY_CATEGORY: dict[str, tuple[str, str, Severity]] = {
    "broken_access_control": (
        "priv:unauthorized_resource_access",
        "Unauthorized Application Resource Access",
        Severity.HIGH,
    ),
    "authentication_weaknesses": (
        "priv:authenticated_session",
        "Bypassed / Weak Authenticated Session",
        Severity.HIGH,
    ),
    "injection": (
        "priv:arbitrary_query_or_exec",
        "Data Store / Execution Context Manipulation",
        Severity.CRITICAL,
    ),
    "insecure_deserialization": (
        "priv:server_code_execution",
        "Server-Side Execution Privilege",
        Severity.CRITICAL,
    ),
    "network_service_exposure": (
        "priv:internal_datastore_access",
        "Direct Internal Service / Datastore Access",
        Severity.HIGH,
    ),
    "container_configuration_weaknesses": (
        "priv:container_host_control",
        "Elevated Container / Host Control",
        Severity.CRITICAL,
    ),
    "dependency_vulnerabilities": (
        "priv:component_compromise",
        "Vulnerable Runtime Component Exploitation",
        Severity.HIGH,
    ),
    "security_misconfiguration": (
        "priv:client_or_config_exposure",
        "Cross-Origin / Configuration Exposure",
        Severity.MEDIUM,
    ),
    "cryptographic_weaknesses": (
        "priv:cleartext_interception",
        "Cleartext Traffic Interception Surface",
        Severity.MEDIUM,
    ),
}


class AttackGraphBuilder:
    """Constructs, dynamically updates, and validates consistency of typed attack graphs."""

    def __init__(self, assessment_id: uuid.UUID) -> None:
        self.assessment_id = assessment_id
        self._nodes: dict[str, GraphNode] = {}
        self._edges: dict[tuple[str, str, EdgeType], GraphEdge] = {}

        # Anchor external/lab entry trust boundary
        self.upsert_node(
            GraphNode(
                node_id="boundary:entry",
                node_type=NodeType.TRUST_BOUNDARY,
                label="Authorized Assessment Entry Boundary",
                trust_zone="entry",
                confidence=1.0,
                validated=True,
            )
        )

    def upsert_node(self, node: GraphNode) -> GraphNode:
        self._nodes[node.node_id] = node
        return node

    def upsert_edge(self, edge: GraphEdge) -> GraphEdge:
        if edge.source_id == edge.target_id:
            raise ValueError(f"Self-loop edge rejected on node '{edge.source_id}'.")
        key = (edge.source_id, edge.target_id, edge.edge_type)
        self._edges[key] = edge
        return edge

    def build_from_assessment_state(self, state: AssessmentStateModel) -> AttackGraphSnapshot:
        """Incrementally populate nodes and edges from AssessmentStateModel (P5-08)."""
        # 1. Asset nodes + entry reachability edges
        for asset_key, asset_data in state.asset_inventory.items():
            asset_id = f"asset:{asset_key.lower()}"
            asset_type = str(asset_data.get("asset_type", "host"))
            confidence = float(asset_data.get("confidence", 0.7))
            self.upsert_node(
                GraphNode(
                    node_id=asset_id,
                    node_type=NodeType.ASSET,
                    label=f"{asset_key} ({asset_type})",
                    confidence=min(1.0, max(0.0, confidence)),
                    trust_zone=(
                        "dmz_lab"
                        if asset_type in {"web_application", "api_service"}
                        else "internal_lab"
                    ),
                    attributes=dict(asset_data),
                )
            )
            self.upsert_edge(
                GraphEdge(
                    source_id="boundary:entry",
                    target_id=asset_id,
                    edge_type=EdgeType.REACHES,
                    confidence=min(1.0, max(0.3, confidence)),
                    weight=1.0,
                )
            )

        # 2. Vulnerability / finding nodes, evidence nodes, and privilege impact nodes
        findings = list(state.verified_findings)
        for finding in findings:
            asset_node_id = f"asset:{finding.asset_target.lower()}"
            if asset_node_id not in self._nodes:
                self.upsert_node(
                    GraphNode(
                        node_id=asset_node_id,
                        node_type=NodeType.ASSET,
                        label=finding.asset_target,
                        confidence=0.6,
                    )
                )
                self.upsert_edge(
                    GraphEdge(
                        source_id="boundary:entry",
                        target_id=asset_node_id,
                        edge_type=EdgeType.REACHES,
                        confidence=0.6,
                    )
                )

            vuln_node_id = f"vuln:{finding.finding_id}"
            is_refuted = finding.status == FindingStatus.REJECTED
            is_validated = finding.status == FindingStatus.VALIDATED
            self.upsert_node(
                GraphNode(
                    node_id=vuln_node_id,
                    node_type=NodeType.VULNERABILITY,
                    label=finding.title,
                    severity=finding.severity,
                    confidence=finding.evidence_confidence,
                    validated=is_validated,
                    refuted=is_refuted,
                    attributes={
                        "cwe_id": finding.cwe_id,
                        "cve_ids": finding.cve_ids,
                        "category": finding.category,
                        "status": finding.status.value,
                    },
                )
            )
            self.upsert_edge(
                GraphEdge(
                    source_id=asset_node_id,
                    target_id=vuln_node_id,
                    edge_type=EdgeType.HAS_VULNERABILITY,
                    confidence=finding.evidence_confidence,
                    evidence_refs=list(finding.evidence_refs),
                    contradictory_refs=list(finding.contradictory_refs),
                )
            )

            # Link evidence provenance edges
            for ev_ref in finding.evidence_refs:
                ev_node_id = f"evidence:{ev_ref}"
                self.upsert_node(
                    GraphNode(
                        node_id=ev_node_id,
                        node_type=NodeType.EVIDENCE,
                        label=f"Evidence {ev_ref[:12]}",
                        confidence=1.0,
                        validated=True,
                    )
                )
                self.upsert_edge(
                    GraphEdge(
                        source_id=vuln_node_id,
                        target_id=ev_node_id,
                        edge_type=EdgeType.SUPPORTED_BY,
                        confidence=1.0,
                        evidence_refs=[ev_ref],
                    )
                )

            # Skip privilege escalation edges for Critic-rejected findings
            if is_refuted:
                continue

            priv_id, priv_label, priv_sev = _PRIVILEGE_BY_CATEGORY.get(
                finding.category,
                ("priv:security_impact", "Security Impact Surface", finding.severity),
            )
            target_priv_id = f"{priv_id}:{finding.asset_target.lower()}"
            self.upsert_node(
                GraphNode(
                    node_id=target_priv_id,
                    node_type=NodeType.IDENTITY_PRIVILEGE,
                    label=f"{priv_label} ({finding.asset_target})",
                    severity=priv_sev,
                    confidence=finding.evidence_confidence,
                    trust_zone="privileged_lab",
                )
            )
            self.upsert_edge(
                GraphEdge(
                    source_id=vuln_node_id,
                    target_id=target_priv_id,
                    edge_type=EdgeType.GRANTS_PRIVILEGE,
                    confidence=finding.evidence_confidence,
                    evidence_refs=list(finding.evidence_refs),
                    contradictory_refs=list(finding.contradictory_refs),
                )
            )

            # Model trust-boundary crossing into critical internal services when privileges exist
            if finding.severity in {Severity.CRITICAL, Severity.HIGH}:
                boundary_id = "boundary:privileged_zone"
                self.upsert_node(
                    GraphNode(
                        node_id=boundary_id,
                        node_type=NodeType.TRUST_BOUNDARY,
                        label="Privileged Data & Control Trust Boundary",
                        severity=Severity.CRITICAL,
                        trust_zone="crown_jewel",
                        confidence=0.9,
                    )
                )
                self.upsert_edge(
                    GraphEdge(
                        source_id=target_priv_id,
                        target_id=boundary_id,
                        edge_type=EdgeType.CROSSES_BOUNDARY,
                        confidence=round(finding.evidence_confidence * 0.9, 3),
                        evidence_refs=list(finding.evidence_refs),
                    )
                )

        # 3. Connect co-located assets sharing subnet or service dependencies
        asset_nodes = [n for n in self._nodes.values() if n.node_type == NodeType.ASSET]
        for i, src_asset in enumerate(asset_nodes):
            for dst_asset in asset_nodes[i + 1 :]:
                if dst_asset.trust_zone == "internal_lab" and src_asset.trust_zone == "dmz_lab":
                    self.upsert_edge(
                        GraphEdge(
                            source_id=src_asset.node_id,
                            target_id=dst_asset.node_id,
                            edge_type=EdgeType.DEPENDS_ON,
                            confidence=0.65,
                        )
                    )

        return self.snapshot()

    def apply_validation_update(
        self,
        *,
        finding_id: str,
        status: FindingStatus,
        confidence: float,
        evidence_ref: str | None = None,
    ) -> None:
        """Dynamically update graph node/edge weights when Phase 6 validates or refutes (P5-09)."""
        vuln_node_id = f"vuln:{finding_id}"
        node = self._nodes.get(vuln_node_id)
        if node is None:
            return
        node.confidence = min(1.0, max(0.0, confidence))
        node.validated = status == FindingStatus.VALIDATED
        node.refuted = status == FindingStatus.REJECTED
        node.attributes["status"] = status.value

        for edge in self._edges.values():
            if edge.target_id == vuln_node_id or edge.source_id == vuln_node_id:
                edge.confidence = node.confidence
                if evidence_ref and evidence_ref not in edge.evidence_refs:
                    edge.evidence_refs.append(evidence_ref)

    def check_consistency(self) -> list[str]:
        """Validate graph invariants: no dangling edges, no self-loops, valid bounds (P5-10)."""
        issues: list[str] = []
        for edge in self._edges.values():
            if edge.source_id not in self._nodes:
                issues.append(f"Dangling edge source '{edge.source_id}'.")
            if edge.target_id not in self._nodes:
                issues.append(f"Dangling edge target '{edge.target_id}'.")
            if edge.source_id == edge.target_id:
                issues.append(f"Self-loop detected on '{edge.source_id}'.")
        return issues

    def snapshot(self) -> AttackGraphSnapshot:
        return AttackGraphSnapshot(
            assessment_id=self.assessment_id,
            nodes=list(self._nodes.values()),
            edges=list(self._edges.values()),
        )

    def get_summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for node in self._nodes.values():
            counts[node.node_type.value] = counts.get(node.node_type.value, 0) + 1
        return {
            "total_nodes": len(self._nodes),
            "total_edges": len(self._edges),
            "nodes_by_type": counts,
            "consistency_issues": self.check_consistency(),
        }
