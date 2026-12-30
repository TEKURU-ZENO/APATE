"""NetworkX attack graph analyzer, path ranker, explainer, and React Flow/D3 APIs (P5-11..19)."""

from __future__ import annotations

import math
from typing import Any

import networkx as nx

from backend.graph.schema.models import (
    AttackGraphSnapshot,
    AttackPath,
    EdgeType,
    GraphEdge,
    GraphNode,
    NodeType,
    PathImpactEstimate,
)
from backend.schemas.domain import Severity

_SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.8,
    Severity.MEDIUM: 0.55,
    Severity.LOW: 0.3,
    Severity.INFORMATIONAL: 0.15,
}

_EXCLUDED_TRAVERSAL_EDGES = frozenset({EdgeType.SUPPORTED_BY, EdgeType.CONTRADICTED_BY})


class AttackGraphAnalyzer:
    """NetworkX-backed attack path discovery, heuristic ranking, and UI serializer."""

    def __init__(self, snapshot: AttackGraphSnapshot) -> None:
        self.snapshot = snapshot
        self._nodes: dict[str, GraphNode] = {n.node_id: n for n in snapshot.nodes}
        self._graph: nx.DiGraph = nx.DiGraph()

        for node in snapshot.nodes:
            self._graph.add_node(node.node_id, model=node)

        for edge in snapshot.edges:
            if edge.edge_type in _EXCLUDED_TRAVERSAL_EDGES:
                continue
            src = self._nodes.get(edge.source_id)
            dst = self._nodes.get(edge.target_id)
            if (src and src.refuted) or (dst and dst.refuted):
                continue
            self._graph.add_edge(edge.source_id, edge.target_id, model=edge)

    def discover_and_rank_paths(
        self,
        *,
        entry_node_id: str = "boundary:entry",
        max_hops: int = 6,
        min_confidence: float = 0.15,
    ) -> list[AttackPath]:
        """Explore multi-hop compromise paths, propagate confidence, and rank (P5-13..18)."""
        if entry_node_id not in self._graph:
            return []

        goal_nodes = [
            nid
            for nid, node in self._nodes.items()
            if nid != entry_node_id
            and not node.refuted
            and (
                node.node_type == NodeType.IDENTITY_PRIVILEGE
                or (node.node_type == NodeType.TRUST_BOUNDARY and node.trust_zone == "crown_jewel")
            )
        ]

        discovered: list[AttackPath] = []
        for goal in goal_nodes:
            if not nx.has_path(self._graph, entry_node_id, goal):
                continue
            for raw_path in nx.all_simple_paths(
                self._graph, source=entry_node_id, target=goal, cutoff=max_hops
            ):
                attack_path = self._score_path(list(raw_path))
                if attack_path.propagated_confidence >= min_confidence:
                    discovered.append(attack_path)

        discovered.sort(key=lambda p: (p.risk_score, p.propagated_confidence), reverse=True)
        return discovered

    def _score_path(self, node_ids: list[str]) -> AttackPath:
        edge_types: list[EdgeType] = []
        evidence_refs: list[str] = []
        propagated_conf = 1.0
        contradictions = 0
        validated_bonus = 0.0
        max_sev = Severity.INFORMATIONAL
        boundaries_crossed = 0

        for idx in range(len(node_ids) - 1):
            u, v = node_ids[idx], node_ids[idx + 1]
            edge: GraphEdge = self._graph[u][v]["model"]
            edge_types.append(edge.edge_type)
            propagated_conf *= max(0.05, edge.confidence)
            evidence_refs.extend(edge.evidence_refs)
            contradictions += len(edge.contradictory_refs)
            if edge.edge_type == EdgeType.CROSSES_BOUNDARY:
                boundaries_crossed += 1

        for nid in node_ids[1:]:
            node = self._nodes[nid]
            if _SEVERITY_WEIGHT[node.severity] > _SEVERITY_WEIGHT[max_sev]:
                max_sev = node.severity
            if node.validated and node.node_type == NodeType.VULNERABILITY:
                validated_bonus = 0.12

        # Geometric mean normalization avoids overly punishing legitimate 4-5 hop paths
        hop_count = max(1, len(node_ids) - 1)
        normalized_conf = math.pow(propagated_conf, 1.0 / max(1.0, hop_count * 0.65))
        contradiction_penalty = min(0.6, contradictions * 0.25)
        final_conf = round(max(0.05, min(0.99, normalized_conf - contradiction_penalty)), 3)

        impact = self._estimate_impact(max_sev, boundaries_crossed)
        hop_efficiency = 1.0 / (1.0 + 0.12 * (hop_count - 1))
        risk_score = round(
            min(
                1.0,
                max(
                    0.0,
                    (0.5 * impact.impact_score + 0.38 * final_conf + validated_bonus)
                    * hop_efficiency,
                ),
            ),
            3,
        )

        explanation = self._explain_path(node_ids, edge_types, final_conf, impact)
        return AttackPath(
            node_ids=node_ids,
            edge_types=edge_types,
            hop_count=hop_count,
            propagated_confidence=final_conf,
            risk_score=risk_score,
            contradiction_penalty=round(contradiction_penalty, 3),
            impact=impact,
            explanation=explanation,
            evidence_refs=sorted(set(evidence_refs)),
        )

    @staticmethod
    def _estimate_impact(max_sev: Severity, boundaries_crossed: int) -> PathImpactEstimate:
        sev_weight = _SEVERITY_WEIGHT[max_sev]
        score = min(1.0, sev_weight + 0.1 * boundaries_crossed)
        if max_sev == Severity.CRITICAL:
            cia = ("high", "high", "medium")
        elif max_sev == Severity.HIGH:
            cia = ("high", "medium", "low")
        elif max_sev == Severity.MEDIUM:
            cia = ("medium", "low", "none")
        else:
            cia = ("low", "none", "none")
        return PathImpactEstimate(
            confidentiality=cia[0],
            integrity=cia[1],
            availability=cia[2],
            boundaries_crossed=boundaries_crossed,
            max_severity=max_sev,
            impact_score=round(score, 3),
        )

    def _explain_path(
        self,
        node_ids: list[str],
        edge_types: list[EdgeType],
        confidence: float,
        impact: PathImpactEstimate,
    ) -> str:
        steps: list[str] = []
        for idx, edge_type in enumerate(edge_types):
            src_label = self._nodes[node_ids[idx]].label
            dst_label = self._nodes[node_ids[idx + 1]].label
            steps.append(f"{src_label} --[{edge_type.value}]--> {dst_label}")
        chain = " ; ".join(steps)
        return (
            f"Attack path ({len(edge_types)} hops, confidence={confidence:.2f}, "
            f"impact={impact.max_severity.value}): {chain}"
        )

    def export_react_flow(self, highlighted_path: AttackPath | None = None) -> dict[str, Any]:
        """Serialize attack graph into React Flow `{nodes, edges}` layout JSON (P5-19)."""
        hl_nodes = set(highlighted_path.node_ids) if highlighted_path else set()
        hl_pairs = (
            set(zip(highlighted_path.node_ids, highlighted_path.node_ids[1:], strict=False))
            if highlighted_path
            else set()
        )
        col_x = {
            NodeType.TRUST_BOUNDARY: 0,
            NodeType.ASSET: 280,
            NodeType.VULNERABILITY: 580,
            NodeType.IDENTITY_PRIVILEGE: 900,
            NodeType.EVIDENCE: 580,
        }
        row_counter: dict[NodeType, int] = {}
        rf_nodes: list[dict[str, Any]] = []
        for node in self.snapshot.nodes:
            row = row_counter.get(node.node_type, 0)
            row_counter[node.node_type] = row + 1
            x = 1220 if node.trust_zone == "crown_jewel" else col_x.get(node.node_type, 0)
            rf_nodes.append(
                {
                    "id": node.node_id,
                    "type": node.node_type.value,
                    "position": {"x": x, "y": row * 120},
                    "data": {
                        "label": node.label,
                        "severity": node.severity.value,
                        "confidence": node.confidence,
                        "trustZone": node.trust_zone,
                        "validated": node.validated,
                        "refuted": node.refuted,
                        "highlighted": node.node_id in hl_nodes,
                    },
                }
            )

        rf_edges = [
            {
                "id": edge.edge_id,
                "source": edge.source_id,
                "target": edge.target_id,
                "label": edge.edge_type.value,
                "animated": (edge.source_id, edge.target_id) in hl_pairs,
                "data": {
                    "confidence": edge.confidence,
                    "evidenceRefs": edge.evidence_refs,
                    "highlighted": (edge.source_id, edge.target_id) in hl_pairs,
                },
            }
            for edge in self.snapshot.edges
        ]
        return {"nodes": rf_nodes, "edges": rf_edges}

    def export_d3(self) -> dict[str, Any]:
        """Serialize attack graph into D3 force-layout `{nodes, links}` JSON (P5-19)."""
        return {
            "nodes": [
                {
                    "id": n.node_id,
                    "group": n.node_type.value,
                    "label": n.label,
                    "severity": n.severity.value,
                    "confidence": n.confidence,
                }
                for n in self.snapshot.nodes
            ],
            "links": [
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "type": e.edge_type.value,
                    "value": e.confidence,
                }
                for e in self.snapshot.edges
            ],
        }
