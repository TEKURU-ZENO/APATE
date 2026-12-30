"""Phase 16: Enterprise attack-path intelligence — choke-point remediation prioritization."""

from __future__ import annotations

from collections import Counter

from backend.graph.schema.models import AttackGraphSnapshot, NodeType
from backend.schemas.common import StrictModel


class ChokePointRecommendation(StrictModel):
    """Single vulnerability/node whose remediation severs the maximum attack-path risk."""

    node_id: str
    label: str
    paths_severed: int
    total_risk_eliminated: float
    coverage_ratio: float


class EnterpriseChokePointAnalyzer:
    """Identifies minimum-effort, maximum-risk-reduction remediation choke points (Phase 16)."""

    def rank_remediation_choke_points(
        self, snapshot: AttackGraphSnapshot, *, top_k: int = 5
    ) -> list[ChokePointRecommendation]:
        if not snapshot.ranked_paths:
            return []

        node_map = {n.node_id: n for n in snapshot.nodes}
        path_hits: Counter[str] = Counter()
        risk_sum: dict[str, float] = {}

        for path in snapshot.ranked_paths:
            for nid in set(path.node_ids):
                node = node_map.get(nid)
                if node is None or node.node_type not in {
                    NodeType.VULNERABILITY,
                    NodeType.IDENTITY_PRIVILEGE,
                }:
                    continue
                path_hits[nid] += 1
                risk_sum[nid] = risk_sum.get(nid, 0.0) + path.risk_score

        total_paths = len(snapshot.ranked_paths)
        recs = [
            ChokePointRecommendation(
                node_id=nid,
                label=node_map[nid].label,
                paths_severed=count,
                total_risk_eliminated=round(risk_sum[nid], 4),
                coverage_ratio=round(count / total_paths, 4),
            )
            for nid, count in path_hits.items()
        ]
        recs.sort(key=lambda r: (r.total_risk_eliminated, r.paths_severed), reverse=True)
        return recs[:top_k]
