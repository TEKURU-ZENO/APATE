"""Evidence-gated selector choosing Heuristic vs. GraphSAGE vs. GAT ranker (P8-11)."""

from __future__ import annotations

from backend.graph.ranking.research_rankers import (
    AblationBenchmarkResult,
    GATPathRanker,
    GraphSAGEPathRanker,
    run_ranker_ablation,
)
from backend.graph.schema.models import AttackGraphSnapshot, AttackPath


class AdaptiveGraphRankerSelector:
    """Adopts GNN rankers strictly when ablations beat the NetworkX heuristic baseline."""

    def __init__(self, *, gnn_improvement_margin: float = 0.01) -> None:
        self._margin = gnn_improvement_margin
        self.selected_ranker: str = "networkx_heuristic"
        self.last_ablation: AblationBenchmarkResult | None = None

    def select_from_ablation(
        self,
        snapshot: AttackGraphSnapshot,
        heuristic_paths: list[AttackPath],
        ground_truth_relevance: dict[str, float],
        *,
        k: int = 5,
    ) -> str:
        ablation = run_ranker_ablation(snapshot, heuristic_paths, ground_truth_relevance, k=k)
        self.last_ablation = ablation

        best_gnn_name, best_gnn_score = (
            ("gat", ablation.gat_ndcg)
            if ablation.gat_ndcg >= ablation.graphsage_ndcg
            else ("graphsage", ablation.graphsage_ndcg)
        )
        if best_gnn_score > ablation.heuristic_ndcg + self._margin:
            self.selected_ranker = best_gnn_name
        else:
            self.selected_ranker = "networkx_heuristic"
        return self.selected_ranker

    def rank(
        self, snapshot: AttackGraphSnapshot, heuristic_paths: list[AttackPath]
    ) -> list[AttackPath]:
        if self.selected_ranker == "gat":
            return GATPathRanker().rank(snapshot, heuristic_paths)
        if self.selected_ranker == "graphsage":
            return GraphSAGEPathRanker().rank(snapshot, heuristic_paths)
        return list(heuristic_paths)
