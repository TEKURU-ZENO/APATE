"""Phase 17: Budget-constrained Value-of-Information (VoI) assessment action optimizer."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CandidateInvestigationAction:
    """Candidate bounded investigation task with estimated cost and expected evidence yield."""

    action_id: str
    target: str
    expected_info_gain: float  # [0.0, 1.0] expected probability of resolving hypothesis
    severity_weight: float  # [0.1, 1.0] impact multiplier
    estimated_cost_units: float  # step/token/time cost units (> 0)


class BudgetConstrainedPlannerOptimizer:
    """Selects optimal bounded investigation actions maximizing marginal VoI per budget unit."""

    def select_under_budget(
        self,
        candidates: list[CandidateInvestigationAction],
        *,
        max_budget_units: float,
    ) -> list[CandidateInvestigationAction]:
        if max_budget_units <= 0.0:
            return []

        ranked = sorted(
            [c for c in candidates if c.estimated_cost_units > 0.0],
            key=lambda c: (c.expected_info_gain * c.severity_weight) / c.estimated_cost_units,
            reverse=True,
        )
        selected: list[CandidateInvestigationAction] = []
        spent = 0.0
        for cand in ranked:
            if spent + cand.estimated_cost_units <= max_budget_units + 1e-9:
                selected.append(cand)
                spent += cand.estimated_cost_units
        return selected
