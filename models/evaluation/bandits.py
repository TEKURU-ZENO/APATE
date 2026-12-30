"""Agent performance telemetry, historical recommendations & offline LinUCB bandits (P8-12..15)."""

from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class AgentPerformanceRecord:
    """Single historical action telemetry entry recorded from controlled lab runs (P8-12)."""

    action_name: str
    target_profile: str
    context_vector: tuple[float, ...]
    validated_findings_yielded: int
    tool_calls_spent: int
    duration_seconds: float
    false_positives: int = 0

    @property
    def reward(self) -> float:
        """Bounded evidence-yield reward penalizing tool waste and false positives."""
        raw = (
            self.validated_findings_yielded * 1.0
            - 0.25 * self.false_positives
            - 0.05 * self.tool_calls_spent
        )
        return round(max(0.0, min(1.0, raw)), 4)


class StrategyTelemetryAnalyzer:
    """Analyzes historical agent performance to recommend high-yield strategies (P8-13)."""

    def __init__(self) -> None:
        self._records: list[AgentPerformanceRecord] = []

    def add_records(self, records: list[AgentPerformanceRecord]) -> None:
        self._records.extend(records)

    def summarize_by_action(self) -> dict[str, dict[str, float]]:
        grouped: dict[str, list[AgentPerformanceRecord]] = defaultdict(list)
        for rec in self._records:
            grouped[rec.action_name].append(rec)

        summary: dict[str, dict[str, float]] = {}
        for action, items in grouped.items():
            n = len(items)
            summary[action] = {
                "runs": float(n),
                "avg_reward": round(sum(r.reward for r in items) / n, 4),
                "avg_validated": round(sum(r.validated_findings_yielded for r in items) / n, 4),
                "avg_tool_calls": round(sum(r.tool_calls_spent for r in items) / n, 4),
            }
        return summary

    def recommend_actions(self, target_profile: str, *, top_k: int = 3) -> list[str]:
        matched = [r for r in self._records if r.target_profile == target_profile] or self._records
        grouped: dict[str, list[float]] = defaultdict(list)
        for r in matched:
            grouped[r.action_name].append(r.reward)
        ranked = sorted(
            grouped.items(),
            key=lambda kv: sum(kv[1]) / len(kv[1]),
            reverse=True,
        )
        return [name for name, _ in ranked[:top_k]]


class LinUCBContextualBandit:
    """Offline diagonal-LinUCB contextual bandit for bounded investigation selection (P8-14)."""

    def __init__(self, actions: list[str], *, dim: int, alpha: float = 0.6) -> None:
        self.actions = list(actions)
        self.dim = dim
        self.alpha = alpha
        # Diagonal ridge precision per action keeps updates exact, fast, and dependency-free
        self._a_diag: dict[str, list[float]] = {a: [1.0] * dim for a in actions}
        self._b_vec: dict[str, list[float]] = {a: [0.0] * dim for a in actions}

    def update(self, action: str, context: tuple[float, ...], reward: float) -> None:
        if action not in self._a_diag:
            return
        a_d = self._a_diag[action]
        b_v = self._b_vec[action]
        for i in range(self.dim):
            x_i = context[i]
            a_d[i] += x_i * x_i
            b_v[i] += reward * x_i

    def score_actions(self, context: tuple[float, ...]) -> dict[str, float]:
        scores: dict[str, float] = {}
        for action in self.actions:
            a_d = self._a_diag[action]
            b_v = self._b_vec[action]
            mean_est = sum((b_v[i] / a_d[i]) * context[i] for i in range(self.dim))
            uncertainty = math.sqrt(sum((context[i] ** 2) / a_d[i] for i in range(self.dim)))
            scores[action] = round(mean_est + self.alpha * uncertainty, 4)
        return scores

    def select_action(self, context: tuple[float, ...]) -> str:
        scores = self.score_actions(context)
        return max(self.actions, key=lambda a: scores[a])

    def save_checkpoint(self, path: Path) -> str:
        """Persist LinUCB bandit ridge state with SHA-256 digest."""
        payload = {
            "model_type": "linucb_contextual_bandit",
            "actions": self.actions,
            "dim": self.dim,
            "alpha": self.alpha,
            "a_diag": self._a_diag,
            "b_vec": self._b_vec,
        }
        raw = json.dumps(payload, sort_keys=True, indent=2)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw, encoding="utf-8")
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def load_checkpoint(cls, path: Path) -> LinUCBContextualBandit:
        data = json.loads(path.read_text(encoding="utf-8"))
        inst = cls(actions=list(data["actions"]), dim=int(data["dim"]), alpha=float(data["alpha"]))
        inst._a_diag = {k: [float(x) for x in v] for k, v in data["a_diag"].items()}
        inst._b_vec = {k: [float(x) for x in v] for k, v in data["b_vec"].items()}
        return inst


@dataclass(frozen=True)
class PlanningComparisonResult:
    """Offline benchmark comparing adaptive bandit planning vs. static order under fixed budget."""

    budget_steps: int
    static_total_reward: float
    adaptive_total_reward: float
    improvement_delta: float


def compare_adaptive_vs_static_planning(
    *,
    actions: list[str],
    eval_episodes: Sequence[tuple[tuple[float, ...], dict[str, float]]],
    train_records: Sequence[AgentPerformanceRecord],
    budget_steps: int = 5,
) -> PlanningComparisonResult:
    """Evaluate offline LinUCB adaptive action selection vs. static round-robin (P8-15)."""
    dim = len(eval_episodes[0][0]) if eval_episodes else 3
    bandit = LinUCBContextualBandit(actions, dim=dim, alpha=0.35)
    for rec in train_records:
        bandit.update(rec.action_name, rec.context_vector, rec.reward)

    static_reward = 0.0
    adaptive_reward = 0.0
    for step_idx, (ctx, reward_map) in enumerate(eval_episodes[:budget_steps]):
        static_action = actions[step_idx % len(actions)]
        static_reward += reward_map.get(static_action, 0.0)

        adaptive_action = bandit.select_action(ctx)
        r_adapt = reward_map.get(adaptive_action, 0.0)
        adaptive_reward += r_adapt
        bandit.update(adaptive_action, ctx, r_adapt)

    return PlanningComparisonResult(
        budget_steps=min(budget_steps, len(eval_episodes)),
        static_total_reward=round(static_reward, 4),
        adaptive_total_reward=round(adaptive_reward, 4),
        improvement_delta=round(adaptive_reward - static_reward, 4),
    )
