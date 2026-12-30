"""Execution budgets, retries, timeouts, and deterministic completion criteria (P2-10..P2-14)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import BudgetUsageState, TaskStatus


class BudgetExceededError(RuntimeError):
    """Raised when an assessment exceeds step, tool, token, or wall-clock budget."""


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded retry configuration with exponential backoff for transient agent errors."""

    max_retries: int = 2
    base_delay_seconds: float = 0.02
    backoff_multiplier: float = 2.0


async def execute_with_retry_and_timeout[T](
    fn: Callable[[], Awaitable[T]],
    *,
    timeout_seconds: float,
    retry_policy: RetryPolicy,
) -> tuple[T, int]:
    """Run an async callable under per-attempt timeout and bounded retries.

    Returns `(result, attempts_used)`.
    """
    attempts = 0
    delay = retry_policy.base_delay_seconds
    last_exc: Exception | None = None

    while attempts <= retry_policy.max_retries:
        attempts += 1
        try:
            result = await asyncio.wait_for(fn(), timeout=timeout_seconds)
            return result, attempts
        except (TimeoutError, RuntimeError, ValueError, OSError) as exc:
            last_exc = exc
            if attempts > retry_policy.max_retries:
                break
            await asyncio.sleep(delay)
            delay *= retry_policy.backoff_multiplier

    assert last_exc is not None
    raise last_exc


class BudgetEnforcer:
    """Deterministically verifies and updates assessment execution budgets (P2-12)."""

    @staticmethod
    def check(budget: BudgetUsageState, now: datetime | None = None) -> tuple[bool, str]:
        current = now or datetime.now(tz=UTC)
        started = budget.started_at
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        elapsed = (current - started).total_seconds()

        if budget.steps_executed >= budget.max_steps:
            return False, f"Step budget exhausted ({budget.steps_executed}/{budget.max_steps})."
        if budget.tool_calls_executed >= budget.max_tool_calls:
            return (
                False,
                f"Tool-call budget exhausted ({budget.tool_calls_executed}/"
                f"{budget.max_tool_calls}).",
            )
        if budget.tokens_used >= budget.max_tokens:
            return False, f"Token budget exhausted ({budget.tokens_used}/{budget.max_tokens})."
        if elapsed >= budget.max_wall_clock_seconds:
            return (
                False,
                f"Wall-clock budget exhausted ({elapsed:.1f}s/{budget.max_wall_clock_seconds}s).",
            )
        return True, ""


class CompletionEvaluator:
    """Deterministic assessment completion criteria (P2-14)."""

    @staticmethod
    def evaluate(state: AssessmentStateModel) -> tuple[bool, str]:
        budget_ok, budget_reason = BudgetEnforcer.check(state.budget)
        if not budget_ok:
            return True, budget_reason

        pending_or_running = [
            t
            for t in state.active_tasks
            if t.status in {TaskStatus.PENDING, TaskStatus.READY, TaskStatus.RUNNING}
        ]
        if pending_or_running:
            return False, ""

        if state.replan_requested and state.planning_round < 3:
            return False, ""

        if not state.completed_tasks:
            return False, ""

        unreviewed_hypotheses = [
            h
            for h in state.vulnerability_hypotheses
            if h.hypothesis_id not in {f.hypothesis_id for f in state.verified_findings}
        ]
        if unreviewed_hypotheses:
            return False, ""

        return (
            True,
            f"All {len(state.completed_tasks)} planned tasks completed and "
            f"{len(state.verified_findings)} findings reviewed by Critic.",
        )
