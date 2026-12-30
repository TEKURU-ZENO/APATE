# ADR-001: Hierarchical Stateful Multi-Agent Architecture with Independent Critic

- **Status:** Accepted
- **Date:** 2026-12-30
- **Phase:** Phase 0

## Context
Autonomous penetration testing involves heterogeneous subtasks (discovery, service enumeration, CVE research, graph correlation, non-destructive validation, evidence collection, reporting). Single-agent ReAct loops suffer from context bloat, duplicate tool calls, and confirmation bias, while unconstrained multi-agent conversational swarms drift into infinite chat loops and echo-chamber hallucinations.

## Decision
APATE adopts a **three-layer hierarchical multi-agent architecture** orchestrated via **LangGraph**:
1. **Layer A (Cognitive Orchestration):** Master Orchestrator, Planning Agent, and independent Critic / Verification Agent.
2. **Layer B (Offensive Intelligence):** 10 specialized agents with tightly scoped responsibilities and typed inputs/outputs.
3. **Layer C (Shared Intelligence):** 4-tier memory (Working, Episodic, Semantic, Procedural) with write-gating.

Every workflow step executes over a strictly typed `AssessmentState` with PostgreSQL checkpointing, explicit task completion criteria, deduplication, budgets, and human-approval interrupts. Crucially, the **Critic Agent** does not merely ask another LLM for an opinion—it verifies raw deterministic tool receipts, CVE/version matches, and validation outcomes before promoting findings through `Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`.

## Consequences
- **Positive:** Bounded execution, reproducible checkpoint recovery, clear attribution per agent, reduced hallucination and confirmation bias, direct support for ablations (RQ1, RQ2).
- **Trade-off:** Higher upfront schema and orchestration engineering effort compared to a single-agent prompt loop.
