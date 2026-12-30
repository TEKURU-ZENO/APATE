# ADR-003: Capability-Separated Execution & Fail-Closed Scope Governance

- **Status:** Accepted
- **Date:** 2026-12-30
- **Phase:** Phase 0

## Context
Giving autonomous agents direct shell access creates unacceptable operational risks: scope escape via hallucinated targets, command injection via hostile target responses (indirect prompt injection), unlogged side effects, and non-reproducible tool executions.

## Decision
APATE enforces strict separation between **reasoning (`L6`)** and **execution (`L5`)**, mediated by **deterministic safety governance (`L1`)** and **immutable evidence capture (`L2`)**:
1. No agent ever receives shell access or arbitrary binary execution capability.
2. Every capability request passes through: `Capability Registry → Scope Policy Engine → Sandboxed Execution Engine → Evidence Engine`.
3. Scope checks are deterministic, fail-closed Python checks validating target allowlists, exclusions, resolved IPs, HTTP redirect targets, and remaining execution budgets.
4. Every execution writes raw outputs, tool/model versions, timestamps, and SHA-256 hashes into immutable `ExecutionReceipt` and `EvidenceObject` records alongside append-only `audit_events`.

## Consequences
- **Positive:** Eliminates shell-injection surface, guarantees provable scope adherence, and makes every finding cryptographically traceable to raw execution provenance.
- **Trade-off:** Adding novel exploratory checks requires registering a typed capability contract rather than letting an agent run ad-hoc shell one-liners.
