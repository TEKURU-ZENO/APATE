# ADR-004: Research Simulation Mode First & Controlled Validation Boundary

- **Status:** Accepted
- **Date:** 2026-12-30
- **Phase:** Phase 0

## Context
Evaluating autonomous offensive agents against live production infrastructure poses severe legal, operational, and reproducibility hazards. At the same time, passive banner scanning alone does not establish real exploitability or measure true penetration-testing reasoning.

## Decision
1. **Research Simulation Mode First:** APATE's first fully functional operating mode operates exclusively inside isolated, intentionally vulnerable Docker laboratory environments (OWASP Juice Shop, DVWA, WebGoat, custom vulnerable APIs, and infrastructure misconfiguration scenarios) with zero external network egress and deterministic snapshot reset.
2. **Non-Destructive Validation Boundary:** Validation adapters establish controlled, reproducible proof of weakness and demonstrated impact inside approved environments. APATE explicitly prohibits autonomous credential harvesting, persistence, stealth/evasion, bulk data extraction, destructive actions, and uncontrolled lateral movement.
3. **Human-in-the-Loop Expansion:** Supervised Autonomous Mode and Assisted Mode reuse the exact same LangGraph checkpoint interrupt mechanism to gate consequential actions against externally authorized targets.

## Consequences
- **Positive:** Enables safe, fast, repeatable scientific benchmarking and ablation studies from early milestones without endangering real systems.
- **Trade-off:** Real-world enterprise assessments require explicit human approval integration (Supervised/Assisted modes) and additional operational hardening (Phase 11).
