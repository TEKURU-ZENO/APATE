# APATE — Autonomous Penetration Assessment, Testing & Evaluation

> **Intelligence Behind the Unknown.**

> **Project Status (Honest Engineering & Scientific Audit — Dec 30, 2026):**  
> - **Architecture, Multi-Agent Platform & Security Controls:** **Implemented & Unit/Integration Tested** (Phases 0–11: FastAPI `/api/v1`, LangGraph cognitive orchestration, 10 specialized agents, signed scope tokens + DNS/redirect inheritance guards, prompt-injection sanitization, NetworkX/GNN attack graphs, SHA-256 evidence receipt chains, 4-tier write-gated memory, JSON/HTML/PDF reports, Next.js + React Flow + D3 dashboard).  
> - **Live Penetration-Testing Benchmarks & Empirical Research Claims:** **Not Yet Experimentally Validated (Phase 13 In Progress).** Earlier `v1.0` benchmark metrics ran against synthetic software fixtures (`MockTransport` / inline Nmap XML / predefined baseline sets) and have been **withdrawn from empirical claims** and archived in [`research/results/historical/synthetic_v1_experiment_ledger.json`](research/results/historical/synthetic_v1_experiment_ledger.json). Phase 13 is actively connecting live Docker laboratory runtimes, `APATE-GT-v2` ground truth, and executable competitor baselines.

---

## Core Capabilities

| Capability | Description |
| :--- | :--- |
| **Discover** | Identify authorized assets, services, and exposed attack surfaces within strict signed scope boundaries. |
| **Investigate** | Research potential weaknesses and correlate software/configuration observations with NVD/CVE, CWE, CVSS, and OSV intelligence. |
| **Reason** | Model relationships among assets, identities, trust boundaries, and vulnerabilities via typed attack graphs. |
| **Validate** | Establish reproducible, non-destructive proof of vulnerability and impact inside isolated Docker laboratory environments. |
| **Explain** | Produce technically defensible assessments detailing root causes, provenance-backed evidence, contextual severity, and remediation. |

## Operating Modes

1. **Research Simulation Mode** *(Primary initial mode)* — Agents operate inside isolated (`internal: true`, zero-egress) intentionally vulnerable laboratory containers (`*.apate.lab`) for reproducible experimentation without risking real systems.
2. **Supervised Autonomous Mode** — APATE plans and executes bounded workflows against explicitly authorized assets with mandatory human approval interrupts.
3. **Assisted Mode** — Human analysts define scope and approve individual consequential testing actions.

## Architecture Principles

- **Evidence-Grounded Reasoning:** Strictly separates *hypotheses* from *independently validated findings* (`Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`).
- **Capability-Separated Execution & Signed Scope Governance:** Agents never execute arbitrary shell commands; every capability call passes through `CapabilityRegistry`, HMAC-signed `ScopeTokenSigner`, `ScopeInheritanceEnforcer` (resolved IP + redirect checks), `PromptInjectionAndOutputSanitizer`, and `EvidenceObjectStore`.
- **No Silent Fixture Fallback:** Live execution mode (`execution_mode="live"`) never silently falls back to test fixtures, and live research ledgers reject any non-live receipts.
- **Model-Agnostic & Tool-Agnostic:** Intelligence, capability adapters, memory, execution, and safety layers remain decoupled behind strict interfaces, supporting hosted cloud LLMs and local inference (`vLLM` / `Ollama`).

## Project Roadmap & Documentation

- **[Master Task Map & Phase 13 Recovery Tracker](docs/TASK_MAP.md)** — Full phase-by-phase breakdown (Phases 0–12 + Phase 13 Scientific Remediation & Live Validation).
- **[Product Requirements Document (PRD)](docs/PRD.md)** — Project vision, personas, operating modes, and MVP criteria.
- **[Software Requirements Specification (SRS)](docs/SRS.md)** — Functional/non-functional requirements, data schemas, and technology stack.
- **[System Architecture](docs/ARCHITECTURE.md)** — 10-layer engineering architecture, 3-layer multi-agent hierarchy, and 4-tier memory model.
- **[Threat Model & Safety Governance](docs/THREAT_MODEL.md)** — Authorization boundaries, scope governance, prompt-injection mitigations, and laboratory isolation rules.
- **[Benchmark & Research Specification](docs/BENCHMARK_SPEC.md)** — Research questions (RQ1–RQ5), baselines, evaluation metrics, and ablation protocols.
- **[Research Gap Analysis](research/literature/RESEARCH_GAP_ANALYSIS.md)** — Review of existing automated pentesting tools and autonomous agent literature.
- **[Architecture Decision Records](docs/adr/README.md)** — Formal architectural choices and rationale (`ADR-001`–`ADR-005`).
- **[Technical Guide & Operations Manual](docs/TECHNICAL_GUIDE.md)** — Local quickstart, Docker Compose + isolated lab setup, and extension contracts.
- **[Research Paper Draft (Unverified — Pending Live Benchmarks)](research/papers/APATE_Research_Paper_Draft.md)** — Architecture & Phase 13 live methodology draft.

## Authorized Use & Safety Boundary

APATE is designed strictly for **explicitly authorized security assessments and isolated laboratory research**. It enforces fail-closed target allowlisting, HMAC-signed scope tokens, non-destructive validation adapters, and immutable audit trails. Autonomous credential theft, persistence, stealth evasion, uncontrolled lateral movement, or testing against unauthorized external targets are explicitly prohibited by architecture.
