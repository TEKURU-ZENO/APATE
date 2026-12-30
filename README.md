# APATE — Autonomous Penetration Assessment, Testing & Evaluation

> **Intelligence Behind the Unknown.**

**APATE** is a multi-agent autonomous penetration testing and offensive vulnerability research platform. Rather than acting as a thin LLM wrapper around signature-based scanners, APATE coordinates specialized agents across a hierarchical cognitive architecture to investigate authorized attack surfaces, correlate weaknesses into attack graphs, validate exploitability inside isolated environments, and produce cryptographically verifiable, evidence-backed security assessments.

---

## Core Capabilities

| Capability | Description |
| :--- | :--- |
| **Discover** | Identify authorized assets, services, and exposed attack surfaces within strict scope boundaries. |
| **Investigate** | Research potential weaknesses and correlate software/configuration observations with CVE, CWE, CVSS, and OSV intelligence. |
| **Reason** | Model relationships among assets, identities, trust boundaries, and vulnerabilities to uncover multi-step attack paths. |
| **Validate** | Establish reproducible, non-destructive proof of vulnerability and impact in isolated laboratory environments. |
| **Explain** | Produce technically defensible assessments detailing root causes, provenance-backed evidence, contextual severity, and remediation. |

## Operating Modes

1. **Research Simulation Mode** *(Primary initial mode)* — Agents operate inside isolated, intentionally vulnerable laboratory environments for reproducible experimentation without risking real systems.
2. **Supervised Autonomous Mode** — APATE plans and executes bounded workflows against explicitly authorized assets with mandatory human approval checkpoints.
3. **Assisted Mode** — Human analysts define scope and approve individual consequential testing actions.

## Architecture Principles

- **Evidence-Grounded Reasoning:** Distinguish *hypotheses* from *independently validated findings* (`Hypothesized → Under Investigation → Validated → Rejected → Inconclusive`).
- **Capability-Separated Execution:** Agents never execute arbitrary shell commands; all tool invocations pass through the Capability Registry, Scope Policy Engine, Execution Engine, and Evidence Engine.
- **Model-Agnostic & Tool-Agnostic:** Intelligence, capability adapters, memory, execution, and safety layers remain decoupled behind strict interfaces, supporting both hosted cloud LLMs and local inference (`vLLM` / `Ollama`).
- **Modular Monolith First:** Build clean internal boundaries before extracting distributed services. Modules are added incrementally as each phase begins.

## Project Roadmap & Documentation

- **[Master Task Map](docs/TASK_MAP.md)** — Complete phase-by-phase (Phases 0–12), milestone (M1–M5), MVP vertical slice, and release (`v0.1`–`v1.0`) task breakdown.
- **[Product Requirements Document (PRD)](docs/PRD.md)** — Project vision, personas, operating modes, functional scope, and MVP acceptance criteria.
- **[Software Requirements Specification (SRS)](docs/SRS.md)** — Functional/non-functional requirements, data schemas, layer contracts, and consolidated tech stack.
- **[System Architecture](docs/ARCHITECTURE.md)** — 10-layer engineering architecture, 3-layer multi-agent hierarchy, 4-type memory model, and target repository layout.
- **[Threat Model & Safety Governance](docs/THREAT_MODEL.md)** — Authorization boundaries, scope governance, prompt-injection mitigations, and laboratory isolation rules.
- **[Benchmark & Research Specification](docs/BENCHMARK_SPEC.md)** — Research questions (RQ1–RQ5), baselines, evaluation metrics, and ablation study protocols.
- **[Research Gap Analysis](research/literature/RESEARCH_GAP_ANALYSIS.md)** — Review of existing automated pentesting tools, autonomous agent literature, and APATE's research contribution.
- **[Architecture Decision Records](docs/adr/README.md)** — Formal architectural choices and rationale.
- **[Technical Guide & Operations Manual](docs/TECHNICAL_GUIDE.md)** — Quickstart, Docker Compose + isolated lab setup, extension contracts, and reproducibility commands.
- **[Research Paper Draft (`v1.0`)](research/papers/APATE_Research_Paper_Draft.md)** — Controlled 5-baseline & 5-ablation results recorded in [experiment_ledger.json](research/results/experiment_ledger.json).

## Authorized Use & Safety Boundary

APATE is designed strictly for **explicitly authorized security assessments and isolated laboratory research**. It enforces strict target allowlisting, non-destructive validation adapters, and immutable audit trails. Autonomous credential theft, persistence, stealth evasion, uncontrolled lateral movement, or testing against unauthorized external targets are explicitly out of scope and prohibited by architecture.
