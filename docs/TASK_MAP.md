# APATE Master Task Map & Roadmap

> **APATE — Autonomous Penetration Assessment, Testing & Evaluation**  
> *Intelligence Behind the Unknown.*

This document maps every task across all **13 implementation phases (Phase 0–Phase 12)**, **5 major milestones (M1–M5)**, **10 release versions (`v0.1`–`v1.0`)**, and the **MVP vertical slice**.

---

## Git Milestone & Commit Policy

- Commit after each completed **phase** or **milestone** using Conventional Commits:
  - Phase commits: `<type>(phase-<N>): <summary>` (e.g., `docs(phase-0): complete research foundation and project specification`)
  - Release tags: `v0.1` through `v1.0` once each release exit gate passes.
- Modules in the target monorepo are scaffolded **just-in-time** when their phase begins (avoid creating empty placeholder packages ahead of schedule).

---

## Milestones & Release Schedule Overview

| Milestone | Months | Included Phases | Release Tags | Key Outcome |
| :--- | :---: | :--- | :--- | :--- |
| **M0 — Specification** | Month 1 (early) | Phase 0 | — | PRD, SRS, Threat Model, Architecture, Research Gap, Benchmark Spec, ADRs |
| **M1 — Functional Prototype** | Months 1–3 | Phases 1, 2, 3 | `v0.1`, `v0.2`, `v0.3` | Operational FastAPI backend, LangGraph multi-agent orchestration, recon & asset inventory |
| **M2 — Security Intelligence** | Months 4–5 | Phases 4, 5 | `v0.4`, `v0.5` | Vulnerability intelligence correlation, NetworkX/GNN attack graph & path ranking |
| **M3 — Working Assessment Engine** | Months 6–7 | Phases 6, 7 | `v0.6`, `v0.7` | Isolated Docker validation lab, cryptographic evidence receipts, independent verification |
| **M4 — Intelligent Platform** | Months 8–9 | Phases 8, 9, 10 | `v0.8`, `v0.9` | Specialized ML models, 4-tier memory, adaptive planning, reporting, Next.js + React Flow UI |
| **M5 — Research Release** | Months 10–12 | Phases 11, 12 | `v1.0` | Security hardening, reproducible benchmark suite, ablations, Research Release 1.0 |

---

## MVP Vertical Slice Acceptance Checklist ✅

Before expanding into advanced model training and full enterprise scale, prove the end-to-end architecture with a vertical slice across Phases 1–7, 9, and 10:

- [x] **MVP-01** Accept an explicitly authorized laboratory target with strict scope policy.
- [x] **MVP-02** At least **five specialized agents** collaborating through LangGraph orchestration (Orchestrator/Planner, Recon/Enum, Vulnerability Research, Attack Graph, Validation/Critic, Reporting).
- [x] **MVP-03** At least **three intentionally vulnerable laboratory environments** (e.g., OWASP Juice Shop, DVWA, WebGoat).
- [x] **MVP-04** Structured asset inventory and normalized vulnerability records persisted in PostgreSQL.
- [x] **MVP-05** Basic attack graph constructed from correlated assets and candidate weaknesses.
- [x] **MVP-06** Independently verified findings validated via approved non-destructive laboratory tests.
- [x] **MVP-07** Reproducible assessment execution with complete immutable audit trail and zero unauthorized target execution.
- [x] **MVP-08** Evidence-backed assessment report and a functional monitoring/graph dashboard.

---

## Phase 0 — Research Foundation and Project Specification ✅
- **Category:** Foundation | **Estimated Duration:** 2–3 weeks | **Milestone:** M0 *(Completed)*
- **Objective:** Define what APATE is supposed to achieve, what makes it different, and how success is measured.

### Tasks
- [x] **P0-01** Establish the official APATE project identity.
- [x] **P0-02** Write the project vision and research objectives.
- [x] **P0-03** Define the threat model.
- [x] **P0-04** Define supported assessment environments.
- [x] **P0-05** Define authorized target and scope requirements.
- [x] **P0-06** Define assessment operating modes (Research Simulation, Supervised Autonomous, Assisted).
- [x] **P0-07** Identify existing penetration-testing automation platforms.
- [x] **P0-08** Review autonomous penetration-testing research.
- [x] **P0-09** Review multi-agent planning research.
- [x] **P0-10** Review LLM tool-use and agent reliability research.
- [x] **P0-11** Identify limitations in existing systems.
- [x] **P0-12** Define initial research hypotheses (RQ1–RQ5).
- [x] **P0-13** Define functional requirements.
- [x] **P0-14** Define non-functional requirements.
- [x] **P0-15** Define success metrics.
- [x] **P0-16** Create architecture decision records (ADRs).

### Deliverables
- [x] `docs/PRD.md` — APATE Product Requirements Document
- [x] `docs/SRS.md` — APATE Software Requirements Specification
- [x] `research/literature/RESEARCH_GAP_ANALYSIS.md` — Research Gap Analysis
- [x] `docs/THREAT_MODEL.md` — Threat Model & Safety Governance
- [x] `docs/ARCHITECTURE.md` — Initial System Architecture
- [x] `docs/BENCHMARK_SPEC.md` — Benchmark & Evaluation Specification
- [x] `docs/adr/` — Core Architecture Decision Records

---

## Phase 1 — Core Infrastructure and Engineering Foundation (`v0.1`) ✅
- **Category:** Backend | **Estimated Duration:** 2–3 weeks | **Milestone:** M1 — Functional Prototype *(Phase 1 Completed)*
- **Objective:** Build the foundation on which all agents will operate.

### Backend Tasks
- [x] **P1-01** Initialize Python 3.12+ project (`pyproject.toml`, package layout, linting/type-checking).
- [x] **P1-02** Configure FastAPI application and modular router structure.
- [x] **P1-03** Configure Pydantic v2 strict input/output schemas.
- [x] **P1-04** Implement API versioning (`/api/v1/...`).
- [x] **P1-05** Implement authentication and role-based authorization.
- [x] **P1-06** Implement assessment session management lifecycle (create, start, pause, cancel, retrieve).
- [x] **P1-07** Implement structured error handling and standardized error envelopes.
- [x] **P1-08** Implement asynchronous task management.
- [x] **P1-09** Implement real-time event streaming (SSE / WebSockets backed by Redis Streams).
- [x] **P1-10** Implement strict request and scope validation.

### Database Tasks
- [x] **P1-11** Configure PostgreSQL integration (async SQLAlchemy / asyncpg).
- [x] **P1-12** Configure Redis integration (working state, caching, streams).
- [x] **P1-13** Configure database migration framework (Alembic).
- [x] **P1-14** Implement `assessments` schema.
- [x] **P1-15** Implement `assets` schema.
- [x] **P1-16** Implement `agent_executions` schema.
- [x] **P1-17** Implement `vulnerabilities` schema.
- [x] **P1-18** Implement `evidence` schema.
- [x] **P1-19** Implement `audit_events` schema (append-only).

### Infrastructure Tasks
- [x] **P1-20** Create Docker development environment (`docker-compose.yml`, service Dockerfiles).
- [x] **P1-21** Implement typed environment configuration (`pydantic-settings`, `.env.example`).
- [x] **P1-22** Implement secret management boundaries.
- [x] **P1-23** Implement structured JSON logging infrastructure (OpenTelemetry-ready).
- [x] **P1-24** Set up unit and integration testing suite (`pytest`, `pytest-asyncio`, `httpx`).
- [x] **P1-25** Configure GitHub Actions CI pipeline (lint, type-check, test, security check).

### Deliverable (`v0.1`)
- [x] Functional backend capable of creating, storing, monitoring, and retrieving assessment sessions with full audit logging.

---

## Phase 2 — Cognitive Orchestration Engine (`v0.2`) ✅
- **Category:** Core Intelligence | **Estimated Duration:** 3–4 weeks | **Milestone:** M1 — Functional Prototype *(Phase 2 Completed)*
- **Objective:** Implement APATE's central multi-agent reasoning architecture.

### LangGraph Implementation Tasks
- [x] **P2-01** Design typed global assessment state (`AssessmentState`).
- [x] **P2-02** Define strict task, action, and observation Pydantic schemas.
- [x] **P2-03** Implement Master Orchestrator node (decomposition, delegation, conflict resolution, budget enforcement).
- [x] **P2-04** Implement Planning Agent node (strategy selection, prioritization, gap detection, replanning).
- [x] **P2-05** Implement Critic / Verification Agent node (evidence inspection, hallucination checks, deduplication).
- [x] **P2-06** Implement conditional routing edges.
- [x] **P2-07** Implement parallel agent execution fan-out/fan-in where safe.
- [x] **P2-08** Implement task dependency DAG management.
- [x] **P2-09** Implement durable checkpointing (PostgreSQL checkpointer).
- [x] **P2-10** Implement retry policies and failure recovery.
- [x] **P2-11** Implement per-task and per-assessment timeout management.
- [x] **P2-12** Implement execution budgets (steps, tokens, wall-clock time, tool calls).
- [x] **P2-13** Implement human-in-the-loop approval interrupts (Assisted & Supervised modes).
- [x] **P2-14** Implement deterministic agent completion criteria.

### Shared State & Communication Tasks
- [x] **P2-15** Implement typed shared state fields (Assessment ID, target scope, authorization record, objectives, asset inventory, current agent, active/completed tasks, observations, hypotheses, verified findings, evidence references, execution status, agent confidence, approval state).
- [x] **P2-16** Define structured agent-to-agent message contracts.
- [x] **P2-17** Implement structured observation publishing on internal event bus.
- [x] **P2-18** Implement bounded task delegation contracts.
- [x] **P2-19** Implement duplicate-task detection and suppression.
- [x] **P2-20** Implement structured disagreement handling (Agent vs. Critic resolution loop).
- [x] **P2-21** Implement full agent provenance tracking (agent ID, model ID, prompt version, input/output hashes).
- [x] **P2-22** Implement Model-Agnostic Unified Model Gateway stub (cloud + local inference routing interface).

### Deliverable (`v0.2`)
- [x] Working LangGraph orchestration system where multiple mock/stubbed agents collaborate, exchange observations, respect budgets/interrupts, and produce structured results.

---

## Phase 3 — Reconnaissance and Asset Intelligence (`v0.3`) ✅
- **Category:** Discovery Engine | **Estimated Duration:** 3–4 weeks | **Milestone:** M1 — Functional Prototype *(Phase 3 Completed)*
- **Objective:** Enable APATE to understand the authorized environment via capability-separated tools.

### Capability & Reconnaissance Module Tasks
- [x] **P3-01** Implement Capability Registry, Scope Policy Engine, and Sandboxed Execution Engine foundation.
- [x] **P3-02** Build asset discovery capability adapters.
- [x] **P3-03** Integrate Nmap adapter for isolated test environments (XML parsing, strict target allowlist).
- [x] **P3-04** Integrate HTTP service identification (`httpx` adapter).
- [x] **P3-05** Implement DNS observation collection adapter.
- [x] **P3-06** Implement technology fingerprinting (`WhatWeb` / header & signature analysis).
- [x] **P3-07** Implement service metadata and banner extraction.
- [x] **P3-08** Implement asset deduplication across tools.
- [x] **P3-09** Implement asset classification (web app, API, host, container, database, network service).
- [x] **P3-10** Implement observation normalization into unified schema.
- [x] **P3-11** Implement asset confidence scoring.

### Asset Intelligence & Agent Integration Tasks
- [x] **P3-12** Implement structured asset records (ID, type, address/hostname, services, tech stack, version evidence, discovery timestamp, source, confidence, scope status).
- [x] **P3-13** Implement Reconnaissance Agent.
- [x] **P3-14** Implement Enumeration Agent.
- [x] **P3-15** Implement observation verification checks.
- [x] **P3-16** Implement shared persistent asset inventory updates.
- [x] **P3-17** Implement discovery task prioritization.
- [x] **P3-18** Implement discovery coverage reporting.

### Deliverable (`v0.3`)
- [x] Functioning reconnaissance engine that produces a normalized, verified asset inventory strictly within the approved testing boundary.

---

## Phase 4 — Vulnerability Intelligence and Research Engine (`v0.4`) ✅
- **Category:** Security Intelligence | **Estimated Duration:** 4 weeks | **Milestone:** M2 — Security Intelligence *(Phase 4 Completed)*
- **Objective:** Understand what vulnerabilities exist and determine whether they apply to observed assets.

### Data Integration Tasks
- [x] **P4-01** Integrate NVD API ingestion and local caching.
- [x] **P4-02** Integrate CVE record parsing and indexing.
- [x] **P4-03** Integrate CWE taxonomy hierarchy.
- [x] **P4-04** Integrate CVSS v3.1 / v4.0 metadata parsing.
- [x] **P4-05** Integrate OSV (Open Source Vulnerabilities) database.
- [x] **P4-06** Build security advisory ingestion pipeline (plus Syft/Trivy/Semgrep/Nuclei/ZAP capability adapters as needed).
- [x] **P4-07** Build vulnerability metadata normalization pipeline.
- [x] **P4-08** Build duplicate vulnerability resolution across feeds.
- [x] **P4-09** Build incremental vulnerability feed update tracking.

### Research Engine & Classification Tasks
- [x] **P4-10** Implement Vulnerability Research Agent.
- [x] **P4-11** Implement Application Analysis Agent.
- [x] **P4-12** Implement Infrastructure Analysis Agent.
- [x] **P4-13** Implement vulnerability-to-asset correlation (CPE/PURL + semantic retrieval via Qdrant).
- [x] **P4-14** Implement software version evidence analysis.
- [x] **P4-15** Implement configuration weakness analysis.
- [x] **P4-16** Implement affected-version range verification.
- [x] **P4-17** Implement contextual applicability reasoning (including contradictory evidence).
- [x] **P4-18** Implement evidence requirement specification per hypothesis.
- [x] **P4-19** Implement rule-based + LLM-assisted false-positive classification.
- [x] **P4-20** Support core weakness taxonomy: Injection, Broken Access Control, Authentication Weaknesses, Security Misconfiguration, Insecure Deserialization, Cryptographic Weaknesses, Dependency Vulnerabilities, Container Configuration Weaknesses, Network Service Exposure.

### Deliverable (`v0.4`)
- [x] Vulnerability intelligence engine that explains *why* a candidate weakness applies (or does not apply) to an observed asset, explicitly citing supporting and contradictory evidence.

---

## Phase 5 — Attack Graph Intelligence (`v0.5`) ✅
- **Category:** Advanced Research | **Estimated Duration:** 4–5 weeks | **Milestone:** M2 — Security Intelligence *(Phase 5 Completed)*
- **Objective:** Model how individual assets, identities, trust boundaries, and weaknesses chain into plausible compromise paths.

### Graph Architecture Tasks
- [x] **P5-01** Design typed attack graph schema (nodes, edges, attributes, confidence weights).
- [x] **P5-02** Define asset nodes.
- [x] **P5-03** Define vulnerability/weakness nodes.
- [x] **P5-04** Define identity and privilege nodes.
- [x] **P5-05** Define trust-boundary nodes.
- [x] **P5-06** Define service, network reachability, and dependency edges.
- [x] **P5-07** Define evidence provenance edges.
- [x] **P5-08** Implement incremental graph construction from assessment state.
- [x] **P5-09** Implement dynamic graph updates as validation refutes or confirms hypotheses.
- [x] **P5-10** Implement graph consistency and cycle/invariant checks.

### Analysis Engine & Advanced Research Tasks
- [x] **P5-11** Implement NetworkX baseline engine (plus optional Neo4j persistence adapter when complexity warrants).
- [x] **P5-12** Implement Attack Graph Agent.
- [x] **P5-13** Implement multi-hop path exploration algorithms.
- [x] **P5-14** Implement heuristic path prioritization and ranking baseline.
- [x] **P5-15** Implement relationship confidence propagation.
- [x] **P5-16** Implement structured natural-language + evidence-backed attack-path explanation.
- [x] **P5-17** Implement downstream security impact estimation.
- [x] **P5-18** Implement contradictory-evidence path pruning/penalization.
- [x] **P5-19** Implement graph visualization JSON APIs (React Flow & D3 compatible).
- [x] **P5-20** Research: Evaluate graph embeddings on benchmark graphs.
- [x] **P5-21** Research: Evaluate GraphSAGE path/node ranking.
- [x] **P5-22** Research: Evaluate GAT (Graph Attention Network) ranking.
- [x] **P5-23** Research: Compare GNN ranking against strong NetworkX heuristics and run ablations.

### Deliverable (`v0.5`)
- [x] Attack graph engine that discovers, ranks, and explains multi-step security-compromise paths over correlated findings.

---

## Phase 6 — Controlled Vulnerability Validation Laboratory (`v0.6`) ✅
- **Category:** Critical Engineering Phase | **Estimated Duration:** 4–6 weeks | **Milestone:** M3 — Working Assessment Engine *(Phase 6 Completed)*
- **Objective:** Establish reproducible, non-destructive proof of vulnerability and impact inside isolated Docker environments.

### Laboratory Infrastructure Tasks
- [x] **P6-01** Establish isolated Docker laboratory network topology (zero external egress).
- [x] **P6-02** Build laboratory environment orchestrator and scenario registry.
- [x] **P6-03** Integrate OWASP Juice Shop scenario container.
- [x] **P6-04** Integrate DVWA (Damn Vulnerable Web Application) scenario container.
- [x] **P6-05** Integrate WebGoat scenario container.
- [x] **P6-06** Create custom intentionally vulnerable API scenario environment (access control, IDOR, auth flaws).
- [x] **P6-07** Create infrastructure/container misconfiguration scenarios.
- [x] **P6-08** Implement reproducible laboratory snapshots and deterministic seeding.
- [x] **P6-09** Implement automated laboratory reset/teardown functionality.
- [x] **P6-10** Enforce strict container test isolation, network restrictions, CPU/memory/PID quotas, and execution time limits.

### Validation Engine & Impact Assessment Tasks
- [x] **P6-11** Define validation task schemas and safety pre-checks.
- [x] **P6-12** Define approved non-destructive test-case contracts.
- [x] **P6-13** Implement non-destructive validation adapters (HTTP/API replay, authz boundary check, template probe, config verifier).
- [x] **P6-14** Implement deterministic pass/fail/inconclusive result checkers.
- [x] **P6-15** Implement Validation Agent with controlled proof-of-concept execution.
- [x] **P6-16** Implement validation outcome classification (`Validated`, `Refuted`, `Inconclusive`, `Blocked`).
- [x] **P6-17** Implement full raw/sanitized evidence capture during validation.
- [x] **P6-18** Implement post-test cleanup and laboratory state restoration.
- [x] **P6-19** Implement automated validation reproducibility checks (repeat-run verification).
- [x] **P6-20** Implement Impact Assessment Agent (Confidentiality, Integrity, Availability, demonstrated access boundaries, theoretical vs. demonstrated impact separation, explicit validation limitations).

### Deliverable (`v0.6`)
- [x] Controlled validation laboratory and validation engine establishing reproducible, non-destructive proof of vulnerability in isolated environments.

---

## Phase 7 — Evidence and Verification Intelligence (`v0.7`) ✅
- **Category:** Trust and Reliability | **Estimated Duration:** 3 weeks | **Milestone:** M3 — Working Assessment Engine *(Phase 7 Completed)*
- **Objective:** Make every APATE finding cryptographically traceable and scientifically defensible.

### Evidence System Tasks
- [x] **P7-01** Define immutable `EvidenceObject` and `ExecutionReceipt` schemas.
- [x] **P7-02** Implement Evidence Collection Agent and object storage integration (local/S3-compatible).
- [x] **P7-03** Persist original tool observations alongside normalized records.
- [x] **P7-04** Record full execution metadata (assessment config, tool versions, model versions, timestamps, assessment/task IDs).
- [x] **P7-05** Implement SHA-256 cryptographic hashing and tamper-evident receipt chains for all artifacts.
- [x] **P7-06** Implement artifact provenance graph linking findings → validation runs → raw observations.
- [x] **P7-07** Implement authenticated evidence retrieval and integrity verification APIs.

### Independent Verification Tasks
- [x] **P7-08** Implement full deterministic + LLM Critic Verification pipeline.
- [x] **P7-09** Implement cross-agent duplicate finding detection and merging.
- [x] **P7-10** Implement evidence confidence calibration (strictly separate from exploitation probability).
- [x] **P7-11** Implement unsupported-claim and hallucinated-CVE detector.
- [x] **P7-12** Implement contradictory-evidence resolution protocol.
- [x] **P7-13** Implement automated false-positive rejection with rationale logging.
- [x] **P7-14** Enforce strict finding state machine: `Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`.

### Deliverable (`v0.7`)
- [x] End-to-end evidence and verification layer where every reported finding traces deterministically to cryptographically hashed observations and validation receipts.

---

## Phase 8 — Adaptive Intelligence and Model Specialization (`v0.8`) ✅
- **Category:** AI Research | **Estimated Duration:** 5–7 weeks | **Milestone:** M4 — Intelligent Platform *(Phase 8 Completed)*
- **Objective:** Specialize core ML components, implement 4-tier memory, and optimize bounded investigation strategy.

### Model Gateway & Specialized ML Tasks
- [x] **P8-01** Evaluate candidate foundation model families (Qwen, Llama, Mistral, hosted GPT-class models) on structured output and tool-use reliability.
- [x] **P8-02** Establish local model inference integration (`vLLM` / `Ollama`).
- [x] **P8-03** Establish hosted cloud model inference integration.
- [x] **P8-04** Implement full Unified Model Gateway (capability/cost/latency/privacy routing, usage tracking, retries).
- [x] **P8-05** Implement strict structured-output validation and schema repair.
- [x] **P8-06** Build curated vulnerability classification dataset (NVD/CVE/CWE/CVEfixes/Big-Vul/OWASP Benchmark).
- [x] **P8-07** Train baseline vulnerability classifier (TF-IDF/linear + Scikit-learn).
- [x] **P8-08** Fine-tune and evaluate encoder classifiers (`DeBERTa` / `ModernBERT`) for CWE/category/relevance prediction.
- [x] **P8-09** Build finding-confidence dataset from laboratory runs.
- [x] **P8-10** Train and calibrate finding-confidence estimation model.
- [x] **P8-11** Integrate best-performing attack-graph ranker (heuristic baseline vs. validated GNN).

### Agent Learning & 4-Tier Memory Tasks
- [x] **P8-12** Build agent performance telemetry datasets (efficiency, tool selection, validation yield).
- [x] **P8-13** Implement historical performance analytics and strategy recommendations.
- [x] **P8-14** Evaluate offline contextual bandits for bounded investigation action selection.
- [x] **P8-15** Compare adaptive planning against static planning under identical budgets.
- [x] **P8-16** Implement Working Memory (Redis-backed active assessment state).
- [x] **P8-17** Implement Episodic Memory (PostgreSQL + Qdrant indexed past investigations/results).
- [x] **P8-18** Implement Semantic Memory (verified security concepts, CWE/CVE relationships).
- [x] **P8-19** Implement Procedural Memory (validated assessment workflows and tool usage policies).
- [x] **P8-20** Implement memory deduplication, confidence scoring, provenance tracking, retrieval evaluation, and write-gating (prevent unverified hypotheses from polluting trusted memory).

### Deliverable (`v0.8`)
- [x] Adaptive multi-agent intelligence layer with specialized ML models, hybrid cloud/local routing, and provenance-gated 4-tier memory.

---

## Phase 9 — Reporting and Assessment Intelligence (`v0.9` prep) ✅
- **Category:** Product Layer | **Estimated Duration:** 2–3 weeks | **Milestone:** M4 — Intelligent Platform *(Phase 9 Completed)*
- **Objective:** Transform verified discoveries into enterprise- and publication-grade penetration-testing reports.

### Tasks
- [x] **P9-01** Implement Reporting Agent and deterministic report assembly pipeline.
- [x] **P9-02** Implement Executive Summary generator (risk overview, scope summary, key validated paths).
- [x] **P9-03** Implement standardized Technical Findings cards (Finding ID, Title, Asset, CWE/CVE, Contextual Severity, Evidence Confidence, Root Cause, Evidence Refs, Validation Outcome, Demonstrated Impact, Remediation, Provenance).
- [x] **P9-04** Implement Affected Asset Inventory and Coverage section.
- [x] **P9-05** Implement CVE/CWE mapping and contextual CVSS calculation.
- [x] **P9-06** Implement reproducible Proof-of-Concept evidence reference bundles.
- [x] **P9-07** Implement Impact Explanation and Attack Path narratives.
- [x] **P9-08** Implement actionable Remediation recommendations.
- [x] **P9-09** Implement explicit Limitations, Assumptions, and Inconclusive Findings disclosure section.
- [x] **P9-10** Implement chronological Assessment Timeline.
- [x] **P9-11** Implement JSON export (machine-readable canonical schema).
- [x] **P9-12** Implement HTML export (self-contained interactive report).
- [x] **P9-13** Implement PDF export (publication/client-ready layout).

### Deliverable
- [x] Automated, evidence-backed technical report generator exporting JSON, HTML, and PDF artifacts.

---

## Phase 10 — Interface and Visualization (`v0.9`) ✅
- **Category:** Frontend | **Estimated Duration:** 4 weeks | **Milestone:** M4 — Intelligent Platform *(Phase 10 Completed)*
- **Objective:** Build an interactive Next.js dashboard exposing APATE's multi-agent reasoning, attack graphs, and evidence provenance.

### Core Dashboard Tasks
- [x] **P10-01** Initialize Next.js + TypeScript + Tailwind CSS + `shadcn/ui` frontend workspace.
- [x] **P10-02** Build Project Dashboard and Assessment Status Cards.
- [x] **P10-03** Build Assessment Creation and Scope Authorization workflow UI (including operating mode and approval settings).
- [x] **P10-04** Build Live Agent Activity Monitor (identity, current task, status, inputs/outputs, duration, confidence, tool calls, approval gates).
- [x] **P10-05** Build Asset Explorer (inventory table, tech stack, confidence, scope badges).
- [x] **P10-06** Build Vulnerability Explorer (finding lifecycle filters, CWE/CVE, supporting vs. contradictory evidence).
- [x] **P10-07** Build Evidence & Provenance Explorer (raw receipts, SHA-256 hash verification, artifact viewer).
- [x] **P10-08** Build Assessment Report Viewer and export controls.

### Attack Graph & Cognitive Visualization Tasks
- [x] **P10-09** Build interactive Attack Graph Explorer with **React Flow** (asset nodes, vulnerability nodes, trust boundaries, relationship edges, highlighted paths, severity color coding, evidence overlays, interactive node inspector).
- [x] **P10-10** Build D3.js analytical views (benchmark comparison charts, confidence calibration plots).
- [x] **P10-11** Build Live Execution Timeline and Assessment Replay scrubber.
- [x] **P10-12** Build Agent Collaboration Graph & Decision History viewer.
- [x] **P10-13** Build Agent Disagreement Viewer (Agent hypothesis vs. Critic challenge & resolution).

### Deliverable (`v0.9`)
- [x] Integrated APATE platform with complete research and assessment dashboard.

---

## Phase 11 — Security Hardening and Production Engineering ✅
- **Category:** Production Readiness | **Estimated Duration:** 3–4 weeks | **Milestone:** M5 — Research Release *(Phase 11 Completed)*
- **Objective:** Harden APATE so the platform itself cannot be abused, hijacked via prompt injection, or leak outside authorized scope.

### Security Controls Tasks
- [x] **P11-01** Enforce strict multi-layer target allowlisting (DNS resolution + IP/CIDR verification at execution boundary).
- [x] **P11-02** Harden authorization record validation (signed scope tokens / expiration checks).
- [x] **P11-03** Implement scope inheritance checks for all delegated subtasks and redirects.
- [x] **P11-04** Enforce container network egress restrictions (default-deny firewall / Docker internal networks).
- [x] **P11-05** Isolate tool execution workers in ephemeral, non-root, least-privilege containers with strict resource limits.
- [x] **P11-06** Implement secret isolation (no tool container or LLM prompt receives platform secrets).
- [x] **P11-07** Harden human approval gates, execution cancellation, and global emergency kill-switch.
- [x] **P11-08** Verify tamper-evident audit logging and artifact integrity verification end-to-end.
- [x] **P11-09** Implement prompt-injection defenses (delimiter isolation, untrusted-data tagging, schema enforcement, indirect injection tests on hostile target responses).
- [x] **P11-10** Implement strict tool-output sanitization and malicious document/response handling.
- [x] **P11-11** Automate dependency & container vulnerability scanning in CI (Trivy, pip-audit, npm audit).
- [x] **P11-12** Conduct internal penetration test and red-team review of APATE itself.

### Reliability & Chaos Testing Tasks
- [x] **P11-13** Test agent failures, infinite-loop guards, and malformed LLM outputs.
- [x] **P11-14** Test interrupted assessments and checkpoint resume recovery.
- [x] **P11-15** Test database/Redis disconnection and recovery.
- [x] **P11-16** Test concurrent assessments and resource exhaustion isolation.
- [x] **P11-17** Test tool timeouts and orphaned container cleanup.
- [x] **P11-18** Run automated negative security tests verifying unauthorized target attempts are deterministically blocked.
- [x] **P11-19** Configure Prometheus metrics, Grafana dashboards, and OpenTelemetry distributed tracing.

### Deliverable
- [x] Hardened, observable, resilient APATE platform ready for rigorous benchmark evaluation.

---

## Phase 12 — Benchmarking, Research Validation and Release (`v1.0` — Historical Synthetic Simulation; Audit Remediated in Phase 13)
- **Category:** Research Release | **Estimated Duration:** 4–6 weeks | **Milestone:** M5 — Research Release *(Software Simulation Archived; Live Validation Moved to Phase 13)*
- **Audit Note (2026-12-30):** Phase 12 produced a working software-level benchmark harness and manifest infrastructure, but an audit confirmed it relied on inline Nmap fixtures, `httpx.MockTransport`, a 7-item ground-truth set, and predefined competitor sets rather than live Docker executions. Its ledger is preserved in `research/results/historical/synthetic_v1_experiment_ledger.json`, all empirical comparative claims have been withdrawn, and genuine live experimental validation is tracked in **Phase 13** below.

### Benchmarking Tasks
- [x] **P12-01** Construct reproducible benchmark suite harness (synthetic simulation archived; live runner built in Phase 13.5).
- [x] **P12-02** Establish initial ground-truth manifest (superseded by `APATE-GT-v2` in Phase 13.4).
- [ ] **P12-03** Run executable Conventional Scanner baseline against live Docker lab *(moved to P13.5)*.
- [ ] **P12-04** Run executable Single-Agent LLM baseline against live Docker lab *(moved to P13.5)*.
- [ ] **P12-05** Run Full APATE Multi-Agent evaluation against live Docker lab across repeated clean snapshots *(moved to P13.5)*.
- [x] **P12-06** Implement metric calculation suite (extended with bootstrap 95% CIs in Phase 13.5).

### Ablation Experiments *(Live Execution Moved to Phase 13.5)*
- [ ] **P12-07** Ablation 1: Single-agent vs. Multi-agent (RQ1) on live lab.
- [ ] **P12-08** Ablation 2: Without Critic/Evidence Verification vs. With Verification (RQ2) on live lab.
- [ ] **P12-09** Ablation 3: Rule-based Graph Ranking vs. GNN Graph Ranking (RQ3) on held-out graphs.
- [ ] **P12-10** Ablation 4: Without Memory vs. With Episodic & Procedural Memory (RQ4) on live repeated runs.
- [ ] **P12-11** Ablation 5: Static Planning vs. Adaptive Planning under fixed budgets (RQ5) on live runs.

### Release Engineering Tasks
- [x] **P12-12** Freeze initial benchmark manifest format.
- [x] **P12-13** Freeze model versions, prompt templates, and configuration hashes.
- [x] **P12-14** Generate experiment ledger infrastructure (`research/results/`).
- [x] **P12-15** Implement clean-room reproducibility verification tests.
- [x] **P12-16** Publish technical documentation and architecture guide (`docs/TECHNICAL_GUIDE.md`).
- [x] **P12-17** Draft research paper methodology (`research/papers/APATE_Research_Paper_Draft.md` — empirical claims withdrawn pending Phase 13).
- [x] **P12-18** Tag historical prototype `v1.0` *(superseded by Phase 13 `v0.9.0-live-candidate` → `v1.0.0-research-validated`)*.

---

## Phase 13 — Scientific Remediation & Live Validation (40-Item Recovery Master Tracker)
- **Category:** Scientific Remediation & Live Validation | **Objective:** Transform APATE from an extensively implemented architecture into an experimentally demonstrated, statistically rigorous offensive security research platform.

### 13.1 — Scientific Remediation (`P0`)
- [x] **P13-01** Withdraw unsupported metrics and comparative claims from paper, README, and public docs.
- [x] **P13-02** Preserve historical synthetic ledger (`research/results/historical/synthetic_v1_experiment_ledger.json`).
- [x] **P13-03** Update paper and README research status honestly.
- [x] **P13-04** Separate synthetic and live experiment records (production ledger enforces `synthetic_records_permitted: false`).
- [x] **P13-05** Audit benchmark provenance and reject non-live runs in the live benchmark runner.

### 13.2 — Live Laboratory (`P0`)
- [ ] **P13-06** Inspect Docker services and live runtime image identities.
- [ ] **P13-07** Pin vulnerable application images and record runtime image digests.
- [x] **P13-08** Unify canonical hostnames (`juice-shop.apate.lab`, `dvwa.apate.lab`, `webgoat.apate.lab`, `api.apate.lab`, `redis.apate.lab`) across Docker Compose, catalog, and ground truth.
- [ ] **P13-09** Verify internal Docker network (`172.28.0.0/24`) and zero external egress isolation at runtime.
- [x] **P13-10** Implement actual Docker container lifecycle management (`DockerRuntimeController`).
- [ ] **P13-11** Implement real container snapshot and restore verification.
- [ ] **P13-12** Run live laboratory readiness and smoke tests against running Docker daemon.

### 13.3 — Live Execution & Security Wiring (`P1`)
- [x] **P13-13** Separate `live` and `fixture` adapter modes explicitly (zero silent fallback to fixtures).
- [x] **P13-14** Wire `ScopeTokenSigner`, `ScopeInheritanceEnforcer`, and `PromptInjectionAndOutputSanitizer` directly into `CapabilityExecutionEngine.execute()`.
- [ ] **P13-15** Connect real service discovery (`nmap` + `httpx` + TCP Redis probe) with execution-mode provenance in receipts.
- [x] **P13-16** Integrate live vulnerability observations & separate live vs. fixture feeds (`source_mode: live_api | local_cache | fixture` + disk cache + cosine vector retrieval).
- [ ] **P13-17** Connect agents to real live lab evidence without mock transport.
- [x] **P13-18** Tighten validation adapters (credentialed CORS context, low-priv authz oracle, live TCP service probe) with independent checks.

### 13.4 — Ground Truth (`APATE-GT-v2`, `P1`)
- [x] **P13-19** Design `APATE-GT-v2` strict schema separating Level 1 (advisory) and Level 2 (behavioral) ground truth.
- [x] **P13-20** Create 180 structured vulnerability candidate instances (`datasets/benchmarks/apate_gt_v2.json` across web, API, auth, infra, dependencies, decoys; `review_status: pending` until independently audited).
- [x] **P13-21** Add 40 explicit negative controls and patched-version decoys across all 5 canonical hosts.
- [ ] **P13-22** Independently review vulnerability applicability and preconditions (promote `review_status` from `pending` → `reviewed_verified`).
- [x] **P13-23** Freeze scenario/family-grouped benchmark partitions (108 train/dev 60%, 36 val 20%, 36 held-out eval 20%) with zero cross-split leakage.
- [x] **P13-24** Publish `APATE-GT-v2` dataset provenance manifest with SHA-256 hash (`datasets/manifests/apate_gt_v2_manifest.json`).

### 13.5 — Actual Benchmarks (`P1`)
- [x] **P13-25** Implement executable scanner baseline (`B1`: Nuclei / OWASP ZAP / Nmap runner).
- [x] **P13-26** Implement executable single-agent LLM baseline (`B2`) over identical `CapabilityExecutionEngine` and budget.
- [ ] **P13-27** Run live memory ablation (`B3` vs. `B5`).
- [ ] **P13-28** Run live critic ablation (`B4` vs. `B5`).
- [ ] **P13-29** Run complete APATE (`B5`) against live Docker lab.
- [ ] **P13-30** Repeat across clean restored snapshots and multiple seeds.
- [ ] **P13-31** Capture genuine wall-clock times, token consumption, and tool receipts.
- [x] **P13-32** Calculate hierarchical bootstrap 95% confidence intervals and paired baseline comparisons.

### 13.6 — CI Remediation, Release & Publication (`P0`/`P1`)
- [x] **P13-33** Resolve Bandit `B314` XML parsing finding (`defusedxml` in `nmap_adapter.py`).
- [x] **P13-34** Make CI dependency audits blocking (remove `|| true` from `pip-audit`).
- [x] **P13-35** Run complete test suite including Phase 13 hardening & schema tests.
- [ ] **P13-36** Verify GitHub Actions CI workflow succeeds end-to-end.
- [ ] **P13-37** Perform independent research audit of live runs.
- [ ] **P13-38** Generate reproducible live experiment ledger (`live_experiments`).
- [ ] **P13-39** Rebuild research paper strictly from verified live experiment artifacts.
- [ ] **P13-40** Release `v0.9.0-live-candidate` → `v1.0.0-research-validated`.

### 13.7 — Live Runtime Integration & Benchmark Qualification (Second Audit Remediation)
- [x] **P13.7-A** Fix `DockerRuntimeController` to inspect immutable registry `RepoDigests` (not local config ID), verify expected digests, `Health.Status == "healthy"`, expected IP, and `Internal=true` (fail closed).
- [x] **P13.7-B** Fix `verify_live_lab.py` egress verification (`EgressProbeStatus` distinguishing `probe_tool_missing` from `egress_blocked`), add egress self-test, fix `scenario.host`, and implement real HTTP/protocol smoke checks + DNS checks for all 5 services.
- [x] **P13.7-C** Wire real `OrchestratorFeatureFlags` (`use_shared_memory`, `use_independent_critic`, `use_adaptive_planner`, `include_validation_stage`) + runtime execution telemetry & negative tests proving disabled ablation components never execute.
- [x] **P13.7-D** Implement genuine `IterativeSingleAgentLLMBaseline` (`B2`) over identical model gateway, tools, signed scope, and budget; cover ALL allowed targets in `B1` with aggregate receipts.
- [x] **P13.7-E** Wire real `ControlledValidationEngine` + `ValidationAgent` into `B5` and fail closed if `validation_executed` is `False`; propagate HMAC-signed scope tokens across all live agents.
- [x] **P13.7-F** Implement two-level hierarchical bootstrap 95% CIs (`scenario -> instance`), instance-ID-aligned paired deltas, and 3-tier `APATE-GT-v2` review schema (`author_reviewed`, `independently_reviewed`, `behaviorally_verified`).
- [x] **P13.7-G** Fix CI Trivy step (Aqua signed APT repo instead of invalid `0.28.0` tag) and patch frontend `postcss` override (`npm audit: 0 vulnerabilities`).

---

## Phases 14–20 — Post-Remediation Engineering Foundations *(Empirical Validation Deferred Until Post-Phase-13)*

- [x] **K8s & Scale-Out Infra (Plan §5.3/§5.5):** Added zero-egress Kubernetes `NetworkPolicy` + restricted non-root Deployment (`infrastructure/k8s/apate-platform.yaml`) and `scale` profile (`neo4j`, `minio`) in `docker-compose.yml`.
- [x] **Internal Self-Security Red-Team Suite (`P11-12`):** Automated adversarial self-audit (`tests/security/test_apate_self_pentest.py`) covering JWT `alg=none`, scope-token tampering, cloud metadata hostname SSRF (caught and fixed `metadata.google.internal`), XXE, path traversal, prompt injection, and report XSS.
- [x] **Phase 14 — Advanced AppSec:** Multi-step workflow bypass, BOLA, and BFLA analyzer (`backend/agents/application_analysis/advanced_appsec.py`).
- [x] **Phase 15 — Cloud Config & IAM Attack Graphs:** AWS IAM & Kubernetes RBAC policy-to-graph analyzer (`backend/intelligence/cloud/iam_analyzer.py`).
- [x] **Phase 16 — Enterprise Attack-Path Intelligence:** Choke-point minimum-remediation path analyzer (`backend/graph/analysis/enterprise_paths.py`).
- [x] **Phase 17 — Autonomous Assessment Optimization:** Budget-constrained Value-of-Information (VoI) planner optimizer (`backend/core/planner/budget_optimizer.py`).
- [x] **Phase 18 — Continuous Vulnerability Research:** Feed freshness SLA monitor & advisory snapshot diff engine (`backend/intelligence/advisories/freshness.py`).
- [x] **Phase 19 — Cross-Environment Generalization:** Leave-One-Environment-Out (LOEO) transfer benchmark evaluator (`research/experiments/cross_env_transfer.py`).
- [x] **Phase 20 — Research Ecosystem SDK:** Community plugin registry & SHA-256 reproducible artifact bundle exporter (`research/ecosystem/sdk.py`).
