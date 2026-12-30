# APATE — Software Requirements Specification (SRS)

**Project:** APATE — Autonomous Penetration Assessment, Testing & Evaluation  
**Version:** 0.1 (Phase 0 Specification)  

---

## 1. Purpose & Architectural Invariants

This specification defines the functional requirements, non-functional requirements, canonical data contracts, and technology standards for APATE.

### Non-Negotiable Architectural Invariants
1. **Model-Agnostic Intelligence:** All LLM and ML invocations pass through the Unified Model Gateway; replacing a cloud or local model must never require rewriting agent logic.
2. **Tool-Agnostic Capabilities:** Agents invoke abstract capabilities (e.g., `network.service_discovery`, `http.fingerprint`), never raw shell commands or hardcoded tool binaries.
3. **Fail-Closed Scope Governance:** Every capability invocation must pass deterministic policy verification against the signed `AuthorizationScope` before execution.
4. **Evidence-First Findings:** No finding may transition to `Validated` without immutable, cryptographically hashed supporting receipts verified independently of the proposing agent.
5. **Confidence ≠ Exploitability:** Evidence confidence (how strongly observations support a claim) and exploitation feasibility/impact must be tracked as distinct metrics.

---

## 2. Functional Requirements

### L1 — Safety & Governance
- **FR-01:** Validate target allowlists, exclusions, operating modes, and time/resource budgets before starting any assessment.
- **FR-02:** Enforce scope checks deterministically at the capability execution boundary, including post-DNS-resolution IP verification and HTTP redirect target checking.
- **FR-03:** Support human approval interrupts (blocking state transitions until explicitly approved/denied) for Assisted and Supervised Autonomous modes.
- **FR-04:** Maintain an append-only, tamper-evident audit log recording every assessment lifecycle event, policy decision, tool invocation, approval, and emergency stop.
- **FR-05:** Provide immediate assessment cancellation and global emergency shutdown controls that terminate active tool containers cleanly.

### L2 — Evidence & Verification
- **FR-06:** Persist raw tool output, normalized structured observations, and execution metadata (tool version, model version, prompt hash, config hash, timestamps, task ID) as immutable `EvidenceObject` records.
- **FR-07:** Compute SHA-256 digests over every stored artifact and link them into verifiable `ExecutionReceipt` records.
- **FR-08:** Enforce the finding lifecycle state machine:
  `Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`.
- **FR-09:** Provide an independent Critic/Verification pipeline combining deterministic checks (CVE existence, version-range match, receipt signature/presence, schema validity) with independent reasoning to detect hallucinations, duplicates, and unsupported severity claims.

### L3 — Memory & Knowledge
- **FR-10:** Maintain four distinct memory tiers:
  - *Working Memory* (Redis): live assessment state and active task context.
  - *Episodic Memory* (PostgreSQL + Qdrant): historical investigation trajectories, observations, and outcomes.
  - *Semantic Memory* (Qdrant + PostgreSQL): curated security concepts, CWE/CVE relationships, and verified knowledge.
  - *Procedural Memory* (PostgreSQL): validated assessment workflows and tool-selection policies.
- **FR-11:** Gate writes to Semantic and Procedural memory so unverified hypotheses cannot contaminate trusted knowledge.

### L4 — Security Intelligence & Attack Graphs
- **FR-12:** Ingest, normalize, deduplicate, and track incremental updates from NVD, CVE, CWE, CVSS (v3.1/v4.0), OSV, and security advisories.
- **FR-13:** Correlate observed asset metadata (services, software versions, CPEs/PURLs, configs) against vulnerability feeds, explicitly capturing both supporting and contradictory evidence.
- **FR-14:** Construct typed directed attack graphs containing Asset, Vulnerability, Identity/Privilege, and Trust-Boundary nodes linked by Reachability, Dependency, Exploitation, and Evidence edges.
- **FR-15:** Rank multi-step attack paths using a reproducible NetworkX heuristic baseline and expose graph APIs for experimental GNN rankers (GraphSAGE, GAT) and frontend visualization.

### L5 — Capability & Execution
- **FR-16:** Expose a typed `CapabilityRegistry` mapping abstract security capabilities to sandboxed tool adapters (initial set: Nmap, Nuclei, OWASP ZAP, httpx, WhatWeb, Semgrep, Trivy, Syft).
- **FR-17:** Execute all adapters inside isolated, non-root, resource-bounded execution contexts with explicit timeouts and structured output parsers.
- **FR-18:** Support non-destructive laboratory validation adapters with deterministic outcome classification (`Validated`, `Refuted`, `Inconclusive`, `Blocked`) and automated lab state cleanup/restoration.

### L6–L8 — Multi-Agent Intelligence, Orchestration & Cognitive Routing
- **FR-19:** Orchestrate specialized agents via LangGraph stateful workflows supporting conditional routing, safe parallel fan-out, task dependency DAGs, PostgreSQL checkpointing, retry policies, and budget enforcement.
- **FR-20:** Implement Layer A cognitive roles (Master Orchestrator, Planning Agent, Critic Agent) and Layer B offensive intelligence roles (Reconnaissance, Enumeration, Vulnerability Research, Application Analysis, Infrastructure Analysis, Attack Graph, Validation, Impact Assessment, Evidence Collection, Reporting).
- **FR-21:** Prevent duplicate task execution and unbounded agent loops via task deduplication, deterministic completion criteria, and step/token/time caps.
- **FR-22:** Route model requests via a Unified Model Gateway supporting both cloud LLMs and local inference (`vLLM` / `Ollama`) according to task complexity, latency, cost, and privacy requirements.

### L9–L10 — API Gateway, Reporting & Frontend Interface
- **FR-23:** Provide versioned REST APIs (`/api/v1/...`) with FastAPI and Pydantic v2 validation, authentication/RBAC, and real-time event streaming (SSE/WebSockets).
- **FR-24:** Generate structured security reports containing Executive Summary, Technical Findings (all 12 required fields), Affected Assets, CVE/CWE & Contextual CVSS, PoC Evidence Refs, Attack Path Explanations, Remediation, Limitations/Assumptions, and Timeline; export to JSON, HTML, and PDF.
- **FR-25:** Provide a Next.js + TypeScript dashboard featuring assessment management, live agent activity monitoring, interactive React Flow attack graphs, D3 analytics, evidence/provenance inspection, disagreement viewer, and assessment replay.

---

## 3. Non-Functional Requirements

| ID | Category | Requirement |
| :--- | :--- | :--- |
| **NFR-01** | **Safety / Isolation** | Zero network egress from validation lab networks to external hosts; fail-closed policy enforcement on any scope ambiguity. |
| **NFR-02** | **Reproducibility** | Every assessment run records Git commit hash, config hash, model IDs, tool versions, random seeds, and lab snapshot IDs to enable deterministic replay. |
| **NFR-03** | **Evidence Integrity** | All stored artifacts are immutable and verified via SHA-256 digests; provenance links every finding back to raw tool execution receipts. |
| **NFR-04** | **Reliability** | Workflow state checkpoints to PostgreSQL at every graph superstep; assessments survive worker restarts and recover gracefully from tool timeouts or malformed LLM outputs. |
| **NFR-05** | **Bounded Execution** | Every assessment enforces hard ceilings on wall-clock duration, token spend, concurrent workers, and container CPU/memory/PID quotas. |
| **NFR-06** | **Observability** | Structured JSON logs, OpenTelemetry traces across API/orchestrator/tool calls, and Prometheus metrics for latency, token usage, and error rates. |
| **NFR-07** | **Security of APATE** | Untrusted target outputs are treated as hostile data (prompt-injection isolation & output sanitization); secrets are never exposed to LLM prompts or tool containers. |
| **NFR-08** | **Modularity** | Modular monolith architecture initially; strict interface contracts between layers so services can be extracted later without rewriting domain logic. |

---

## 4. Core Domain Data Contracts

### 4.1 Finding Record (Canonical Reporting Schema)
Every reported finding MUST populate:
1. `finding_id` — Globally unique UUID/stable identifier.
2. `title` — Concise technical vulnerability name.
3. `asset_id` — Reference to affected normalized asset.
4. `classification` — CWE ID(s) and verified CVE ID(s) (if applicable).
5. `severity` — Contextual severity rating + CVSS vector/score.
6. `evidence_confidence` — Calibrated confidence score `[0.0, 1.0]` based strictly on evidence quality.
7. `status` — `Hypothesized | Under Investigation | Validated | Rejected | Inconclusive`.
8. `root_cause` — Underlying architectural, code, or configuration weakness.
9. `evidence_refs` — List of immutable `EvidenceObject` IDs and SHA-256 hashes (including contradictory evidence if present).
10. `validation_outcome` — Controlled lab validation status, reproducibility count, and limitations.
11. `impact` — Demonstrated vs. theoretical CIA security impact and access boundary crossed.
12. `remediation` — Specific, actionable corrective guidance.
13. `provenance` — Proposing agent, Critic verdict, model IDs, tool versions, and timestamps.

### 4.2 Asset Record
`asset_id`, `assessment_id`, `asset_type`, `address_or_hostname`, `ports_and_services`, `technology_stack`, `version_evidence`, `discovery_timestamp`, `discovery_source`, `confidence`, `scope_status`.

### 4.3 Global Assessment State (`AssessmentState`)
`assessment_id`, `target_scope`, `authorization_record`, `operating_mode`, `objectives`, `asset_inventory`, `current_agent`, `active_tasks`, `completed_tasks`, `observations`, `vulnerability_hypotheses`, `verified_findings`, `evidence_references`, `attack_graph_ref`, `execution_status`, `budget_usage`, `agent_confidence`, `approval_state`.

---

## 5. Consolidated Technology Stack

| Component | Primary Choice | Alternative / Evolution Path |
| :--- | :--- | :--- |
| **Language** | Python 3.12+ | Rust for performance-critical modules later |
| **Backend API** | FastAPI + Pydantic v2 | — |
| **Orchestration** | LangGraph | — |
| **LLM Integration** | Unified Gateway (LangChain / Direct SDKs) | OpenAI-compatible protocol |
| **Local Inference** | vLLM / Ollama | llama.cpp |
| **Foundation Models** | Qwen / Llama / Mistral + Hosted GPT-class | Evaluated per role on APATE benchmark |
| **ML / Deep Learning** | PyTorch + Scikit-learn | DeBERTa / ModernBERT encoders |
| **Graph Intelligence** | NetworkX (baseline) + PyTorch Geometric (GNN) | Neo4j when graph scale justifies |
| **Relational DB** | PostgreSQL + Alembic | — |
| **Vector DB** | Qdrant | FAISS for offline local experiments |
| **Cache / Working State** | Redis + Redis Streams | Kafka at high multi-tenant scale |
| **Frontend** | Next.js + TypeScript + Tailwind CSS + shadcn/ui | — |
| **Visualization** | React Flow + D3.js | — |
| **Security Adapters** | Nmap, Nuclei, OWASP ZAP, httpx, WhatWeb, Semgrep, Trivy, Syft | Extensible plugin adapters |
| **Containers & Deploy** | Docker + Docker Compose (initial) | Kubernetes (later scale) |
| **Observability** | OpenTelemetry + Prometheus + Grafana | — |
| **Testing & CI** | Pytest + Hypothesis + GitHub Actions | — |
