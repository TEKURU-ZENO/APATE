# APATE — Initial System Architecture

**Project:** APATE — Autonomous Penetration Assessment, Testing & Evaluation  
**Version:** 0.1 (Phase 0 Specification)  

---

## 1. Ten-Layer Engineering Architecture

APATE separates user interaction, cognitive planning, specialized reasoning, deterministic tool execution, intelligence, memory, evidence, and safety into ten strictly layered boundaries:

```mermaid
flowchart TB
    L10["L10: Interface Layer (Next.js, React Flow, D3.js)"]
    L9["L9: API Gateway (FastAPI, Auth, RBAC, SSE/WS)"]
    L8["L8: Cognitive Routing (Unified Model Gateway, Intent & Capability Router)"]
    L7["L7: Orchestration (LangGraph State Machine, Planner, Critic, Checkpoints)"]
    L6["L6: Agent Intelligence (10 Specialized Offensive Research Agents)"]
    L5["L5: Capability & Execution (Capability Registry, Sandboxed Tool Adapters)"]
    L4["L4: Security Intelligence (CVE, CWE, CVSS, OSV, Attack Graphs)"]
    L3["L3: Memory & Knowledge (Working, Episodic, Semantic, Procedural)"]
    L2["L2: Evidence & Verification (Immutable Receipts, SHA-256 Provenance, Verifier)"]
    L1["L1: Safety & Governance (Scope Policy Engine, Approvals, Audit Trail)"]

    L10 --> L9 --> L8 --> L7 --> L6
    L6 --> L5
    L6 --> L4
    L6 --> L3
    L5 --> L1
    L5 --> L2
    L7 --> L2
    L7 --> L1
```

---

## 2. Three-Layer Multi-Agent Hierarchy

Agents never communicate in unbounded free-form chat loops. Every task is governed by typed state, explicit objectives, required evidence, budgets, and completion criteria.

```mermaid
flowchart TD
    subgraph LayerA["Layer A — Cognitive Orchestration"]
        MO["Master Orchestrator"]
        PL["Planning Agent"]
        CR["Critic / Verification Agent"]
    end

    subgraph LayerB["Layer B — Offensive Intelligence Agents"]
        REC["Reconnaissance"]
        ENU["Enumeration"]
        VR["Vulnerability Research"]
        APP["Application Analysis"]
        INF["Infrastructure Analysis"]
        AG["Attack Graph"]
        VAL["Validation"]
        IMP["Impact Assessment"]
        EVI["Evidence Collection"]
        REP["Reporting"]
    end

    subgraph LayerC["Layer C — Shared Intelligence (4-Tier Memory)"]
        WM["Working Memory (Redis)"]
        EM["Episodic Memory (Postgres + Qdrant)"]
        SM["Semantic Memory (Verified Security KG)"]
        PM["Procedural Memory (Validated Workflows)"]
    end

    MO <--> PL
    MO --> LayerB
    LayerB --> CR
    CR --> MO
    LayerA <--> LayerC
    LayerB <--> LayerC
```

### Layer A — Cognitive Orchestration
1. **Master Orchestrator:** Owns objective decomposition, task assignment, dependency tracking, budget/permission enforcement, and disagreement resolution.
2. **Planning Agent:** Selects investigation strategies, prioritizes assets/hypotheses, identifies missing evidence, and replans when observations contradict assumptions.
3. **Critic / Verification Agent:** Independently evaluates outputs by inspecting raw evidence receipts and deterministic validation results—flagging hallucinated CVEs, duplicate findings, unsupported claims, and inflated severity.

### Layer B — Offensive Intelligence Agents
1. **Reconnaissance Agent:** Authorized asset and attack-surface discovery.
2. **Enumeration Agent:** Service, protocol, technology stack, and configuration identification.
3. **Vulnerability Research Agent:** Correlates asset observations against NVD/CVE/CWE/OSV/advisory feeds.
4. **Application Analysis Agent:** Investigates web/API logic, access control, authentication, and injection weaknesses.
5. **Infrastructure Analysis Agent:** Investigates host, container, dependency, and network exposure weaknesses.
6. **Attack Graph Agent:** Constructs and analyzes multi-hop weakness relationships across trust boundaries.
7. **Validation Agent:** Designs and executes approved, non-destructive proof-of-concept checks in isolated labs.
8. **Impact Assessment Agent:** Classifies demonstrated vs. theoretical CIA consequences and access boundaries.
9. **Evidence Collection Agent:** Preserves raw artifacts, normalized metadata, cryptographic hashes, and execution receipts.
10. **Reporting Agent:** Compiles structured technical and executive assessments (JSON, HTML, PDF).

### Layer C — Four-Tier Shared Memory
- **Working Memory (Redis):** Ephemeral current assessment state, active tasks, lock/budget counters.
- **Episodic Memory (PostgreSQL + Qdrant):** Past investigation histories, observations, tool yields, and outcomes.
- **Semantic Memory (Qdrant + PostgreSQL):** Curated security knowledge, verified CWE/CVE patterns, and validated relationships.
- **Procedural Memory (PostgreSQL):** Proven investigation playbooks and tool-usage policies.
- *Write-Gating Invariant:* Only Critic-verified observations/workflows may promote into Semantic or Procedural memory.

---

## 3. Capability-Separated Execution Pipeline

No agent ever receives shell access or direct binary invocation privileges. Every external interaction follows a strict deterministic mediation pipeline:

```mermaid
sequenceDiagram
    participant Agent as Specialized Agent (L6)
    participant Reg as Capability Registry (L5)
    participant Pol as Scope Policy Engine (L1)
    participant Exec as Sandboxed Execution Engine (L5)
    participant Evid as Evidence Engine (L2)

    Agent->>Reg: Request capability(name, target, params)
    Reg->>Reg: Validate capability schema & parameter bounds
    Reg->>Pol: Check AuthorizationScope, budget & approval gate
    alt Denied or Out-of-Scope
        Pol-->>Evid: Append immutable POLICY_DENIED audit event
        Pol-->>Agent: Structured PolicyDeniedError
    else Approved
        Pol->>Exec: Dispatch ephemeral sandboxed adapter
        Exec->>Evid: Store raw output, metadata & SHA-256 receipt
        Evid-->>Agent: Return sanitized StructuredObservation + receipt_id
    end
```

---

## 4. Hybrid Model Gateway & Specialized ML Strategy

APATE decouples reasoning quality from any single LLM vendor via the **Unified Model Gateway**:
- **Cloud Inference:** Hosted frontier/GPT-class models for complex multi-step planning, ambiguity resolution, and technical synthesis.
- **Local Inference:** Quantized open-weight models (Qwen, Llama, Mistral via `vLLM` or `Ollama`) for high-frequency structured extraction, classification, private environments, and offline research.
- **Task-Aware Routing:** Routes requests by capability profile, structured-output reliability, context size, latency, cost, and data privacy policy.

### Four Targeted Research ML Components
1. **Vulnerability Classification Model:** Fine-tuned encoder (`DeBERTa` / `ModernBERT`) predicting weakness category, CWE, relevance, and evidence requirements.
2. **Finding Confidence Model:** Calibrated model estimating evidence support from tool observations, version certainty, validation status, and contradictory signals.
3. **Attack-Path Ranking Model:** Strong NetworkX heuristic baseline first; evaluated against GraphSAGE and GAT (PyTorch Geometric) only if GNNs demonstrably outperform heuristics.
4. **Bounded Agent Strategy Optimization:** Offline contextual bandits trained on laboratory telemetry to maximize evidence yield per unit budget (never unrestricted online RL on live systems).

---

## 5. Data & Infrastructure Evolution Strategy

- **Day 1 (Modular Monolith):** FastAPI + LangGraph + PostgreSQL (relational + LangGraph checkpoints) + Redis (working state + Redis Streams) + Qdrant (vector retrieval) + Local/S3 Object Storage + Docker Compose.
- **Scale-Up Path (Only When Justified by Load/Complexity):**
  - Introduce **Neo4j** when cross-assessment graph traversals exceed in-memory NetworkX capabilities.
  - Introduce **Kafka** when high-concurrency multi-tenant event throughput exceeds Redis Streams.
  - Introduce **Kubernetes** when horizontal worker isolation/scaling exceeds single-host Docker Compose.

---

## 6. Target Monorepo Structure (Just-In-Time Creation)

Modules are created incrementally as their corresponding implementation phase begins:

```text
APATE/
├── backend/
│   ├── api/                # Phase 1: routes, middleware, dependencies
│   ├── core/               # Phase 2: orchestrator, planner, critic, state, event_engine
│   ├── agents/             # Phases 3-9: 10 specialized agent packages
│   ├── capabilities/       # Phase 3: registry, adapters, execution, permissions
│   ├── intelligence/       # Phase 4: cve, cwe, cvss, advisories, correlation
│   ├── graph/              # Phase 5: schema, builder, analysis, ranking
│   ├── memory/             # Phase 8: working, episodic, semantic, procedural
│   ├── validation_lab/     # Phase 6: environments, adapters, test_cases, recovery
│   ├── evidence/           # Phase 7: receipts, hashing, provenance
│   ├── reporting/          # Phase 9: JSON/HTML/PDF report generators
│   ├── safety/             # Phases 1, 3, 11: scope engine, policy, sanitization
│   └── config/             # Phase 1: typed settings & model gateway config
├── frontend/               # Phase 10: Next.js + React Flow + D3 dashboard
├── models/                 # Phase 8: classifier, confidence, graph_ranker, evaluation
├── datasets/               # Phases 8 & 12: raw, processed, benchmarks, manifests
├── laboratory/             # Phase 6: docker, vulnerable_apps, scenarios, fixtures
├── research/               # Phases 0, 8, 12: literature, experiments, ablations, results, papers
├── infrastructure/         # Phases 1 & 11: Docker, CI/CD, OpenTelemetry, Prometheus/Grafana
├── tests/                  # Phases 1-12: unit, integration, security, chaos suites
└── docs/                   # Phase 0+: PRD, SRS, Architecture, Threat Model, Benchmarks, ADRs
```
