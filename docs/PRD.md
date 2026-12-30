# APATE — Product Requirements Document (PRD)

**Project:** APATE — Autonomous Penetration Assessment, Testing & Evaluation  
**Motto:** *Intelligence Behind the Unknown.*  
**Classification:** Autonomous Offensive Cybersecurity Research Platform  
**Version:** 0.1 (Phase 0 Specification)  

---

## 1. Executive Vision & Identity

**APATE** is a multi-agent autonomous penetration testing and offensive vulnerability research platform. It is deliberately **not** a thin LLM wrapper around Nmap or Nuclei, nor is it a defensive SOC alerting tool.

Given an explicitly authorized target and bounded scope, APATE independently investigates the attack surface, discovers and correlates security weaknesses, models how individual flaws compose into multi-step attack paths, validates exploitability in a controlled environment using non-destructive adapters, and generates a cryptographically traceable, technically defensible security assessment.

### Core Research Contribution
APATE's distinguishing contribution is **evidence-grounded autonomous vulnerability discovery**:
- Investigates iteratively rather than running static signature checks.
- Strictly separates *unverified hypotheses* from *independently validated findings*.
- Connects isolated weaknesses across assets, identities, and trust boundaries into ranked attack paths.
- Challenges its own conclusions via an independent deterministic + LLM Critic layer.
- Establishes reproducible, cryptographically hashed proof of impact.
- Explains underlying root causes, contextual severity, and actionable remediation.

### APATE vs. Traditional Vulnerability Scanners

| Dimension | Traditional Scanner | APATE |
| :--- | :--- | :--- |
| Execution model | Predefined signature checks | Evidence-driven dynamic planning |
| Discovery | Known vulnerability signatures | Correlates software, configuration, and advisory evidence |
| Reasoning | Isolated per-check alerts | Attack-graph relationships across weaknesses |
| Accuracy | High false-positive rates | Independent Critic + laboratory validation |
| Statefulness | Minimal cross-step context | 4-tier contextual assessment memory |
| Output | Raw scan dumps | Evidence-backed technical assessments |

---

## 2. Target Users & Use Cases

| Persona | Primary Purpose |
| :--- | :--- |
| **Penetration Testers** | Automate repeatable portions of authorized security assessments while retaining strict approval control. |
| **Red-Team Researchers** | Investigate complex attack surfaces and model multi-hop weakness compositions. |
| **Application Security Engineers** | Validate web/API access-control, injection, and authentication weaknesses with reproducible proof. |
| **Cloud & Infrastructure Engineers** | Assess container, host, and service exposure configurations. |
| **Security Research Laboratories** | Experiment with autonomous pentesting methods, graph rankers, and adaptive planning policies. |
| **Enterprise Security Teams** | Execute auditable, bounded security assessments against explicitly approved internal assets. |
| **Academic Researchers** | Benchmark multi-agent collaboration, memory architectures, and evidence verification under controlled baselines. |

---

## 3. Operating Modes

APATE supports three progressive operating modes governed by the L1 Safety & Governance layer:

### 3.1 Research Simulation Mode *(First Fully Functional Mode)*
- **Environment:** Isolated, intentionally vulnerable Docker laboratory environments (zero external egress).
- **Autonomy:** Agents operate autonomously within strict execution budgets and non-destructive validation adapters.
- **Purpose:** Full experimental reproducibility, benchmarking, and ablation studies without exposing real systems to risk.

### 3.2 Supervised Autonomous Mode
- **Environment:** Explicitly authorized internal or staging targets with verified scope tokens.
- **Autonomy:** APATE autonomously plans and executes low-risk discovery/research phases, pausing via LangGraph interrupts for mandatory human approval before consequential testing or validation actions.

### 3.3 Assisted Mode
- **Environment:** Explicitly authorized targets under direct analyst control.
- **Autonomy:** The operator defines the scope and approves individual testing steps; APATE serves as an investigative co-pilot providing hypotheses, attack-path synthesis, and evidence compilation.

---

## 4. Supported Assessment Environments & Scope Requirements

### Supported Initial Environments
1. **Containerized Vulnerable Web Applications:** OWASP Juice Shop, DVWA, WebGoat.
2. **Custom Vulnerable API Services:** REST/GraphQL targets containing broken object-level authorization (BOLA/IDOR), auth weaknesses, and injection flaws.
3. **Infrastructure & Container Misconfiguration Scenarios:** Exposed management services, overly permissive container configurations, outdated dependencies, and weak trust-boundary isolation.

### Mandatory Authorization & Scope Contract
No assessment may initiate without a validated `AuthorizationScope` record specifying:
- Explicit target allowlist (CIDRs, IPs, hostnames, ports, URL prefixes).
- Explicit exclusion list (takes precedence over allowlist).
- Operating mode and approval checkpoint policy.
- Hard execution budgets (wall-clock timeout, max tool calls, max LLM tokens, max graph steps).
- Expiration timestamp and authorizing principal identity.

---

## 5. End-to-End Operational Lifecycle

1. **Scope & Objective Intake:** Authorized target, exclusions, permissions, mode, and testing budget are validated and persisted.
2. **Cognitive Planning:** Master Orchestrator and Planning Agent decompose objectives into bounded investigative tasks.
3. **Reconnaissance & Enumeration:** Recon and Enumeration Agents discover assets, open ports, HTTP services, technologies, and configurations via capability adapters.
4. **Vulnerability Research & Analysis:** Vulnerability Research, Application Analysis, and Infrastructure Analysis Agents correlate observations against NVD/CVE/CWE/OSV feeds and formulate falsifiable hypotheses with explicit evidence requirements.
5. **Attack Graph Synthesis:** Attack Graph Agent models assets, weaknesses, identities, and trust boundaries to rank plausible compromise paths.
6. **Controlled Validation:** Validation Agent executes approved, non-destructive proof-of-concept checks in the isolated laboratory; Impact Assessment Agent classifies demonstrated vs. theoretical CIA impact.
7. **Independent Verification & Evidence Preservation:** Evidence Agent persists hashed receipts; Critic Agent independently inspects raw observations and validation outcomes to reject unsupported claims, hallucinated CVEs, or duplicates.
8. **Technical Reporting:** Reporting Agent generates executive and technical assessments (JSON, HTML, PDF) tracing every finding back to raw evidence and execution provenance.

---

## 6. MVP Vertical Slice & Acceptance Criteria

Before expanding to full-scale GNN training and Kubernetes deployment, APATE must prove the end-to-end architecture through a working vertical slice:

### MVP Capabilities
- Accept an explicitly authorized laboratory target.
- Discover assets and services via capability-wrapped tools.
- Persist structured observations and normalized asset/vulnerability records.
- Correlate candidates against vulnerability intelligence.
- Construct a basic NetworkX attack graph.
- Validate findings using approved non-destructive laboratory tests.
- Produce an independently verified, evidence-backed report and view it in a functional dashboard.

### MVP Exit Criteria
1. At least **5 specialized agents** collaborating via LangGraph orchestration.
2. At least **3 intentionally vulnerable laboratory environments** operational with resettable snapshots.
3. Structured asset and vulnerability schemas persisted in PostgreSQL.
4. Independent Critic verification enforcing the finding lifecycle state machine.
5. Reproducible assessment runs with complete immutable audit trail.
6. Zero unauthorized target executions (verified by negative scope-escape tests).
7. Functional dashboard displaying assessment state, agent activity, attack graph, evidence, and reports.

---

## 7. Milestones & Release Structure

| Release | Phase | Milestone | Scope |
| :--- | :---: | :--- | :--- |
| `v0.1` | Phase 1 | M1 — Functional Prototype | FastAPI backend, PostgreSQL/Redis schemas, Docker dev env, audit trail |
| `v0.2` | Phase 2 | M1 — Functional Prototype | LangGraph orchestration, Orchestrator/Planner/Critic, checkpoints, budgets |
| `v0.3` | Phase 3 | M1 — Functional Prototype | Capability registry, scope policy engine, Recon & Enum agents, Nmap/httpx/WhatWeb |
| `v0.4` | Phase 4 | M2 — Security Intelligence | NVD/CVE/CWE/CVSS/OSV ingestion, Research/App/Infra analysis agents |
| `v0.5` | Phase 5 | M2 — Security Intelligence | Attack graph schema, NetworkX engine, path ranking & explanations, GNN research |
| `v0.6` | Phase 6 | M3 — Working Assessment Engine | Isolated Docker labs (Juice Shop, DVWA, WebGoat, APIs), non-destructive validation, impact agent |
| `v0.7` | Phase 7 | M3 — Working Assessment Engine | Cryptographic evidence receipts, provenance chains, full Critic verification |
| `v0.8` | Phase 8 | M4 — Intelligent Platform | Hybrid model gateway, DeBERTa/ModernBERT classifier, confidence model, 4-tier memory, bandits |
| `v0.9` | Phases 9–10 | M4 — Intelligent Platform | Report generator (JSON/HTML/PDF) + Next.js / React Flow / D3 dashboard |
| `v1.0` | Phases 11–12 | M5 — Research Release | Security hardening, full benchmark suite, ablations, frozen reproducible release |
