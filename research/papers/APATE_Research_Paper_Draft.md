# APATE: Evidence-Grounded Hierarchical Multi-Agent Architecture for Autonomous Penetration Assessment, Attack-Graph Reasoning, and Controlled Validation

**Document Status:** **UNVERIFIED RESEARCH DRAFT — ARCHITECTURE & METHODOLOGY SPECIFICATION**  
**Experimental Validation Status:** **Pending Phase 13 Live Laboratory Execution**  
**Date:** December 30, 2026  

> **Audit & Scientific Integrity Notice (Phase 13.1 Remediation):**  
> An earlier draft of this document reported comparative F1, false-positive rate, validation reproducibility, and bandit reward metrics derived from `research/experiments/benchmark_suite.py` (archived at `research/results/historical/synthetic_v1_experiment_ledger.json`). A December 30, 2026 audit confirmed that those earlier runs used inline Nmap XML fixtures, `httpx.MockTransport`, a 7-item synthetic ground-truth set, and predefined sets for competitor baselines rather than live container executions. **All comparative performance claims from that synthetic simulation have been formally withdrawn.** This draft presents only the implemented system architecture, security controls, and planned live evaluation methodology (`Phase 13`). No empirical performance numbers will be reported here until live Docker laboratory experiments with independently reviewed `APATE-GT-v2` ground truth, executable competitor baselines, and bootstrap confidence intervals are completed.

---

## Abstract

Conventional automated vulnerability scanners rely on static signature checks and naive banner matching, while early LLM-based penetration-testing prototypes frequently grant broad shell access and conflate unverified hypotheses with confirmed vulnerabilities. We present the architecture and security engineering of **APATE (Autonomous Penetration Assessment, Testing & Evaluation)**, a ten-layer, model-agnostic and tool-agnostic hierarchical multi-agent research platform designed for **evidence-grounded autonomous vulnerability discovery**. APATE separates cognitive orchestration (`Master Orchestrator`, `Planning Agent`, independent `Critic Agent`), ten specialized offensive research agents, capability-separated execution mediated by HMAC-signed scope tokens and fail-closed DNS/redirect scope inheritance guards, typed NetworkX/GNN attack-graph reasoning, isolated zero-egress Docker laboratory validation, cryptographic SHA-256 evidence receipt chains, and write-gated four-tier memory. We detail our threat model, safety invariants, and the Phase 13 live experimental methodology required to evaluate five research questions (RQ1–RQ5) against executable conventional-scanner and single-agent baselines with bootstrap uncertainty intervals.

---

## 1. Introduction & Research Questions

Autonomous offensive security assessment requires iterative investigation, contextual reasoning over software versions and configurations, compositional attack-path modeling, and reproducible proof of security impact. APATE is designed to test five falsifiable research questions once live laboratory benchmarking is completed:

- **RQ1 (Multi-Agent Specialization):** Does hierarchical multi-agent specialization improve vulnerability discovery F1 over an equivalent single-agent LLM executing identical capabilities under identical budgets?
- **RQ2 (Independent Evidence Verification):** Does deterministic + Critic verification reduce false-positive rate without degrading true-positive recall?
- **RQ3 (Graph-Based Attack-Path Ranking):** Does attack-graph modeling prioritize multi-hop compromise paths over flat findings, and do GNN rankers (GraphSAGE/GAT) outperform a strong NetworkX heuristic baseline on held-out scenarios?
- **RQ4 (Provenance-Gated Memory):** Do write-gated Episodic and Procedural memory tiers improve repeated assessment efficiency across distinct environments without introducing stale false positives?
- **RQ5 (Bounded Adaptive Planning):** Does offline contextual-bandit action selection (LinUCB) improve validated evidence yield over static planning under fixed resource budgets?

---

## 2. Implemented System Architecture

APATE implements a ten-layer engineering architecture (detailed in `docs/ARCHITECTURE.md` and ADRs 001–005):
1. **L1 Safety & Governance:** Fail-closed target/CIDR/port validation, HMAC-SHA256 signed scope tokens (`ScopeTokenSigner`), delegated-target and DNS/redirect scope inheritance (`ScopeInheritanceEnforcer`), indirect prompt-injection neutralization (`PromptInjectionAndOutputSanitizer`), non-root worker isolation specifications, append-only hash-chained audit logs, and an emergency kill-switch.
2. **L2 Evidence & Verification:** Content-addressed `EvidenceObjectStore` with SHA-256 receipt chains, provenance graphs, and a strict finding finite state machine (`Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`).
3. **L3 Four-Tier Memory:** Redis Working Memory, deduplicated Episodic Memory, and Critic-write-gated Semantic & Procedural Memory.
4. **L4 Security Intelligence & Attack Graphs:** Normalized NVD 2.0 + OSV ingestion, CWE hierarchy (9 weakness categories), CVSS v3.1/v4.0 parsing, affected-version range verification, and typed NetworkX/GraphSAGE/GAT attack graphs.
5. **L5–L8 Capabilities, Agents, Orchestration & Model Gateway:** LangGraph stateful DAG orchestration with parallel fan-out, checkpointing, budgets, human-approval interrupts, hardened `defusedxml` Nmap XML parsing, explicit `live` vs. `fixture` execution-mode separation, and hybrid cloud/local LLM routing.
6. **L9–L10 Reporting & Visualization:** Canonical 12-field JSON/HTML/PDF reports and a Next.js 15 + React Flow + D3.js analytical dashboard.

---

## 3. Live Experimental Methodology (Phase 13 Protocol)

To establish scientifically valid results, all future experiments recorded in `research/results/experiment_ledger.json` MUST satisfy the Phase 13 live execution contract:
1. **Live Docker Laboratory (`Phase 13.2`):** Execute strictly against isolated `internal: true` zero-egress containers (`juice-shop.apate.lab`, `dvwa.apate.lab`, `webgoat.apate.lab`, `api.apate.lab`, `redis.apate.lab`) with recorded container image digests, health checks, and verified snapshot restoration between runs.
2. **No Silent Fixture Fallback (`Phase 13.3`):** Every `CapabilityReceipt` records `execution_mode` (`live` vs. `fixture`). The live benchmark runner rejects any run containing fixture or mock receipts.
3. **Independently Reviewed Ground Truth (`Phase 13.4`):** Migrate from the initial 7-item synthetic manifest to `APATE-GT-v2` (targeting 180–200 independently reviewed vulnerability instances + negative controls partitioned into 60% train/dev, 20% validation, 20% held-out evaluation by scenario/family), strictly separating Level 1 (advisory) and Level 2 (behavioral) ground truth.
4. **Executable Fair Baselines (`Phase 13.5`):** Execute real `B1` (Nuclei + OWASP ZAP), `B2` (single-agent LLM loop over identical APATE capabilities and budget), `B3` (APATE without memory), `B4` (APATE without Critic), and `B5` (Full APATE) under identical targets, scopes, budgets, and held-out partitions.
5. **Uncertainty & Statistical Reporting:** Report macro/micro F1, precision, recall, per-CWE breakdown, validation accuracy, wall-clock latency, and token/cost telemetry with hierarchical bootstrap 95% confidence intervals and paired baseline tests.

---

## 4. Experimental Results

*Pending live execution under the Phase 13.2–13.5 protocol. Historical software-simulation records are preserved separately at `research/results/historical/synthetic_v1_experiment_ledger.json` and excluded from empirical claims.*

---

## 5. Limitations, Responsible Use & Safety

- **Current Limitation:** While the 10-layer architecture, 10 specialized agents, security controls, and software test suite are implemented and unit/integration tested, live container-backed comparative benchmarking has not yet been completed.
- **Authorized Boundaries:** APATE operates strictly within explicitly authorized scopes and isolated Research Simulation laboratories (ADR-004). Non-destructive validation adapters verify configuration, access-control, and service-exposure weaknesses without executing persistence, credential harvesting, stealth evasion, or destructive exploitation.
