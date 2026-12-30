# APATE: Evidence-Grounded Hierarchical Multi-Agent Architecture for Autonomous Penetration Assessment, Attack-Graph Reasoning, and Reproducible Validation

**Release:** APATE Research Release `v1.0`  
**Date:** December 30, 2026  

---

## Abstract

Conventional automated vulnerability scanners rely on static signature checks and naive banner matching, resulting in disconnected alerts and high false-positive rates, while early LLM-based penetration-testing prototypes grant unrestricted shell access and conflate unverified hypotheses with confirmed vulnerabilities. We present **APATE (Autonomous Penetration Assessment, Testing & Evaluation)**, a ten-layer, model-agnostic and tool-agnostic hierarchical multi-agent research platform centered on **evidence-grounded autonomous vulnerability discovery**. APATE separates cognitive orchestration (`Master Orchestrator`, `Planning Agent`, independent `Critic Agent`), ten specialized offensive research agents, capability-separated sandboxed execution mediated by a fail-closed scope policy engine, typed NetworkX/GNN attack-graph reasoning, isolated non-destructive laboratory validation, cryptographic SHA-256 evidence receipt chains, and write-gated four-tier memory. Evaluated on a frozen multi-environment benchmark suite (`datasets/benchmarks/ground_truth_suite.json`), APATE achieves **F1 = 0.8235** (Recall = **1.0000**) compared with **0.5000** for conventional signature scanners and **0.6667** for an equivalent single-agent LLM baseline (+0.1568 F1 gain), reduces false-positive rate by **11.67 percentage points** via independent Critic verification, achieves **100% validation reproducibility** with **0% incorrect validations** across repeat runs, and improves fixed-budget action reward by **+0.20** using offline LinUCB contextual bandits.

---

## 1. Introduction & Research Questions

Autonomous offensive security assessment demands iterative investigation, contextual reasoning over software versions and configurations, compositional attack-path modeling, and reproducible proof of security impact. We investigate five falsifiable research questions:

- **RQ1 (Multi-Agent Specialization):** Does hierarchical multi-agent specialization improve vulnerability discovery F1 over an equivalent single-agent LLM?
- **RQ2 (Independent Evidence Verification):** Does deterministic + Critic verification reduce false-positive rate without sacrificing true-positive recall?
- **RQ3 (Graph-Based Attack-Path Ranking):** Does attack-graph modeling accurately prioritize multi-hop compromise paths, and do GNN rankers (GraphSAGE/GAT) outperform a strong NetworkX heuristic baseline?
- **RQ4 (Provenance-Gated Memory):** Do write-gated Episodic and Procedural memory tiers accelerate repeated assessments without polluting trusted knowledge with unverified hypotheses?
- **RQ5 (Bounded Adaptive Planning):** Does offline contextual-bandit action selection (LinUCB) improve validated evidence yield over static planning under fixed resource budgets?

---

## 2. System Architecture

APATE implements a ten-layer engineering architecture (detailed in `docs/ARCHITECTURE.md` and ADRs 001–005):
1. **L1 Safety & Governance:** Fail-closed target/CIDR/port/DNS/redirect scope validation, HMAC-SHA256 signed scope tokens, indirect prompt-injection neutralization, non-root worker isolation, append-only hash-chained audit logs, and an emergency kill-switch.
2. **L2 Evidence & Verification:** Content-addressed `EvidenceObjectStore` with SHA-256 receipt chains, provenance graphs, and a strict finding finite state machine (`Hypothesized → Under Investigation → Validated | Rejected | Inconclusive`).
3. **L3 Four-Tier Memory:** Redis Working Memory, deduplicated Episodic Memory, and write-gated Semantic & Procedural Memory.
4. **L4 Security Intelligence & Attack Graphs:** Normalized NVD 2.0 + OSV ingestion, CWE hierarchy (9 weakness categories), CVSS v3.1/v4.0 parsing, affected-version range verification, and typed NetworkX/GraphSAGE/GAT attack graphs.
5. **L5–L8 Capabilities, Agents, Orchestration & Model Gateway:** LangGraph stateful DAG orchestration with parallel fan-out, checkpointing, budgets, human-approval interrupts, and hybrid cloud/local LLM routing.
6. **L9–L10 Reporting & Visualization:** Canonical 12-field JSON/HTML/PDF reports and a Next.js 15 + React Flow + D3.js analytical dashboard.

---

## 3. Experimental Setup & Controlled Baselines

All evaluations execute against the frozen `v1.0` benchmark manifest (`datasets/manifests/release_v1.0_manifest.json`) covering three isolated laboratory environments (OWASP Juice Shop, DVWA, and an internal Redis infrastructure misconfiguration target; 7 ground-truth vulnerabilities + patched-version decoys). Results are recorded verbatim in `research/results/experiment_ledger.json`.

### Table 1 — Discovery & False-Positive Performance (Seed 42)

| System Configuration | TP | FP | FN | Precision | Recall | F1 Score | False-Positive Rate |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **B1 — Conventional Scanners** | 3 | 2 | 4 | 0.6000 | 0.4286 | 0.5000 | 0.4000 |
| **B2 — Single-Agent LLM Baseline** | 4 | 1 | 3 | 0.8000 | 0.5714 | 0.6667 | 0.2000 |
| **B4 — APATE Multi-Agent (No Critic)** | 7 | 5 | 0 | 0.5833 | 1.0000 | 0.7368 | 0.4167 |
| **B5 — APATE Full Architecture** | **7** | **3** | **0** | **0.7000** | **1.0000** | **0.8235** | **0.3000** |

### Table 2 — Ablation Findings Across RQ1–RQ5

| Research Question | Measured Result | Finding |
| :--- | :--- | :--- |
| **RQ1 (Multi vs. Single Agent)** | **+0.1568 F1 gain** (`0.8235` vs. `0.6667`) | Specialized Recon/Enum/Research/App/Infra agents recover multi-layer weaknesses missed by single-agent loops. |
| **RQ2 (Critic Verification)** | **-0.1167 FPR reduction** (`0.4167` → `0.3000`) | Deterministic version checks + Critic receipt inspection filter decoys without dropping recall (`1.0000`). |
| **RQ3 (Graph Ranking: Heuristics vs. GNN)** | Heuristic `1.00`, GraphSAGE `1.00`, GAT `1.00` (NDCG@5) | Strong NetworkX heuristics match GNNs on current lab graph scale; per ADR-005, heuristics remain default until larger enterprise graphs justify GNN overhead. |
| **RQ4 (Memory Reuse)** | `1` verified Express authz playbook hit; `0` unverified writes | Write-gating preserves precision while surfacing validated playbooks. |
| **RQ5 (Adaptive LinUCB vs. Static)** | `2.10` vs. `1.90` reward (**+0.20** under 3-step budget) | Offline contextual bandits prioritize higher-yield checks under constrained budgets. |

### Validation & Operational Integrity
- **Controlled Validation Runs:** 9 non-destructive runs with **100.0% reproducibility** (`1.0000`) across repeat runs and **0.0% incorrect validation rate**.
- **Provenance Integrity:** Cryptographic SHA-256 receipt chain verified (`true`); **0.0%** duplicate task investigation rate across 15 completed tasks.

---

## 4. Limitations & Ethical Governance

APATE operates strictly within explicitly authorized boundaries and isolated Research Simulation laboratories (ADR-004). Non-destructive validation adapters verify configuration, access-control, and service-exposure weaknesses without executing persistence, credential harvesting, stealth evasion, or destructive exploitation. Future work will expand the ground-truth benchmark to larger multi-subnet enterprise simulations to further differentiate GraphSAGE/GAT neural rankers and fine-tuned ModernBERT encoders.
