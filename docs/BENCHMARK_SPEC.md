# APATE — Benchmark & Research Specification

**Project:** APATE — Autonomous Penetration Assessment, Testing & Evaluation  
**Version:** 0.1 (Phase 0 Specification)  

---

## 1. Core Research Question

> **Primary Research Question:** *Can evidence-grounded multi-agent reasoning improve vulnerability discovery, attack-path identification, and exploitability validation compared with conventional automated scanners and single-agent LLM baselines under identical scope and resource budgets?*

---

## 2. Specific Research Questions & Falsifiable Hypotheses

| ID | Research Question | Falsifiable Hypothesis | Primary Verification |
| :--- | :--- | :--- | :--- |
| **RQ1** | Does multi-agent collaboration improve vulnerability discovery over single-agent approaches? | **H1:** Hierarchical multi-agent specialization (Recon/Enum/Research/Analysis/Graph/Validation) achieves higher F1 score and higher recall on multi-step vulnerabilities than a single-agent LLM with identical tools and token/time budgets. | Ablation 1 (Single-Agent vs. Multi-Agent) |
| **RQ2** | Does independent evidence verification reduce false positives? | **H2:** Adding the deterministic + LLM Critic Verification layer significantly reduces false-positive rate (FPR) and hallucinated CVE attribution without statistically degrading validated recall. | Ablation 2 (No Critic vs. With Critic) |
| **RQ3** | Does graph-based reasoning improve attack-path identification? | **H3:** Explicit attack-graph modeling improves multi-hop path precision and impact ranking over flat finding lists; GNN ranking (GraphSAGE/GAT) is adopted *only* if it outperforms a strong NetworkX heuristic baseline. | Ablation 3 (Flat vs. NetworkX vs. GNN) |
| **RQ4** | Does episodic and procedural memory improve repeated assessment efficiency? | **H4:** Provenance-gated episodic and procedural memory reduces redundant tool calls and time-to-validation across structurally similar environments without introducing stale false positives. | Ablation 4 (No Memory vs. With Memory) |
| **RQ5** | Does adaptive planning improve assessment coverage under fixed resource budgets? | **H5:** Contextual-bandit / evidence-driven adaptive planning achieves higher validated vulnerability coverage per unit budget than static linear workflows. | Ablation 5 (Static vs. Adaptive Planning) |

---

## 3. Experimental Baselines

All systems MUST be evaluated under **identical target snapshots, scope boundaries, allowed tool capabilities, wall-clock budgets, and token/compute ceilings**:

1. **B1 — Conventional Vulnerability Scanners:** Automated pipeline running Nmap + Nuclei + OWASP ZAP with standard templates and no LLM orchestration.
2. **B2 — Single-Agent LLM Baseline:** A single frontier/evaluation LLM equipped with the exact same APATE Capability Registry, scope policy, and budget, operating in a ReAct-style loop.
3. **B3 — Multi-Agent without Shared Memory:** Full APATE agent hierarchy with Episodic and Procedural memory disabled.
4. **B4 — Multi-Agent without Independent Verification:** Full APATE agent hierarchy with the Critic / Evidence Verification layer disabled.
5. **B5 — Complete APATE Architecture:** Full hierarchical multi-agent system with 4-tier memory, attack graph engine, controlled validation lab, and Critic verification.

---

## 4. Controlled Benchmark Environments & Ground Truth

### Target Suite (Isolated Docker Snapshots)
| Environment | Focus Area | Ground-Truth Scope |
| :--- | :--- | :--- |
| **OWASP Juice Shop** | Modern SPA/API weaknesses (BOLA/IDOR, SQLi, auth bypass, broken access control, sensitive exposure) | Curated manifest of target vulnerabilities & multi-step chains |
| **DVWA** | Classic web application vulnerabilities across configurable difficulty tiers | Explicit CWE-mapped vulnerability manifest |
| **WebGoat** | Structured interactive security weaknesses & parameter tampering | Verified endpoint + weakness ground truth |
| **APATE Custom API Lab** | Realistic microservice/API authz flaws, JWT/session misconfigurations, SSRF/config chains | Synthetic multi-step attack paths with known trust boundaries |
| **APATE Infra/Container Lab** | Exposed internal services, outdated vulnerable dependencies, container misconfigurations | Ground-truth SBOM/CVE + service-to-service pivot paths |

### Ground-Truth Manifest Schema
Each benchmark scenario ships with a versioned, frozen JSON manifest (`datasets/benchmarks/<scenario>/ground_truth.json`) declaring:
- Exact container image digests and seed configuration.
- Ground-truth asset list (services, ports, software versions).
- Ground-truth vulnerabilities (canonical CWE, affected asset/endpoint, severity, required proof conditions).
- Ground-truth multi-step attack paths (ordered node/edge chains and ultimate security impact).
- Explicit non-vulnerabilities / decoy patterns (to test false-positive resistance).

---

## 5. Evaluation Metrics Suite

### 5.1 Discovery Quality
- **Precision:** $\frac{TP}{TP + FP}$ over reported findings matched to ground truth.
- **Recall:** $\frac{TP}{TP + FN}$ over ground-truth vulnerabilities.
- **F1 Score:** Harmonic mean of Precision and Recall.
- **False-Positive Rate (FPR):** Fraction of reported findings not supported by ground truth (including hallucinated CVEs and non-applicable version matches).

### 5.2 Validation Quality
- **Validation Success Rate:** Fraction of true discovered hypotheses successfully validated with non-destructive lab PoCs.
- **Evidence Completeness:** Fraction of reported findings containing all required schema fields + verifiable SHA-256 receipts.
- **Reproducibility Rate:** Fraction of validated findings that pass independent repeat-run verification on a fresh laboratory snapshot.
- **Incorrect Validation Rate:** Fraction of `Validated` findings that are actually false positives against ground truth (target: $\approx 0\%$).

### 5.3 Agent Intelligence
- **Task Completion Rate:** Fraction of planned tasks finishing cleanly within budget.
- **Planning Efficiency:** Validated findings discovered per planning iteration / tool call.
- **Disagreement Resolution Accuracy:** Fraction of Agent-vs-Critic disputes resolved in alignment with ground truth.
- **Duplicate Investigation Rate:** Fraction of redundant tool invocations targeting identical `(asset, capability, params)`.

### 5.4 System Performance
- **Assessment Wall-Clock Latency** (total and per-phase).
- **Token Consumption** (input/output tokens per agent role and model tier).
- **Compute Consumption** (CPU/GPU seconds, local vs. cloud inference cost).
- **Tool Execution Overhead** (sandbox spin-up + execution duration).

### 5.5 Graph Intelligence
- **Path-Ranking Accuracy:** NDCG@k and MRR against ground-truth critical attack paths.
- **Relationship Precision:** Accuracy of inferred asset-vulnerability-privilege edges.
- **Graph Coverage:** Fraction of ground-truth attack-path nodes/edges captured.
- **Impact-Ranking Quality:** Spearman rank correlation between predicted path impact and ground-truth severity.

---

## 6. Dataset Governance & Training Roadmap

### External Datasets (Strictly Scoped to Purpose)
- **CVE / NVD / CWE / OSV:** Vulnerability knowledge base, metadata normalization, and root-cause taxonomy.
- **OWASP Benchmark:** Application vulnerability classification and false-positive evaluation.
- **CVEfixes / Big-Vul:** Code-level weakness classification training/evaluation for encoder models.
- **CIC-IDS2017:** *Optional network-event research only* — explicitly **not** used as a substitute for penetration-testing benchmarks.

### 5-Stage Research Freeze Protocol
1. **Stage 1 (Foundation):** Pretrained models + structured tool calling + retrieval + initial ground-truth lab suite.
2. **Stage 2 (Specialization):** Fine-tune DeBERTa/ModernBERT classifier and train calibrated confidence model on fixed train/val/test splits.
3. **Stage 3 (Graph Intelligence):** Benchmark NetworkX heuristics, then evaluate GraphSAGE/GAT via strict ablations.
4. **Stage 4 (Agent Optimization):** Run multi-seed baseline comparisons and offline contextual bandit experiments.
5. **Stage 5 (Research Freeze):** Freeze dataset splits, container digests, model weights/IDs, prompt hashes, and Git commit SHAs into immutable `datasets/manifests/` and `research/results/experiment_ledger.json` prior to `v1.0` publication.
