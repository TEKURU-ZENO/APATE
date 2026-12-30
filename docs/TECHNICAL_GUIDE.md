# APATE Technical Guide & Operations Manual (`v1.0`)

> **APATE — Autonomous Penetration Assessment, Testing & Evaluation**  
> *Intelligence Behind the Unknown.*

---

## 1. System Overview

APATE is a 10-layer modular monolith and research platform implementing evidence-grounded multi-agent penetration assessment across three operating modes (`research_simulation`, `supervised_autonomous`, `assisted`).

### Repository Map
- `backend/api/` — Versioned FastAPI `/api/v1` gateway, JWT + RBAC auth, SSE/WebSocket event streams, evidence integrity verification, Prometheus `/metrics`, and emergency kill-switch endpoints.
- `backend/core/` — LangGraph `CognitiveOrchestrator`, `PlanningAgent` (DAG + deduplication), independent `CriticAgent`, `DurableCheckpointStore`, and the model-agnostic `UnifiedModelGateway` (cloud + local `vLLM`/`Ollama`).
- `backend/capabilities/` — Typed `CapabilityRegistry`, fail-closed `ScopePolicyEngine`, `CapabilityExecutionEngine`, and isolated adapters (`nmap`, `httpx`, `dns`, `whatweb`/fingerprinting).
- `backend/agents/` — All 10 specialized Layer B agents (`reconnaissance`, `enumeration`, `vulnerability_research`, `application_analysis`, `infrastructure_analysis`, `attack_graph`, `validation`, `impact_assessment`, `evidence`, `reporting`).
- `backend/intelligence/` — NVD 2.0 & OSV ingestion, CWE taxonomy (9 categories), CVSS v3.1/v4.0 parser, cross-feed deduplication, affected-version range verification, and false-positive classification.
- `backend/graph/` — Typed attack graph schema, incremental builder, NetworkX path discovery/ranking, React Flow & D3 exporters, and GraphSAGE/GAT ablation rankers.
- `backend/validation_lab/` & `laboratory/` — Isolated `internal: true` zero-egress Docker lab (Juice Shop, DVWA, WebGoat, Custom API, Redis Infra), deterministic snapshots/resets, ADR-004 non-destructive safety pre-checks, and repeat-run validation engine.
- `backend/evidence/` — Content-addressed `EvidenceObjectStore`, SHA-256 tamper-evident receipt chains, provenance graphs, and strict `FindingStateMachine` verifier.
- `backend/memory/` — Redis Working Memory, deduplicated Episodic Memory, and Critic-write-gated Semantic & Procedural Memory.
- `backend/reporting/` — Canonical 12-field findings generator with JSON, XSS-escaped HTML, and PDF 1.4 exporters.
- `backend/safety/` — Fail-closed `ScopeValidator`, HMAC-SHA256 `ScopeTokenSigner`, `ScopeInheritanceEnforcer` (DNS/redirect guards), `PromptInjectionAndOutputSanitizer`, `WorkerIsolationSpec`, and `EmergencyKillSwitch`.
- `models/` — Curated vulnerability classifier (TF-IDF baseline + ModernBERT/DeBERTa spec), calibrated logistic `FindingConfidenceModel`, ablation-gated graph ranker selector, and offline `LinUCBContextualBandit`.
- `frontend/` — Next.js 15 + TypeScript + Tailwind CSS + React Flow (`@xyflow/react`) + D3.js command console.
- `research/` & `datasets/` — Frozen ground-truth benchmarks, executable 5-baseline + 5-ablation suite, release manifests, experiment ledger, and paper draft.

---

## 2. Local Development Quickstart

### Backend
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

### Full Docker Stack & Isolated Lab
```bash
# Control plane (PostgreSQL 16, Redis 7, Qdrant, APATE Backend)
docker compose up -d

# Isolated zero-egress vulnerable laboratory (Research Simulation Mode)
docker compose -f laboratory/docker/docker-compose.lab.yml up -d
```

### Frontend Dashboard
```bash
cd frontend
npm install
npm run dev
# Open http://localhost:3000
```

---

## 3. Running Verification, Security Chaos & Reproducible Benchmarks

```bash
# Lint & static security checks
ruff check backend models research tests alembic

# Strict static type-checking
mypy backend models research tests

# Unit, integration, security hardening, chaos & clean-room benchmark tests
pytest --cov=backend --cov-report=term-missing

# Regenerate frozen v1.0 benchmark manifest & experiment ledger
python -m research.experiments.benchmark_suite

# Frontend typecheck & production build
cd frontend && npm run typecheck && npm run build
```

---

## 4. Extending APATE (Model-Agnostic & Tool-Agnostic Contracts)

1. **Adding a Security Tool Adapter:** Implement `CapabilityAdapter` in `backend/capabilities/adapters/`, declare a `CapabilityDefinition`, register it in `CapabilityRegistry`, and never execute shells (`shell=False`, allowlisted flags, `build_isolated_worker_env()`).
2. **Adding an LLM Provider:** Implement `ModelProvider` (or point `OpenAICompatibleProvider` to your vLLM/Ollama/cloud endpoint) and map roles in `UnifiedModelGateway`.
3. **Adding a Non-Destructive Validation Adapter:** Implement `ValidationAdapter` with `non_destructive=True` and register it with `ControlledValidationEngine`; ADR-004 pre-checks enforce non-destructive boundaries automatically.
