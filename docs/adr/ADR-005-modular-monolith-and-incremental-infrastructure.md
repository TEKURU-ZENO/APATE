# ADR-005: Modular Monolith & Incremental Infrastructure Scaling

- **Status:** Accepted
- **Date:** 2026-12-30
- **Phase:** Phase 0

## Context
Prematurely introducing distributed microservices, Kubernetes, Kafka, Neo4j, and GNN training before validating APATE's core evidence-grounded reasoning loop would create months of operational drag and obscure research bottlenecks.

## Decision
1. **Modular Monolith First:** Start with a clean, strongly typed Python 3.12+ / FastAPI modular monorepo where packages are scaffolded just-in-time as each implementation phase begins.
2. **Core Day-1 Datastores:** Begin with **PostgreSQL** (domain records + LangGraph checkpoints), **Redis** (working state + Redis Streams), **Qdrant** (semantic retrieval), and **Local/S3 Object Storage** orchestrated via **Docker Compose**.
3. **Evidence-Gated Complexity Upgrades:**
   - Start attack graph analysis with **NetworkX** heuristics; introduce **PyTorch Geometric GNNs (GraphSAGE/GAT)** only if ablations prove superiority over heuristics, and **Neo4j** only when graph scale exceeds in-memory bounds.
   - Start event streaming with **Redis Streams**; migrate to **Kafka** only under multi-tenant scale.
   - Start deployment with **Docker Compose**; migrate to **Kubernetes** only when multi-node worker isolation is required.
4. **No Foundation Model Training from Scratch:** Use pretrained cloud/local LLMs plus targeted fine-tuning of specialized models (vulnerability classifier, confidence estimator, graph ranker, offline contextual bandits).

## Consequences
- **Positive:** Accelerates delivery of the MVP vertical slice while preserving clean service interfaces for future horizontal scaling.
- **Trade-off:** Requires strict discipline enforcing module boundary contracts inside the monolith so future extraction remains clean.
