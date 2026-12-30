# ADR-002: Model-Agnostic Gateway & Tool-Agnostic Capability Layer

- **Status:** Accepted
- **Date:** 2026-12-30
- **Phase:** Phase 0

## Context
LLM model capabilities, pricing, and open-weight releases evolve rapidly, and security teams have varying privacy requirements (cloud APIs vs. air-gapped local inference). Similarly, offensive security tools (Nmap, Nuclei, OWASP ZAP, httpx, Semgrep, Trivy, Syft) have volatile CLI flags and output formats. Coupling agent prompts directly to a single LLM provider or specific CLI binaries makes the platform brittle and limits scientific evaluation.

## Decision
1. **Unified Model Gateway (`L8`):** All LLM and specialized ML calls route through an internal provider-agnostic gateway supporting both hosted cloud models and local inference (`vLLM` / `Ollama`). Task routing matches role complexity to model tier (strong reasoning models for Orchestrator/Planner; smaller instruction models or fine-tuned encoders like DeBERTa/ModernBERT for structured extraction and classification).
2. **Capability Registry (`L5`):** Agents request abstract, schema-validated capabilities (e.g., `network.port_scan`, `web.tech_fingerprint`, `dependency.sbom_scan`) rather than specific tool binaries. Tool adapters normalize outputs into canonical observation schemas.

## Consequences
- **Positive:** Swapping LLMs, running local offline experiments, comparing model families in benchmarks, or adding new security scanners requires zero changes to core orchestration or agent reasoning logic.
- **Trade-off:** Requires maintaining adapter parsers and unified gateway abstractions from Phase 2/3 onward.
