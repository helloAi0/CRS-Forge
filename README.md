# CRS-Forge

**Autonomous Cyber Reasoning System with a Verifiable Safety Architecture**

CRS-Forge investigates how multi-agent AI systems can perform defensive security analysis, vulnerability validation, and patch generation while constrained by an independent, fail-closed C++ Guard Layer.

## Architecture Overview
- `cpp/` — C++17/C++20 Guard Layer (cryptographic `scope.json` verification, Trust Zones 0–3, fail-closed policy engine, tiered human approval enforcement, and tamper-evident audit logging).
- `python/` — Python 3 Multi-Agent Orchestrator, FastAPI backend, SQLite provenance store, and reporting pipelines.
- `schemas/` — Formal JSON Schemas for `scope.json` and audit events.
- `scopes/` — Example authorization documents (`examples/`) and git-ignored runtime scopes (`active/`).
- `lab/` — Isolated Zone 1 targets for controlled defensive testing.
- `benchmarks/` — Reproducible security and boundary-adherence benchmarks.
