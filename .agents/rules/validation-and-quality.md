---
trigger: model_decision
description: Rules for testing layers, TDD, property-based testing, evidence integrity, local LLM compute limits, and acceptance criteria.
---

# Validation, Evidence Integrity & Local Compute Rules

## 1. Validation & Testing Layers
- **TDD + Property-Based Testing:** Write failing tests before implementing changes (`scripts/test_*_tdd.py`), and use `hypothesis` property-based tests for parsers, mutators, and URL/expression resolvers.
- **Architecture & Boundary Gates:** Run `core/architecture_guard.py` (0 violations) and `import-linter` boundary checks after structural changes.
- **Empirical Live Validation:** Unit tests and mocks are necessary but insufficient; validate against authorized live lab targets (Juice Shop, DVWA, crAPI) through canonical platform entry points.
- **No Weakened Bars:** Never delete tests, relax assertions, or fabricate results to get green. Record unavailable targets as `Blocked`, not `Passed`.

## 2. Evidence Integrity & Grounding
- **Quoted Proof Grounding & Baseline Absence:** Any claimed execution artifact or leaked data must exist in the raw wire/DOM response and be strictly absent from the benign baseline.
- **No Standalone Python PoC Requirement:** All prerequisites, auth, probes, and evidence capture must execute through N-Astra's canonical pipeline (`LogicAuditor` / `Investigator` / `ScalpelEngine`). Generate human-readable `curl`/replay traces from recorded evidence, not a second runner.
- **Preserve Raw Evidence:** Never discard raw HTTP requests/responses, DOM snapshots, or state transitions after normalization.

## 3. Local AI Compute & Context Discipline
- Maintain model-agnostic LLM interfaces supporting local execution ($\le$ 8 GB VRAM profile, e.g., `qwen2.5-coder:7b`) alongside cloud/API endpoints.
- Offload well-defined technical execution (parsing, canonicalization, deduplication, oracle evaluation, hashing) to deterministic Python; reserve LLM calls for semantic reasoning, hypothesis synthesis, WAF evasion, and critique.
- Never conceal poor model reasoning with hardcoded security heuristics; diagnose whether the gap is missing AWM context, RAG retrieval quality, or prompt structure.
