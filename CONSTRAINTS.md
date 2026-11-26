# CONSTRAINTS.md — N-Astra Production Quality Bar

This file defines the non-negotiable quality gates for all changes in N-Astra. Agents must not lower thresholds, delete/skip tests, or weaken assertions to pass checks.

## 1. Architectural & Autonomy Invariants
- **Zero Hardcoding / Zero Ladders:** `.\venv\Scripts\python.exe core\architecture_guard.py` must exit `0` with **0 violations**.
- **Module Boundary Enforcement:** `.\venv\Scripts\lint-imports.exe` (via `.importlinter`) must exit `0` with **all contracts KEPT**:
  - `core.domain` must remain a pure data/domain layer (no imports from `core.browser` or `core.logic_auditor`).
  - `core.browser` must remain decoupled from `core.logic_auditor.investigator` and `core.logic_auditor.scalpel_engine`.

## 2. Testing & Verification Standards
- **TDD Discipline:** Every new capability or bug fix must have a dedicated TDD suite in `scripts/test_*_tdd.py` (do not execute scripts from `tests/`).
- **Property-Based Fuzzing (`hypothesis`):** Pure deterministic parsers, URL mutators, and expression resolvers must pass `.\venv\Scripts\python.exe scripts\test_core_properties_hypothesis.py`.
- **Regression & Live Lab Gate:**
  - Offline TDD suites must pass **100%** after every behavioral change.
  - Live lab validation (`scripts/verify_live_dual_plane_remediations.py`) must pass against authorized lab targets (`192.168.200.129`) before declaring autonomous capabilities production-ready.

## 3. Evidence & Safety Bar
- **No Unverified Findings:** Every `LogicFinding` must be grounded in raw wire/DOM evidence absent from baseline, with a reproducible `curl` / multi-step replay trace.
- **No Silent Fallbacks:** LLM/model or tool failures must be recorded honestly as `inconclusive` or `blocked`, never masked with scanner heuristics.
