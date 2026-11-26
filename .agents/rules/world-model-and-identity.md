---
trigger: model_decision
description: Rules for Application World Model (AWM), continuous closed-loop exploration, multi-identity persona orchestration, and synthetic data cleanup.
---

# Application World Model, Identity & Closed-Loop Autonomy

## 1. Single Source of Truth & Zero Dormant Duplicates
- Maintain **one** authoritative representation for application state, identities, operations, entities/ownership, workflows, observations, coverage, hypotheses, findings, and evidence.
- **Zero Dormant Duplicate Architectures:** Never leave superseded or parallel engines/models in the codebase; consolidate or excise immediately.

## 2. Continuous Closed-Loop Autonomy (No Linear Waterfalls)
- **Exploration vs. Investigation:** Exploration discovers capabilities, routes, operations, entities, and workflows; Investigation tests security hypotheses using that understanding and triggers further exploration when context is missing.
- **Closed Loop:** `Execute Action -> Observe DOM/Wire/State -> Update AWM -> Backtrack on Barriers (401/403/preconditions) -> Spawn New Frontier Tasks`. One-way linear pipelines are prohibited.
- **Source-Agnostic Discovery:** Combine browser interactions, wire traffic, JS bundles, OpenAPI/Arazzo/WSDL specs, and crawlers into the shared AWM. Distinguish `Observed`, `Inferred`, `Hypothesis`, `Unknown`, and `Contradictory` facts.
- **No HTTP Verb Privilege Ladders:** Never statically demote `GET` below `POST/PUT`; prioritize structurally using parameterized paths, auth boundaries, multipart/structured inputs, and AWM relationships.

## 3. Identity, Multi-Persona & Cleanup
- **Dual-Persona State Orchestration:** Multi-tenant authorization (BOLA/IDOR) requires Persona A creating/acquiring an entity in the Ownership Ledger and Persona B attempting cross-boundary access—never single-session ID guessing.
- **Synthetic Data & Cleanup:** Mutating tests must use synthetic lab data only. Track created entities and attempt/verify cleanup (`Not Required -> Pending -> Attempted -> Verified`), without deleting evidence needed to reproduce findings.
- **Passive Recon Isolation:** Banner/version CVE lookups and static regexes belong strictly in `recon/passive/` and must never be emitted as `LogicFinding`s.
