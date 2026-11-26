# AGENTS.md — N-Astra Core Rules & Routing Index

**Document status:** Authoritative project instruction (modularized to stay under Antigravity's 24 KB rule limit)  
**Project:** N-Astra — Local AI-Native Autonomous Application Security Assessment Platform

---

## 1. Mission & Core Operating Model

N-Astra is a **pure AI-native autonomous security investigator**—NOT a deterministic scanner, rule-engine wrapper, or noisy fuzzer.

**How N-Astra investigates:**
1. **Observe Benign First:** Study actual benign requests, responses, DOM/UI state, and Application World Model (AWM) relationships before testing.
2. **Hypothesize Like a Human:** Reason semantically about controllable parameters, business workflows, and trust boundaries; generate targeted, low-noise hypotheses instead of spraying brute-force payloads.
3. **Ground via RAG:** For each hypothesis, query N-Astra's RAG knowledge bases (`HybridGraphRAG`, `HackTricksVectorRAG`, `PayloadVectorRAG`, `NucleiVectorRAG`) for methodologies, payloads, and verification criteria.
4. **Adapt & Evade Blocks:** When probes or genuine requests hit WAFs, rate limits, or bot blockers (e.g., Cloudflare, F5 BIG-IP ASM, Akamai, HTTP `403`/`406`/`429`), adapt strategy dynamically (encoding/content-type transforms, backoff, browser-plane fallback) using RAG + LLM feedback rather than giving up or brute-forcing blindly.
5. **Verify Empirically:** Confirm findings strictly against the **5 Universal Oracles** (Contrastive Differential, Canary Echo, Latency/Timing, State Mutation/Entity Boundary, Protocol Inversion) with reproducible raw evidence.

`Application → Observe Benign → World Model → AI Hypothesize → RAG Grounding → Surgical Experiment (Adapt/Evade WAF) → Empirical Oracle Verify → Evidence-Backed Finding`

---

## 2. Authorized Scope & Safety Boundaries

- **Authorized Lab Environment:** Lab VM `192.168.200.129` and explicitly deployed vulnerable targets (Juice Shop, DVWA, WebGoat, crAPI, NodeGoat, bWAPP, GoVWA).
- **Strictly Prohibited:** Testing production, customer, third-party, or public systems; expanding scope from discovered links; destructive actions on non-synthetic data; bypassing human MFA/CAPTCHA challenges (report them explicitly).
- **Standing Owner Restrictions:**
  - **No subagents** (`invoke_subagent` / `swarm` disabled for project tasks unless explicitly authorized).
  - **Do not execute scripts from `tests/`**; maintain regression/TDD suites in `scripts/test_*_tdd.py` and run direct-module validation.

---

## 3. Non-Negotiable Architecture Invariants

1. **Platform-First & Single Source of Truth:** Implement permanent capabilities inside `core/` across the canonical platform modules:
   - **Autonomous Logic & API Auditor (`core/logic_auditor/`):** `LogicAuditor` $\to$ `HypothesisInvestigator` $\to$ `ScalpelEngine` + `ApplicationWorldModel`
   - **Browser Autonomy (`core/browser/`):** `BrowserEngine` + `WireInterceptor`
   - **Intelligent DAST (`core/dast_intelligent/`):** AI-driven dynamic application security testing & LAYA mutation
   - **Code Security / SAST, SCA & IAST (`core/code_security/`):** Static, dependency, and interactive code analysis
   Zero dormant duplicate architectures and zero standalone PoC runners.
2. **Zero Security Hardcoding (Boy Scout Invariant):** Never add target-specific routes, selectors, `if vuln_family == ...` ladders, negative regex filters (`uid=\d+`, `Linux`), static attack domains, or English entity wordlists in the reasoning/verification engine. *(Permitted deterministic UI/SSO scaffolding in `core/browser/` is scoped in [.agents/rules/browser-autonomy.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/.agents/rules/browser-autonomy.md).)*
3. **No Heuristic Fallback:** If AI reasoning fails, diagnose missing AWM/RAG context or record `inconclusive`—never fall back to a hardcoded scanner.
4. **Closed-Loop Autonomy:** Exploration and investigation interleave continuously; backtrack on `401`/`403`/precondition failures instead of discarding operations.

---

## 4. Mandatory Task-to-Skill Routing

Activate the matching skill **on demand** (via progressive disclosure) before executing the corresponding work:

| Task Type | Required Skills |
| :--- | :--- |
| New feature or non-trivial change | `spec-driven-development`, `planning-and-task-breakdown`, `incremental-implementation` |
| Writing code / fixing bugs | `test-driven-development` (Red $\to$ Green $\to$ Refactor) |
| Diagnosing test or live-run failures | `debugging-and-error-recovery` |
| Browser exploration / forms / auth | `.agents/skills/browser-forms-and-dialogs`, `browser-session-continuity`, `cognitive-security-browser` |
| Codebase architecture lookup | `graphify` (`core/graphify-out/`) before broad file scans |
| Pre-merge review & quality bar | `code-review-and-quality`, `constraint-driven-development`, `doubt-driven-development` (for auth/oracle changes) |

---

## 5. Modular Sub-Documents (`.agents/rules/` & Quality Bar)

Detailed subsystem rules live in `.agents/rules/` and load on demand so this root file never truncates:

- **[.agents/rules/browser-autonomy.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/.agents/rules/browser-autonomy.md)** — `core/browser/` Playwright runtime, semantic UI/SSO scaffolding, DOM verification boundaries.
- **[.agents/rules/ai-reasoning-and-waf-evasion.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/.agents/rules/ai-reasoning-and-waf-evasion.md)** — Low-noise hypothesis synthesis, RAG grounding, WAF/bot-blocker evasion, prohibited hardcoding, 5 Universal Oracles.
- **[.agents/rules/world-model-and-identity.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/.agents/rules/world-model-and-identity.md)** — AWM single source of truth, closed-loop backtracking, dual-persona BOLA/IDOR orchestration, synthetic cleanup, passive recon isolation.
- **[.agents/rules/validation-and-quality.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/.agents/rules/validation-and-quality.md)** — TDD + `hypothesis` property testing, `import-linter` + `architecture_guard.py`, evidence grounding, local $\le$ 8 GB VRAM compute rules.
- **[CONSTRAINTS.md](file:///c:/Users/aditya.upadhya/Downloads/ai-asset-discovery%20-%20Copy/CONSTRAINTS.md)** — Enforced production quality bar and verification commands.
