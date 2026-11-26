---
trigger: model_decision
description: Rules for AI-native low-noise security reasoning, RAG grounding, WAF/bot-blocker adaptive evasion, prohibited hardcoding, and the 5 Universal Oracles.
---

# AI-Native Security Reasoning, Low-Noise Testing & WAF Evasion

## 1. Pure AI Autonomous Investigation (Zero Scanner Behavior)
- **Study Benign First:** Before probing any endpoint or parameter, analyze the benign baseline request/response, parameter types, data structures, and AWM context.
- **Human-Like Surgical Hypotheses:** Formulate targeted, falsifiable hypotheses per controllable input like a senior human pentester—never spray noisy brute-force wordlists.
- **Per-Hypothesis RAG Grounding:** Query N-Astra's RAG subsystems (`HybridGraphRAG` / PortSwigger, `HackTricksVectorRAG`, `PayloadVectorRAG`, `NucleiVectorRAG`) for methodologies, evasion techniques, and proof criteria tailored to each hypothesis. Treat RAG results as contextual reference material to adapt, never as blind executable playbooks.

## 2. Adaptive Strategy & WAF / Bot-Blocker Evasion
- **Do Not Give Up on Blocks:** When probes or genuine requests encounter WAFs or bot mitigations (e.g., Cloudflare, F5 BIG-IP ASM, Akamai, ModSecurity, HTTP `403`/`406`/`429`, JS challenges, header/TLS fingerprinting), N-Astra must **adapt its strategy**, not abort blindly or repeat identical blocked requests.
- **Authorized Adaptive Techniques:**
  - Query RAG + LLM feedback refinement to synthesize encoding, content-type switching (`JSON` $\leftrightarrow$ `form` $\leftrightarrow$ `multipart`), parameter pollution, or structural payload transforms.
  - Respect rate limits with adaptive backoff/jitter and switch transport planes (wire HTTP $\leftrightarrow$ authenticated Playwright browser context) when bot blockers require real browser JS/cookie state.

## 3. Prohibited Security Hardcoding (Zero-Tolerance)
Never implement:
- Target-specific URLs, routes, parameters, credentials, or application-name branches (`if "juiceshop" in ...`).
- Programmatic `if/else` vulnerability ladders (`if vuln_family == "cors"`, `if "sqli" in vuln_type:`).
- Negative hardcoded filters or rigid OS regexes (`uid=\d+`, `Linux`, `root:`) to confirm or suppress findings.
- Defensive parameter blacklists—input parameters are strictly a closed set derived from wire traffic, DOM forms, or API specs.
- Static attack domains (`evil.com`), static passwords, or fixed canary strings (generate session-unique canaries dynamically).
- Static natural-language entity wordlists (`["user", "profile", "order"]`)—derive resource semantics from AWM structure and LLM reasoning.
- **Zero-Leak Prompts:** Few-shot examples must use demarcated meta-syntactic placeholders (`<TARGET_INPUT_NAME>`); reject model outputs that echo placeholders literally.
- **No Heuristic Fallback:** If AI reasoning fails, record the failure, gather missing context, or mark `inconclusive`—never fall back to a hardcoded scanner.

## 4. Universal Hypothesis-Oracle Contract
Every hypothesis must declare one or more of the 5 generic verification oracles:
1. **Contrastive Differential Oracle:** Structural/status/semantic delta between baseline and probe.
2. **Canary Echo Oracle:** Session-unique dynamic canary or calculated artifact present in response/DOM and strictly absent from baseline.
3. **Latency / Timing Differential Oracle:** Statistically significant, reproducible latency delta over baseline variance.
4. **State Mutation / Entity Boundary Oracle:** Verified unauthorized persistent state change across tenant/privilege boundaries via independent read/replay.
5. **Protocol Inversion Oracle:** Violation of protocol security invariants (e.g., untrusted origin reflection in credentialed CORS).
