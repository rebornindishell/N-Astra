# Autonomous Penetration Testing Platform: Next-Generation Architecture & Engineering Roadmap
**From Heuristic Tool Orchestration to a Closed-Loop Cognitive Pentesting Agent**  
*Updated: October 2026 | Aligned with Project Invariants (`AGENTS.md`) and Modern Agentic Standards*

---

## 1. Executive Summary & Paradigm Evolution

The platform has transitioned through distinct evolutionary phases:

```
[ Phase 0: Legacy Tool-Wrapper (Retired) ]
Target URL ---> Katana Crawl ---> Blind Scanners (Nuclei / SQLMap / Dalfox) ---> Regex Parser
  * Swallowed raw HTTP traffic; sprayed thousands of noisy requests.
  * Caused infinite hangs (e.g. Nuclei running 17,600+ requests on bWAPP).
  * Completely blind to business logic, multi-step state, and modern SPAs.

[ Phase 1: Cognitive Wire Auditor (Current Production Baseline) ]
Target URL ---> BrowserGym (AXTree / Set-of-Marks) ---> Application World Model
                   |
                   v
       PromptSynthesizer (Dual-Model Tiering: System-1 Nav + System-2 Cognitive)
                   |
                   v
       ScalpelEngine (Falsifiable Oracles: Differential, Latency, OAST, Syntax)
  * Operates on raw wire reality; surgical 2-3 turn targeted probes.
  * Dual-model architecture running locally on Ollama (Qwen-2.5-Coder-7B + Qwen-2.5-3B).
  * Direct Burp MCP integration with live Burp Repeater UI handoff and Collaborator OAST.

[ Phase 2: Next-Gen Autonomous Cognitive Agent (This Architecture Plan) ]
Target URL ---> LangGraph Directed State Graph (Rollbacks, Cycles, Multi-Tenant Context)
                   |
                   +---> MCP Tool Fabric (Burp, Playwright CDP, Python REPL, Terminal)
                   |
                   +---> Typed Schema Contracts (Instructor + Pydantic v2)
                   |
                   +---> Embedded Semantic Store & Knowledge Graph (Qdrant + NetworkX)
                   |
                   +---> Closed-Loop "Reflexion" Engine (AutoNudge WAF/Filter Evasion)
                   |
                   +---> Async HTTP/2 Transport & Raw Socket Multiplexing (HTTPX + TCP)
```

This document establishes the official engineering roadmap for **Phase 2**, eliminating legacy heuristic scaffolding in favor of a clean, typed, graph-driven agent architecture that runs efficiently on local hardware today and scales seamlessly to frontier reasoning models (GLM-5.2, Claude 3.5, GPT-4o).

---

## 2. Constitutional Invariants (Strict Adherence to `AGENTS.md`)

All architectural upgrades must strictly observe the non-negotiable invariants established in `AGENTS.md`:

1. **Platform-First Execution**: Zero standalone "runner", "audit", or "demo" scripts. All testing must execute through canonical entrypoints (`main.py`) or formalized test suites in `tests/`.
2. **Zero Target Hardcoding**: Code and test logic must remain 100% target-agnostic. No hardcoded target IPs, endpoint paths, or credentials.
3. **Zero Heuristic Pre-Analysis Regexes**: Never use regex keyword lists (`SQL_ERROR_PATTERNS`, `COMMAND_PATTERNS`, `SSRF_PATTERNS`) as a substitute for security reasoning. Feed raw request/response reality to the cognitive engine.
4. **Zero Closed Vulnerability Taxonomies**: No branching on static category strings (`if vuln == "SQLI"`). All verification occurs through generalized, falsifiable oracles.
5. **Real Tool Execution vs. Simulation**: Findings must derive from verified network interactions—zero simulated or fabricated HTTP results.
6. **Falsifiable Verification Oracles**:
   - *Differential Content Oracle*: Quantitative length delta, body difference, status code shifts.
   - *Time-Delay Oracle*: Latency delta threshold ($T_{\text{probe}} - T_{\text{base}} \ge \text{threshold}$) with jitter awareness.
   - *Out-of-Band (OAST) Oracle*: Authoritative DNS/HTTP callbacks via Burp Collaborator or Interactsh.
   - *State Mutation Oracle*: Cross-tenant authorization checks proving unauthorized resource modification.
   - *Syntax & Diagnostic Oracle*: Differential backend tracebacks and unhandled exceptions absent from baseline.

---

## 3. The Five Core Architectural Pillars

### Pillar 1: Cyclic State Graph Engine (LangGraph Core)
* **Problem**: Monolithic procedural `while` loops in `auditor.py` struggle with cyclic investigations, exploratory backtracking, and multi-session authentication states.
* **Architecture**:
  - Replace procedural loops with a directed state graph using **LangGraph**:
    ```text
    [Recon / Discovery Node] ---> [State Identification Node]
               ^                                |
               |                                v
    [Reflexion / Backtrack Node] <--- [Hypothesis Formulation Node]
               |                                |
               |                                v
    [Finding Accepted Node]      <--- [Surgical Probe & Oracle Node]
    ```
  - **Multi-Tenant State Swapping**: Graph nodes maintain independent session contexts (`user_a`, `user_b`, `admin`), enabling automated cross-account authorization (BOLA/BFLA) testing.
  - **Context Budgeting**: Nodes perform progressive state pruning so local 7B models only receive the active transaction and its relevant workflow predecessors, avoiding VRAM thermal choking and context degradation.

### Pillar 2: Native Model Context Protocol (MCP) Fabric
* **Problem**: Auxiliary tools (Katana, Playwright, Terminal) are wrapped in ad-hoc Python subprocesses with disjointed error handling.
* **Architecture**:
  - Adopt Anthropic's open **Model Context Protocol (MCP)** to expose all capabilities as standardized JSON-RPC services:
    - `burp-mcp`: HTTP dispatch, Repeater tab generation, Collaborator OAST polling.
    - `browser-mcp`: Headless Patchright/Chromium accessibility tree and visual interaction.
    - `terminal-mcp`: Sandboxed command-line execution for discovery utilities (Subfinder, Katana).
    - `repl-mcp`: Sandboxed Python code execution allowing the agent to dynamically calculate HMAC signatures, decode custom serializations, or format complex binary structures.
  - **Scoped Tool Allocation**: To prevent tool confusion in local 7B models, tools are partitioned by agent role (e.g., Navigator receives DOM tools; Operator receives wire tools).

### Pillar 3: Logit-Level Grammar-Constrained Decoding & Typed Schemas (Outlines + GBNF + Pydantic v2)
* **Problem**: 
  - Standard LLM prompting relies on post-generation parsing. Models (especially local 7B models like Qwen-2.5-Coder) frequently output conversational preamble (`"Here is the plan:"`), markdown fences (````json ````), malformed braces, or hallucinated element IDs outside the active DOM.
  - Brittle custom parsing fallbacks (like `_safe_parse_json` regexes and `ast.literal_eval`) and client-side retry loops waste inference cycles, consume VRAM, and introduce nondeterministic execution crashes.
* **Architecture**:
  - Implement **Logit-Level Grammar-Constrained Decoding** across both local model runners (Ollama `/api/chat` format schemas, llama.cpp `.gbnf` grammars, vLLM `guided_json`/XGrammar) and cloud APIs (OpenAI Structured Outputs):
    $$\text{Masked Logit}_i = \begin{cases} \text{Logit}_i & \text{if token } i \text{ transitions to a valid FSM/CFG state} \\ -\infty & \text{if token } i \text{ violates the schema/grammar} \end{cases}$$
  - **Client-Side Retries vs. Token-Level Masking**: Unlike naive retry wrappers that re-prompt after an error occurs, constrained decoding operates *during* sampling. It is mathematically impossible for the model to emit an invalid token, unclosed bracket, or illegal key.
  
#### What More Constrained Decoding Enables in Our Platform:
1. **Dynamic DOM Element ID Bounds (Zero-Hallucination Navigation)**:
   - When BrowserGym renders an Accessibility Tree with numbered Set-of-Marks `[0..28]`, the navigation grammar restricts the `target_element_id` token regex strictly to `(?:[0-9]|1[0-9]|2[0-8])`. The LLM is mathematically prevented from clicking non-existent element IDs.
2. **Strict Action DSL Enforcement**:
   - Restricts browser interaction commands strictly to a formal Context-Free Grammar:
     ```text
     action ::= click(INT) | fill(INT, STRING) | select_option(INT, STRING) | press(KEY) | hover(INT)
     ```
     Completely eliminates natural language confusion and action syntax mismatches.
3. **Syntactically Valid Query & Polyglot Fuzzing**:
   - Restricts exploratory mutation inputs to valid grammar structures (e.g. valid GraphQL AST queries, valid JSON-RPC envelopes, RFC-compliant URI paths), preventing WAF/parser crashes caused by simple syntax errors before reaching business logic.
4. **Zero-Preamble, Zero-Token Waste on Local Edge Hardware**:
   - Forces the LLM to begin outputting at `{` or `action(` immediately. Eliminates 50–150 wasted conversational tokens per step, cutting latency by 30–50% on resource-constrained GPUs (RTX 3060/4090 or Apple Silicon).
5. **Exhaustive Role & State Machine Bounds (BOLA / BFLA Matrix)**:
   - Enforces exact enum constraints:
     ```python
     class MultiTenantProbePlan(BaseModel):
         target_role: Literal["anonymous", "user_a", "user_b", "admin"]
         http_method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
         oracle_type: Literal["differential_content", "time_delay", "oast_callback", "state_mutation", "syntax_diagnostic"]
         cross_tenant_resource_id: str
     ```
     Guarantees that multi-role authorization probes evaluate only valid identities and existing state nodes.
6. **Deterministic API Specification Synthesis (OpenAPI 3.0 / HAR)**:
   - When Vespasian reconstructs application contracts from recorded traffic, grammar-guided generation ensures every produced specification strictly satisfies the OpenAPI 3.0.3 JSON schema without manual schema fixups.

### Pillar 4: Embedded Semantic Store & Knowledge Graph (Qdrant + NetworkX)
* **Problem**: Flat `.npy` vector arrays (`hybrid_graph_vectors.npy`) do not support incremental indexing, runtime metadata filtering, or dynamic document updates.
* **Architecture**:
  - **Embedded Qdrant**: Deploy `qdrant-client` in embedded local mode (`QdrantClient(path="data/qdrant_db")`), running directly inside the Python process with zero Docker dependency.
    - Supports real-time vector upserts as new endpoints and API responses are discovered.
    - Enables composite filtered retrieval (e.g. *Query vectors related to SQLi where dialect == 'PostgreSQL'*).
  - **NetworkX Knowledge Graph**: Replaces static JSON edge lists with an active in-memory causal graph tracking:
    - Discovered UI routes, HTTP operations, and parameter bindings.
    - Trust boundaries crossed and capabilities gained across multi-step attack chains.

### Pillar 5: Asynchronous HTTP/2 Transport & Raw Socket Multiplexing
* **Problem**: Legacy synchronous `requests` and `urllib3` calls create connection bottlenecks and lack modern HTTP/2 support.
* **Architecture**:
  - **Primary Engine (`httpx.AsyncClient`)**:
    - Asynchronous non-blocking I/O with native HTTP/2 multiplexing.
    - Centralized session cookie jar and connection-pool management.
  - **Low-Level Socket Engine (`RawWireSocket`)**:
    - Preserves direct Python `socket` and `ssl` streams for protocol-level fuzzing (HTTP Request Smuggling, newline injection, malformed chunk headers) where RFC-compliant HTTP libraries reject invalid byte sequences.

---

## 4. Closed-Loop "Reflexion" & Dynamic Evasion (The AutoNudge Engine)

Modern web targets and APIs protect endpoints with Web Application Firewalls (WAFs), input sanitizers, and parameter length constraints. Static wordlists fail against dynamic filters.

The **Reflexion Engine** introduces real-time offensive adaptation:

```text
               [ Probe Injected ]
                       │
                       ▼
            [ Wire Response Received ]
                       │
           ┌───────────┴───────────┐
           ▼                       ▼
    [ Oracle Verified ]    [ Probe Filtered / Blocked ]
           │               (403 Forbidden, Stripped Chars, DB Error)
           ▼                       │
    [ Confirm Finding ]            ▼
                           [ Reflexion Node ]
                           - Ingests raw error / response body
                           - Deduces active filtering rule
                           - Consults Local RAG for evasion syntax
                           - Generates evasive mutation (e.g. comment interleaving,
                             alternative encodings, whitespace substitution)
                                   │
                                   ▼
                       [ Retest (Max 3 Turns) ]
```

* **Zero Hardcoded Bypass Ladders**: Evasion payloads are synthesized dynamically based on the observed wire feedback, not pulled from static `if/elif` tables.

### Dedicated Handling for F5 BIG-IP ASM / Advanced WAF Rejections:
* **The F5 Soft-404 / 200 Challenge**: F5 BIG-IP ASM frequently rejects malicious wire probes not with an explicit HTTP 403 Forbidden, but with an HTTP 200 OK or soft HTTP 404 Not Found returning an HTML block page:
  ```html
  <html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 1829401928401928</body></html>
  ```
* **Closed-Loop Adaptation Pipeline**:
  1. **Block Signal Recognition**: The Reflexion engine extracts the F5 block signature (`<title>Request Rejected</title>`, Support ID, or `TS01...` cookie) from HTTP 200, 400, 403, and 404 responses.
  2. **Operation State Transition**: The probe is explicitly classified as `BLOCKED` (never `NOT_DETECTED`), triggering the AutoNudge mutation cycle.
  3. **Turn 1 — Path Matrix & Double-Encoding**: Injects RFC 3986 path parameters (`/endpoint;param=val/` or `/endpoint/.;/`) and URL double-encoding (`%252f`, `%252e%252e%252f`) to bypass F5's URL normalization engine.
  4. **Turn 2 — Parser Polymorphism (Content-Type Swapping)**: If a `form-urlencoded` request triggered ASM signature matching, the engine re-encodes the input as `multipart/form-data` or `application/json` (F5 often applies separate inspection policies per parser).
  5. **Turn 3 — Stream Chunking & Interleaving**: Dispatches via `Transfer-Encoding: chunked` over `RawWireSocket` and applies comment interleaving (`UN/**/ION SEL/**/ECT`) to fragment signatures across packet boundaries.

---

## 5. Epistemic Decoupling: Quality vs. Result

Carried forward from the canonical domain model (`domain_model.md`), the platform explicitly decouples **data quality** from the **security finding**:

| Quality State | Security Verdict | Platform Autonomous Action |
| :--- | :--- | :--- |
| `CLEAN` | `NOT_DETECTED` | Probe completed normally with no anomaly. Close parameter investigation. |
| `BLOCKED` / `RATE_LIMITED` | `NOT_DETECTED` | **Do not close.** Lower concurrency, trigger Reflexion evasion loop, retry. |
| `IDENTITY_LOST` | `NOT_APPLICABLE` | **Session expired.** Pause audit, re-authenticate via browser sandbox, restore cookies. |
| `CLEAN` | `CONFIRMED` | Empirical wire proof satisfied $\rightarrow$ Promote Claim to verified Finding. |

**Core Invariant**: `NOT_DETECTED + BLOCKED != PROVEN_ABSENT`.

---

## 6. Phased Implementation Roadmap

### Phase 1: Foundation, Constrained Decoding & Typed Schemas
* Implement **Logit-Level Grammar-Constrained Decoding** in `LocalOllamaChatClient` (`format` schema) and OpenAI/vLLM clients (`guided_json` / structured outputs), eliminating custom parsing fallbacks (`_safe_parse_json`).
* Integrate **Pydantic v2** typed schemas for action execution, navigation decisions, and security hypotheses.
* Migrate local vector storage from flat `.npy` files to **Embedded Qdrant** (`data/qdrant_db`).
* Formalize `VerificationOracle` schema models across all test plan generators.

### Phase 2: Transport Modernization
* Migrate primary HTTP dispatch in `ScalpelEngine` and `CrawlerAgent` to **`httpx.AsyncClient`**.
* Maintain isolated raw socket dispatch for protocol-level mutation testing.
* Add automated pre-flight TCP socket connectivity checks to prevent wasted browser timeouts on offline/VPN-blocked targets.

### Phase 3: Orchestration & State Graphs
* Integrate **LangGraph** to model the exploration and audit loop as an explicit directed state graph.
* Implement state rollback and multi-tenant session swapping (User A $\leftrightarrow$ User B) for automated IDOR/BOLA testing.
* Standardize external tool interfaces onto the **Model Context Protocol (MCP)** specification.

### Phase 4: Cognitive Autonomy & Reflexion
* Deploy the **Closed-Loop Reflexion Engine** for dynamic WAF and filter evasion.
* Connect live feedback from HTTP 403 / 500 responses directly into single-turn payload mutation.
* Implement cross-operation attack chaining (e.g., leveraging credentials discovered in an API response to access protected routes).

### Phase 5: Benchmark Validation & Generalization Testing
* Validate end-to-end autonomous runs across the lab environment all the applications inside batch_scans script (`192.168.200.129`):
  - Autonomous discovery and exploitation of vulnerabilities, cart tampering.
  -  Command injection, path traversal, and multi-step stored injection verification.
  -  mass assignment, and tenant authorization boundary crossing.
  -  Zero false negatives, minimized false negatives during runtime.