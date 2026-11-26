# ⚡ N-Astra — AI-Native Autonomous Application Security Assessment Platform

> **Pure AI-Native Autonomous Security Investigator powered by Application World Modeling (AWM), LATS/UCB1 Directed State Graphs, Multi-Source RAG Grounding, Dual-Plane Browser + Wire Execution, and the 5 Universal Verification Oracles.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-blue.svg?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Playwright](https://img.shields.io/badge/Playwright-Dual--Plane%20DOM-45ba4b.svg?logo=playwright&logoColor=white)](https://playwright.dev)
[![Burp Suite Pro MCP](https://img.shields.io/badge/Burp%20Suite-Pro%20MCP%20Server%20(27%20Tools)-FF6633.svg?logo=portswigger&logoColor=white)](https://portswigger.net/burp)
[![LLM Agnostic](https://img.shields.io/badge/LLM-OpenAI%20%7C%20Qwen4--Max%20%7C%20Gemini%20%7C%20Ollama-purple.svg)](https://ollama.ai)
[![Architecture Guard](https://img.shields.io/badge/Architecture-Zero%20Hardcoding%20%7C%20Contract%20Enforced-success.svg)](CONSTRAINTS.md)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-green.svg)](https://opensource.org/licenses/Apache-2.0)

---

## 📋 Executive Overview

**N-Astra** is an autonomous, AI-native application security assessment platform. Unlike deterministic scanners, signature wrappers, or noisy payload fuzzers, N-Astra investigates applications like a senior human security researcher:

1. **Observe Benign First:** Captures real benign HTTP traffic, DOM/UI transitions, SPA hash routes, OpenAPI/Arazzo specs, and JS sourcemaps into a single authoritative **Application World Model (`ApplicationWorldModel`)**.
2. **Hypothesize Semantically:** Uses `DynamicPromptSynthesizer` and `HypothesisInvestigator` to reason over parameter structure, business workflows, and trust boundaries—generating low-noise, falsifiable hypotheses rather than blind wordlists.
3. **Ground via Multi-Source RAG:** Queries four embedded Qdrant vector/graph knowledge bases (`HybridGraphRAG`, `HackTricksVectorRAG`, `PayloadVectorRAG`, `NucleiVectorRAG`) per hypothesis for methodologies, filter bypasses, and proof criteria.
4. **Adapt & Evade Blocks:** Uses `PentestStateGraph` (LangGraph + LATS UCB1) and signal-driven multi-turn refinement (`MAX_INTERACTIVE_TURNS=4`) to adapt encodings, content-types, or browser-plane execution when encountering WAFs or validation errors.
5. **Verify Empirically:** Confirms findings strictly through `CognitiveResponseCritic` and the **5 Universal Verification Oracles** (Contrastive Differential, Canary Echo, Latency/Timing Differential, State Mutation / Entity Boundary, and Protocol Inversion) with reproducible `curl` / multi-step replay traces and optional **Burp Suite Pro MCP** handoff.

---

## 🏛️ Core Architecture

```mermaid
flowchart TB
    subgraph Surfaces ["🌐 Target Application & Auth Plane"]
        Browser["BrowserEngine (Playwright Chromium)\nSPA Routes, Forms, Modals, Auth & Hybrid DOM"]
        Specs["API & JS Discovery\nOpenAPI / Arazzo / SourceMaps / Wire Capture"]
    end

    subgraph AWM ["🧠 Application World Model (Single Source of Truth)"]
        Graph["NetworkX Knowledge Graph\nUIRoutes, UIActions, HTTPOperations, Observations"]
        EntityStore["EntityStore & Ownership Ledger\nProducer -> Consumer IDs, Multi-Persona Context"]
        Provenance["Provenance Isolation\nSeparates Observed Baseline vs Attack Probes"]
    end

    subgraph Reasoning ["⚡ Autonomous Reasoning & Execution Loop"]
        Auditor["LogicAuditor\nMulti-Cycle Frontier & Autonomous Persona-B Signup"]
        Triage["DeterministicTriageEngine\nRFC 7578 Multipart, JSON, Form, Path & Header Parsing"]
        StateGraph["PentestStateGraph (LATS UCB1)\nCandidate & Hypothesis Selection + Reflexion Evasion"]
        Investigator["HypothesisInvestigator & DynamicPromptSynthesizer\nSignal-Driven Multi-Turn Interactive Refinement"]
        RAG["4 Embedded RAG Knowledge Bases\nHybridGraph, HackTricks, Payloads, Nuclei"]
    end

    subgraph Execution ["🎯 Dual-Plane Execution, DAST, SAST & Oracle Critique"]
        Scalpel["ScalpelEngine\nSlot-Safe Wire Mutation, Arazzo Replay, Burp MCP / HTTPX"]
        HybridDOM["Hybrid DOM Canary Verification\nLinked UI Route Playwright Execution"]
        DAST["Intelligent DAST (core/dast_intelligent/)\nLAYA Mutator, UCB Bandit, CSRF Synchronizer"]
        SAST["Code Security (core/code_security/)\nAI-Assisted SAST, SCA & IAST Analysis"]
        Critic["CognitiveResponseCritic\n7-Question Gate & Grounded Wire Proof Verification"]
    end

    Browser --> AWM
    Specs --> AWM
    AWM --> Auditor --> Triage --> StateGraph
    StateGraph --> Investigator
    RAG --> Investigator
    Investigator --> Scalpel
    Scalpel --> HybridDOM
    Scalpel --> Critic
    HybridDOM --> Critic
    DAST --> Critic
    SAST --> Critic
    Critic -->|"Confirmed Finding + Replay Trace"| Burp["Burp MCP / JSON / HTML / SARIF Reports"]
```

---

## ✨ Key Autonomous Capabilities

- **Zero Security Hardcoding Invariant (`core/architecture_guard.py`):** No target-specific routes, selectors, `if vuln_family == ...` ladders, regex error blacklists, or English noun wordlists in reasoning/verification paths.
- **Probe Provenance Isolation:** `EndpointNormalizer` and `ApplicationWorldModel` isolate `attack_probe` traffic from baseline observations so multi-cycle investigations never self-ingest mutated probes.
- **Grounded Evidence Verification (`CognitiveResponseCritic`):** Enforces raw wire/DOM proof grounding (with whitespace/JSON-delimiter normalization) and strict baseline-absence checks before any `LogicFinding` is accepted.
- **Dual-Plane Hybrid DOM Verification:** Correlates backend API parameters (`linked_ui_routes` / AWM `TRIGGERS` edges) with Playwright SPA routes (`/#/search?q=...`) to catch client-side/DOM XSS even when raw API responses return clean JSON.
- **Autonomous Dual-Persona & Horizontal BOLA/IDOR:** Automatically provisions synthetic Persona B (`user_B`) from AWM-discovered registration flows when available, or executes honest unauthenticated + horizontal `EntityStore` ID differential verification without cross-tenant contamination.
- **Slot-Safe Wire & Multipart Engine:** Preserves RFC 7578 multipart file metadata (`filename`, `Content-Type`), enforces header-vs-query-vs-path slot boundaries, and executes multi-step Arazzo workflows (`execute_arazzo_workflow_async`).
- **Intelligent DAST (`core/dast_intelligent/`):** AI-driven dynamic testing with LAYA mutation, UCB1 bandit selection, dependency graphs, and CSRF synchronization.
- **Code Security — SAST, SCA & IAST (`core/code_security/`):** Static AST/sink analysis, dependency vulnerability auditing, symbol indexing, and secret redaction.
- **WSDL/SOAP & Arazzo Workflow Chaining:** Secure offline WSDL/SOAP contract introspection (`core/browser/soap_contract.py`) and DAG-ordered multi-step Arazzo replay (`workflow_chainer.py`).
- **Burp Suite Pro MCP Integration:** Connects over SSE (`127.0.0.1:9876`) for live HTTP/1.1 & HTTP/2 dispatch, Collaborator OAST polling, Repeater tab seeding, and issue sync.

---

## 📦 Installation & Setup

### 1. Prerequisites
- **Python:** `3.12+`
- **OS:** Windows 10/11, Linux, or macOS
- **Optional:** Burp Suite Pro with MCP Server (`:9876`), Ollama / LM Studio, or an OpenAI/Gemini-compatible API key

### 2. Install Dependencies & Playwright
```powershell
git clone https://github.com/rebornindishell/N-Astra.git
cd N-Astra

python -m venv venv
.\venv\Scripts\Activate.ps1       # Linux/macOS: source venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
playwright install chromium
```

### 3. Configure `.env`
Copy `.env.example` to `.env` and set your LLM provider:
```env
# Providers: openai | qwen | gemini | ollama | lmstudio
LLM_PROVIDER=openai
OPENAI_API_KEY=your_api_key_here
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=gpt-4o

# Optional Secondary LLM: Qwen4-Max
QWEN_BASE_URL=https://ap-southeast-1.maas.qwencloudapi.com/compatible-mode/v1
QWEN_MODEL=qwen4-max
QWEN_API_KEY=your_qwen_api_key_here
SECONDARY_LLM_PROVIDER=qwen

# Optional Local Ollama
OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=qwen2.5-coder:7b

# Optional Burp Suite Pro MCP
BURP_MCP_PORT=9876
BURP_PROXY_URL=http://127.0.0.1:8080
```

---

## 🚀 Usage

### Launch FastAPI Server & Web UI
```powershell
python main.py server --port 8000
```
- **Dashboard:** `http://127.0.0.1:8000`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`

### Autonomous Target Audit
```powershell
# Audit an authorized lab target
python main.py --url "http://192.168.200.129:3000/" --confirm-scope

# Authenticated audit with credentials
python main.py --url "http://192.168.200.129:8091/" --credentials "admin:password" --confirm-scope

# Dual-role BOLA/IDOR audit
python main.py --url "https://lab.example.local/api/v1/orders/1" --cookie "session=user_a" --credentials2 "Bearer token_user_b" --confirm-scope

# Enable deep Intelligent DAST fuzzing alongside LogicAuditor
python main.py --url "http://192.168.200.129:3000/" --dast --confirm-scope

# Run AI-assisted SAST / SCA / IAST code security audit
python main.py code-security --path ./target_repo
```

---

## 🧪 Verification & Quality Gates

N-Astra enforces strict architectural boundaries ([CONSTRAINTS.md](CONSTRAINTS.md) and [.importlinter](.importlinter)):

```powershell
# Static zero-hardcoding & import boundary contracts
.\venv\Scripts\python.exe core\architecture_guard.py
.\venv\Scripts\lint-imports.exe
```

---

## 🛡️ Authorized Scope & Safety

> [!IMPORTANT]
> **N-Astra** is built strictly for **authorized security assessments and isolated lab environments** (e.g., OWASP Juice Shop, DVWA, crAPI, NodeGoat, bWAPP, WebGoat).
> - Never run against production, customer, or third-party systems without explicit written authorization.
> - Human MFA and CAPTCHA gates are never bypassed; they are reported explicitly.

---

## 📄 License

Licensed under the **Apache License 2.0**.
