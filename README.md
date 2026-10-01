# ⚡ N-Astra — Autonomous Multi-Agent Offensive Security & CTEM Platform

> **Next-Generation Local-First Continuous Threat Exposure Management (CTEM), Multi-Agent AI Security Orchestration, Zero-Shot Laya Triage, Burp Suite Pro MCP Integration, and DAST Intelligence Platform.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-blue.svg?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![ProjectDiscovery](https://img.shields.io/badge/ProjectDiscovery-Subfinder%20%7C%20HTTPX%20%7C%20Katana%20%7C%20Nuclei-orange.svg)](https://projectdiscovery.io)
[![Burp Suite Pro MCP](https://img.shields.io/badge/Burp%20Suite-Pro%20MCP%20Server%20(27%20Tools)-FF6633.svg?logo=portswigger&logoColor=white)](https://portswigger.net/burp)
[![Local LLM](https://img.shields.io/badge/Local%20LLM-Ollama%20%7C%20LM%20Studio%20%7C%20Gemini-purple.svg)](https://ollama.ai)
[![Benchmarks: 100% Recall](https://img.shields.io/badge/Benchmarks-100%25%20Recall%20%7C%200%20False%20Negatives-success.svg)](BENCHMARKS.md)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-green.svg)](https://opensource.org/licenses/Apache-2.0)

> 🏆 **Looking for empirical validation and test results?** Check out the comprehensive **[BENCHMARKS.md](BENCHMARKS.md)** showcasing outcomes across OWASP Juice Shop, DVWA, crAPI, WebGoat, and LAYA ML Triage.

---

## 📋 Executive Overview

**N-Astra** is an enterprise-grade, local-first offensive security platform that orchestrates industry-standard reconnaissance binaries, dynamic single-page application (SPA) crawlers, active vulnerability fuzzers, and multi-agent AI into an automated, human-guided assessment pipeline.

Built with **Python 3.12**, **FastAPI**, **Playwright**, and **Model Context Protocol (MCP)**, N-Astra autonomously maps external attack surfaces, identifies CVEs and OWASP Top 10 vulnerabilities, validates exploits through non-destructive Python PoCs, filters out false alarms using calibrated machine learning (LAYA Triage), and pre-populates verified findings directly into **Burp Suite Repeater** for seamless security analyst handoff.

---

## 🏛️ System Architecture

```mermaid
flowchart TB
    subgraph UI_Layer ["🖥️ Operator Control & Copilot"]
        WebUI["Web Mission Control Dashboard\n(Glassmorphism / Cytoscape Topology / Real-Time SSE)"]
        CopilotUI["AI Swarm Copilot\n(Streaming Intelligence, RAG Advice & Playbooks)"]
        CLI["Headless CLI / Runner Interface\n(main.py / audit_all_scan_findings_laya.py)"]
    end

    subgraph API_Layer ["⚡ FastAPI Backend Server (:8000)"]
        RouterMissions["/api/missions (DAG Mission Engine)"]
        RouterTools["/api/tools (Single & Chained Execution)"]
        RouterTargets["/api/targets (Target Scope Vault)"]
        RouterAssets["/api/assets (Correlated Asset Ledger)"]
        RouterFindings["/api/findings (Vulnerability Findings & Triage)"]
        RouterCopilot["/api/copilot (Streaming Reasoning Engine)"]
    end

    subgraph AI_Engine ["🧠 AI Core, RAG & Decision Engine"]
        Orchestrator["Master Autonomous Orchestrator"]
        LLMHub["Universal LLM Client\n(Ollama / LM Studio / Google Gemini)"]
        LayaTriage["LAYA ML Triage & False Positive Eliminator"]
        HybridGraphRAG["Hybrid Graph RAG\n(CAPEC, HackTricks, PortSwigger Labs, CISA KEV)"]
        SkillRegistry["20 Declarative Security Skills (skills/*.yaml)"]
        PoCAgent["Non-Destructive Python PoC Synthesizer"]
    end

    subgraph Tooling_Layer ["🛠️ Integrated Offensive Tool Arsenal"]
        direction TB
        subgraph Recon_Pillar ["1. Recon & Surface Discovery"]
            Subfinder["Subfinder"]
            Naabu["Naabu"]
            DNSX["DNSX"]
            TLSX["TLSX"]
            Uncover["Uncover (Shodan / Censys / FOFA)"]
            ASN["ASN Tools"]
        end
        subgraph Crawl_Pillar ["2. Fingerprinting & Crawling"]
            HTTPX["HTTPX (Tech Stack & TLS)"]
            Katana["Katana (Dynamic Spider)"]
            Playwright["Playwright SPA Crawler (Chromium DOM)"]
            SourceMaps["Sourcemap Analyzer (Route Extractor)"]
            URLFinder["URLFinder"]
            Wappalyzer["Wappalyzer"]
        end
        subgraph Fuzz_Pillar ["3. Fuzzing & Injection"]
            Arjun["Arjun (Parameter Mining)"]
            FFUF["FFUF (Content & Route Fuzzer)"]
            Dalfox["Dalfox (XSS Engine)"]
            SQLMap["SQLMap (SQLi Engine)"]
            Vulnx["Vulnx (CMS Exploiter)"]
            Vespasian["Vespasian (API Reconstructor)"]
        end
        subgraph DAST_Pillar ["4. Targeted DAST & OAST"]
            Nuclei["Nuclei v3+ (YAML Templates & DAST Server)"]
            OASTEngine["Dual-Mode OAST Engine\n(Burp Collaborator + Local Async Listener)"]
        end
    end

    subgraph Burp_Ecosystem ["🎯 Burp Suite Professional Deep Integration"]
        BurpMCP["Burp MCP Server (:9876 SSE)\n27 Tools: Proxy History, Live HTTP Mutator, Collaborator, Repeater"]
        BurpREST["Burp REST API (:1337)"]
        BurpProxy["Burp Proxy (:8080)"]
    end

    subgraph Storage_Layer ["💾 Persistence & Output Vault (output/)"]
        TargetsVault["targets_vault.json"]
        AssetsDB["assets.json"]
        FindingsDB["findings.json"]
        ToolLogs["tool_run_logs.json"]
        Reports["HTML / JSON / SARIF Reports"]
    end

    WebUI --> API_Layer
    CopilotUI --> API_Layer
    CLI --> AI_Engine
    API_Layer --> AI_Engine
    API_Layer --> Tooling_Layer
    AI_Engine --> LLMHub
    AI_Engine --> LayaTriage
    AI_Engine --> HybridGraphRAG
    AI_Engine --> SkillRegistry
    AI_Engine --> Tooling_Layer
    Tooling_Layer --> Burp_Ecosystem
    AI_Engine --> Burp_Ecosystem
    Tooling_Layer --> Storage_Layer
    API_Layer --> Storage_Layer
```

---

## 🛠️ Complete Integrated Tool Arsenal

N-Astra integrates **26+ battle-tested security tools and sub-engines**, automatically resolved via system PATH, Go binary paths, or configured virtual environments:

| Tool | Category | Implementation / Role in N-Astra |
| :--- | :--- | :--- |
| **Subfinder** | EASM / Recon | Multi-source passive DNS harvesting and subdomain enumeration. |
| **Naabu** | Port Discovery | High-speed multi-threaded TCP port scanning. |
| **HTTPX** | Fingerprinting | Probes live services, response codes, TLS versions, web server banners, and technologies. |
| **Katana** | Web Crawling | Autonomous dynamic web crawler for endpoint, link, and form identification. |
| **Playwright SPA** | Modern Crawling | Headless Chromium engine executing client-side DOM events, clicks, and tracking SPA routes (React, Vue, Angular). |
| **Sourcemap Analyzer**| JS Intelligence | Downloads and parses JavaScript `.map` source maps to recover raw source code, hidden backend API routes, and exposed secrets. |
| **URLFinder** | JS Route Parser | Scrapes passive JavaScript bundles and static HTML to reconstruct URL endpoints. |
| **DNSX & TLSX** | Infrastructure | Resolves multi-level DNS queries, checks wildcards, and extracts TLS certificate metadata. |
| **Uncover** | OSINT / Search | Interfaces with Shodan, Censys, FOFA, ZoomEye, and Hunter to discover unlinked internet assets. |
| **Arjun** | Param Discovery | Discovers hidden HTTP query parameters, POST bodies, and JSON properties. |
| **FFUF** | Content Fuzzing | Ultra-fast web fuzzer configured with SecLists for route discovery, hidden files, and virtual host brute-forcing. |
| **Nuclei (v3+)** | DAST Scanning | Vulnerability template runner backed by community templates, custom YAML rules, and the N-Astra DAST server. |
| **Dalfox** | XSS Verification| Parameter analysis and verification engine detecting reflected, stored, and DOM-based XSS. |
| **SQLMap** | SQLi Testing | Automated SQL injection verification and database identification engine. |
| **Vulnx** | CMS Auditing | Specialized scanner for CMS vulnerabilities, file uploads, and admin takeovers. |
| **Vespasian** | API Profiling | Reconstructs API specifications and endpoints from passive and active traffic. |
| **Wappalyzer** | Tech Profiling | Library and technology stack fingerprinting engine. |
| **Burp MCP Server** | Live Control | Model Context Protocol SSE server on port `9876` exposing 27 native Burp Suite Pro tools to the AI. |
| **Burp Collaborator**| OAST | Generates unique disposable callback domains (`*.oastify.com`) for blind SSRF, XXE, and RCE verification. |
| **Local OAST Listener**| Air-Gapped OAST| Built-in asynchronous HTTP/DNS callback server for isolated lab environments with no external internet access. |
| **LAYA Triage** | Machine Learning| Machine-learning classifier (`laya_decision_pipeline.pkl`) that scores findings and discards false alarms. |
| **PoC Synthesizer** | Verification | Generates non-destructive Python scripts executed in an isolated process guard to confirm vulnerabilities. |

---

## 🎯 Burp Suite Professional & MCP Integration

N-Astra features first-class integration with **Burp Suite Professional** through the **Model Context Protocol (MCP)**, the **Burp REST API**, and the **Burp Proxy**:

### 1. Burp MCP Server (Port `9876`)
The platform connects to the Burp Suite MCP extension via Server-Sent Events (SSE) over JSON-RPC 2.0, providing the AI with **27 real-time security primitives**:

* **Traffic Ingestion**: `get_proxy_http_history`, `get_proxy_http_history_regex`, `get_proxy_websocket_history`.
* **Active HTTP Engine**: `send_http1_request`, `send_http2_request` (allowing raw RFC 2616 and HTTP/2 frame mutations).
* **OAST & Collaborator**: `generate_collaborator_payload`, `get_collaborator_interactions` (polls for asynchronous DNS/HTTP/SMTP callbacks).
* **Human-in-the-Loop Analyst Handoff**: `create_repeater_tab` (automatically spawns a named tab in Burp Repeater pre-filled with the exact exploit request and reproduction notes).
* **Fuzzing Handoff**: `send_to_intruder` (pre-populates Burp Intruder attack positions).
* **Issue Correlation**: `get_scanner_issues` (reads Burp Scanner findings to correlate with platform hypotheses).

### 2. Burp REST API (`http://127.0.0.1:1337`)
Trigger active scans, query scan progress, and download native Burp Scanner issues.

### 3. Burp Proxy (`http://127.0.0.1:8080`)
Route all outbound platform traffic (HTTPX, Katana, FFUF, Nuclei, Python requests) through Burp Proxy for complete audit logging and manual inspection.

---

## 🧠 LAYA ML Triage & Knowledge Graph RAG

### LAYA Triage Engine
To eliminate vulnerability alert fatigue, N-Astra incorporates a calibrated ML decision pipeline:
* **Feature Extraction**: Evaluates HTTP status transitions, response entropy, differential DOM length, error reflections, and tool confidence scores.
* **Calibrated Confidence**: Outputs a confidence score between `0.0` and `1.0`. Only findings passing strict threshold criteria are promoted to the findings ledger.
* **Retraining Pipeline**: Easily retrain or fine-tune models using `python core/train_laya_model.py` with custom labeled datasets.

### Hybrid Knowledge Graph RAG
The platform indexes domain security knowledge into dense vector embeddings (`data/*.npy`, `data/nuclei_templates_index.db`):
* **MITRE CAPEC**: Attack patterns and exploitation mechanics.
* **HackTricks**: Bypasses, filter evasion vectors, and privilege escalation techniques.
* **PortSwigger Web Security Academy**: Known lab vulnerability models and defense evasion patterns.
* **CISA KEV**: Known Exploited Vulnerabilities catalog.
* **Nuclei Template Index**: Vector-indexed template library matching discovered technologies to relevant templates.

### 20 Declarative Security Skills (`skills/`)
YAML-defined attack methodologies executed deterministically:
* `bola_object_tampering.yaml`
* `cors_arbitrary_origin.yaml`
* `csrf_state_change.yaml`
* `file_upload_extension.yaml`
* `graphql_introspection.yaml`
* `host_header_poisoning.yaml`
* `info_disclosure_debug.yaml`
* `jwt_none_algorithm.yaml`
* `lfi_stream_wrapper.yaml`
* `mass_assignment_role.yaml`
* `nosql_operator_injection.yaml`
* `os_cmd_injection_pipes.yaml`
* `path_traversal_nested.yaml`
* `prototype_pollution.yaml`
* `sqli_boolean_blind.yaml`
* `ssrf_collaborator_oast.yaml`
* `ssti_arithmetic_polyglot.yaml`
* `web_cache_poisoning.yaml`
* `xss_attribute_breakout.yaml`
* `xxe_local_file_leak.yaml`

---

## 📦 Installation & Prerequisites

### 1. System Requirements
* **Operating System**: Windows 10/11, Kali Linux, Ubuntu 22.04+, or macOS
* **Python**: `3.12+`
* **Go**: `1.22+` (for compiling ProjectDiscovery & security binaries)
* **Memory**: Minimum 8 GB RAM (16 GB+ recommended when running local 7B/8B LLMs)

---

### 2. Install Go Security Binaries
Run the following commands in your shell to install all required Go utilities:

```bash
# ProjectDiscovery Tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install -v github.com/projectdiscovery/uncover/cmd/uncover@latest

# Fuzzers & Verification Tools
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/hahwul/dalfox/v2@latest

# Update Nuclei Templates
nuclei -update-templates
```

> **Windows Note**: Ensure `%USERPROFILE%\go\bin` is added to your system `PATH` environment variable.

---

### 3. Install Python Dependencies & Playwright
Clone the repository, create a virtual environment, and install dependencies:

```powershell
# 1. Clone repository
git clone https://github.com/rebornindishell/N-Astra.git
cd N-Astra

# 2. Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1       # On Linux/macOS: source venv/bin/activate

# 3. Upgrade pip and install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Install Playwright browser dependencies (for SPA crawling)
playwright install chromium
```

---

### 4. Optional External Tools & Wordlists
* **SQLMap**: Included in standard Kali Linux. On Windows, download [sqlmap](https://github.com/sqlmapproject/sqlmap) or install via `pip install sqlmap`.
* **SecLists Wordlists**: Download SecLists for optimal route and parameter fuzzing:
  ```powershell
  git clone --depth 1 https://github.com/danielmiessler/SecLists.git C:\SecLists
  ```

---

## ⚙️ Configuration (`.env`)

Copy `.env.example` to `.env` and configure your settings:

```powershell
cp .env.example .env
```

### Complete `.env` Reference:

```env
# ==========================================
# 1. LLM Core Configuration
# ==========================================
# Options: 'ollama', 'gemini', 'lmstudio'
LLM_PROVIDER=ollama

# Ollama Settings (Local AI)
OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=qwen3:8b
OLLAMA_TIMEOUT=300.0

# Google Gemini Settings (Cloud System-2 AI)
GEMINI_API_KEY=
GEMINI_MODEL=gemini-3.6-flash

# LM Studio / llama.cpp (OpenAI-compatible)
LMSTUDIO_BASE_URL=http://127.0.0.1:1234/v1
LMSTUDIO_MODEL=

# ==========================================
# 2. Burp Suite Pro Configuration
# ==========================================
# Burp REST API (User Options -> Misc -> REST API)
BURP_BASE_URL=http://127.0.0.1:1337
BURP_API_KEY=

# Burp Proxy (Inbound listener)
BURP_PROXY_URL=http://127.0.0.1:8080

# Burp MCP Server Port (Burp Suite Pro MCP Extension)
BURP_MCP_PORT=9876

# ==========================================
# 3. Storage, Paths & Wordlists
# ==========================================
OUTPUT_DIR=output
LOG_LEVEL=INFO

# External paths (optional overrides)
SECLISTS_PATH=C:\SecLists
NUCLEI_TEMPLATES_DIR=
NUCLEI_RAG_DB=data/nuclei_templates_index.db

# Optional Third-Party Threat Intel Keys
NVD_API_KEY=
```

---

## 🔧 Configuring Dependent Tools for Maximum Capacity

### 1. Configuring Burp Suite Professional with MCP

To enable the full 27-tool autonomous Burp agent loop:

1. **Install the Burp MCP Server Extension**:
   * In Burp Suite Pro, navigate to **Extensions** → **Installed**.
   * Load the Burp MCP Server extension (configured to listen on `http://127.0.0.1:9876`).
   * Verify transport: Server-Sent Events (SSE) enabled.
2. **Enable Burp REST API**:
   * Go to **Settings** → **Suite** → **REST API**.
   * Check **"Run REST API service"**.
   * Set port to `1337` and interface to `127.0.0.1`.
3. **Configure Proxy Listener**:
   * Ensure proxy listener is active on `127.0.0.1:8080` (under **Proxy** → **Proxy settings**).
4. **Burp Collaborator**:
   * Under **Project options** → **Misc** → **Burp Collaborator Server**, ensure Collaborator is enabled for out-of-band verification.

---

### 2. Configuring Local LLM (Ollama)

For completely private, local-first intelligence:

```bash
# 1. Install Ollama from https://ollama.ai
# 2. Pull the recommended cybersecurity and reasoning models:
ollama pull qwen3:8b
# or
ollama pull qwen2.5-coder:7b
# or
ollama pull dolphin-mistral:7b

# 3. Start the Ollama daemon:
ollama serve
```

---

## 🚀 Execution & Usage Guide

### 1. Launch Mission Control Web Dashboard
Start the FastAPI server and open the interactive Cyberpunk UI:

```powershell
python main.py server --port 8000
```
* **Dashboard URL**: `http://127.0.0.1:8000`
* **Interactive API Documentation (Swagger)**: `http://127.0.0.1:8000/docs`

---

### 2. Verify Environment & Binaries
Run an instant diagnostic check across all tool binaries, LLM connections, and paths:

```powershell
python main.py --check-env
```

---

### 3. Autonomous Master DAG Mission (Autonomous Pentest)
Run the full 6-pillar assessment pipeline against an authorized domain:

```powershell
# Full autonomous assessment with aggressive crawling & DAST
python main.py --domain example.com --profile aggressive --confirm-scope

# Standard assessment with rate limiting and concurrency tuning
python main.py --domain example.com --profile standard --rate-limit 25 --concurrency 10 --confirm-scope

# Route all scanning traffic through Burp Proxy (127.0.0.1:8080)
python main.py --domain example.com --proxy http://127.0.0.1:8080 --confirm-scope
```

---

### 4. Single URL & Authenticated Scanning
Target a specific web application endpoint with session cookies or credentials:

```powershell
# Authenticated scan with session cookie
python main.py --url "https://app.example.com/dashboard" --cookie "session=abc123xyz" --confirm-scope

# Authenticated scan with credentials for auto-login & registration
python main.py --url "https://app.example.com/login" --credentials "admin:Secret123!" --interactive-login --confirm-scope

# BOLA / IDOR Testing with Dual-Role Authorization Matrix (Role A vs Role B)
python main.py --url "https://app.example.com/api/v1/user/10" --cookie "session=user_a" --credentials2 "Bearer token_user_b" --confirm-scope
```

---

### 5. Autonomous Burp Suite Investigation Agent
Run the dedicated Burp agent to ingest live traffic or audit endpoints:

```powershell
# Investigate requests directly intercepted by Burp Proxy
python main.py burp-investigate --from-proxy --filter "^/api/" --count 25

# Investigate a specific target endpoint using Burp MCP execution
python main.py burp-investigate --url "https://app.example.com/api/v1/profile" --header "Authorization: Bearer mytoken"
```

---

### 6. Interactive RAG Pentest Advisor
Query the embedded security knowledge bases (CAPEC, HackTricks, PortSwigger, Nuclei) via CLI:

```powershell
python main.py --advise "How do I bypass cloudflare WAF on JSON-based SQL injection in PostgreSQL?"
```

---

### 7. Run Machine Learning LAYA Triage Benchmarks
Execute the formal benchmark suite verifying true-positive retention and false-positive drop rates:

```powershell
python tests/audit_all_scan_findings_laya.py
```

---

## 📡 REST API Quick Reference

| Method | Route | Description |
| :--- | :--- | :--- |
| `GET` | `/api/status` | System health check, binary locations, and tool status. |
| `GET` | `/api/targets` | List all scoped target definitions in the Vault. |
| `POST` | `/api/targets` | Register a new target domain or IP into `targets_vault.json`. |
| `POST` | `/api/missions/launch` | Launch full 6-pillar autonomous security mission. |
| `GET` | `/api/missions/active` | Stream live progress, logs, and telemetry of active missions. |
| `POST` | `/api/tools/run` | Execute a single standalone tool (`subfinder`, `httpx`, `nuclei`, etc.). |
| `POST` | `/api/tools/flow` | Execute a chained tool sequence (e.g. `httpx -> katana -> nuclei`). |
| `GET` | `/api/assets` | Query correlated asset database (`assets.json`). |
| `GET` | `/api/findings` | Query verified vulnerability findings ledger (`findings.json`). |
| `POST` | `/api/copilot/chat` | Send queries to the streaming AI Swarm Copilot. |
| `POST` | `/api/burp/test` | Test connectivity with Burp Suite Pro REST API & MCP Server. |
| `GET` | `/api/reports/{domain}` | Retrieve compiled HTML assessment report. |

---

## 🛡️ Safety, Compliance & Rules of Engagement

> [!IMPORTANT]
> **N-Astra** is engineered strictly for **authorized defensive asset discovery, continuous exposure management (CTEM), and approved penetration testing**.
>
> 1. **Explicit Scope Gate**: Probing commands require explicit operator confirmation (`--confirm-scope`) or GUI confirmation before dispatching packets.
> 2. **Non-Destructive PoC Invariant**: All synthesized Python validation scripts and fuzzing payloads use read-only verification patterns. Denial-of-service, data destruction, and persistent modifications are strictly forbidden.
> 3. **Isolated Lab Authorization**: When developing new test cases, always execute against isolated, intentionally vulnerable containers (e.g., OWASP Juice Shop, DVWA, WebGoat, crAPI) on private networks.

---

## 📄 License

This project is licensed under the **Apache License 2.0** — see the [LICENSE](LICENSE) file for details.
