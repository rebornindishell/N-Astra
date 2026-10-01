# ⚡ N-Astra — Autonomous Multi-Agent Offensive Security & CTEM Platform

> **Next-Generation Local-First Continuous Threat Exposure Management (CTEM), Multi-Agent AI Security Orchestration, Zero-Shot Laya Triage, and DAST Intelligence Platform.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-blue.svg?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![Microsoft Agent Framework](https://img.shields.io/badge/MAF-1.15.0-0078D4.svg?logo=microsoft&logoColor=white)](https://github.com/microsoft/agent-framework)
[![ProjectDiscovery](https://img.shields.io/badge/ProjectDiscovery-Subfinder%20%7C%20HTTPX%20%7C%20Katana%20%7C%20Nuclei-orange.svg)](https://projectdiscovery.io)
[![Burp Suite Pro](https://img.shields.io/badge/Burp%20Suite-Pro%20REST%20API-FF6633.svg?logo=portswigger&logoColor=white)](https://portswigger.net/burp)
[![Local LLM](https://img.shields.io/badge/Local%20LLM-Ollama%20%7C%20LM%20Studio%20%7C%20GGUF-purple.svg)](https://ollama.ai)

---

## 📋 Executive Overview

**N-Astra** is an enterprise-grade, local-first offensive security platform that unifies offensive reconnaissance tools, dynamic web crawlers, vulnerability fuzzers, and multi-agent AI into an automated, human-guided assessment pipeline with calibrated zero-shot Laya triage.

Built with **Python 3.12**, **Microsoft Agent Framework (MAF)**, **FastAPI**, and modern frontend visualization, the platform autonomously maps external attack surfaces, identifies CVEs and misconfigurations, drops false positives with ML/Laya triage, synthesizes custom non-destructive Python PoCs, and generates interactive intelligence reports.

---

## 🏛️ System Architecture

```mermaid
flowchart TB
    subgraph UI_Layer ["🖥️ Operator Interface & Copilot"]
        WebUI["Web Mission Control Dashboard\n(Glassmorphism / Cytoscape Topology)"]
        CopilotUI["AI Swarm Copilot\n(Streaming Intelligence & Playbooks)"]
        CLI["Headless CLI / Runner Scripts\n(main.py / scan_testinvicti_suite.py)"]
    end

    subgraph API_Layer ["⚡ FastAPI Backend Server (:8000)"]
        RouterMissions["/api/missions (DAG Runner)"]
        RouterTools["/api/tools (Single & Chained Runs)"]
        RouterTargets["/api/targets (CRUD Vault)"]
        RouterAssets["/api/assets (Correlated Inventory)"]
        RouterFindings["/api/findings (Vulnerability Ledger)"]
        RouterCopilot["/api/copilot (Streaming Reasoning)"]
    end

    subgraph AI_Engine ["🧠 Multi-Agent AI Core (MAF + Local LLM)"]
        StrategyAgent["AI Strategy Optimizer Agent"]
        FuzzingAgent["Context Path Fuzzer Agent"]
        TemplateAgent["AI Nuclei Template Studio"]
        PoCAgent["Custom Python PoC Synthesizer"]
        LLMHub["LLM Factory\n(Ollama / LM Studio / GGUF API)"]
    end

    subgraph Tooling_Layer ["🛠️ Security Tool Execution Engine"]
        Subfinder["Subfinder (Subdomain Enum)"]
        Naabu["Naabu (Port Discovery)"]
        HTTPX["HTTPX (Tech Stack & Banner Probe)"]
        Katana["Katana (Dynamic Crawling)"]
        Nuclei["Nuclei (Vulnerability Templates)"]
        BurpSuite["Burp Suite Pro (REST API / Proxy)"]
        CIRCL["CIRCL CVE API (Threat Intelligence)"]
        Sandbox["PoC Execution Sandbox (Subprocess Guard)"]
    end

    subgraph Storage_Layer ["💾 Persistence & Output Vault (output/)"]
        TargetsVault["targets_vault.json"]
        AssetsDB["assets.json"]
        FindingsDB["findings.json"]
        ToolLogs["tool_run_logs.json"]
        Reports["HTML / JSON / Cytoscape Graph Reports"]
    end

    WebUI --> API_Layer
    CopilotUI --> API_Layer
    CLI --> AI_Engine
    API_Layer --> AI_Engine
    API_Layer --> Tooling_Layer
    AI_Engine --> LLMHub
    AI_Engine --> Tooling_Layer
    Tooling_Layer --> Sandbox
    Tooling_Layer --> Storage_Layer
    API_Layer --> Storage_Layer
```

---

## ⚡ Core Pillars & Capabilities

### 1. 🔍 Reconnaissance & Surface Mapping
- **Subdomain Discovery**: Integrated `subfinder` for multi-source passive DNS harvesting.
- **Port Discovery**: Multi-threaded TCP port scanning using `naabu`.
- **Live URL & Tech Fingerprinting**: Deep probing with ProjectDiscovery `httpx` (detects HTTP status, response time, TLS ciphers, web server banners, frameworks, and technologies).

### 2. 🕷️ Dynamic Crawling & Context Fuzzing
- **Spidering**: Headless crawling using `katana` for endpoints, parameters, and form discovery.
- **AI Brainstorm Fuzzer**: LLM analyzes discovered tech stacks (e.g., Flask, CouchDB, NodeJS, PHP) and hypothesizes high-probability administrative endpoints, backup files, and API routes.

### 3. 🛡️ Dual Vulnerability Scanners
- **Nuclei Engine**: Community and custom YAML vulnerability template execution with concurrency and rate-limiting.
- **AI Template Studio**: Automatically synthesizes valid Nuclei YAML templates tailored to discovered technologies and CVE IDs.
- **Burp Suite Professional Integration**:
  - Direct integration with Burp's REST API (`http://127.0.0.1:1337`).
  - Active scanning triggers and real-time finding ingestion.
  - Proxy configuration support (`http://127.0.0.1:8080`) for traffic routing.

### 4. 🧬 Non-Destructive Python PoC Synthesizer
- Generates tailored Python `requests` scripts to verify potential vulnerabilities (e.g., banner exposures, SQLi patterns, auth bypasses, misconfigurations).
- **Execution Sandbox**: Executes synthesized scripts in an isolated subprocess with timeout guarantees, non-destructive safety checks, and structured JSON output.

### 5. 🤖 Multi-Agent Orchestration & HITL Gates
- **Dynamic 6-Pillar DAG**:
  1. *Pillar 1: Subdomain Discovery*
  2. *Pillar 2: Port & Service Discovery*
  3. *Pillar 3: Live Service & Tech Stack Fingerprinting*
  4. *Pillar 4: Dynamic Web Crawling*
  5. *Pillar 5: Threat Intel & CVE Correlation*
  6. *Pillar 6: DAST Vulnerability Audit & PoC Verification*
- **Human-In-The-Loop (HITL) Gates**: Optional operator approval prompts before executing intrusive DAST scans or crawls against production targets.

### 6. 🗄️ Universal CRUD & Target Vault
- Full CRUD API and UI controls over:
  - **Targets & Scope Vault** (`targets_vault.json`)
  - **Discovered Assets** (`assets.json`)
  - **Security Findings Ledger** (`findings.json`)
  - **Tool Execution Logs** (`tool_run_logs.json`)
  - **Assessment Reports** (`report.html`, `summary.json`)

### 7. 📊 Interactive Web UI & AI Copilot
- **Glassmorphic Cyber UI**: Dark theme dashboard with glowing accents and smooth transitions.
- **Topology Map**: Interactive network graph rendered via Cytoscape.js.
- **AI Swarm Copilot**: Real-time streaming chat assistant for threat modeling, remediation playbooks, and manual command generation.

---

## 📂 Repository Directory Structure

```text
n-astra/
│
├── agents/                           # Multi-Agent Core
│   ├── orchestrator.py               # Master DAG Orchestrator & HITL Decision Engine
│   ├── asset_discovery_agent.py      # Subdomain & HTTPX Discovery Agent
│   ├── burp_agent.py                 # Burp Suite Pro REST Automation Agent
│   ├── context_fuzzer_agent.py       # AI Context Path Fuzzing Agent
│   ├── custom_poc_agent.py           # Custom Python PoC Synthesizer & Runner
│   ├── nuclei_agent.py               # Nuclei Template Studio Agent
│   └── strategy_agent.py             # Attack Surface Strategy Optimizer
│
├── core/                             # Core Business Logic
│   ├── ai_fuzzer.py                  # Technology-aware path generator
│   ├── ai_nuclei_generator.py        # YAML Nuclei template generator
│   └── poc_synthesizer.py            # Python PoC code generation engine
│
├── correlation/                      # Data Correlation & Normalization
│   └── asset_correlator.py           # Asset deduplication and port mapping
│
├── integrations/                     # External Tool Integrations
│   ├── burp/                         # Burp Suite REST client & models
│   │   └── burp_client.py
│   └── circl/                        # CIRCL CVE threat intelligence API
│       └── cve_client.py
│
├── llm/                              # Local LLM Client Providers
│   ├── ollama_client.py              # Ollama API client
│   └── lmstudio_client.py            # LM Studio / llama.cpp OpenAI-compatible API
│
├── models/                           # Pydantic Schemas & Data Contracts
│   ├── asset.py                      # Asset & Observation models
│   ├── finding.py                    # Vulnerability Finding models
│   └── mission.py                    # Mission state & Tool Run data models
│
├── server/                           # FastAPI Backend
│   ├── app.py                        # FastAPI application initialization & routes
│   └── static/                       # Static web assets
│
├── services/                         # Service Layer & LLM Factory
│   └── llm_factory.py                # Universal LLM provider selector
│
├── tools/                            # Security Binary Wrappers
│   ├── base.py                       # Safe subprocess runner & timeout handler
│   ├── discovery_tools.py            # Subfinder wrapper
│   ├── http_tools.py                 # HTTPX wrapper
│   ├── port_tools.py                 # Naabu wrapper
│   ├── crawl_tools.py                # Katana wrapper
│   └── nuclei_tools.py               # Nuclei raw & filtered template runner
│
├── web/                              # Mission Control Web Dashboard
│   ├── index.html                    # Single-Page Glassmorphic UI
│   ├── css/                          # Cyberpunk / Dark Glassmorphism styles
│   └── js/                           # Dynamic frontend modules & Cytoscape graph
│
├── output/                           # Scan Artifacts, Vaults & Reports
│   ├── targets_vault.json            # Target scope CRUD database
│   ├── tool_run_logs.json            # History of all single & chained tool runs
│   └── <target_domain>/              # Scoped target artifacts
│       ├── assets.json               # Correlated asset inventory
│       ├── findings.json             # Identified vulnerabilities
│       ├── report.html               # Standalone interactive HTML report
│       └── summary.json              # Assessment metrics
│
├── main.py                           # CLI entrypoint & Server launcher
├── scan_testinvicti_suite.py         # Multi-target benchmark runner
├── verify_full_headless_suite.py     # 7-point headless verification suite
├── config.py                         # Centralized configuration & binary paths
├── requirements.txt                  # Python dependencies
└── .env                              # Environment variables
```

---

## 🛠️ Installation & Setup

### 1. Prerequisites
- **Python**: 3.12+
- **Go Binaries** (Installed in PATH or `%USERPROFILE%\go\bin`):
  - `subfinder` (`go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest`)
  - `httpx` (`go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest`)
  - `naabu` (`go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest`)
  - `katana` (`go install -v github.com/projectdiscovery/katana/cmd/katana@latest`)
  - `nuclei` (`go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
- **Local LLM**:
  - **Ollama** (`http://localhost:11434`) OR
  - **LM Studio / llama.cpp** (`http://127.0.0.1:1234/v1`)

### 2. Environment Configuration
Clone the repository and set up your Python virtual environment:

```powershell
# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Install requirements
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```env
# LLM Provider: 'ollama' or 'lmstudio'
LLM_PROVIDER=ollama
OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=dolphin-mistral:7b

# If using LM Studio / llama.cpp GGUF server:
LMSTUDIO_BASE_URL=http://127.0.0.1:1234/v1
LMSTUDIO_MODEL=

# Burp Suite Pro REST API (Optional)
BURP_API_URL=http://127.0.0.1:1337
BURP_API_KEY=
BURP_PROXY_URL=http://127.0.0.1:8080

# General Settings
OUTPUT_DIR=output
LOG_LEVEL=INFO
```

### 3. Pull Recommended LLM Model
```powershell
# Fast uncensored cybersecurity / coding model:
ollama pull dolphin-mistral:7b
# or
ollama pull qwen2.5-coder:7b
```

---

## 🚀 Usage Guide

### 1. Launch the Mission Control Web Application
Start the FastAPI server and open the web dashboard:

```powershell
python main.py server --port 8000
```
Navigate to: **`http://127.0.0.1:8000`**

---

### 2. Run Headless Assessment via CLI
Execute the master orchestrator directly against an in-scope domain:

```powershell
# Full autonomous 6-pillar assessment
python main.py --domain php.testinvicti.com --confirm-scope

# Quick environment and tool diagnostics
python main.py --check-env
```

---

### 3. Run the 7-Point Platform Verification Suite
Test all 7 platform features (Burp API, Single Tools, Chained Flows, AI PoC Synthesis, Master Orchestrator, CRUD Vaults, and Copilot) headlessly:

```powershell
python verify_full_headless_suite.py
```

---

### 4. Run Multi-Target Benchmark Suite
Execute batch assessments across heterogeneous target architectures:

```powershell
python scan_testinvicti_suite.py
```

---

## 📡 REST API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/status` | System health check and tool binary status |
| `GET` | `/api/targets` | List all scoped target definitions |
| `POST` | `/api/targets` | Add new target to `targets_vault.json` |
| `DELETE`| `/api/targets/{id}` | Delete a target from scope |
| `POST` | `/api/missions/launch` | Launch full 6-pillar DAG assessment mission |
| `GET` | `/api/missions/active` | Get live progress and logs of active missions |
| `POST` | `/api/tools/run` | Execute single tool (`subfinder`, `httpx`, `nuclei`, etc.) |
| `POST` | `/api/tools/flow` | Execute chained pipeline (`httpx -> katana -> nuclei`) |
| `GET` | `/api/assets` | Query correlated asset database |
| `GET` | `/api/findings` | Query vulnerability findings ledger |
| `POST` | `/api/copilot/chat` | Send prompt to AI Swarm Copilot |
| `GET` | `/api/reports/{domain}` | Retrieve compiled HTML assessment report |

---

## 🛡️ Safety, Authorization & Compliance

> [!IMPORTANT]
> This application is engineered exclusively for **authorized security auditing, asset discovery, and defensive attack surface management**.
>
> - **Explicit Scope Requirement**: Probing commands require the `--confirm-scope` flag or interactive confirmation.
> - **Non-Destructive PoC Rule**: Generated Python PoC scripts utilize read-only validation requests to confirm vulnerabilities without causing denial-of-service, data corruption, or persistent exploitation.
> - **Operator Control**: Built-in HITL decision gates ensure operators maintain continuous control over intrusive scanning phases.

---

## 📄 License
This project is released under the **Apache 2.0 License**.
