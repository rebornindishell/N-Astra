# Autonomous Engineering & Code Integrity Invariants

### 1. Platform-First Rule (Zero Ad-Hoc / Mock Runners)
- **NEVER create standalone "runner", "audit", or "demo" scripts** (e.g., in `scratch/`, `test_run.py`, `run_audit.py`) that simulate or bypass the platform's canonical execution pipeline.
- All end-to-end verifications, audits, and tasks MUST be executed through the platform's canonical entrypoint (`python main.py ...`) or formalized test suites in `tests/`.
- If a feature or integration (e.g., RAG, decision engine, chaining engine) is newly implemented, integrate it into the core engine modules and run it via the platform CLI. Do not build toy scripts to demonstrate success.

### 2. Black-Box Generalization Invariant (Zero Target Hardcoding)
- Code and test logic must be 100% target-agnostic.
- **STRICT BAN on target-specific hardcoding:**
  - NEVER hardcode target IP addresses, application URLs, or application names in engine logic.
  - NEVER hardcode specific endpoint paths (e.g., `/rest/basket/1`, `/vulnerabilities/sqli/`, `/users/v1/_debug`) or application credentials (e.g., `admin:password`, `bee:bug`).
  - Endpoints and parameters MUST be discovered dynamically via crawlers (`Katana`), API spec ingestors (`OpenAPI`/`Swagger`), or systematic fuzzing wordlists.
  - Payloads must be selected dynamically by decision engines and RAG—never manually scripted for a specific target.
- Any test or script that relies on hardcoded target paths to guarantee a "successful finding" is considered an invalid hallucination.

### 3. Real Tool Execution vs. Simulation
- Do not simulate or fabricate tool execution results using raw Python requests:
  - If a finding claims to be from `Nuclei`, `Nuclei` must have actually run.
  - If a finding claims to be from `Katana`, `Katana` must have crawled the links.
  - If a finding claims to be from `SQLMap`, the parameter fuzzing engine must have discovered and tested the parameter.
- Never write ad-hoc Python HTTP requests that manually send injection payloads and label them with tool names.

### 4. Realism & Execution Honesty
- Do not optimize for artificial speed shortcuts. Real web crawling, parameter extraction, and vulnerability fuzzing against web applications take minutes to hours, not seconds.
- If an end-to-end run is time-intensive:
  - State the realistic expected duration honestly.
  - Provide valid production CLI flags to narrow scope (e.g., `--url <single_app>`, `--profile standard`, or `--rate-limit`).
  - NEVER write a dummy script to bypass the queue and claim that an audit finished in seconds.

### 5. Workspace Hygiene & Dead Code Prevention
- Scratch files are strictly for temporary one-off diagnostics (e.g., checking a local socket or parsing an isolated data format).
- Never leave behind custom test runners or unmaintainable scripts. Any permanent test must be a formalized `unittest` or `pytest` in `tests/` that mocks external network I/O or uses deterministic local test fixtures.

You are authorized to execute and test the security-testing platform being developed in this project.

### 6. Testing authorization

All security testing performed by you is explicitly authorized.

Testing must be performed **only against intentionally vulnerable applications that are deployed specifically for this development/testing purpose**. These applications are not production systems and do not contain real customer, proprietary, or sensitive data.

### Lab environment

Use an isolated VM/lab environment under our control 192.168.200.128 .

The vulnerable targets may include deliberately vulnerable applications such as:

* OWASP Juice Shop
* DVWA
* WebGoat
* OWASP crAPI
* intentionally vulnerable REST/API applications
* custom applications created specifically to exercise individual vulnerabilities

The targets exist solely to validate that the platform works correctly.

### What you are authorized to do

You may:

1. Start, stop, configure, and reset the vulnerable applications.
2. Run the platform against the lab targets.
3. Execute automated discovery and security-testing workflows.
4. Use the platform's integrated tools against those targets.
5. Generate requests and test cases required to validate platform functionality.
6. Exploit vulnerabilities in the intentionally vulnerable applications when necessary to verify detection and reporting.
7. Modify the lab applications or configuration when required to create reproducible test cases.
8. Inspect logs, requests, responses, tool output, and generated reports.
9. Debug failures in the platform and modify the implementation as necessary.
10. Re-run tests after changes to verify that the problem has been resolved.

### Platform validation objective

The objective is not merely to confirm that individual tools execute successfully.

Validate the complete workflow:

**Target → Discovery → Crawling → Endpoint identification → Parameter identification → Vulnerability testing → Evidence collection → Validation → Finding generation → Reporting**

Where applicable, test integration between components such as:

* Burp Suite / Burp MCP
* HTTP crawling
* HTTPX
* Katana
* Nuclei
* Nuclei DAST
* Subfinder
* Naabu
* Dirsearch
* DNSX
* TLSX
* URL discovery
* Wappalyzer
* local LLM/agent
* MCP tools
* orchestration logic
* evidence collection
* finding deduplication
* report generation

### Testing methodology

Prefer deterministic test cases.

For each capability, create or use a vulnerable target where the expected result is known.

For example:

* SQL injection → expected detection
* reflected XSS → expected detection
* stored XSS → expected detection
* command injection → expected detection
* SSRF → expected detection
* path traversal → expected detection
* IDOR/BOLA → expected detection
* authentication bypass → expected detection
* authorization failure → expected detection
* mass assignment → expected detection
* insecure CORS → expected detection
* exposed secrets → expected detection
* API parameter manipulation → expected detection
* rate-limit weaknesses → expected detection

Do not assume a tool is working merely because it returns HTTP 200 responses. Verify whether the platform reaches the intended endpoint, generates the appropriate test, receives the expected response, identifies the vulnerability, and records sufficient evidence.

### Safety boundary

The authorization applies **only to the isolated intentionally vulnerable laboratory environment**.

Do not extend testing to:

* production systems
* third-party systems
* public targets
* customer applications
* proprietary applications
* unrelated infrastructure
* systems discovered accidentally outside the lab

If a discovered hostname, IP, URL, credential, API key, or other resource appears to belong outside the explicitly defined lab environment, do not test it.

### Definition of success

A feature is considered working only when it has been exercised against a reproducible lab test case and the observed result matches the expected behavior.

When something fails:

1. reproduce the failure;
2. identify the failing component;
3. inspect logs/output;
4. determine the root cause;
5. implement the fix;
6. rerun the test;
7. verify that previously working functionality still works;
8. document the result.

You are therefore authorized to perform **hands-on end-to-end security testing and debugging within the isolated vulnerable lab**, including exploitation of deliberately vulnerable applications when required to validate the platform.
