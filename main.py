import argparse
import asyncio
import json
import logging
import os
import shutil
import sys
from pathlib import Path

from config import config, verify_environment
from services.llm_factory import get_llm_client, validate_tool_calling
from workflows.discovery_workflow import DiscoveryWorkflow

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

logging.basicConfig(
    level=getattr(logging, config.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("n_astra.main")


def purge_domain_inventory(domain: str):
    target_dir = config.output_dir / domain
    if target_dir.is_dir():
        shutil.rmtree(target_dir)
        print(f"[+] Purged all stored asset inventory data for '{domain}' ({target_dir})")
    else:
        print(f"[!] No inventory directory found for '{domain}' at {target_dir}")


def print_asset_inventory_table(domain: str):
    target_file = config.output_dir / domain / "assets.json"
    if not target_file.is_file():
        print(f"Error: Inventory file not found at {target_file}")
        sys.exit(1)

    with open(target_file, "r", encoding="utf-8") as f:
        assets = json.load(f)

    print(f"\n=== Canonical Asset Inventory for {domain} ({len(assets)} records) ===\n")
    header = f"{'HOSTNAME':<35} | {'IPs':<22} | {'PORTS':<12} | {'TECHNOLOGIES':<35} | {'SOURCES'}"
    print(header)
    print("-" * len(header))

    for a in assets:
        hostname = a.get("hostname", "")[:35]
        ips = ", ".join(a.get("ips", []))[:22]
        ports = ", ".join(str(p) for p in a.get("ports", []))[:12]
        techs = ", ".join(a.get("technologies", []))[:35]
        sources = ", ".join(a.get("sources", []))
        print(f"{hostname:<35} | {ips:<22} | {ports:<12} | {techs:<35} | {sources}")
    print()


def _print_investigation_results(sessions):
    total_findings = sum(len(s.confirmed_findings) for s in sessions)
    total_tests = sum(len(s.observations) for s in sessions)

    print("\n" + "=" * 75)
    print(f"[*] INVESTIGATION REPORT: {len(sessions)} Endpoints | {total_tests} Tests Executed | {total_findings} Confirmed Findings")
    print("=" * 75)

    for idx, s in enumerate(sessions, 1):
        print(f"\n[{idx}] Endpoint: {s.method} {s.target_url}")
        print(f"    Phase: {s.phase.value} | Budget Used: {s.budget.requests_sent}/{s.budget.total_requests_budget} requests")

        if s.hypotheses:
            print("    Hypotheses Formulated:")
            for h in s.hypotheses:
                status_mark = "[CONFIRMED]" if h.status.value == "CONFIRMED" else f"[{h.status.value}]"
                print(f"      - {status_mark} {h.id}: {h.category} on '{h.target_param}' ({h.param_location})")
                print(f"        Invariant: {h.security_invariant}")

        if s.observations:
            print(f"    Observations ({len(s.observations)} controlled probes):")
            for obs in s.observations:
                print(f"      * {obs.test_id}: {obs.mutation_description}")
                print(f"        Verdict: {obs.eval_verdict} | Status: {obs.response_received.status_code} ({round(obs.response_received.latency_ms, 1)}ms)")
                diff_sum = obs.diff_summary.get("summary", "")
                if diff_sum:
                    print(f"        Diff: {diff_sum}")

        if s.confirmed_findings:
            print("    [!] CONFIRMED VULNERABILITIES:")
            for f in s.confirmed_findings:
                print(f"      >>> [{f.get('severity')}] {f.get('title')}")
                print(f"          Parameter: {f.get('parameter')}")
                print(f"          Security Impact: {f.get('security_impact')}")
                print(f"          Evidence: {f.get('evidence_summary')}")
                if f.get("repeater_tab_created"):
                    print(f"          [+] Burp Suite Repeater Tab: 'AI-{f.get('category')}-{f.get('parameter')}' created and ready for inspection.")
        else:
            print("    [-] No confirmed vulnerabilities found on this endpoint.")
    print("\n" + "=" * 75 + "\n")


async def run_burp_investigation_cli(args):
    from agents.burp_agent import BurpInvestigatorAgent
    from core.burp_adapter import BurpAdapter
    from services.burp_mcp_client import BurpMCPClient, burp_mcp_client

    print("\n" + "=" * 75)
    print("      AUTONOMOUS BURP SUITE INVESTIGATION AGENT")
    print("=" * 75)

    if burp_mcp_client.is_available():
        print("[+] Burp Suite Pro MCP Server: CONNECTED (port 9876)")
    else:
        print("[!] Burp Suite Pro MCP Server not detected on port 9876. Using direct HTTP engine fallback.")

    scope_host = getattr(args, "scope_host", None)
    investigator = BurpInvestigatorAgent(scope_host=scope_host)

    from_proxy = getattr(args, "from_proxy", False)
    target_url = getattr(args, "url", None) or getattr(args, "target_url", None)

    if from_proxy:
        regex_filter = getattr(args, "filter", "") or getattr(args, "regex", "")
        count = getattr(args, "count", 20)
        print(f"[+] Ingesting proxy HTTP history (filter='{regex_filter}', count={count})...")
        sessions = investigator.investigate_proxy_history(regex_filter=regex_filter, count=count)
        _print_investigation_results(sessions)
        return

    if target_url:
        method = getattr(args, "method", "GET") or "GET"
        body = getattr(args, "body", "") or getattr(args, "data", "") or ""
        cookie = getattr(args, "cookie", None)
        custom_headers = getattr(args, "header", []) or getattr(args, "custom_headers", []) or []

        headers_dict = {}
        if cookie:
            headers_dict["Cookie"] = cookie.strip()
        for h in custom_headers:
            if ":" in h:
                hk, hv = h.split(":", 1)
                headers_dict[hk.strip()] = hv.strip()

        print(f"[+] Direct Endpoint Investigation:")
        print(f"    Target: {method.upper()} {target_url}")
        if headers_dict:
            print(f"    Headers: {list(headers_dict.keys())}")

        raw_req = BurpMCPClient.build_raw_http_request(method, target_url, headers=headers_dict, body=body)
        parsed_req = BurpAdapter.parse_raw_http_request(raw_req)

        session = investigator.investigate_endpoint(parsed_req)
        _print_investigation_results([session])
        return

    print("[!] Error: Please specify either --url <target_url> or --from-proxy [--filter <regex>]")
    print("\nExamples:")
    print('  python main.py burp-investigate --url "http://192.168.200.128/dvwa/vulnerabilities/fi/?page=include.php" --cookie "PHPSESSID=...; security=low"')
    print('  python main.py burp-investigate --from-proxy --filter "dvwa"')


def parse_args():
    parser = argparse.ArgumentParser(
        description="N-Astra — Autonomous Multi-Agent Offensive Security & CTEM Platform"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    # server subcommand
    server_parser = subparsers.add_parser("server", help="Launch the Web UI and API server")
    server_parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host address to bind (default: 127.0.0.1)",
    )
    server_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000)",
    )

    # discover subcommand
    discover_parser = subparsers.add_parser("discover", help="Run autonomous asset discovery and assessment scan")
    discover_parser.add_argument(
        "--domain",
        type=str,
        required=True,
        help="Authorized root domain target (e.g., example.com)",
    )
    discover_parser.add_argument(
        "--confirm-scope",
        action="store_true",
        help="Confirm explicit authorization and scope for active asset discovery",
    )
    discover_parser.add_argument(
        "--profile",
        type=str,
        default="standard",
        choices=["passive", "standard", "full", "exposure"],
        help="Discovery profile (default: standard)",
    )
    discover_parser.add_argument(
        "--output",
        type=str,
        help="Override output directory (default: output)",
    )
    discover_parser.add_argument(
        "--proxy",
        type=str,
        help="Proxy URL for Katana web crawling (e.g., http://127.0.0.1:8080 or 127.0.0.1:8080)",
    )
    discover_parser.add_argument(
        "--dast",
        dest="enable_dast",
        action="store_true",
        default=None,
        help="Explicitly enable deep application DAST parameter fuzzing and injection checks",
    )
    discover_parser.add_argument(
        "--no-dast",
        dest="enable_dast",
        action="store_false",
        help="Disable active DAST fuzzing (Recon & Perimeter CVE only mode for fast enterprise scaling)",
    )
    discover_parser.add_argument(
        "--cve",
        dest="enable_cve_scan",
        action="store_true",
        default=True,
        help="Enable perimeter technology CVE and exposure checks (default: True)",
    )
    discover_parser.add_argument(
        "--no-cve",
        dest="enable_cve_scan",
        action="store_false",
        help="Disable perimeter CVE scanning",
    )
    discover_parser.add_argument(
        "--rate-limit",
        type=int,
        default=None,
        help="Custom rate limit (requests per second) for active scanners (default: 150)",
    )
    discover_parser.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Custom concurrency thread limit for active scanners (default: 50)",
    )

    # view subcommand
    view_parser = subparsers.add_parser("view", help="View stored inventory table for a domain")
    view_parser.add_argument(
        "--domain",
        type=str,
        required=True,
        help="Target domain to display inventory for",
    )

    # purge subcommand
    purge_parser = subparsers.add_parser("purge", help="Purge stored asset inventory for a domain")
    purge_parser.add_argument(
        "--domain",
        type=str,
        required=True,
        help="Target domain whose stored data should be deleted",
    )

    # report subcommand
    report_parser = subparsers.add_parser("report", help="Generate HTML report dashboard for a domain")
    report_parser.add_argument(
        "--domain",
        type=str,
        required=True,
        help="Target domain to generate HTML report for",
    )

    # burp-investigate subcommand
    burp_parser = subparsers.add_parser("burp-investigate", help="Run interactive autonomous Burp Suite investigation agent")
    burp_parser.add_argument(
        "-u", "--url",
        dest="url",
        type=str,
        help="Target endpoint URL with parameters to investigate (e.g. http://192.168.200.128/dvwa/vulnerabilities/fi/?page=include.php)",
    )
    burp_parser.add_argument(
        "--from-proxy",
        dest="from_proxy",
        action="store_true",
        help="Ingest intercepted HTTP proxy history from Burp Suite instead of a single URL",
    )
    burp_parser.add_argument(
        "--filter", "--regex",
        dest="filter",
        type=str,
        default="",
        help="Regex filter for proxy history URL paths (e.g. '^/api/' or 'dvwa')",
    )
    burp_parser.add_argument(
        "--count",
        dest="count",
        type=int,
        default=20,
        help="Max number of proxy history interactions to ingest (default: 20)",
    )
    burp_parser.add_argument(
        "-X", "--method",
        dest="method",
        type=str,
        default="GET",
        help="HTTP method for direct endpoint (default: GET)",
    )
    burp_parser.add_argument(
        "--data", "--body",
        dest="body",
        type=str,
        default="",
        help="Request body data for POST/PUT requests",
    )
    burp_parser.add_argument(
        "--cookie",
        dest="cookie",
        type=str,
        help="Direct session cookie string (e.g. 'PHPSESSID=...; security=low')",
    )
    burp_parser.add_argument(
        "-H", "--header",
        dest="header",
        action="append",
        help="Custom HTTP header (can be specified multiple times)",
    )
    burp_parser.add_argument(
        "--scope-host",
        dest="scope_host",
        type=str,
        default=None,
        help="Optional host restriction for scope authorization",
    )

    # Top-level fallback flags
    parser.add_argument(
        "--burp-investigate",
        dest="burp_investigate",
        action="store_true",
        help="Run interactive autonomous Burp Suite investigation agent",
    )
    parser.add_argument(
        "--from-proxy",
        dest="from_proxy",
        action="store_true",
        help="Ingest intercepted HTTP proxy history from Burp Suite",
    )
    parser.add_argument(
        "--filter",
        dest="filter",
        type=str,
        default="",
        help="Regex filter for proxy history URLs",
    )
    parser.add_argument(
        "-X", "--method",
        dest="method",
        type=str,
        default="GET",
        help="HTTP method for direct endpoint (default: GET)",
    )
    parser.add_argument(
        "--data", "--body",
        dest="body",
        type=str,
        default="",
        help="Request body data for POST/PUT requests",
    )
    parser.add_argument(
        "--domain",
        type=str,
        help="Authorized root domain target (e.g., example.com)",
    )
    parser.add_argument(
        "--confirm-scope",
        action="store_true",
        help="Confirm explicit authorization and scope for active asset discovery",
    )
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="Run Phase 0 diagnostic check verifying MAF, Ollama, model tool-calling, and PATH binaries",
    )
    parser.add_argument(
        "--view",
        action="store_true",
        help="View stored inventory table for target domain",
    )
    parser.add_argument(
        "--purge",
        action="store_true",
        help="Purge stored inventory data for target domain",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate HTML report dashboard for target domain",
    )
    parser.add_argument(
        "--profile",
        type=str,
        default="standard",
        choices=["passive", "standard", "full", "exposure", "easm"],
        help="Discovery profile (default: standard)",
    )
    parser.add_argument(
        "--easm",
        dest="easm",
        action="store_true",
        help="Run optimized External Attack Surface Management (EASM) workflow: Subdomain discovery, port scan, service probing, URL crawling, route-boundary tech detection, and CVE mapping",
    )
    parser.add_argument(
        "--proxy",
        type=str,
        help="Proxy URL for routing all tools through Burp Suite (e.g., http://127.0.0.1:8080 or 127.0.0.1:8080)",
    )
    parser.add_argument(
        "--burp",
        action="store_true",
        help="Trigger active Burp Suite Professional REST API scans",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Enable HexStrike AI strategy optimization for fast targeted scanning",
    )
    parser.add_argument(
        "-l", "--targets", "--target-list",
        dest="target_list",
        type=str,
        help="Path to file containing predefined target subdomains/IPs (skips Subfinder EASM recon)",
    )
    parser.add_argument(
        "--project", "--engagement",
        dest="project_name",
        type=str,
        default=None,
        help="Custom project or engagement name for consolidated reporting (default: derived from target list filename or domain)",
    )
    parser.add_argument(
        "-u", "--url",
        dest="target_url",
        type=str,
        help="Specific target URL to audit (e.g. https://server.vulnapp.id/dvwa/login.php)",
    )
    parser.add_argument(
        "--credentials", "--auth",
        dest="credentials",
        type=str,
        help="Optional login credentials in 'username:password' format to autofill login forms",
    )
    parser.add_argument(
        "--credentials2", "--auth2",
        dest="credentials2",
        type=str,
        help="Secondary user credentials (username:password or Bearer token) for Dual-Role BOLA/BFLA matrix",
    )
    parser.add_argument(
        "--oast-url",
        dest="oast_url",
        type=str,
        default=None,
        help="Custom Out-of-Band (OAST) callback URL (e.g. Burp Collaborator, Interactsh, or custom webhook)",
    )
    parser.add_argument(
        "--oast-port",
        dest="oast_port",
        type=int,
        default=8888,
        help="Local port for built-in asynchronous OAST HTTP listener (default: 8888)",
    )
    parser.add_argument(
        "--spec", "--openapi", "--postman",
        dest="api_spec",
        type=str,
        default=None,
        help="Path to local OpenAPI / Swagger (JSON/YAML) or Postman Collection v2.1 file for automated API route synthesis",
    )
    parser.add_argument(
        "--login", "--interactive-login",
        dest="interactive_login",
        action="store_true",
        help="Launch visible Chromium browser for manual/MFA/SSO login and auto-harvest session for all scanners",
    )
    parser.add_argument(
        "--register", "--auto-register",
        dest="auto_register",
        action="store_true",
        help="Automatically locate registration page, create a new user account, and harvest session cookies",
    )
    parser.add_argument(
        "--cookie",
        dest="cookie",
        type=str,
        help="Direct session cookie string (e.g. 'PHPSESSID=xyz123; security=low')",
    )
    parser.add_argument(
        "-H", "--header",
        dest="custom_headers",
        action="append",
        help="Custom HTTP request header (e.g. 'Authorization: Bearer eyJ...') (can be specified multiple times)",
    )
    parser.add_argument(
        "--dast",
        dest="enable_dast",
        action="store_true",
        default=None,
        help="Explicitly enable deep application DAST parameter fuzzing and active injection checks",
    )
    parser.add_argument(
        "--no-dast",
        dest="enable_dast",
        action="store_false",
        help="Disable active DAST fuzzing (Recon & Perimeter CVE only mode for fast enterprise scaling)",
    )
    parser.add_argument(
        "--cve",
        dest="enable_cve_scan",
        action="store_true",
        default=True,
        help="Enable perimeter technology CVE and exposure checks (default: True)",
    )
    parser.add_argument(
        "--no-cve",
        dest="enable_cve_scan",
        action="store_false",
        help="Disable perimeter CVE scanning",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=None,
        help="Custom rate limit (requests per second) for active scanners (default: 150)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="Custom concurrency thread limit for active scanners (default: 50)",
    )

    parser.add_argument(
        "--advise",
        dest="advise_query",
        type=str,
        default=None,
        help="Ask the RAG Copilot for attack path scenarios, filter bypasses, and payloads",
    )

    return parser.parse_args()


async def async_main():
    args = parse_args()

    if getattr(args, "command", None) == "burp-investigate" or getattr(args, "burp_investigate", False):
        await run_burp_investigation_cli(args)
        return

    if getattr(args, "advise_query", None):
        from core.advisor import pentest_advisor
        rag_data = pentest_advisor.query_knowledge_bases(args.advise_query)
        print(pentest_advisor.format_advisor_response(rag_data))
        return

    if getattr(args, "output", None):
        config.output_dir = Path(args.output)

    if getattr(args, "proxy", None):
        proxy_val = args.proxy.strip()
        if not (proxy_val.startswith("http://") or proxy_val.startswith("https://") or proxy_val.startswith("socks5://")):
            proxy_val = f"http://{proxy_val}"
        config.proxy = proxy_val
        os.environ["HTTP_PROXY"] = proxy_val
        os.environ["HTTPS_PROXY"] = proxy_val
        os.environ["ALL_PROXY"] = proxy_val
        print(f"[+] Proxy enabled globally for all tools: {proxy_val}")

    if getattr(args, "command", None) == "server":
        import uvicorn
        host = getattr(args, "host", "127.0.0.1")
        port = getattr(args, "port", 8000)
        print(f"\n[+] Launching N-Astra Autonomous Security Assessment Platform Web Dashboard...")
        print(f"    - URL: http://{host}:{port}")
        print(f"    - API Docs: http://{host}:{port}/docs")
        print(f"    - LLM Provider: {config.llm_provider.upper()} ({config.ollama_model})\n")
        
        server_config = uvicorn.Config("server.app:app", host=host, port=port, log_level="info")
        server = uvicorn.Server(server_config)
        await server.serve()
        return

    if getattr(args, "command", None) == "purge" or getattr(args, "purge", False):
        domain = getattr(args, "domain", None)
        if not domain:
            print("Error: --domain parameter is required to purge inventory.")
            sys.exit(1)
        purge_domain_inventory(domain)
        sys.exit(0)

    if getattr(args, "command", None) == "view" or getattr(args, "view", False):
        domain = getattr(args, "domain", None)
        if not domain:
            print("Error: --domain parameter is required to view inventory.")
            sys.exit(1)
        print_asset_inventory_table(domain)
        sys.exit(0)

    if getattr(args, "command", None) == "report" or getattr(args, "report", False):
        domain = getattr(args, "domain", None)
        if not domain:
            print("Error: --domain parameter is required to generate HTML report.")
            sys.exit(1)
        domain_dir = config.output_dir / domain
        from services.html_reporter import HTMLReporter
        rep_file = HTMLReporter.generate_report(domain_dir, domain)
        print(f"[+] HTML report generated at {rep_file}")
        sys.exit(0)

    if getattr(args, "check_env", False):
        print("=== N-Astra Platform Environment Check ===", flush=True)
        results = verify_environment()
        print("\n[+] Testing MAF LLM Client & Tool Calling Capability...", flush=True)
        try:
            client = get_llm_client()
            valid = await validate_tool_calling(client)
            active_model = config.gemini_model if config.llm_provider.lower() == "gemini" else config.ollama_model
            print(f"    - Model '{active_model}' ({config.llm_provider}) Tool Calling Smoke Test: {'PASSED' if valid else 'FAILED'}")
            results["tool_calling"] = valid
        except Exception as exc:
            print(f"    [!] MAF LLM Client Initialization Failed: {exc}")
            results["tool_calling"] = False

        from services.tool_checker import verify_required_tools
        verify_required_tools(["subfinder", "httpx", "naabu", "nuclei", "katana"])

        if all(results.values()):
            print("\n[+] All core requirements satisfied!")
        else:
            print("\n[!] Warning: Some environment checks or optional binaries failed. See above.")
        sys.exit(0)

    target_list_path = getattr(args, "target_list", None)
    custom_subdomains = None
    if target_list_path:
        t_path = Path(target_list_path)
        if not t_path.is_file():
            print(f"Error: Target list file '{target_list_path}' does not exist.")
            sys.exit(1)
        custom_subdomains = [s.strip() for s in t_path.read_text(encoding="utf-8").splitlines() if s.strip() and not s.strip().startswith("#")]
        if not custom_subdomains:
            print(f"Error: Target list file '{target_list_path}' contains no valid targets.")
            sys.exit(1)
        print(f"[+] Loaded {len(custom_subdomains)} predefined targets from '{target_list_path}'. Subfinder EASM recon will be skipped.")

    raw_target = getattr(args, "target_url", None) or getattr(args, "domain", None)
    project_name = getattr(args, "project_name", None)

    if not raw_target and not custom_subdomains:
        print("Error: Target specification required. Provide a target list, domain, or URL.")
        print("Examples:")
        print("  python main.py --targets C:\\path\\to\\targets.txt --confirm-scope")
        print("  python main.py --domain example.com --confirm-scope")
        print("  python main.py --url https://example.com/app/ --confirm-scope")
        sys.exit(1)

    seed_url = None
    if raw_target:
        if "://" in raw_target or "/" in raw_target.strip().split("://")[-1]:
            seed_url = raw_target if raw_target.startswith("http") else f"https://{raw_target}"
    elif custom_subdomains and len(custom_subdomains) == 1:
        single_cand = custom_subdomains[0].strip()
        if single_cand.startswith("http://") or single_cand.startswith("https://"):
            seed_url = single_cand

    from models.domain import validate_domain
    try:
        if project_name:
            target_domain = validate_domain(project_name)
        elif raw_target:
            target_domain = validate_domain(raw_target)
        elif custom_subdomains:
            # Infer domain from targets inside custom_subdomains
            inferred_domain = None
            import urllib.parse
            for item in custom_subdomains:
                cand = item.strip()
                if not cand or cand.startswith("#"):
                    continue
                if "://" in cand:
                    try:
                        p_host = urllib.parse.urlparse(cand).hostname
                        if p_host and ("." in p_host or p_host in ("localhost", "127.0.0.1")):
                            inferred_domain = p_host
                            break
                    except Exception:
                        pass
                else:
                    host_part = cand.split("/")[0].split(":")[0]
                    if host_part and ("." in host_part or host_part in ("localhost", "127.0.0.1")):
                        inferred_domain = host_part
                        break
            if inferred_domain:
                target_domain = validate_domain(inferred_domain)
            elif target_list_path:
                target_domain = validate_domain(Path(target_list_path).stem)
            else:
                target_domain = "assessment_project"
        elif target_list_path:
            # Derive workspace/project name from target list filename (e.g. tdra-urls)
            target_domain = validate_domain(Path(target_list_path).stem)
        else:
            target_domain = "assessment_project"
    except Exception as exc:
        print(f"Error validating project/domain identifier: {exc}")
        sys.exit(1)

    if not custom_subdomains and (getattr(args, "target_url", None) or seed_url):
        custom_subdomains = [target_domain]
        print(f"[+] Single URL mode: '{seed_url or target_domain}'. Subfinder & perimeter recon will be skipped.")

    confirm_scope = getattr(args, "confirm_scope", False)
    if not confirm_scope:
        print("\n[!] SCOPE AUTHORIZATION REQUIRED:")
        if custom_subdomains and target_list_path:
            print(f"    Target List: {target_list_path} ({len(custom_subdomains)} targets across authorized domains/hosts)")
            print(f"    Project Workspace: {target_domain}")
        else:
            print(f"    Target domain: {target_domain}" + (f" (Seed URL: {seed_url})" if seed_url else ""))
        print("    Asset discovery performs network enumeration against target systems.")
        print("    You must explicitly pass '--confirm-scope' to confirm authorization.")
        print("\nExample:")
        if target_list_path:
            print(f"    python main.py --targets \"{target_list_path}\" --confirm-scope\n")
        else:
            print(f"    python main.py --domain {target_domain} --confirm-scope\n")
        sys.exit(1)

    try:
        client = get_llm_client()
    except Exception as exc:
        print(f"[!] Error initializing LLM client: {exc}")
        sys.exit(1)

    proxy = getattr(args, "proxy", None) or getattr(config, "proxy", None)
    profile = getattr(args, "profile", "standard")
    if getattr(args, "easm", False):
        profile = "easm"
    enable_burp = False if profile in ("easm", "passive") else (getattr(args, "burp", False) or bool(proxy))
    enable_burp_mcp = False if profile in ("easm", "passive") else getattr(args, "burp_mcp", True)

    parsed_credentials = None
    raw_creds = getattr(args, "credentials", None)
    if raw_creds and ":" in raw_creds:
        parts = raw_creds.split(":", 1)
        parsed_credentials = {"user": parts[0].strip(), "pass": parts[1].strip()}
        print(f"[+] Loaded user-supplied credentials for form authentication: User='{parsed_credentials['user']}'")

    auth_headers = {}
    cookie_arg = getattr(args, "cookie", None)
    if cookie_arg:
        auth_headers["Cookie"] = cookie_arg.strip()
        print(f"[+] Injected direct session cookie: {cookie_arg[:40]}...")

    headers_arg = getattr(args, "custom_headers", None)
    if headers_arg:
        for h_str in headers_arg:
            if ":" in h_str:
                hk, hv = h_str.split(":", 1)
                auth_headers[hk.strip()] = hv.strip()
                print(f"[+] Injected custom header: {hk.strip()}")

    auth_headers2 = {}
    raw_creds2 = getattr(args, "credentials2", None)
    if raw_creds2:
        if ":" in raw_creds2:
            parts = raw_creds2.split(":", 1)
            print(f"[+] Loaded secondary credentials (Role B) for BOLA matrix: User='{parts[0].strip()}'")
        elif raw_creds2.startswith("eyJ") or "bearer" in raw_creds2.lower():
            token_val = raw_creds2 if raw_creds2.lower().startswith("bearer ") else f"Bearer {raw_creds2}"
            auth_headers2["Authorization"] = token_val
            print(f"[+] Loaded secondary Bearer token (Role B) for BOLA matrix")
        elif "=" in raw_creds2:
            auth_headers2["Cookie"] = raw_creds2.strip()
            print(f"[+] Loaded secondary Cookie (Role B) for BOLA matrix")

    enable_cve = getattr(args, "enable_cve_scan", True)
    cli_dast = getattr(args, "enable_dast", None)
    enable_dast = cli_dast if cli_dast is not None else (profile in ("standard", "full", "exposure"))
    if profile in ("easm", "passive"):
        enable_dast = False
    custom_rl = getattr(args, "rate_limit", None)
    custom_c = getattr(args, "concurrency", None)

    from agents.orchestrator import AutonomousSecurityOrchestrator
    orchestrator = AutonomousSecurityOrchestrator(llm_client=client)
    await orchestrator.execute_mission(
        target_domain=target_domain,
        profile=profile,
        proxy=proxy,
        enable_vuln_scan=False if profile in ("easm", "passive") else (enable_cve or enable_dast),
        enable_cve_scan=enable_cve,
        enable_dast=enable_dast,
        rate_limit=custom_rl,
        concurrency=custom_c,
        enable_burp_dast=enable_burp,
        enable_burp_mcp=enable_burp_mcp,
        enable_hexstrike=getattr(args, "quick", False),
        target_subdomains=custom_subdomains,
        credentials=parsed_credentials,
        seed_url=seed_url,
        interactive_login=getattr(args, "interactive_login", False),
        auto_register=getattr(args, "auto_register", False),
        auth_headers=auth_headers,
        auth_headers2=auth_headers2,
        custom_oast_url=getattr(args, "oast_url", None),
        oast_port=getattr(args, "oast_port", 8888),
        api_spec=getattr(args, "api_spec", None),
        enable_dast_server=enable_dast,
    )



def main():
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.")
        sys.exit(130)
    except Exception as exc:
        logger.error(f"Fatal error: {exc}", exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()