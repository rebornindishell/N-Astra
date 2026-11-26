import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple, Set
from urllib.parse import urlparse

from config import config, verify_environment
from services.burp_mcp_client import burp_mcp_client
from services.llm_factory import get_llm_client, validate_tool_calling
from workflows.discovery_workflow import DiscoveryWorkflow

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", line_buffering=True)

logging.basicConfig(
    level=getattr(logging, config.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
for noisy_mod in ("httpx", "httpcore", "urllib3"):
    logging.getLogger(noisy_mod).setLevel(logging.WARNING)
logger = logging.getLogger("n_astra.main")

# Strict Mechanical Enforcement of Engineering Constitution & Invariants
try:
    from core.architecture_guard import enforce_architecture_invariants
    enforce_architecture_invariants()
except Exception as e:
    logger.error(f"Platform startup halted by Architecture Invariant Guard: {e}")
    sys.exit(1)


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


async def run_audit_url_cli(args):
    """
    CLI runner for Autonomous Burp-AT Style Cognitive Agent Audit.
    Audits a single URL or HTTP transaction using decoupled thin MCP tools
    and pure cognitive AI reasoning brain.
    """
    target_url = getattr(args, "target_url", None) or getattr(args, "url", None)
    if not target_url:
        print("Error: Target URL required (use -u/--url).")
        print("Example: python main.py audit-url -u http://192.168.200.129:3000/rest/products/search?q= --confirm-scope")
        sys.exit(1)


    confirm_scope = getattr(args, "confirm_scope", False)
    if not confirm_scope:
        print("\n[!] SCOPE AUTHORIZATION REQUIRED:")
        print(f"    Target URL: {target_url}")
        print("    Autonomous pentesting agents perform dynamic fuzzing and active probing.")
        print("    Please specify '--confirm-scope' to confirm authorized testing.\n")
        sys.exit(1)


    # Automatically register confirmed target into Burp MCP Scope Guard
    burp_mcp_client.set_authorized_scope([target_url])

    auth_headers = {}
    cookie = getattr(args, "cookie", None)
    if cookie:
        auth_headers["Cookie"] = cookie.strip()
    custom_headers = getattr(args, "header", []) or getattr(args, "custom_headers", []) or []
    for h in custom_headers:
        if ":" in h:
            hk, hv = h.split(":", 1)
            auth_headers[hk.strip()] = hv.strip()

    raw_creds = getattr(args, "credentials", None)
    if raw_creds:
        if raw_creds.startswith("eyJ") or "bearer" in raw_creds.lower():
            auth_headers["Authorization"] = raw_creds if raw_creds.startswith("Bearer ") else f"Bearer {raw_creds}"
        elif "=" in raw_creds:
            auth_headers["Cookie"] = raw_creds.strip()

    method = getattr(args, "method", "GET").upper()
    body = getattr(args, "body", None)

    print("\n" + "=" * 80)
    print("   🤖 N-ASTRA AUTONOMOUS AGENT AUDITOR (BURP-AT ARCHITECTURE)")
    print("=" * 80)
    print(f"[*] Target Endpoint    : {method} {target_url}")
    print(f"[*] Architecture       : Decoupled Thin MCP Tools + Autonomous ReAct Brain")
    print(f"[*] Execution Mode     : Zero Heuristics | Falsifiable Verification Gates")
    print("=" * 80 + "\n")

    from core.agent.tools.registry import ToolRegistry
    from core.agent.tools.http_tools import HttpToolManager
    from core.agent.tools.encoder_tools import EncoderToolManager
    from core.agent.tools.session_tools import SessionToolManager
    from core.agent.react_agent import AutonomousPentestAgent

    http_mgr = HttpToolManager(default_headers=auth_headers)
    enc_mgr = EncoderToolManager()
    sess_mgr = SessionToolManager(initial_auth=auth_headers)
    registry = ToolRegistry(http_manager=http_mgr, encoder_manager=enc_mgr, session_manager=sess_mgr)

    llm_client = None
    try:
        from services.llm_factory import get_llm_client
        llm_client = get_llm_client()
        print(f"[*] AI Reasoning Brain : Online ({getattr(config, 'llm_provider', 'gemini').upper()})\n")
    except Exception as e:
        print(f"[*] AI Reasoning Brain : Warning ({e})\n")

    agent = AutonomousPentestAgent(tool_registry=registry, llm_client=llm_client)
    findings = await agent.audit_endpoint(url=target_url, method=method, headers=auth_headers, body=body)

    print("\n" + "=" * 80)
    print(f"[*] AUDIT FINISHED: {len(findings)} CONFIRMED VULNERABILITIES")
    print("=" * 80)
    if findings:
        for idx, f in enumerate(findings, 1):
            print(f"\n[{idx}] 🚨 [{f.severity}] {f.title}")
            print(f"    - Target URL      : {f.target_url}")
            print(f"    - Parameter       : {f.target_parameter}")
            print(f"    - Execution Proof : {f.execution_proof}")
            print(f"    - Reasoning       : {f.reasoning}")
    else:
        print("\n[-] No vulnerabilities confirmed on this endpoint under current hypotheses.")
    print("\n" + "=" * 80 + "\n")


async def check_target_liveness(url: str, proxy: Optional[str] = None, timeout: float = 3.0) -> Tuple[bool, str]:
    """
    Performs a lightweight pre-flight probe to verify host/port reachability.
    Supports proxy routing and detects 302 redirects to 404 inside proxy.
    Prevents cascading fuzzer timeouts on dead, unrouted, or crashed containers.
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if not host:
            return False, "Invalid host in URL"

        effective_proxy = proxy or getattr(config, "proxy", None)
        if effective_proxy:
            from core.redirect_resolver import RedirectResolver
            res = await asyncio.to_thread(RedirectResolver.resolve_terminal_response, url, proxy=effective_proxy, timeout=timeout)
            if res.is_404_redirect or res.terminal_status == 404 or res.is_soft_404:
                return False, f"Target redirected to 404 Not Found inside proxy ({res.reason})"
            if res.is_valid or res.terminal_status in (200, 401, 403):
                return True, f"Reachable via proxy ({res.terminal_status})"
            if res.terminal_status > 0:
                return True, f"Responsive ({res.terminal_status})"

        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        for attempt in range(2):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port),
                    timeout=timeout
                )
                writer.close()
                await writer.wait_closed()
                return True, "Reachable"
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as e:
                if attempt == 0:
                    await asyncio.sleep(0.3)
                    continue
                return False, f"{type(e).__name__}: {e}"
        return False, "Timeout reached"
    except Exception as e:
        return False, f"Probe error: {e}"


def resolve_logic_audit_targets(args) -> List[Dict[str, Any]]:
    """
    Dynamically resolves target URLs from --url, --targets, or files.
    Supports:
    1. Single URL: --url http://target/
    2. Comma-separated URLs: --url "http://app1:8080, http://app2:8086"
    3. Target file: --targets targets.txt OR --url targets.txt
       - Lines formatted as: <URL> [| <creds_role_a> [| <creds_role_b> [| <api_spec>]]]
    """
    raw_targets = getattr(args, "target_list", None) or getattr(args, "targets", None)
    raw_url = getattr(args, "target_url", None) or getattr(args, "url", None) or getattr(args, "domain", None)

    cli_creds = getattr(args, "credentials", None)
    cli_creds2 = getattr(args, "credentials2", None)
    cli_spec = getattr(args, "api_spec", None)

    sources = []
    if raw_targets:
        sources.append(raw_targets)
    if raw_url:
        sources.append(raw_url)

    parsed_targets: List[Dict[str, Any]] = []

    for src in sources:
        src_str = str(src).strip()
        if not src_str:
            continue

        if os.path.isfile(src_str):
            with open(src_str, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    clean = line.strip()
                    if not clean or clean.startswith("#"):
                        continue
                    parts = [p.strip() for p in clean.split("|")]
                    u = parts[0]
                    if not (u.startswith("http://") or u.startswith("https://")):
                        is_local = u.startswith("localhost") or u.startswith("127.0.0.1") or bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}", u))
                        u = f"http://{u}" if (is_local and not (":443" in u or ":8443" in u)) else f"https://{u}"
                    # Normalize directory paths to ensure trailing slash anchors app scope properly
                    p_u = urlparse(u)
                    if p_u.path and not p_u.path.endswith("/") and "." not in p_u.path.split("/")[-1]:
                        u = f"{u}/"
                    c1 = parts[1] if len(parts) > 1 and parts[1] else cli_creds
                    c2 = parts[2] if len(parts) > 2 and parts[2] else cli_creds2
                    sp = parts[3] if len(parts) > 3 and parts[3] else cli_spec
                    parsed_targets.append({
                        "url": u,
                        "credentials": c1,
                        "credentials2": c2,
                        "api_spec": sp,
                    })
        elif "," in src_str:
            for sub_u in src_str.split(","):
                u_clean = sub_u.strip()
                if u_clean:
                    if not (u_clean.startswith("http://") or u_clean.startswith("https://")):
                        is_local = u_clean.startswith("localhost") or u_clean.startswith("127.0.0.1") or bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}", u_clean))
                        u_clean = f"http://{u_clean}" if (is_local and not (":443" in u_clean or ":8443" in u_clean)) else f"https://{u_clean}"
                    p_sub = urlparse(u_clean)
                    if p_sub.path and not p_sub.path.endswith("/") and "." not in p_sub.path.split("/")[-1]:
                        u_clean = f"{u_clean}/"
                    parsed_targets.append({
                        "url": u_clean,
                        "credentials": cli_creds,
                        "credentials2": cli_creds2,
                        "api_spec": cli_spec,
                    })
        else:
            u_clean = src_str
            if not (u_clean.startswith("http://") or u_clean.startswith("https://")):
                is_local = u_clean.startswith("localhost") or u_clean.startswith("127.0.0.1") or bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}", u_clean))
                u_clean = f"http://{u_clean}" if (is_local and not (":443" in u_clean or ":8443" in u_clean)) else f"https://{u_clean}"
            p_single = urlparse(u_clean)
            if p_single.path and not p_single.path.endswith("/") and "." not in p_single.path.split("/")[-1]:
                u_clean = f"{u_clean}/"
            parsed_targets.append({
                "url": u_clean,
                "credentials": cli_creds,
                "credentials2": cli_creds2,
                "api_spec": cli_spec,
            })

    # Deduplicate while preserving input ordering
    seen_urls = set()
    unique_targets = []
    for t in parsed_targets:
        u_norm = t["url"].strip()
        if u_norm not in seen_urls:
            seen_urls.add(u_norm)
            unique_targets.append(t)

    return unique_targets


async def run_logic_audit_single_target(
    args,
    target_info: Dict[str, Any],
    llm_client: Any = None,
    target_idx: int = 1,
    total_targets: int = 1,
):
    """
    Executes Phase 2 Logic Audit pipeline for a single target.
    Supports both fully autonomous self-exploration and human-guided semi-autonomous mode.
    """
    from core.logic_auditor import LogicAuditor

    target_url = target_info["url"]
    raw_creds = target_info.get("credentials") or getattr(args, "credentials", None)
    raw_creds2 = target_info.get("credentials2") or getattr(args, "credentials2", None)
    api_spec = target_info.get("api_spec") or getattr(args, "api_spec", None)

    auth_headers = {}
    cookie = getattr(args, "cookie", None)
    if cookie:
        auth_headers["Cookie"] = cookie.strip()
    custom_headers = getattr(args, "header", []) or getattr(args, "custom_headers", []) or []
    for h in custom_headers:
        if ":" in h:
            hk, hv = h.split(":", 1)
            auth_headers[hk.strip()] = hv.strip()

    sec_auth = {}
    if raw_creds2:
        if raw_creds2.startswith("eyJ") or "bearer" in raw_creds2.lower():
            sec_auth["Authorization"] = raw_creds2 if raw_creds2.startswith("Bearer ") else f"Bearer {raw_creds2}"
        elif "=" in raw_creds2:
            sec_auth["Cookie"] = raw_creds2.strip()

    allow_destructive = getattr(args, "allow_destructive", False)
    max_steps = getattr(args, "max_steps", 0)
    mode = getattr(args, "mode", "auto")
    if getattr(args, "semi_auto_mode", False) or getattr(args, "interactive", False):
        mode = "semi-auto"
    elif getattr(args, "auto_mode", False):
        mode = "auto"

    proxy_val = getattr(args, "proxy", None) or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY")
    if proxy_val:
        from config import configure_global_proxy
        proxy_val = configure_global_proxy(proxy_val)

    cdp_url = getattr(args, "cdp_url", None) or getattr(args, "cdp", None)
    is_headed = bool(getattr(args, "visible", False) or getattr(args, "headed", False))
    headless = not is_headed and not getattr(args, "interactive", False) and not getattr(args, "semi_auto_mode", False)

    is_interactive = (
        getattr(args, "semi_auto_mode", False)
        or getattr(args, "interactive", False)
        or mode in ("semi-auto", "hybrid", "interactive")
    )
    if is_interactive:
        mode = "semi-auto"
        headless = False

    totp_arg = getattr(args, "totp_secret", None)
    if totp_arg:
        totp_val = os.environ.get("TARGET_TOTP_SECRET") if totp_arg == "AUTO" else totp_arg.strip()
        if totp_val:
            os.environ["TARGET_TOTP_SECRET"] = totp_val

    # Optional standalone interactive login pre-pass if explicitly requested without full semi-auto
    if getattr(args, "interactive_login", False) and not is_interactive:
        if not auth_headers.get("Cookie"):
            print("\n" + "=" * 80)
            print("   🔑 INTERACTIVE HUMAN AUTHENTICATION (CAPTCHA / OTP / SSO)")
            print("=" * 80)
            print(f"[*] Opening visible Chromium browser for: {target_url}")
            print("    Please log in (complete user ID, password, CAPTCHA, and OTP in the browser).")
            print("    Your session will be captured automatically upon completion.")
            print("=" * 80 + "\n")
            from tools.browser_tools import perform_interactive_login
            parsed_creds = None
            if raw_creds and ":" in raw_creds:
                p_parts = raw_creds.split(":")
                parsed_creds = {"user": p_parts[0].strip(), "pass": p_parts[1].strip()}
                totp_env = os.environ.get("TARGET_TOTP_SECRET")
                if totp_env:
                    parsed_creds["totp_secret"] = totp_env
            session_data = await perform_interactive_login(
                target_url,
                prefill_credentials=parsed_creds,
                proxy=proxy_val,
            )
            if session_data.get("auth_headers"):
                auth_headers.update(session_data["auth_headers"])
                print(f"[+] Successfully harvested active session! Cookies: {list(session_data.get('auth_headers', {}).keys())}")
        mode = "auto"
        headless = not is_headed

    # Target-specific output directory and real-time audit.log handler
    from urllib.parse import urlparse
    p_url = urlparse(target_url)
    p_path_slug = p_url.path.strip("/").split("/")[0] if p_url.path.strip("/") else ""
    host_slug = p_url.netloc.replace(":", "_")
    folder_name = f"{host_slug}_{p_path_slug}" if p_path_slug else host_slug
    out_dir = config.output_dir / folder_name
    out_dir.mkdir(parents=True, exist_ok=True)

    log_file = out_dir / "audit.log"
    class _AutoFlushFileHandler(logging.FileHandler):
        def emit(self, record):
            super().emit(record)
            self.flush()

    target_file_handler = _AutoFlushFileHandler(str(log_file), mode="a", encoding="utf-8")
    target_file_handler.setLevel(getattr(logging, config.log_level.upper(), logging.INFO))
    target_file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    logging.getLogger().addHandler(target_file_handler)

    print("\n" + "=" * 80)
    if total_targets > 1:
        print(f"   🎯 TARGET [{target_idx}/{total_targets}]: {target_url}")
    else:
        print(f"   N-ASTRA AUTONOMOUS LOGIC AUDITOR & WORKFLOW MAPPING ENGINE")
        print(f"[*] Target Application : {target_url}")
    print("=" * 80)
    print(f"[*] Audit Mode         : {'SEMI-AUTONOMOUS (Human Demo -> AI Probing)' if mode in ('semi-auto', 'hybrid') else 'FULLY AUTONOMOUS (Self-Exploration)'}")
    print(f"[*] Exploration Engine : Coverage & Convergence-Driven (Exploration Ceiling: {'Unlimited / Convergence' if max_steps <= 0 else f'{max_steps} actions'})")
    print(f"[*] Safety Firewall    : {'PERMISSIVE (--allow-destructive)' if allow_destructive else 'ENFORCED (Destructive actions blocked)'}")
    print(f"[*] Browser Sandbox    : {'CDP Remote Attachment' if cdp_url else ('Visible Chromium' if not headless else 'Headless Chromium (BrowserGym)')}")
    print(f"[*] Target Audit Log   : {log_file}")
    if raw_creds:
        print(f"[*] Credentials (Role A): {raw_creds.split(':')[0] if ':' in raw_creds else raw_creds}")
    if raw_creds2:
        print(f"[*] Credentials (Role B): {raw_creds2.split(':')[0] if ':' in raw_creds2 else raw_creds2}")
    if api_spec:
        print(f"[*] API Specification  : {api_spec}")
    if proxy_val:
        print(f"[*] Upstream Proxy     : {proxy_val}")
    print("=" * 80 + "\n")

    try:
        seed_endpoints = getattr(args, "seed_endpoints", None) or getattr(args, "seed", None)
        if isinstance(seed_endpoints, str):
            seed_endpoints = [s.strip() for s in seed_endpoints.split(",") if s.strip()]

        llm_client = None
        try:
            from services.llm_factory import get_llm_client
            llm_client = get_llm_client()
        except Exception as e:
            logger.debug(f"[main] LLM client resolution notice: {e}")

        auditor = LogicAuditor(
            target_url=target_url,
            auth_headers=auth_headers,
            secondary_auth_headers=sec_auth,
            allow_destructive=allow_destructive,
            max_steps=max_steps,
            headless=headless,
            llm_client=llm_client,
            mode=mode,
            cdp_url=cdp_url,
            seed_endpoints=seed_endpoints,
            api_spec=api_spec,
            credentials=raw_creds,
            credentials2=raw_creds2,
            exploration_hard_limit=max_steps if max_steps > 0 else 200,
            proxy_url=proxy_val,
            use_crawler=getattr(args, "use_crawler", False),
            use_spa_crawler=getattr(args, "use_spa_crawler", True),
            cve_offline=getattr(args, "cve_offline", False),
            use_chrome_profile=getattr(args, "use_chrome_profile", False),
            chrome_profile_dir=getattr(args, "chrome_profile_dir", None),
        )

        blueprint = await auditor.run_audit()

        blueprint_file = out_dir / "application_blueprint.md"
        blueprint_file.write_text(blueprint.to_markdown(), encoding="utf-8")

        findings_file = out_dir / "logic_findings.json"
        with open(findings_file, "w", encoding="utf-8") as f:
            json.dump([f.model_dump() for f in blueprint.findings], f, indent=2)

        chains_file = out_dir / "attack_chains.json"
        if getattr(blueprint, "attack_chains", None):
            with open(chains_file, "w", encoding="utf-8") as f:
                json.dump(blueprint.attack_chains, f, indent=2)

        # Generate canonical Markdown, JSON, and HTML Security Reports (reproducible with raw request/response & curl)
        from core.logic_auditor.security_reporter import SecurityReporter
        rep_files = SecurityReporter.generate_all(out_dir, blueprint, target_url)

        # Persist Application World Model Graph Snapshot
        wm_file = out_dir / "world_model.json"
        wm_snapshot = getattr(blueprint, "world_model_snapshot", None)
        if wm_snapshot is None and hasattr(auditor, "world_model") and auditor.world_model:
            try:
                wm_snapshot = auditor.world_model.export_snapshot()
            except Exception:
                wm_snapshot = {}
        if not isinstance(wm_snapshot, dict):
            wm_snapshot = {}
        with open(wm_file, "w", encoding="utf-8") as f:
            json.dump(wm_snapshot, f, indent=2)

        print("\n" + "=" * 80)
        print(f"[+] AUDIT COMPLETE: {blueprint.application_name} ({target_url})")
        print(f"    - Purpose: {blueprint.domain_purpose}")
        print(f"    - Workflows Mapped: {len(blueprint.workflows)}")
        print(f"    - State Transitions: {len(blueprint.state_transitions)}")
        print(f"    - Security Findings: {len(blueprint.findings)}")
        print(f"    - Multi-Hop Attack Chains: {len(getattr(blueprint, 'attack_chains', []))}")
        print(f"[+] Generated Application Blueprint : {blueprint_file}")
        print(f"[+] Generated Logic Findings JSON   : {findings_file}")
        print(f"[+] Generated Security Report (MD)  : {rep_files['markdown']}")
        print(f"[+] Generated Security Report (JSON): {rep_files['json']}")
        print(f"[+] Generated Security Report (HTML): {rep_files['html']}")
        if getattr(blueprint, "attack_chains", None):
            print(f"[+] Generated Attack Chains JSON    : {chains_file}")
        print(f"[+] Generated World Model Snapshot  : {wm_file}")
        print(f"[+] Generated Target Audit Log       : {log_file}")
        print("=" * 80 + "\n")

        return blueprint
    finally:
        try:
            target_file_handler.flush()
            target_file_handler.close()
            logging.getLogger().removeHandler(target_file_handler)
        except Exception:
            pass


async def run_logic_audit_cli(args):
    """
    CLI runner for Phase 2: Autonomous Application Understanding & Scalpel Logic Audit.
    Supports single-target and multi-target batch execution across autonomous and semi-autonomous modes.
    """
    targets = resolve_logic_audit_targets(args)
    if not targets:
        print("Error: Target specification required for logic audit.")
        print("Provide a URL or target list via:")
        print("  python main.py logic-audit --url http://192.168.200.129:8086/ --confirm-scope")
        print("  python main.py logic-audit --url \"http://host:8080/WebGoat, http://host:8086/\" --confirm-scope")
        print("  python main.py logic-audit --targets targets_all.txt --confirm-scope")
        print("  python main.py --logic-audit --targets targets_all.txt --confirm-scope")
        sys.exit(1)


    confirm_scope = getattr(args, "confirm_scope", False)
    if not confirm_scope:
        print("\n[!] SCOPE AUTHORIZATION REQUIRED:")
        print(f"    Targets to audit: {len(targets)}")
        for t in targets[:5]:
            print(f"      - {t['url']}")
        if len(targets) > 5:
            print(f"      ... and {len(targets) - 5} more targets")
        print("    Autonomous browser agents perform dynamic state-machine exploration.")
        print("    Please specify '--confirm-scope' to confirm authorized testing.\n")
        sys.exit(1)


    burp_mcp_client.set_authorized_scope([t["url"] for t in targets])

    llm_client = None
    try:
        from services.llm_factory import get_llm_client
        llm_client = get_llm_client()
        print(f"[*] AI Domain Perceiver : Online ({getattr(config, 'llm_provider', 'gemini').upper()})")
    except Exception as e:
        print(f"[*] AI Domain Perceiver : Heuristic Fallback ({e})")

    total = len(targets)
    if total > 1:
        print("\n" + "=" * 80)
        print(f"   🚀 N-ASTRA SEQUENTIAL MULTI-TARGET BATCH AUDIT ({total} TARGETS)")
        print("=" * 80 + "\n")

    results = []
    for idx, target_info in enumerate(targets, 1):
        t_url = target_info["url"]
        start_time = time.time()
        try:
            blueprint = await run_logic_audit_single_target(
                args=args,
                target_info=target_info,
                llm_client=llm_client,
                target_idx=idx,
                total_targets=total,
            )
            elapsed = time.time() - start_time
            results.append({
                "url": t_url,
                "name": blueprint.application_name if blueprint else "N/A",
                "workflows": len(blueprint.workflows) if blueprint else 0,
                "findings": len(blueprint.findings) if blueprint else 0,
                "duration": f"{elapsed:.1f}s",
                "status": "COMPLETED",
            })
        except Exception as te:
            elapsed = time.time() - start_time
            print(f"[!] Target {idx}/{total} ({t_url}) encountered error: {te}")
            results.append({
                "url": t_url,
                "name": "Error",
                "workflows": 0,
                "findings": 0,
                "duration": f"{elapsed:.1f}s",
                "status": f"FAILED ({type(te).__name__})",
            })

    if total > 1:
        print("\n" + "=" * 80)
        print("   📊 MULTI-TARGET AUDIT BATCH SUMMARY")
        print("=" * 80)
        print(f"Total Targets: {total} | Completed: {sum(1 for r in results if r['status'] == 'COMPLETED')}")
        print("-" * 80)
        print(f"{'Target URL':<45} {'Workflows':<11} {'Findings':<10} {'Status'}")
        print("-" * 80)
        for r in results:
            print(f"{r['url']:<45} {r['workflows']:<11} {r['findings']:<10} {r['status']}")
        print("=" * 80 + "\n")


def run_code_security_cli(args):
    from core.code_security.orchestrator import CodeSecurityOrchestrator
    source_path = getattr(args, "source_path", None)
    if not source_path:
        print("Error: --source / --path parameter is required for code security audit.")
        sys.exit(1)


    output_dir = getattr(args, "output", None) or (config.output_dir / "code_security")
    scan_sast = getattr(args, "scan_sast", True)
    scan_sca = getattr(args, "scan_sca", True)
    include_iast = getattr(args, "include_iast", True)
    enable_semgrep = getattr(args, "enable_semgrep", True)

    orchestrator = CodeSecurityOrchestrator(enable_semgrep=enable_semgrep)
    report = orchestrator.run_full_audit(
        target_dir=source_path,
        scan_sast=scan_sast,
        scan_sca=scan_sca,
        include_iast=include_iast,
        output_dir=Path(output_dir),
    )

    summary = report.compute_summary()
    print("\n" + "=" * 80)
    print(f"[*] N-ASTRA CODE SECURITY AUDIT: {source_path}")
    print("=" * 80)
    print(f"  SAST Findings: {summary['total_sast']} (Critical: {summary['sast_critical']}, High: {summary['sast_high']}, Med: {summary['sast_medium']})")
    print(f"  SCA Dependencies: {summary['total_sca']} (Reachable: {summary['sca_reachable']})")
    print(f"  IAST Runtime Traces: {summary['total_iast']} (Confirmed Exploits: {summary['iast_confirmed']})")
    print("-" * 80)

    if report.sast_findings:
        print("\n[+] Top SAST Static Code Findings:")
        for sf in report.sast_findings[:10]:
            print(f"  - [{sf.severity.value}] {sf.title}")
            print(f"    File: {sf.location.file_path}:{sf.location.line_number} | AI: {sf.ai_triage_verdict.value} (Confidence: {int(sf.ai_confidence_score * 100)}%)")
            snippet_line = sf.location.code_snippet.strip().splitlines()[0] if sf.location.code_snippet else ""
            if snippet_line:
                print(f"    Snippet: {snippet_line[:100]}")

    if report.sca_findings:
        print("\n[+] Top SCA Vulnerable Dependencies:")
        for sca in report.sca_findings[:10]:
            status = "REACHABLE IN CODE" if sca.is_reachable else "TRANSITIVE/UNREACHABLE"
            print(f"  - [{sca.severity.value}] {sca.package_name}@{sca.installed_version} ({sca.advisory_id}) - {status}")
            if sca.reachability_evidence:
                print(f"    Evidence: {sca.reachability_evidence}")

    if report.iast_traces:
        print("\n[+] Verified IAST Runtime Exploit Traces:")
        for t in report.iast_traces[:5]:
            print(f"  - [!] {t.vulnerability_category.value} on {t.endpoint} (Sink: {t.sink_name})")
            print(f"    Tainted Input: {t.tainted_param_name}='{t.tainted_param_value}'")

    print("\n" + "=" * 80)
    print(f"[+] Output JSON saved to: {Path(output_dir) / 'code_security_report.json'}")
    print(f"[+] Standard OASIS SARIF v2.1.0 saved to: {Path(output_dir) / 'code_security_sarif.json'}")
    print("=" * 80 + "\n")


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
        "--api",
        dest="enable_api",
        action="store_true",
        default=None,
        help="Explicitly enable API discovery, parameter mining, and contract testing (Arjun, Schemathesis, API Spec)",
    )
    discover_parser.add_argument(
        "--no-api",
        dest="enable_api",
        action="store_false",
        help="Disable API discovery and testing; run standard web application tests only",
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
        "--cve-offline",
        dest="cve_offline",
        action="store_true",
        default=False,
        help="Use offline local CVE database and cache without making NIST NVD API calls",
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
    discover_parser.add_argument(
        "--headed", "--visible",
        dest="headed",
        action="store_true",
        help="Launch Chromium browser in headed/visible mode instead of headless",
    )
    discover_parser.add_argument(
        "--totp", "--totp-secret",
        dest="totp_secret",
        type=str,
        nargs="?",
        const="AUTO",
        default=None,
        help="MFA/2FA TOTP base32 secret seed (e.g. JBSWY3DPEHPK3PXP) for automated rolling authentication",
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

    # code-security subcommand
    code_parser = subparsers.add_parser("code-security", help="Run AI-assisted SAST, SCA, and IAST audit on local codebase")
    code_parser.add_argument(
        "--source", "--path",
        dest="source_path",
        type=str,
        required=True,
        help="Path to local source directory or repository",
    )
    code_parser.add_argument(
        "--no-sast",
        dest="scan_sast",
        action="store_false",
        default=True,
        help="Disable SAST static code scanning",
    )
    code_parser.add_argument(
        "--no-sca",
        dest="scan_sca",
        action="store_false",
        default=True,
        help="Disable SCA dependency vulnerability scanning",
    )
    code_parser.add_argument(
        "--no-iast",
        dest="include_iast",
        action="store_false",
        default=True,
        help="Disable IAST runtime trace collection",
    )
    code_parser.add_argument(
        "--no-semgrep",
        dest="enable_semgrep",
        action="store_false",
        default=True,
        help="Disable external Semgrep tool integration",
    )
    code_parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output directory for reports and SARIF export (default: output/code_security)",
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

    # logic-audit subcommand
    logic_parser = subparsers.add_parser("logic-audit", help="Run autonomous application understanding and scalpel logic audit")
    logic_parser.add_argument(
        "-u", "--url",
        dest="target_url",
        type=str,
        required=False,
        default=None,
        help="Target web application URL to audit, comma-separated URLs, or path to targets file",
    )
    logic_parser.add_argument(
        "-l", "--targets", "--target-list", "--urls", "--url-list",
        dest="target_list",
        type=str,
        default=None,
        help="Path to file containing list of target URLs to audit sequentially, or comma-separated URLs",
    )
    logic_parser.add_argument(
        "--confirm-scope",
        action="store_true",
        help="Confirm explicit authorization and scope for active audit",
    )
    logic_parser.add_argument(
        "--steps", "--max-steps",
        dest="max_steps",
        type=int,
        default=0,
        help="Optional ceiling cap on actions (default: 0 = fully autonomous exploration until all routes are complete)",
    )
    logic_parser.add_argument(
        "--allow-destructive",
        action="store_true",
        help="Permit potentially state-modifying or destructive actions (default: False)",
    )
    logic_parser.add_argument(
        "--visible", "--headed",
        dest="visible",
        action="store_true",
        help="Run in visible/headed Chromium browser mode instead of headless",
    )
    logic_parser.add_argument(
        "--use-crawler",
        dest="use_crawler",
        action="store_true",
        help="Run optional decoupled crawler agent pre-pass before interactive browser exploration (default: False)",
    )
    logic_parser.add_argument(
        "--no-spa-crawler",
        dest="use_spa_crawler",
        action="store_false",
        default=True,
        help="Disable automatic headless SPA & DOM interaction crawler pre-pass (default: enabled)",
    )
    logic_parser.add_argument(
        "--totp", "--totp-secret",
        dest="totp_secret",
        type=str,
        nargs="?",
        const="AUTO",
        default=None,
        help="MFA/2FA TOTP base32 secret seed (e.g. JBSWY3DPEHPK3PXP) for automated rolling authentication",
    )
    logic_parser.add_argument(
        "--cookie",
        dest="cookie",
        type=str,
        help="Active session cookie string",
    )
    logic_parser.add_argument(
        "-H", "--header",
        dest="header",
        action="append",
        help="Custom HTTP header",
    )
    logic_parser.add_argument(
        "--credentials", "--auth",
        dest="credentials",
        type=str,
        help="Optional login credentials in 'username:password' format",
    )
    logic_parser.add_argument(
        "--credentials2", "--auth2",
        dest="credentials2",
        type=str,
        help="Secondary user credentials / token for BOLA / IDOR matrix",
    )
    logic_parser.add_argument(
        "--mode",
        dest="mode",
        type=str,
        default="auto",
        choices=["auto", "semi-auto", "hybrid"],
        help="Audit operation mode: 'auto' (fully autonomous self-exploration) or 'semi-auto'/'hybrid' (human-guided workflow demonstration followed by autonomous audit)",
    )
    logic_parser.add_argument(
        "--auto",
        dest="auto_mode",
        action="store_true",
        help="Alias for --mode auto (fully autonomous exploration)",
    )
    logic_parser.add_argument(
        "--semi-auto",
        dest="semi_auto_mode",
        action="store_true",
        help="Alias for --mode semi-auto (launches visible browser with interactive handover HUD)",
    )
    logic_parser.add_argument(
        "--interactive",
        dest="interactive",
        action="store_true",
        help="Alias for --mode semi-auto (launches visible browser with interactive handover HUD)",
    )
    logic_parser.add_argument(
        "--cdp",
        dest="cdp_url",
        type=str,
        default=None,
        help="Connect to an existing Chrome instance via Chrome DevTools Protocol URL (e.g. http://localhost:9222)",
    )
    logic_parser.add_argument(
        "--seed", "--seed-endpoints",
        dest="seed_endpoints",
        type=str,
        default=None,
        help="Pre-seed the exploration frontier with known URLs (comma-separated or file)",
    )
    logic_parser.add_argument(
        "--api-spec",
        dest="api_spec",
        type=str,
        default=None,
        help="Path or URL to OpenAPI/Swagger JSON specification to seed API endpoints",
    )
    logic_parser.add_argument(
        "--cve-offline",
        dest="cve_offline",
        action="store_true",
        default=False,
        help="Use offline local CVE database and cache without making NIST NVD API calls",
    )

    # audit-url subcommand (Burp-AT agentic architecture)
    audit_url_parser = subparsers.add_parser("audit-url", help="Autonomous Burp-AT style cognitive agent endpoint audit")
    audit_url_parser.add_argument(
        "-u", "--url",
        dest="target_url",
        type=str,
        required=True,
        help="Target endpoint URL with parameters to audit (e.g. http://192.168.200.129:3000/rest/products/search?q=)",
    )
    audit_url_parser.add_argument(
        "-X", "--method",
        dest="method",
        type=str,
        default="GET",
        help="HTTP method for direct endpoint (default: GET)",
    )
    audit_url_parser.add_argument(
        "--data", "--body",
        dest="body",
        type=str,
        default=None,
        help="Request body data for POST/PUT requests",
    )
    audit_url_parser.add_argument(
        "--confirm-scope",
        action="store_true",
        help="Confirm explicit authorization and scope for active audit",
    )
    audit_url_parser.add_argument(
        "--cookie",
        dest="cookie",
        type=str,
        help="Direct session cookie string",
    )
    audit_url_parser.add_argument(
        "-H", "--header",
        dest="header",
        action="append",
        help="Custom HTTP header (can be specified multiple times)",
    )
    audit_url_parser.add_argument(
        "--credentials", "--auth",
        dest="credentials",
        type=str,
        help="Optional login credentials or Bearer token",
    )
    audit_url_parser.add_argument(
        "--max-turns", "--turns",
        dest="max_turns",
        type=int,
        default=8,
        help="Maximum turns in the ReAct cognitive loop (default: 8)",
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
        "-l", "--targets", "--target-list", "--urls", "--url-list",
        dest="target_list",
        type=str,
        help="Path to file containing predefined target subdomains/URLs, or comma-separated URLs",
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
        "--credentials", "--auth", "--creds",
        dest="credentials",
        type=str,
        default=None,
        help="Optional login credentials in 'username:password' format to autofill login forms",
    )
    parser.add_argument(
        "--credentials2", "--auth2", "--creds2",
        dest="credentials2",
        type=str,
        default=None,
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
        "--spec", "--api-spec", "--openapi", "--postman",
        dest="api_spec",
        type=str,
        default=None,
        help="Path or URL to OpenAPI / Swagger (JSON/YAML) or Postman Collection v2.1 file for automated API route synthesis",
    )
    parser.add_argument(
        "--login", "--interactive-login",
        dest="interactive_login",
        action="store_true",
        help="Launch visible Chromium browser for manual/MFA/SSO login and auto-harvest session for all scanners",
    )
    parser.add_argument(
        "--interactive", "--semi-auto",
        dest="interactive",
        action="store_true",
        help="Interactive/semi-autonomous human demonstration mode: opens visible browser for login (user, password, CAPTCHA, OTP) before starting audit",
    )
    parser.add_argument(
        "--headed", "--visible",
        dest="headed",
        action="store_true",
        help="Launch Chromium browser in headed/visible mode instead of headless",
    )
    parser.add_argument(
        "--cdp", "--cdp-url",
        dest="cdp_url",
        type=str,
        default=None,
        help="Chrome DevTools Protocol (CDP) WebSocket URL for remote browser attachment (e.g. ws://localhost:9222/devtools/browser/...)",
    )
    parser.add_argument(
        "--totp", "--totp-secret",
        dest="totp_secret",
        type=str,
        nargs="?",
        const="AUTO",
        default=None,
        help="MFA/2FA TOTP base32 secret seed (e.g. JBSWY3DPEHPK3PXP) for automated rolling authentication",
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
        "--api",
        dest="enable_api",
        action="store_true",
        default=None,
        help="Explicitly enable API discovery, parameter mining, and contract testing (Arjun, Schemathesis, API Spec)",
    )
    parser.add_argument(
        "--no-api",
        dest="enable_api",
        action="store_false",
        help="Disable API discovery and testing; run standard web application tests only",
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
        "--cve-offline",
        dest="cve_offline",
        action="store_true",
        default=False,
        help="Use offline local CVE database and cache without making NIST NVD API calls",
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

    parser.add_argument(
        "--source-path",
        dest="source_path",
        type=str,
        default=None,
        help="Path to local source directory or repository for SAST, SCA, and IAST audit",
    )
    parser.add_argument(
        "--scan-sast",
        dest="scan_sast",
        action="store_true",
        default=True,
        help="Enable SAST static code scanning (default: True)",
    )
    parser.add_argument(
        "--scan-sca",
        dest="scan_sca",
        action="store_true",
        default=True,
        help="Enable SCA dependency vulnerability scanning (default: True)",
    )
    parser.add_argument(
        "--logic-audit",
        dest="logic_audit",
        action="store_true",
        help="Trigger autonomous application understanding and Scalpel logic audit",
    )
    parser.add_argument(
        "--max-steps",
        dest="max_steps",
        type=int,
        default=0,
        help="Optional ceiling cap for security experiments; application exploration is coverage/convergence-driven (default: 0 = unconstrained exploration)",
    )
    parser.add_argument(
        "--allow-destructive",
        dest="allow_destructive",
        action="store_true",
        help="Permit potentially state-modifying or destructive actions (default: False)",
    )
    parser.add_argument(
        "--use-chrome-profile",
        dest="use_chrome_profile",
        action="store_true",
        help="Mount host Chrome profile to inherit authenticated sessions, SSO, and MFA tokens (default: False)",
    )
    parser.add_argument(
        "--chrome-profile-dir",
        dest="chrome_profile_dir",
        type=str,
        default=None,
        help="Custom path to Chrome User Data directory override",
    )

    parser.add_argument(
        "--seed-endpoints", "--seed",
        dest="seed_endpoints",
        type=str,
        default=None,
        help="Comma-separated seed URLs/endpoints or path to endpoint list file for Logic Auditor initialization",
    )

    return parser.parse_args()


async def async_main():
    args = parse_args()

    if getattr(args, "output", None):
        config.output_dir = Path(args.output)

    if getattr(args, "proxy", None):
        from config import configure_global_proxy
        proxy_val = configure_global_proxy(args.proxy)
        print(f"[+] Proxy enabled globally for all tools: {proxy_val} (routing all target traffic through proxy)")

    if getattr(args, "cve_offline", False):
        os.environ["CVE_OFFLINE_MODE"] = "1"
        print("[+] Air-gapped offline CVE mode enabled (NIST NVD network requests suppressed)")

    if getattr(args, "command", None) == "code-security" or (getattr(args, "source_path", None) and not getattr(args, "domain", None) and not getattr(args, "target_url", None)):
        run_code_security_cli(args)
        return

    if getattr(args, "command", None) == "burp-investigate" or getattr(args, "burp_investigate", False):
        await run_burp_investigation_cli(args)
        return

    if getattr(args, "command", None) == "logic-audit" or getattr(args, "logic_audit", False):
        await run_logic_audit_cli(args)
        return

    if getattr(args, "command", None) in ("audit-url", "agent-audit") or getattr(args, "audit_url", False):
        await run_audit_url_cli(args)
        return

    if getattr(args, "advise_query", None):
        from core.advisor import pentest_advisor
        rag_data = pentest_advisor.query_knowledge_bases(args.advise_query)
        print(pentest_advisor.format_advisor_response(rag_data))
        return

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

    # Resolve target queue using unified parser (supporting <URL> | <creds> | <creds2> | <api_spec>)
    target_queue = resolve_logic_audit_targets(args)
    target_list_path = getattr(args, "target_list", None) or getattr(args, "targets", None)
    raw_target = getattr(args, "target_url", None) or getattr(args, "domain", None)
    project_name = getattr(args, "project_name", None)

    if not target_queue and not raw_target:
        print("Error: Target specification required. Provide a target list, domain, or URL.")
        print("Examples:")
        print("  python main.py --targets C:\\path\\to\\targets.txt --confirm-scope")
        print("  python main.py --domain example.com --confirm-scope")
        print("  python main.py --url https://example.com/app/ --confirm-scope")
        sys.exit(1)


    confirm_scope = getattr(args, "confirm_scope", False)
    if not confirm_scope:
        print("\n[!] SCOPE AUTHORIZATION REQUIRED:")
        if target_queue:
            print(f"    Target Queue: {len(target_queue)} targets loaded across authorized domains/hosts")
        else:
            print(f"    Target domain: {raw_target}")
        print("    Asset discovery performs network enumeration against target systems.")
        print("    You must explicitly pass '--confirm-scope' to confirm authorization.")
        print("\nExample:")
        if target_list_path:
            print(f"    python main.py --targets \"{target_list_path}\" --confirm-scope\n")
        else:
            print(f"    python main.py --url \"{raw_target or 'http://target'}\" --confirm-scope\n")
        sys.exit(1)

    # Automatically register all confirmed targets into Burp MCP Scope Guard
    from services.burp_mcp_client import burp_mcp_client
    initial_scope_targets = []
    if target_queue:
        initial_scope_targets.extend([t["url"] for t in target_queue if t.get("url")])
    if raw_target:
        initial_scope_targets.append(raw_target)
    if initial_scope_targets:
        burp_mcp_client.set_authorized_scope(initial_scope_targets)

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

    enable_cve = getattr(args, "enable_cve_scan", True)
    cli_dast = getattr(args, "enable_dast", None)
    enable_dast = cli_dast if cli_dast is not None else (profile in ("standard", "full", "exposure"))
    if profile in ("easm", "passive"):
        enable_dast = False
    cli_api = getattr(args, "enable_api", None)
    custom_rl = getattr(args, "rate_limit", None)
    custom_c = getattr(args, "concurrency", None)

    # Base CLI authentication headers
    base_auth_headers = {}
    cookie_arg = getattr(args, "cookie", None)
    if cookie_arg:
        base_auth_headers["Cookie"] = cookie_arg.strip()
        print(f"[+] Injected direct session cookie: {cookie_arg[:40]}...")

    headers_arg = getattr(args, "custom_headers", None)
    if headers_arg:
        for h_str in headers_arg:
            if ":" in h_str:
                hk, hv = h_str.split(":", 1)
                base_auth_headers[hk.strip()] = hv.strip()
                print(f"[+] Injected custom header: {hk.strip()}")

    totp_arg = getattr(args, "totp_secret", None)
    totp_secret = os.environ.get("TARGET_TOTP_SECRET") if totp_arg == "AUTO" else (totp_arg.strip() if totp_arg else None)

    from models.domain import validate_domain
    from agents.orchestrator import AutonomousSecurityOrchestrator
    orchestrator = AutonomousSecurityOrchestrator(llm_client=client)

    # =========================================================================
    # MULTI-TARGET FLEET EXECUTION (PORT & SESSION ISOLATION PER TARGET)
    # =========================================================================
    if len(target_queue) > 1:
        print("\n" + "=" * 80)
        print(f"[+] Autonomous Multi-Target Fleet Mode: Initializing {len(target_queue)} isolated targets")
        print("=" * 80 + "\n")

        for idx, t_info in enumerate(target_queue, 1):
            t_url = t_info["url"]
            parsed_u = urlparse(t_url)
            t_host = parsed_u.hostname or "assessment_project"
            t_domain = validate_domain(project_name if project_name else t_host)

            # Per-target credentials (e.g. admin:password or user@domain:pass)
            t_raw_creds = t_info.get("credentials") or getattr(args, "credentials", None)
            t_parsed_creds = None
            if t_raw_creds:
                parts = t_raw_creds.split(":")
                if len(parts) >= 3:
                    t_parsed_creds = {
                        "user": parts[0].strip(),
                        "username": parts[0].strip(),
                        "pass": parts[1].strip(),
                        "password": parts[1].strip(),
                        "totp_secret": parts[2].strip()
                    }
                elif len(parts) == 2:
                    t_parsed_creds = {
                        "user": parts[0].strip(),
                        "username": parts[0].strip(),
                        "pass": parts[1].strip(),
                        "password": parts[1].strip()
                    }
                else:
                    t_parsed_creds = {"user": parts[0].strip(), "username": parts[0].strip(), "pass": "", "password": ""}

            if totp_secret and t_parsed_creds:
                t_parsed_creds["totp_secret"] = totp_secret

            # Per-target secondary credentials (Role B for BOLA)
            t_raw_creds2 = t_info.get("credentials2") or getattr(args, "credentials2", None)
            t_auth_headers2 = {}
            if t_raw_creds2:
                if ":" in t_raw_creds2:
                    parts2 = t_raw_creds2.split(":", 1)
                elif t_raw_creds2.startswith("eyJ") or "bearer" in t_raw_creds2.lower():
                    token_val = t_raw_creds2 if t_raw_creds2.lower().startswith("bearer ") else f"Bearer {t_raw_creds2}"
                    t_auth_headers2["Authorization"] = token_val
                elif "=" in t_raw_creds2:
                    t_auth_headers2["Cookie"] = t_raw_creds2.strip()

            t_spec = t_info.get("api_spec") or getattr(args, "api_spec", None)
            t_auth_headers = dict(base_auth_headers)

            print("\n" + "-" * 80)
            print(f"[*] [{idx}/{len(target_queue)}] Starting Isolated Assessment: {t_url}")
            if t_parsed_creds:
                print(f"    Credentials : User='{t_parsed_creds['username']}'")
            if t_spec:
                print(f"    API Spec    : {t_spec}")
            print("-" * 80 + "\n")

            # Pre-flight Target Liveness Probe
            is_alive, probe_msg = await check_target_liveness(t_url, proxy=proxy, timeout=3.5)
            if not is_alive:
                print(f"[!] [Fleet] Target {t_url} is UNREACHABLE ({probe_msg}). Skipping assessment to prevent fuzzer timeout accumulation.\n")
                logger.warning(f"[Fleet] Target {t_url} is unreachable ({probe_msg}). Skipping.")
                continue

            try:
                await orchestrator.execute_mission(
                    target_domain=t_domain,
                    profile=profile,
                    proxy=proxy,
                    enable_vuln_scan=False if profile in ("easm", "passive") else (enable_cve or enable_dast),
                    enable_cve_scan=enable_cve,
                    enable_dast=enable_dast,
                    enable_api=cli_api,
                    rate_limit=custom_rl,
                    concurrency=custom_c,
                    enable_burp_dast=enable_burp,
                    enable_burp_mcp=enable_burp_mcp,
                    enable_hexstrike=getattr(args, "quick", False),
                    target_subdomains=[t_domain],
                    credentials=t_parsed_creds,
                    seed_url=t_url,
                    interactive_login=getattr(args, "interactive_login", False) or getattr(args, "headed", False),
                    auto_register=getattr(args, "auto_register", False),
                    auth_headers=t_auth_headers,
                    auth_headers2=t_auth_headers2,
                    custom_oast_url=getattr(args, "oast_url", None),
                    oast_port=getattr(args, "oast_port", 8888),
                    api_spec=t_spec,
                    enable_dast_server=enable_dast,
                )
            except Exception as target_exc:
                logger.error(f"[Fleet] Assessment failed for target {t_url}: {target_exc}", exc_info=True)

        # Consolidate fleet outputs into master fleet summary
        try:
            from core.fleet_aggregator import aggregate_fleet_reports
            aggregate_fleet_reports(target_queue, config.output_dir)
        except Exception as agg_exc:
            logger.debug(f"[Fleet Aggregator] Notice: {agg_exc}")

        return

    # =========================================================================
    # SINGLE TARGET MISSION OR DOMAIN-LEVEL DISCOVERY
    # =========================================================================
    seed_url = None
    parsed_credentials = None
    target_spec = getattr(args, "api_spec", None)

    if target_queue:
        single = target_queue[0]
        seed_url = single["url"]
        parsed_u = urlparse(seed_url)
        t_host = parsed_u.hostname or "assessment_project"
        target_domain = validate_domain(project_name if project_name else t_host)
        import re as _re
        is_ip_or_local = t_host in ("localhost", "127.0.0.1") or bool(_re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", t_host))
        is_domain_mode = getattr(args, "domain", None) is not None or (not is_ip_or_local and not parsed_u.port and parsed_u.path in ("", "/"))
        if is_domain_mode:
            custom_subdomains = None
            print(f"[+] Domain Reconnaissance Mode for '{target_domain}'. Activating Subfinder & EASM pipeline.")
        else:
            custom_subdomains = [target_domain]
            print(f"[+] Single Target Mode: '{seed_url}'. Isolated port assessment initialized.")
        raw_creds = single.get("credentials") or getattr(args, "credentials", None)
        raw_creds2 = single.get("credentials2") or getattr(args, "credentials2", None)
        target_spec = single.get("api_spec") or target_spec
    else:
        target_domain = validate_domain(project_name if project_name else raw_target)
        custom_subdomains = None
        raw_creds = getattr(args, "credentials", None)
        raw_creds2 = getattr(args, "credentials2", None)

    if raw_creds:
        parts = raw_creds.split(":")
        if len(parts) >= 3:
            parsed_credentials = {
                "user": parts[0].strip(),
                "username": parts[0].strip(),
                "pass": parts[1].strip(),
                "password": parts[1].strip(),
                "totp_secret": parts[2].strip()
            }
            print(f"[+] Loaded user-supplied credentials with TOTP secret: User='{parsed_credentials['user']}'")
        elif len(parts) == 2:
            parsed_credentials = {
                "user": parts[0].strip(),
                "username": parts[0].strip(),
                "pass": parts[1].strip(),
                "password": parts[1].strip()
            }
            print(f"[+] Loaded user-supplied credentials for form authentication: User='{parsed_credentials['user']}'")
        else:
            parsed_credentials = {"user": parts[0].strip(), "username": parts[0].strip(), "pass": "", "password": ""}
            print(f"[+] Loaded user-supplied username: User='{parsed_credentials['user']}'")

    if totp_secret and parsed_credentials:
        parsed_credentials["totp_secret"] = totp_secret

    auth_headers2 = {}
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

    if seed_url:
        is_alive, probe_msg = await check_target_liveness(seed_url, proxy=proxy, timeout=3.5)
        if not is_alive and "404" in probe_msg:
            print(f"\n[!] WARNING: Target URL '{seed_url}' redirected to 404 Not Found inside proxy ({probe_msg}).\n")

    await orchestrator.execute_mission(
        target_domain=target_domain,
        profile=profile,
        proxy=proxy,
        enable_vuln_scan=False if profile in ("easm", "passive") else (enable_cve or enable_dast),
        enable_cve_scan=enable_cve,
        enable_dast=enable_dast,
        enable_api=cli_api,
        rate_limit=custom_rl,
        concurrency=custom_c,
        enable_burp_dast=enable_burp,
        enable_burp_mcp=enable_burp_mcp,
        enable_hexstrike=getattr(args, "quick", False),
        target_subdomains=custom_subdomains,
        credentials=parsed_credentials,
        seed_url=seed_url,
        interactive_login=getattr(args, "interactive_login", False) or getattr(args, "headed", False),
        auto_register=getattr(args, "auto_register", False),
        auth_headers=base_auth_headers,
        auth_headers2=auth_headers2,
        custom_oast_url=getattr(args, "oast_url", None),
        oast_port=getattr(args, "oast_port", 8888),
        api_spec=target_spec,
        enable_dast_server=enable_dast,
    )



def main():
    if sys.platform == "win32":
        # Cleanly suppress benign Windows asyncio proactor pipe garbage collection tracebacks on exit
        import warnings
        warnings.filterwarnings("ignore", category=ResourceWarning)
        try:
            from asyncio.proactor_events import _ProactorBasePipeTransport
            def _silenced_pipe_del(self):
                try:
                    if hasattr(self, "_sock") and self._sock is not None:
                        self._sock.close()
                except Exception:
                    pass
            _ProactorBasePipeTransport.__del__ = _silenced_pipe_del
        except Exception:
            pass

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