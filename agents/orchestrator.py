import asyncio
import json
import logging
import time
import uuid
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

from agent_framework import BaseChatClient
from config import config
from server.events import event_bus

# Core Engines & Memory
from core.harness import SafetyGovernanceHarness
from core.blackboard import global_blackboard
from core.graph_engine import AttackSurfaceKnowledgeGraph
from core.compressor import ContextCompressor
from core.chaining_engine import AttackPathChainingEngine
from services.html_reporter import HTMLReporter

# Integrated AI Engines (Brainstorm, Nuclei-API, HexStrike)
from core.brainstorm_fuzzer import BrainstormAIFuzzer
from core.hexstrike_decision_engine import HexStrikeDecisionEngine

from core.attack_blackboard import AttackBlackboard
from core.hypothesis_engine import HypothesisReasoningEngine, SecurityHypothesis
from core.form_synthesizer import FormSynthesizer

# Specialist Agents
from agents.researcher_agent import create_researcher_agent
from agents.subdomain_agent import create_subdomain_agent
from agents.live_url_agent import create_live_url_agent
from agents.browser_agent import create_browser_agent
from agents.burp_agent import create_burp_agent
from agents.vuln_agent import create_vuln_agent
from agents.report_agent import create_report_agent
from agents.auto_patch_agent import create_auto_patch_agent

# Tool Runners
from tools.subdomain_tools import discover_subdomains_raw
from tools.uncover_tools import discover_uncover_raw
from tools.http_tools import discover_live_urls_raw
from tools.dns_tools import discover_dns_raw
from tools.port_tools import discover_ports_raw
from tools.tls_tools import discover_tls_raw
from tools.nuclei_tools import detect_technologies_raw, run_nuclei_vulnerability_scan_raw, run_nuclei_dast_suite_raw
from tools.crawl_tools import crawl_endpoints_raw
from tools.urlfinder_tools import discover_urls_passive_raw
from tools.search_tools import search_cve_advisories, search_web, parse_tech_and_version
from tools.ffuf_tools import run_ffuf_content_discovery
from tools.arjun_tools import run_arjun_parameter_discovery
from tools.dalfox_tools import run_dalfox_xss_scan
from tools.sqlmap_tools import run_sqlmap_smart_verification
from tools.vespasian_tools import reconstruct_api_schema_from_har

# Models & Correlation
from models.domain import validate_domain
from models.observation import (
    SubdomainObservation,
    HTTPObservation,
    DNSObservation,
    PortObservation,
    TechnologyObservation,
    EndpointObservation,
)
from correlation.asset_correlator import AssetCorrelator
from services.inventory_store import InventoryStore
from services.html_reporter import HTMLReporter

logger = logging.getLogger("ai_asset_discovery.agents.orchestrator")


class AutonomousSecurityOrchestrator:
    """
    Master Strategic Architect & Swarm Orchestrator.
    Manages 8-pillar security missions, stigmergic blackboard coordination,
    HexStrike adaptive strategy optimization, Brainstorm AI predictive fuzzing,
    AI Nuclei template synthesis, and attack-path chaining.
    """

    def __init__(self, llm_client: BaseChatClient):
        self.client = llm_client
        self.store = InventoryStore()
        self.harness = SafetyGovernanceHarness()
        
        # Initialize Multi-Domain Specialist Agents
        self.researcher_agent = create_researcher_agent(llm_client)
        self.subdomain_agent = create_subdomain_agent(llm_client)
        self.live_url_agent = create_live_url_agent(llm_client)
        self.browser_agent = create_browser_agent(llm_client)
        self.burp_agent = create_burp_agent(llm_client)
        self.vuln_agent = create_vuln_agent(llm_client)
        self.report_agent = create_report_agent(llm_client)
        self.auto_patch_agent = create_auto_patch_agent(llm_client)

    async def execute_mission(
        self,
        target_domain: str,
        profile: str = "standard",
        proxy: Optional[str] = None,
        enable_vuln_scan: bool = True,
        enable_cve_scan: bool = True,
        enable_dast: bool = True,
        enable_api: Optional[bool] = None,
        rate_limit: Optional[int] = None,
        concurrency: Optional[int] = None,
        enable_burp_dast: bool = False,
        enable_burp_mcp: bool = True,
        secondary_credentials: Optional[Dict[str, str]] = None,
        enable_browser_spa: bool = True,
        enable_brainstorm_fuzzing: bool = True,
        enable_ai_nuclei_synthesis: bool = False,
        enable_hexstrike: bool = False,
        target_subdomains: Optional[List[str]] = None,
        credentials: Optional[Dict[str, str]] = None,
        seed_url: Optional[str] = None,
        interactive_login: bool = False,
        auto_register: bool = False,
        auth_headers: Optional[Dict[str, str]] = None,
        auth_headers2: Optional[Dict[str, str]] = None,
        custom_oast_url: Optional[str] = None,
        oast_port: int = 8888,
        api_spec: Optional[str] = None,
        enable_hitl_gates: bool = False,
        hitl_callback: Optional[Any] = None,
        enable_dast_server: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute a full-spectrum autonomous security assessment mission with optional HITL decision gates.
        Supports automated authentication handoff (interactive login or direct headers/cookies).
        """
        clean_domain = validate_domain(target_domain)
        self.harness.add_scope(clean_domain)
        target_host = clean_domain.split(":")[0].lower()
        from services.burp_mcp_client import burp_mcp_client
        burp_mcp_client.set_authorized_scope([target_host, clean_domain, "192.168.200.129"])

        # Normalize UI playbook profile IDs to internal orchestrator profile modes
        profile_clean = (profile or "standard").lower().strip()
        if profile_clean in ("full_web_api_pentest", "full"):
            profile = "full"
            enable_vuln_scan = True
            enable_cve_scan = True
            enable_dast = True
            if enable_api is None:
                enable_api = True
        elif profile_clean == "dast_deep":
            profile = "standard"
            enable_dast = True
            enable_vuln_scan = True
        elif profile_clean == "api_pentest":
            profile = "standard"
            enable_dast = True
            enable_vuln_scan = True
            if enable_api is None:
                enable_api = True
        elif profile_clean in ("easm_recon", "passive"):
            profile = "passive"
            enable_dast = False
            enable_burp_mcp = False
            enable_burp_dast = False
            enable_vuln_scan = False
            enable_browser_spa = False
            enable_brainstorm_fuzzing = False
            enable_ai_nuclei_synthesis = False
        elif profile_clean in ("easm", "easm_full"):
            profile = "easm"
            enable_cve_scan = True
            enable_vuln_scan = False
            enable_dast = False
            enable_browser_spa = False
            enable_brainstorm_fuzzing = False
            enable_burp_mcp = False
            enable_burp_dast = False
            enable_ai_nuclei_synthesis = False
        else:
            profile = profile_clean

        if enable_dast:
            enable_dast_server = True
            if enable_api is None:
                enable_api = True

        if target_subdomains:
            import urllib.parse
            for item in target_subdomains:
                clean_item = item.strip()
                if not clean_item or clean_item.startswith("#"):
                    continue
                if "://" in clean_item:
                    try:
                        p_host = urllib.parse.urlparse(clean_item).hostname
                        if p_host:
                            self.harness.add_scope(p_host)
                    except Exception:
                        pass
                else:
                    host_part = clean_item.split("/")[0].split(":")[0]
                    if host_part:
                        self.harness.add_scope(host_part)
        run_id = f"mission_{clean_domain}_{int(time.time())}"
        start_time = time.time()
        active_auth_headers = dict(auth_headers or {})
        active_auth_headers2 = dict(auth_headers2 or {})
        oast_instance = None

        # Check if target is a private / local network target (e.g. lab environment, Metasploitable)
        # and adjust default concurrency and rate limit to avoid overwhelming legacy or single-threaded servers
        import ipaddress
        is_private_target = False
        try:
            target_ip = ipaddress.ip_address(clean_domain)
            is_private_target = target_ip.is_private or target_ip.is_loopback
        except ValueError:
            if clean_domain.lower() in ("localhost", "127.0.0.1"):
                is_private_target = True

        default_scheme = "http" if is_private_target else "https"
        canonical_fallback = f"{default_scheme}://{clean_domain}"

        if is_private_target:
            if concurrency is None:
                concurrency = 8
            if rate_limit is None:
                rate_limit = 40
            logger.info(f"Local/Private network target detected ({clean_domain}). Adjusted concurrency={concurrency}, rate_limit={rate_limit} to preserve target server stability.")

        # Determine application scope prefix if user provided a specific path URL (e.g. /dvwa/)
        app_scope_prefix = None
        app_tag = ""
        if not seed_url and ("/" in target_domain or "." in target_domain):
            raw_t = target_domain.strip()
            if not raw_t.startswith("http://") and not raw_t.startswith("https://"):
                seed_url = f"http://{raw_t}" if is_private_target else f"https://{raw_t}"
            else:
                seed_url = raw_t

        if seed_url:
            from urllib.parse import urlparse
            p_seed = urlparse(seed_url)
            # Normalize trailing slash for directory paths (e.g. /VulnerableApp -> /VulnerableApp/)
            if p_seed.path and not p_seed.path.endswith("/"):
                last_seg = p_seed.path.split("/")[-1]
                if "." not in last_seg:
                    seed_url = seed_url + "/"
                    p_seed = urlparse(seed_url)

            # Pre-flight Terminal Redirect & Soft-404 verification for user-supplied seed URL
            seed_is_valid = True
            try:
                from core.redirect_resolver import RedirectResolver
                seed_term = await asyncio.to_thread(
                    RedirectResolver.resolve_terminal_response,
                    seed_url,
                    proxy=proxy,
                    headers=active_auth_headers,
                )
                if seed_term.is_404_redirect or seed_term.terminal_status == 404 or seed_term.is_soft_404:
                    seed_is_valid = False
                    event_bus.emit("terminal_log", {
                        "line": f"\x1b[33m[!] [Target Redirection Warning] Seed URL '{seed_url}' redirected to 404 Not Found inside proxy ({seed_term.reason}). Marking path as invalid.\x1b[0m"
                    })
                    logger.warning(f"[Orchestrator] Seed URL {seed_url} redirected to 404 inside proxy: {seed_term.reason}")
                elif seed_term.is_valid and seed_term.terminal_url and seed_term.terminal_url != seed_url:
                    # Upstream redirected to canonical in-app path (e.g. trailing slash or dashboard)
                    logger.info(f"[Orchestrator] Promoting seed_url to canonical terminal path: {seed_term.terminal_url}")
                    seed_url = seed_term.terminal_url
                    p_seed = urlparse(seed_url)
            except Exception as st_err:
                logger.debug(f"[Orchestrator] Seed redirect resolution notice: {st_err}")
            if p_seed.hostname:
                self.harness.add_scope(p_seed.hostname)
                burp_mcp_client.set_authorized_scope([p_seed.hostname])
            if p_seed.netloc:
                self.harness.add_scope(p_seed.netloc)
                burp_mcp_client.set_authorized_scope([p_seed.netloc])
            p = p_seed
            if p.path and p.path not in ("/", ""):
                last_seg = p.path.split("/")[-1] if "/" in p.path else p.path
                if "." in last_seg and not last_seg.startswith("."):
                    # Seed is a specific file endpoint (e.g. /dashboard.html, /index.php). Extract parent dir.
                    dir_part = p.path.rsplit("/", 1)[0].rstrip("/")
                else:
                    dir_part = p.path.rstrip("/")

                if dir_part and dir_part not in ("/", ""):
                    app_scope_prefix = f"{p.scheme}://{p.netloc}{dir_part}/"
                    clean_tag = dir_part.strip("/").split("/")[0]
                    if clean_tag:
                        app_tag = f"port_{p.port}_{clean_tag}" if p.port else clean_tag
                    logger.info(f"Target scoped strictly to application directory path: {app_scope_prefix}")
                else:
                    app_scope_prefix = f"{p.scheme}://{p.netloc}/"
                    app_tag = f"port_{p.port}" if p.port else ""
                    logger.info(f"Target scoped to full domain root: {app_scope_prefix}")
            else:
                app_scope_prefix = f"{p.scheme}://{p.netloc}/"
                app_tag = f"port_{p.port}" if p.port else ""
                logger.info(f"Target scoped to host root: {app_scope_prefix}")

        target_output_dir = f"{clean_domain}/{app_tag}" if app_tag else clean_domain

        # Auto-attach Burp Proxy History Synchronizer if proxy or Burp integration is active
        proxy_sync_daemon = None
        if proxy or enable_burp_mcp or enable_burp_dast:
            try:
                from core.proxy_sync import BurpProxySyncDaemon
                proxy_sync_daemon = BurpProxySyncDaemon(poll_interval=8.0)
                proxy_sync_daemon.start()
                logger.info("[Orchestrator] Active Burp Proxy History Sync Daemon attached.")
            except Exception as pe:
                logger.debug(f"[Orchestrator] Proxy sync daemon attachment notice: {pe}")

        # =========================================================================
        # AUTONOMOUS CREDENTIAL HARVESTING & API REGISTRATION ENGINE
        # =========================================================================
        login_target = seed_url
        if not login_target and target_subdomains:
            for item in target_subdomains:
                s_item = item.strip()
                if s_item.startswith("http://") or s_item.startswith("https://"):
                    login_target = s_item
                    break
        if not login_target:
            if "." in clean_domain or clean_domain in ("localhost", "127.0.0.1"):
                login_target = canonical_fallback

        # Guard against invalid dummy hostnames (e.g. "http://urls", "http://assessment_project")
        is_valid_probe_target = False
        if login_target:
            try:
                import urllib.parse
                lt_parsed = urllib.parse.urlparse(login_target)
                lt_host = lt_parsed.hostname or ""
                if lt_parsed.scheme in ("http", "https") and (
                    "." in lt_host or lt_host in ("localhost", "127.0.0.1")
                ):
                    is_valid_probe_target = True
            except Exception:
                is_valid_probe_target = False

        # =========================================================================
        # PHASE 4: PRE-AUTHENTICATION CONTENT & API SPEC DISCOVERY (DIRSEARCH)
        # =========================================================================
        # For domain-level reconnaissance without specific app path, defer dirsearch to post-HTTPX
        from urllib.parse import urlparse
        is_domain_recon_mode = target_subdomains is None and (not seed_url or urlparse(seed_url).path in ("", "/"))
        if profile not in ("easm", "passive") and is_valid_probe_target and not is_domain_recon_mode:
            try:
                from tools.dirsearch_tool import dirsearch_tool
                event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Pre-Auth Discovery] Probing sensitive paths & API specs via dirsearch on {login_target}...\x1b[0m"})
                preauth_res = await asyncio.to_thread(
                    dirsearch_tool.run_preauth_discovery,
                    target_url=login_target,
                    max_rate=20,
                    threads=8,
                    timeout=90,
                    proxy=proxy,
                )
                if preauth_res:
                    if preauth_res.get("discovered_endpoints"):
                        discovered_endpoints.extend(preauth_res["discovered_endpoints"])
                    if preauth_res.get("api_specs"):
                        if not api_spec:
                            api_spec = preauth_res["api_specs"][0]
                            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Pre-Auth Discovery] Discovered API Spec: {api_spec}\x1b[0m"})
                    if preauth_res.get("sensitive_hits"):
                        for sh in preauth_res["sensitive_hits"]:
                            findings.append(sh)
                            graph.add_finding(f"target:{clean_domain}", sh.get("name", "info_disc"), f"[EXPOSURE] {sh.get('name')}", sh.get("severity", "HIGH"), details=sh)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[🚨 PRE-AUTH EXPOSURE CONFIRMED] {sh.get('name')} | URL: {sh.get('matched_at')}\x1b[0m"})
            except Exception as preauth_err:
                logger.debug(f"Pre-auth dirsearch notice: {preauth_err}")

        # 1. Autonomous REST API Auth & Self-Registration (e.g. VAmPI, JWT APIs)
        # Probe candidate API login/register endpoints when API mode is active, credentials are provided, or hinted by target/spec
        preliminary_api_mode = enable_api if enable_api is not None else bool(
            credentials or api_spec or (seed_url and any(pfx in urlparse(seed_url).path.lower() for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/v3", "/swagger", "/openapi")))
        )
        if profile not in ("easm", "passive") and is_valid_probe_target and not active_auth_headers.get("Authorization") and preliminary_api_mode:
            try:
                from core.api_auth_engine import APIAuthEngine
                api_engine = APIAuthEngine(login_target)
                api_res = await asyncio.to_thread(api_engine.auto_discover_and_authenticate, credentials=credentials)
                if api_res.get("is_authenticated") and api_res.get("auth_headers"):
                    active_auth_headers.update(api_res["auth_headers"])
                    token_snippet = (api_res.get("token") or "")[:25]
                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [API Auth Engine] Autonomously registered and acquired JWT: {token_snippet}...\x1b[0m"})
                    logger.info(f"[+] [API Auth Engine] Autonomously acquired JWT token for: {login_target}")
            except Exception as api_err:
                logger.debug(f"API auth probe notice: {api_err}")

        # 2. Autonomous Response & Debug Credential Harvester (e.g. Mutillidae accounts.txt, _debug)
        # Note: Platform-discovered credentials are held strictly for reporting as security findings;
        # they are NOT used to login or re-run discovery (enforcing strict binary auth: user-supplied vs blackbox).
        harvested_creds_found = []
        if profile not in ("easm", "passive") and is_valid_probe_target and not credentials and not active_auth_headers.get("Authorization"):
            try:
                from core.credential_harvester import CredentialHarvester
                harvested = await asyncio.to_thread(CredentialHarvester.check_wellknown_credential_files, login_target)
                if harvested:
                    harvested_creds_found = harvested
                    event_bus.emit("terminal_log", {"line": f"\x1b[31m[+] [Credential Harvester] Discovered {len(harvested)} exposed credential entries in {harvested[0].get('source')} — logged as finding.\x1b[0m"})
                    logger.info(f"[+] [Credential Harvester] Discovered credentials in {login_target} without mutating auth state.")
            except Exception as h_err:
                logger.debug(f"Credential harvesting notice: {h_err}")

        # Credentials must be explicitly provided by the user via the credentials parameter,
        # interactive_login, or auto_register. No hardcoded defaults are injected.

        if credentials or interactive_login or auto_register:
            if not login_target or not login_target.startswith("http"):
                login_target = seed_url or f"https://{clean_domain}"
            if interactive_login or auto_register:
                action_desc = "Auto-Registration & Login" if auto_register else "Interactive Login"
                event_bus.emit("terminal_log", {"line": f"\x1b[36m[🌐 {action_desc.upper()}] Opening visible Chromium browser for: {login_target}\x1b[0m"})
                from tools.browser_tools import perform_interactive_login
                har_dir = config.output_dir / target_output_dir / "raw"
                har_dir.mkdir(parents=True, exist_ok=True)
                har_file_path = str(har_dir / "session_traffic.har")
                session_data = await perform_interactive_login(
                    login_target,
                    prefill_credentials=credentials,
                    auto_register=auto_register,
                    record_har_path=har_file_path,
                )
            else:
                event_bus.emit("terminal_log", {"line": f"\x1b[36m[⚡ HEADLESS AUTH] Authenticating credentials for: {login_target}...\x1b[0m"})
                from tools.browser_tools import perform_programmatic_login
                session_data = await asyncio.to_thread(perform_programmatic_login, login_target, credentials, active_auth_headers)

            if session_data.get("auth_headers"):
                new_hdrs = dict(session_data["auth_headers"])
                if "Cookie" in active_auth_headers and "Cookie" in new_hdrs:
                    from tools.http_tools import merge_authenticated_cookies
                    new_hdrs["Cookie"] = merge_authenticated_cookies(active_auth_headers["Cookie"], new_hdrs["Cookie"])
                active_auth_headers.update(new_hdrs)
                cookie_count = len(new_hdrs.get("Cookie", "").split(";"))
                is_auth_ok = session_data.get("is_authenticated", True)
                if is_auth_ok:
                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Auth Handoff] Captured verified active session ({cookie_count} cookies). Injecting across all scanners!\x1b[0m"})
                else:
                    event_bus.emit("terminal_log", {"line": f"\x1b[33m[!] [Auth Handoff] Login completed but authentication verification was ambiguous ({cookie_count} cookies).\x1b[0m"})
            elif credentials and not active_auth_headers.get("Authorization"):
                event_bus.emit("terminal_log", {"line": f"\x1b[31m[-] [Auth Handoff] Programmatic HTML login found no forms. Attempting REST API authentication...\x1b[0m"})
                try:
                    from core.api_auth_engine import APIAuthEngine
                    api_engine = APIAuthEngine(login_target)
                    api_res = await asyncio.to_thread(api_engine.auto_discover_and_authenticate, credentials=credentials)
                    if api_res.get("is_authenticated") and api_res.get("auth_headers"):
                        active_auth_headers.update(api_res["auth_headers"])
                        token_snippet = (api_res.get("token") or "")[:25]
                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Auth Handoff] Captured verified JWT token ({token_snippet}...). Injecting across all scanners!\x1b[0m"})
                except Exception as api_fb_err:
                    logger.debug(f"API auth fallback notice: {api_fb_err}")
            if session_data.get("landing_url") and session_data["landing_url"] != login_target:
                seed_url = session_data["landing_url"]

        # Secondary authentication for dual-identity BOLA / BFLA multi-role testing
        if secondary_credentials and not active_auth_headers2:
            try:
                event_bus.emit("terminal_log", {"line": f"\x1b[36m[⚡ HEADLESS AUTH (User B)] Authenticating secondary credentials for: {login_target}...\x1b[0m"})
                from tools.browser_tools import perform_programmatic_login
                sec_session = await asyncio.to_thread(perform_programmatic_login, login_target, secondary_credentials, active_auth_headers2)
                if sec_session.get("auth_headers"):
                    active_auth_headers2.update(sec_session["auth_headers"])
                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Secondary Auth] Captured session for User B ({len(sec_session.get('cookies', []))} cookies).\x1b[0m"})
            except Exception as sec_err:
                logger.debug(f"Secondary auth login note: {sec_err}")

        if credentials and "Authorization" not in active_auth_headers and "authorization" not in active_auth_headers:
            u_str = credentials.get("user") or credentials.get("username")
            p_str = credentials.get("pass") or credentials.get("password")
            if u_str and p_str:
                import base64
                up = f"{u_str}:{p_str}".encode("utf-8")
                active_auth_headers["Authorization"] = f"Basic {base64.b64encode(up).decode('utf-8')}"

            # Vespasian: Auto-infer OpenAPI schema from captured session traffic
            try:
                from tools.vespasian_tools import reconstruct_api_schema_from_har
                api_spec = reconstruct_api_schema_from_har(har_file_path, config.output_dir / target_output_dir)
                if api_spec:
                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Vespasian] Reconstructed OpenAPI 3.0 contract: {api_spec}\x1b[0m"})
            except Exception as v_err:
                logger.debug(f"Vespasian auto-inference notice: {v_err}")

        # Initialize Attack Surface Knowledge Graph & Blackboard
        graph = AttackSurfaceKnowledgeGraph(root_target=clean_domain)
        global_blackboard.clear()

        event_bus.emit(
            "mission_started",
            {
                "run_id": run_id,
                "target": clean_domain,
                "profile": profile,
                "vuln_scan": enable_vuln_scan,
                "burp_dast": enable_burp_dast,
                "browser_spa": enable_browser_spa,
                "brainstorm_fuzzing": enable_brainstorm_fuzzing,
                "ai_nuclei_synthesis": enable_ai_nuclei_synthesis,
                "llm_model": config.ollama_model,
            },
            agent_name="MasterOrchestrator",
        )

        # Emit Initial DAG Topology
        dag_state = {
            "orchestrator": {"status": "running", "label": "Master Orchestrator", "task": "Decomposing Mission Goal & Scoping"},
            "researcher": {"status": "idle", "label": "Threat Intel Researcher", "task": "Awaiting Discovered Technologies"},
            "strategy": {"status": "idle", "label": "HexStrike AI Strategy", "task": "Awaiting Attack Surface Map"},
            "fuzzer": {"status": "idle", "label": "Brainstorm AI Fuzzer", "task": "Awaiting Live Endpoints"},
            "executor": {"status": "idle", "label": "DAST & Tool Executor", "task": "Queued for Scanner Dispatch"},
            "chaining": {"status": "idle", "label": "Attack Path Chaining", "task": "Awaiting Correlated Findings"},
            "reporter": {"status": "idle", "label": "Report Studio", "task": "Awaiting Synthesis"},
        }
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="MasterOrchestrator")
        event_bus.emit("terminal_log", {"line": f"\x1b[36m[+] SEC-AGI 4.0 Autonomous Pentest Swarm Initialized for target: {clean_domain}\x1b[0m", "level": "info"})
        event_bus.emit("terminal_log", {"line": f"[+] Profile: {profile} | LLM: {config.llm_provider} ({config.ollama_model})", "level": "info"})

        logger.info(f"Initiating Master Mission {run_id} for target: {clean_domain} [Profile: {profile}]")
        correlator = AssetCorrelator(root_domain=clean_domain)
        findings: List[Dict[str, Any]] = []
        if harvested_creds_found:
            for hc in harvested_creds_found:
                src_target = hc.get("source_url") or hc.get("path") or ""
                matched_url = urllib.parse.urljoin(login_target, src_target) if src_target else login_target
                findings.append({
                    "name": f"Exposed Sensitive Credentials: {hc.get('source') or hc.get('user')}",
                    "template_id": "credential-file-exposure",
                    "severity": "HIGH",
                    "matched_at": matched_url,
                    "type": "sensitive_exposure",
                    "details": hc,
                    "proof": f"Exposed account credentials discovered: {hc.get('user')}",
                    "triage_status": "NEW",
                })
        research_intel: List[Dict[str, Any]] = []
        custom_synthesized_templates: List[Dict[str, Any]] = []

        def is_host_in_target_scope(h_str: str) -> bool:
            if not h_str:
                return False
            h_clean = h_str.strip().lower()
            if ":" in h_clean:
                h_clean = h_clean.split(":")[0]
            if h_clean == clean_domain.lower() or h_clean.endswith("." + clean_domain.lower()):
                return True
            try:
                allowed, _ = self.harness.is_in_scope(h_clean)
                return bool(allowed)
            except Exception:
                return False

        # =========================================================================
        # PHASE 5 & 6: INITIALIZE CENTRALIZED SESSION AUTHORITY & TARGET LIMITER
        # =========================================================================
        try:
            from core.session_manager import session_manager
            session_manager.initialize_credentials(
                credentials=credentials,
                seed_url=login_target or seed_url,
                initial_headers=active_auth_headers,
            )
            from core.target_limiter import target_limiter
            if rate_limit and rate_limit > 0:
                target_limiter.base_rps = float(min(rate_limit, 25.0))
                target_limiter.current_rps = target_limiter.base_rps
        except Exception as sm_init_err:
            logger.debug(f"SessionManager init notice: {sm_init_err}")

        # =========================================================================
        # PILLAR 1: EASM, SUBDOMAIN DISCOVERY & DNS TOPOLOGY
        # =========================================================================
        dag_state["executor"]["status"] = "running"
        dag_state["executor"]["task"] = "Executing Recon / Domain List Scope Intake"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="EASMSwarm")
        event_bus.emit(
            "agent_thought",
            {"thought": f"Pillar 1: Initiating Scope Mapping for {clean_domain}."},
            agent_name="EASMSwarm",
        )

        import re
        is_ip_or_local = clean_domain in ("localhost", "127.0.0.1") or bool(re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", clean_domain))

        subfinder_hosts = set()
        uncover_hosts = set()

        if target_subdomains:
            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Scope Intake] Loaded {len(target_subdomains)} targets from custom target list (skipping Subfinder).\x1b[0m"})
            discovered_hostnames = []
            import urllib.parse
            for h in target_subdomains:
                s = h.strip()
                if not s or s.startswith("#"):
                    continue
                if "://" in s:
                    parsed = urllib.parse.urlparse(s)
                    host_str = parsed.hostname or (parsed.netloc.split(":")[0] if parsed.netloc else "")
                else:
                    host_str = s.split("/")[0].split(":")[0]
                if host_str and host_str not in discovered_hostnames:
                    discovered_hostnames.append(host_str)
            if ("." in clean_domain or clean_domain in ("localhost", "127.0.0.1")) and clean_domain not in discovered_hostnames:
                discovered_hostnames.insert(0, clean_domain)
        elif is_ip_or_local:
            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Scope Intake] Target is local or IP address ({clean_domain}) — skipping passive subdomain discovery.\x1b[0m"})
            discovered_hostnames = [clean_domain]
        else:
            event_bus.emit("terminal_log", {"line": f"\x1b[33m[*] [EASM] Discovering subdomains and certificate SANs for {clean_domain}...\x1b[0m"})
            subdomain_res = await asyncio.to_thread(discover_subdomains_raw, clean_domain, proxy=proxy)
            uncover_obs = await asyncio.to_thread(discover_uncover_raw, clean_domain, proxy=proxy, root_domain=clean_domain)
            subfinder_hosts = set(item.hostname for item in subdomain_res.subdomains)
            uncover_hosts = set(o.hostname for o in uncover_obs)
            discovered_hostnames = list(set([item.hostname for item in subdomain_res.subdomains] + [o.hostname for o in uncover_obs]))
            if clean_domain not in discovered_hostnames:
                discovered_hostnames.insert(0, clean_domain)

        # Enforce scope on discovered hostnames
        in_scope_hosts = []
        for h in discovered_hostnames:
            allowed, _ = self.harness.is_in_scope(h)
            if allowed:
                in_scope_hosts.append(h)
                graph.add_hostname(h, root_domain=clean_domain)
                global_blackboard.post("hostname", {"hostname": h, "root": clean_domain}, producer="EASMSwarm", weight=1.0)

        sub_obs = []
        for h in in_scope_hosts:
            src = "uncover" if (h in uncover_hosts and h not in subfinder_hosts) else "subfinder"
            sub_obs.append(
                SubdomainObservation(
                    run_id=run_id,
                    source_tool=src,
                    target=clean_domain,
                    hostname=h,
                    root_domain=clean_domain,
                )
            )
        correlator.add_subdomain_observations(sub_obs)

        event_bus.emit(
            "tool_done",
            {"tool": "subfinder", "in_scope_count": len(in_scope_hosts), "hostnames": in_scope_hosts[:15]},
            agent_name="EASMSwarm",
        )

        # DNS Intelligence
        if is_ip_or_local:
            dns_obs = []
        else:
            dns_obs = await asyncio.to_thread(discover_dns_raw, in_scope_hosts, root_domain=clean_domain)
            correlator.add_dns_observations(dns_obs)
            for d in dns_obs:
                if hasattr(d, "record_type") and d.record_type == "A" and d.value:
                    graph.add_ip_resolution(d.hostname, d.value)
                elif hasattr(d, "a_records") and d.a_records:
                    for ip in d.a_records:
                        graph.add_ip_resolution(d.hostname, ip)

        # =========================================================================
        # PILLAR 2: NETWORK PORT & SERVICE AUDITING (Naabu - BEFORE HTTPX)
        # =========================================================================
        httpx_targets: List[str] = []
        discovered_open_ports: List[int] = []

        if seed_url and not is_domain_recon_mode:
            # Specific URL mode: skip port scan entirely because a specific URL/endpoint is targeted
            from urllib.parse import urlparse
            p_seed = urlparse(seed_url)
            port_val = p_seed.port or (443 if p_seed.scheme == "https" else 80)
            discovered_open_ports.append(port_val)
            target_host = p_seed.hostname or clean_domain
            target_hp = f"{target_host}:{p_seed.port}" if p_seed.port else target_host
            httpx_targets = [target_hp]
            graph.add_service(target_host, port_val, scheme=p_seed.scheme or "http")
            event_bus.emit("terminal_log", {
                "line": f"\x1b[36m[*] [PortAssessor] Specific URL mode ({seed_url}). Skipping port scan; targeting {target_hp}.\x1b[0m"
            })
        else:
            httpx_targets = list(in_scope_hosts)
            if seed_url:
                from urllib.parse import urlparse
                p_seed = urlparse(seed_url)
                target_host = p_seed.hostname or clean_domain
                target_hp = f"{target_host}:{p_seed.port}" if p_seed.port else target_host
                if target_hp not in httpx_targets:
                    httpx_targets.insert(0, target_hp)
            if target_subdomains:
                for item in target_subdomains:
                    clean_item = item.strip()
                    if not clean_item or clean_item.startswith("#"):
                        continue
                    if clean_item not in httpx_targets:
                        httpx_targets.append(clean_item)

            if profile in ("standard", "full", "exposure", "easm"):
                port_spec = "top-1000" if profile == "full" else "top-100"
                dag_state["executor"]["task"] = f"Port Auditing on {len(in_scope_hosts)} Hosts (Naabu {port_spec})"
                event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="PortAssessor")
                event_bus.emit(
                    "agent_thought",
                    {"thought": f"Pillar 2: Scanning network perimeter service ports across {len(in_scope_hosts)} hosts with Naabu ({port_spec})."},
                    agent_name="PortAssessor",
                )
                event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Naabu] Fast SYN port scan on {len(in_scope_hosts)} active network hosts ({port_spec})...\x1b[0m"})
                from tools.port_tools import discover_ports_raw
                port_obs = await asyncio.to_thread(discover_ports_raw, in_scope_hosts, ports=port_spec, root_domain=clean_domain, proxy=proxy)
                correlator.add_port_observations(port_obs)
                if hasattr(port_obs, "open_ports") and port_obs.open_ports:
                    for p_item in port_obs.open_ports:
                        target_host = p_item.host or clean_domain
                        p_num = int(p_item.port)
                        if p_num not in discovered_open_ports:
                            discovered_open_ports.append(p_num)
                        graph.add_service(target_host, p_num, scheme="tcp")
                        event_bus.emit("terminal_log", {"line": f"[+] [Naabu] Open port detected: {target_host}:{p_num} ({p_item.protocol})"})
                        # If non-standard port, add subdomain:port to HTTPX probing queue
                        if p_num not in (80, 443):
                            hp_str = f"{target_host}:{p_num}"
                            if hp_str not in httpx_targets:
                                httpx_targets.append(hp_str)

        # =========================================================================
        # PILLAR 3: LIVE HTTP PROBING & SERVICE MAPPING (HTTPX)
        # =========================================================================
        dag_state["executor"]["task"] = f"Probing live web services on {len(httpx_targets)} targets with HTTPX"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="WebDASTSwarm")
        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [HTTPX] Probing live HTTP/HTTPS ports & detecting web technologies across {len(httpx_targets)} endpoints...\x1b[0m"})
        event_bus.emit(
            "agent_thought",
            {"thought": f"Pillar 3: Probing live web services and technologies across {len(httpx_targets)} endpoints."},
            agent_name="WebDASTSwarm",
        )

        http_res = await asyncio.to_thread(discover_live_urls_raw, httpx_targets, root_domain=clean_domain, proxy=proxy, headers=active_auth_headers)
        if hasattr(http_res, "assets"):
            http_assets = http_res.assets
        elif isinstance(http_res, list):
            http_assets = http_res
        else:
            http_assets = []

        http_obs = []
        for a in http_assets:
            if isinstance(a, HTTPObservation):
                http_obs.append(a)
            elif isinstance(a, dict):
                http_obs.append(HTTPObservation(
                    run_id=run_id,
                    source_tool="httpx",
                    target=clean_domain,
                    url=a.get("url") or (a.get("urls", [None])[0] if a.get("urls") else f"https://{a.get('hostname', clean_domain)}"),
                    host=a.get("host") or a.get("hostname", clean_domain),
                    scheme=a.get("scheme", "https"),
                    port=a.get("port"),
                    status_code=a.get("status_code"),
                    title=a.get("title"),
                    webserver=a.get("webserver") or a.get("server"),
                    content_type=a.get("content_type"),
                    response_time=a.get("response_time"),
                    ip_addresses=a.get("ips", []),
                    technologies=a.get("technologies") or a.get("tech") or [],
                ))
            else:
                urls = getattr(a, "urls", [])
                h_cand = getattr(a, "host", None) or getattr(a, "hostname", None)
                hostname = h_cand if isinstance(h_cand, str) and h_cand else clean_domain
                u_cand = getattr(a, "url", None)
                first_url = urls[0] if (urls and isinstance(urls[0], str)) else (u_cand if isinstance(u_cand, str) and u_cand else f"https://{hostname}")
                http_obs.append(HTTPObservation(
                    run_id=run_id,
                    source_tool="httpx",
                    target=clean_domain,
                    url=first_url,
                    host=hostname,
                    scheme=getattr(a, "scheme", "https"),
                    port=getattr(a, "port", None),
                    status_code=getattr(a, "status_code", None),
                    title=getattr(a, "title", None),
                    webserver=getattr(a, "webserver", None),
                    content_type=getattr(a, "content_type", None),
                    response_time=getattr(a, "response_time", None),
                    ip_addresses=getattr(a, "ips", []),
                    technologies=getattr(a, "technologies", None) or getattr(a, "tech", []) or [],
                ))
        correlator.add_http_observations(http_obs)

        live_urls = [obs.url for obs in http_obs if obs.url]
        if target_subdomains:
            for item in target_subdomains:
                u = item.strip()
                if u.startswith("http://") or u.startswith("https://"):
                    from urllib.parse import urlparse
                    if is_host_in_target_scope(urlparse(u).hostname or "") and u not in live_urls:
                        live_urls.append(u)
        if seed_url:
            from urllib.parse import urlparse
            p = urlparse(seed_url)
            # Protocol Auto-Negotiation: If HTTPX verified HTTPS is live for this host, upgrade seed_url
            if p.scheme == "http":
                https_alive = next((u for u in live_urls if u.startswith("https://") and (urlparse(u).hostname == p.hostname or urlparse(u).netloc == p.netloc)), None)
                if https_alive:
                    seed_url = seed_url.replace("http://", "https://", 1)
                    p = urlparse(seed_url)
                    logger.info(f"[Orchestrator] Protocol Promotion: Upgraded seed_url from HTTP to verified HTTPS: {seed_url}")
            if p.path and not p.path.endswith("/") and "." not in p.path.split("/")[-1]:
                seed_url = seed_url + "/"
                p = urlparse(seed_url)

            root_origin = f"{p.scheme}://{p.netloc}/"
            if seed_is_valid:
                if seed_url not in live_urls:
                    live_urls.insert(0, seed_url)

            if p.path and p.path not in ("/", ""):
                last_seg = p.path.split("/")[-1] if "/" in p.path else p.path
                if "." in last_seg and not last_seg.startswith("."):
                    dir_part = p.path.rsplit("/", 1)[0].rstrip("/")
                else:
                    dir_part = p.path.rstrip("/")
                if dir_part and dir_part not in ("/", ""):
                    base_dir = f"{p.scheme}://{p.netloc}{dir_part}/"
                    index_url = f"{p.scheme}://{p.netloc}{dir_part}/index.php"
                    for u_cand in (base_dir, index_url):
                        if u_cand not in live_urls:
                            live_urls.insert(0, u_cand)

            # Only append root_origin if not strictly scoped to a sub-application path
            if not app_scope_prefix or app_scope_prefix.rstrip("/") == root_origin.rstrip("/"):
                if root_origin not in live_urls:
                    live_urls.append(root_origin)

            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Seed URLs Injected] Priority app endpoints seeded for crawling: {seed_url}\x1b[0m"})

        if app_scope_prefix:
            scoped_live_urls = [u for u in live_urls if u.startswith(app_scope_prefix) or u == seed_url]
            if scoped_live_urls:
                live_urls = scoped_live_urls

        discovered_technologies = list(set(
            [t for obs in http_obs for t in (obs.technologies or [])] +
            [obs.webserver for obs in http_obs if obs.webserver]
        ))

        for obs in http_obs:
            if obs.url and obs.port:
                graph.add_service(obs.host, obs.port, scheme=obs.scheme, technologies=obs.technologies)
                global_blackboard.post("live_service", {"url": obs.url, "tech": obs.technologies}, producer="WebDASTSwarm", weight=2.0)

        event_bus.emit("terminal_log", {"line": f"[+] Identified {len(live_urls)} live web endpoints. Technologies: {', '.join(discovered_technologies[:6]) or 'Standard HTTP'}"})

        # Incremental Asset Persistence for Live UI Updates
        partial_assets = correlator.get_canonical_assets()
        if partial_assets:
            self.store.save_inventory(target_output_dir, partial_assets)
            if target_output_dir != clean_domain:
                self.store.save_inventory(clean_domain, partial_assets)
        event_bus.emit(
            "tool_done",
            {"tool": "httpx", "live_count": len(live_urls), "asset_count": len(partial_assets), "live_urls": live_urls[:15]},
            agent_name="WebDASTSwarm",
        )

        # =========================================================================
        # TLSX: SSL/TLS CERTIFICATE & CIPHER EVALUATION
        # =========================================================================
        tls_targets = [obs.host for obs in http_obs if obs.scheme == "https"]
        if tls_targets:
            try:
                tls_obs = discover_tls_raw(tls_targets[:5])
                for t in tls_obs:
                    if getattr(t, "subject_cn", None):
                        event_bus.emit("terminal_log", {"line": f"[+] [TLSX] Certificate CN: {t.subject_cn} (SANs: {len(getattr(t, 'san_domains', []))})"})
            except Exception as tls_err:
                logger.debug(f"TLSX probe error: {tls_err}")

        # =========================================================================
        # STAGE 2 TRACK A: INFRASTRUCTURE & NON-WEB SERVICE EXPLOITATION
        # =========================================================================
        if enable_vuln_scan and enable_cve_scan and discovered_open_ports and not seed_url:
            dag_state["executor"]["task"] = "Track A: Auditing Infrastructure & Non-Web Open Ports"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="PortAssessor")
            infra_hypotheses = HypothesisReasoningEngine.generate_infrastructure_hypotheses(
                target_host=clean_domain,
                open_ports=discovered_open_ports,
            )
            if infra_hypotheses:
                event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Stage 2 Track A: Infrastructure] Formulated {len(infra_hypotheses)} targeted hypotheses for open services...\x1b[0m"})
                for hyp in infra_hypotheses:
                    event_bus.emit("terminal_log", {"line": f"    -> [{hyp.vulnerability_class}] {hyp.rationale} ({hyp.target})"})
                    tags = hyp.tool_args.get("tags", "").split(",") if hyp.tool_args.get("tags") else None
                    t_filter = hyp.tool_args.get("template_filter")
                    t_ids = [t_filter] if t_filter else None
                    try:
                        net_tpl_dir = str(Path.home() / "nuclei-templates" / "network")
                        infra_res = run_nuclei_vulnerability_scan_raw(
                            [hyp.target],
                            root_domain=target_output_dir,
                            severities=["low", "medium", "high", "critical"],
                            tags=tags,
                            templates=[net_tpl_dir] if Path(net_tpl_dir).exists() else None,
                            template_ids=t_ids,
                            proxy=proxy,
                            dast=False,
                            timeout=35,
                            concurrency=concurrency,
                            rate_limit=rate_limit,
                        )
                        if infra_res:
                            for f in infra_res:
                                findings.append(f)
                                graph.add_finding(f"target:{clean_domain}", f.get("template_id", "infra"), f"[INFRA] {f.get('name', 'Vulnerability')}", f.get("severity", "HIGH"), cve_ids=f.get("cve_ids", []), details=f)
                                event_bus.emit("terminal_log", {"line": f"\x1b[31m[🚨 INFRASTRUCTURE VULNERABILITY CONFIRMED] {f.get('name')} | Severity: {f.get('severity')} | Target: {hyp.target}\x1b[0m"})
                    except Exception as infra_err:
                        logger.debug(f"Track A probe error on {hyp.target}: {infra_err}")

        # =========================================================================
        # PILLAR 2.5: HEXSTRIKE AI DYNAMIC ATTACK GRAPH & STRATEGY SYNTHESIZER (OPTIONAL)
        # =========================================================================
        if enable_hexstrike:
            dag_state["strategy"]["status"] = "running"
            dag_state["strategy"]["task"] = "Synthesizing dynamic attack graph strategy with HexStrike AI"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="HexStrikeAI")

            hexstrike_plan = HexStrikeDecisionEngine.optimize_scan_strategy(
                target=clean_domain,
                detected_techs=discovered_technologies,
                open_ports=[obs.port for obs in http_obs if obs.port],
            )
            global_blackboard.post("hexstrike_plan", hexstrike_plan, producer="HexStrikeAI", weight=5.0)
            dag_state["strategy"]["status"] = "completed"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="HexStrikeAI")
            event_bus.emit(
                "agent_thought",
                {
                    "thought": f"HexStrike AI Decision: {hexstrike_plan.get('reasoning')} Recommended toolchain: {', '.join(hexstrike_plan.get('recommended_toolchain', []))}."
                },
                agent_name="HexStrikeAI",
            )
            event_bus.emit("terminal_log", {"line": f"\x1b[35m[🧠 HexStrike AI] Strategy Plan: {hexstrike_plan.get('reasoning')}\x1b[0m"})

        # =========================================================================
        # PILLAR 2.5: PHASE 0 PRE-AUTH SENSITIVE PAGE AUDIT (Burp MCP / Fast Engine)
        # Probes sensitive administrative and installer endpoints WITHOUT auth
        # =========================================================================
        if live_urls and enable_burp_mcp and profile not in ("easm", "passive"):
            try:
                from services.burp_mcp_client import burp_mcp_client
                preauth_target = seed_url or live_urls[0]
                event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Pre-Auth Audit] Probing sensitive unauthenticated paths on {preauth_target}...\x1b[0m"})
                preauth_hits = burp_mcp_client.run_preauth_sensitive_page_pass(preauth_target, app_scope_prefix=app_scope_prefix)
                if preauth_hits:
                    findings.extend(preauth_hits)
                    for pf in preauth_hits:
                        graph.add_finding(
                            f"target:{clean_domain}",
                            pf.get("template_id", "preauth-exposure"),
                            f"[EXPOSURE] {pf.get('name')}",
                            pf.get("severity", "HIGH"),
                            details=pf,
                        )
                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[🚨 PRE-AUTH EXPOSURE CONFIRMED] {pf.get('name')} | URL: {pf.get('matched_at')}\x1b[0m"})
            except Exception as preauth_err:
                logger.debug(f"Pre-auth sensitive page audit notice: {preauth_err}")

        # =========================================================================
        # PILLAR 2.6: POST-HTTPX CONTENT & API SPEC DISCOVERY (DIRSEARCH)
        # In domain reconnaissance mode, probes verified live HTTPS/HTTP endpoints
        # =========================================================================
        discovered_endpoints: List[str] = []
        if profile not in ("easm", "passive") and live_urls and is_domain_recon_mode:
            try:
                from tools.dirsearch_tool import dirsearch_tool
                primary_live = seed_url if (seed_url and seed_url in live_urls) else live_urls[0]
                event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Content Discovery] Probing sensitive paths & API specs via dirsearch on {primary_live}...\x1b[0m"})
                preauth_res = await asyncio.to_thread(
                    dirsearch_tool.run_preauth_discovery,
                    target_url=primary_live,
                    max_rate=20,
                    threads=8,
                    timeout=90,
                    proxy=proxy,
                )
                if preauth_res:
                    if preauth_res.get("discovered_endpoints"):
                        discovered_endpoints.extend(preauth_res["discovered_endpoints"])
                    if preauth_res.get("api_specs") and not api_spec:
                        api_spec = preauth_res["api_specs"][0]
                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Content Discovery] Discovered API Spec: {api_spec}\x1b[0m"})
                    if preauth_res.get("sensitive_hits"):
                        for sh in preauth_res["sensitive_hits"]:
                            findings.append(sh)
                            graph.add_finding(f"target:{clean_domain}", sh.get("name", "info_disc"), f"[EXPOSURE] {sh.get('name')}", sh.get("severity", "HIGH"), details=sh)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[🚨 SENSITIVE EXPOSURE CONFIRMED] {sh.get('name')} | URL: {sh.get('matched_at')}\x1b[0m"})
            except Exception as ds_err:
                logger.debug(f"Post-HTTPX dirsearch notice: {ds_err}")

        # =========================================================================
        # PILLAR 3: WEB ENDPOINT CRAWLING & URL SPIDERING (Katana)
        # =========================================================================
        if live_urls:
            dag_state["executor"]["task"] = "Executing Katana Web Endpoint Spider"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="WebDASTSwarm")
            event_bus.emit(
                "agent_thought",
                {"thought": f"Pillar 3: Katana crawling dynamic API routes & endpoints across {len(live_urls[:8])} seed URLs."},
                agent_name="WebDASTSwarm",
            )
            event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Katana Crawler] Spidering dynamic endpoints across {len(live_urls[:8])} live web assets...\x1b[0m"})
            from tools.crawl_tools import crawl_endpoints_raw
            from urllib.parse import urlparse

            def is_login_or_unauth_path(u: str) -> bool:
                p_u = urlparse(u).path.lower()
                return any(p_u.endswith(s) for s in ("/login.php", "/login", "/signin", "/user_new.php", "/register"))

            clean_seed_url = seed_url
            if active_auth_headers and seed_url and is_login_or_unauth_path(seed_url):
                parsed_s = urlparse(seed_url)
                dir_p = parsed_s.path.rsplit("/", 1)[0] or ""
                clean_seed_url = f"{parsed_s.scheme}://{parsed_s.netloc}{dir_p}/"

            # Pre-flight redirect follower for seed URLs (e.g. /VulnerableApp -> /VulnerableApp/)
            if clean_seed_url and not credentials:
                try:
                    import urllib.request
                    pf_req = urllib.request.Request(
                        clean_seed_url,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", **active_auth_headers}
                    )
                    with urllib.request.urlopen(pf_req, timeout=5) as pf_resp:
                        if pf_resp.geturl() and pf_resp.geturl() != clean_seed_url:
                            clean_seed_url = pf_resp.geturl()
                except Exception:
                    pass

            # Pre-Crawl Session Verifier: Ensure active authentication before Katana runs
            crawl_probe_url = clean_seed_url or seed_url
            if crawl_probe_url and credentials:
                try:
                    import urllib.request
                    probe_req = urllib.request.Request(
                        crawl_probe_url,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", **active_auth_headers}
                    )
                    with urllib.request.urlopen(probe_req, timeout=5) as p_resp:
                        p_body = p_resp.read().decode("utf-8", errors="ignore")
                        p_url = p_resp.geturl().lower()
                        is_unauth = (
                            "/login" in p_url
                            or (
                                any(kw in p_body.lower() for kw in ('type="password"', "type='password'", 'name="password"', "name='password'"))
                                and any(kw in p_body.lower() for kw in ("login", "sign in", "signin", "authenticate", "auth"))
                            )
                        )
                        if is_unauth:
                            event_bus.emit("terminal_log", {"line": "\x1b[33m[*] [Pre-Crawl Verifier] Session unauthenticated or expired. Performing programmatic login before Katana crawl...\x1b[0m"})
                            from tools.browser_tools import perform_programmatic_login
                            c_session = perform_programmatic_login(login_target or crawl_probe_url, credentials, existing_headers=active_auth_headers)
                            if c_session.get("auth_headers"):
                                if "Cookie" in active_auth_headers and "Cookie" in c_session["auth_headers"]:
                                    from tools.http_tools import merge_authenticated_cookies
                                    active_auth_headers["Cookie"] = merge_authenticated_cookies(active_auth_headers["Cookie"], c_session["auth_headers"]["Cookie"])
                                else:
                                    active_auth_headers.update(c_session["auth_headers"])
                                if c_session.get("landing_url") and c_session["landing_url"] != login_target:
                                    clean_seed_url = c_session["landing_url"]
                except Exception as p_err:
                    logger.debug(f"Pre-crawl session verification notice: {p_err}")

            # Fast Unlinked Content Discovery via ffuf prior to Katana crawling
            ffuf_discovered_routes: List[str] = []
            if profile not in ("easm", "passive"):
                try:
                    from tools.ffuf_tools import run_ffuf_content_discovery
                    ffuf_target = clean_seed_url or seed_url or live_urls[0]
                    event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [ffuf] Running high-speed unlinked route & sensitive asset discovery on {ffuf_target}...\x1b[0m"})
                    ffuf_hits = await asyncio.to_thread(run_ffuf_content_discovery, ffuf_target, active_auth_headers, 30, proxy)
                    if ffuf_hits:
                        for u in ffuf_hits:
                            if u not in discovered_endpoints and u not in live_urls:
                                discovered_endpoints.append(u)
                                ffuf_discovered_routes.append(u)
                                graph.add_endpoint(clean_domain, u)
                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [ffuf] Discovered {len(ffuf_discovered_routes)} unlinked live routes/files prior to crawl!\x1b[0m"})
                except Exception as ffuf_err:
                    logger.debug(f"Pre-crawl ffuf discovery notice: {ffuf_err}")

            crawl_seeds = []
            if clean_seed_url:
                crawl_seeds.append(clean_seed_url)
            for f_u in ffuf_discovered_routes:
                if f_u not in crawl_seeds and not (active_auth_headers and is_login_or_unauth_path(f_u)):
                    crawl_seeds.append(f_u)
            if app_scope_prefix and app_scope_prefix not in crawl_seeds:
                if not (active_auth_headers and is_login_or_unauth_path(app_scope_prefix)):
                    crawl_seeds.append(app_scope_prefix)
            for u in live_urls:
                if active_auth_headers and is_login_or_unauth_path(u):
                    continue
                if (not app_scope_prefix or u.startswith(app_scope_prefix)) and u not in crawl_seeds:
                    crawl_seeds.append(u)
            if not crawl_seeds:
                crawl_seeds = [clean_seed_url] if clean_seed_url else live_urls[:8]

            # Scope SPA detection to target netloc (host:port) to prevent cross-port technology contamination
            target_netloc = urlparse(clean_seed_url or seed_url or clean_domain).netloc or clean_domain
            target_scoped_techs = []
            for obs in http_obs:
                obs_netloc = urlparse(obs.url or "").netloc
                if obs_netloc == target_netloc:
                    target_scoped_techs.extend(obs.technologies or [])
            if not target_scoped_techs:
                target_scoped_techs = discovered_technologies

            spa_framework_names = ("angular", "react", "vue", "single page application", "spa", "svelte", "next.js", "nuxt", "express")
            is_spa_detected = any(any(ind in str(t).lower() for ind in spa_framework_names) for t in target_scoped_techs)

            has_cookie_auth = bool(active_auth_headers and any("cookie" in k.lower() for k in active_auth_headers.keys()))
            if profile == "full":
                use_headless_crawl = not has_cookie_auth
            else:
                # In standard profile, never use headless mode when cookie auth is active
                # because Katana's headless Chromium drops CLI -H Cookie headers.
                use_headless_crawl = bool((enable_browser_spa and is_spa_detected) and not has_cookie_auth)

            if use_headless_crawl:
                event_bus.emit("terminal_log", {"line": "\x1b[36m[*] [Katana Crawler] Headless Chrome rendering enabled for dynamic client-side SPA routes.\x1b[0m"})

            crawl_res = await asyncio.to_thread(
                crawl_endpoints_raw,
                crawl_seeds,
                depth=3,
                root_domain=target_output_dir,
                proxy=proxy,
                headers=active_auth_headers,
                app_scope_prefix=app_scope_prefix,
                headless=use_headless_crawl,
            )
            if hasattr(crawl_res, "endpoints") and crawl_res.endpoints:
                unique_eps = []
                from urllib.parse import urlparse
                for ep in crawl_res.endpoints:
                    ep_url = ep.url if hasattr(ep, "url") else (ep.get("url") if isinstance(ep, dict) else str(ep))
                    if ep_url and ep_url not in live_urls and ep_url not in unique_eps:
                        p_ep = urlparse(ep_url)
                        host_ep = (p_ep.hostname or "").lower()
                        # Strict target scope check: exclude external anchors (e.g. tiktok.com, twitter.com)
                        if not host_ep:
                            continue
                        if not is_host_in_target_scope(host_ep):
                            continue

                        if app_scope_prefix and not ep_url.startswith(app_scope_prefix):
                            p_sc = urlparse(app_scope_prefix)
                            is_api = p_ep.netloc == p_sc.netloc and any(p_ep.path.startswith(pfx) for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth"))
                            if not is_api:
                                continue
                        unique_eps.append(ep_url)

                discovered_endpoints.extend(unique_eps)
                if unique_eps:
                    from models.observation import EndpointObservation
                    correlator.add_endpoint_observations([
                        EndpointObservation(target=clean_domain, source_tool="katana", source_url=u, url=u, method="GET")
                        for u in unique_eps
                    ])
                for ep_url in unique_eps[:50]:
                    graph.add_endpoint(clean_domain, ep_url)

                # Fallback: If standard crawl yielded sparse endpoints on a live app, try headless Chrome pass
                if len(unique_eps) <= 3 and not use_headless_crawl and not has_cookie_auth:
                    logger.info("Katana standard crawl discovered <= 3 endpoints; attempting headless fallback crawl.")
                    event_bus.emit("terminal_log", {"line": "\x1b[33m[*] [Katana Crawler] Sparse endpoint yield. Attempting dynamic headless Chrome fallback crawl...\x1b[0m"})
                    try:
                        fallback_res = await asyncio.to_thread(
                            crawl_endpoints_raw,
                            crawl_seeds,
                            depth=2,
                            root_domain=target_output_dir,
                            proxy=proxy,
                            headers=active_auth_headers,
                            app_scope_prefix=app_scope_prefix,
                            headless=True,
                        )
                        if hasattr(fallback_res, "endpoints") and fallback_res.endpoints:
                            for ep in fallback_res.endpoints:
                                ep_url = ep.url if hasattr(ep, "url") else (ep.get("url") if isinstance(ep, dict) else str(ep))
                                if ep_url and ep_url not in live_urls and ep_url not in unique_eps:
                                    p_ep = urlparse(ep_url)
                                    host_ep = (p_ep.hostname or "").lower()
                                    if not host_ep:
                                        continue
                                    if not is_host_in_target_scope(host_ep):
                                        continue
                                    unique_eps.append(ep_url)
                                    discovered_endpoints.append(ep_url)
                                    graph.add_endpoint(clean_domain, ep_url)
                            if unique_eps:
                                from models.observation import EndpointObservation
                                correlator.add_endpoint_observations([
                                    EndpointObservation(target=clean_domain, source_tool="katana", source_url=u, url=u, method="GET")
                                    for u in unique_eps
                                ])
                    except Exception as fb_err:
                        logger.debug(f"Katana headless fallback error: {fb_err}")

                logger.info(f"Katana crawler discovered {len(crawl_res.endpoints)} total endpoints ({len(unique_eps)} unique in scope) across live assets.")
                event_bus.emit("terminal_log", {"line": f"[+] [Katana] Discovered {len(crawl_res.endpoints)} endpoints ({len(unique_eps)} unique in-scope routes)."})
                event_bus.emit(
                    "tool_done",
                    {"tool": "katana", "endpoint_count": len(discovered_endpoints), "endpoints": discovered_endpoints[:25]},
                    agent_name="WebDASTSwarm",
                )

            # Dynamic SPA Route Manifest Discovery
            # When active authentication or SPA frameworks are detected, probe candidate client route manifests
            # and harvest nested client routes from JSON responses and bundled scripts.
            if active_auth_headers or is_spa_detected:
                try:
                    import urllib.request
                    from urllib.parse import urlparse, urljoin
                    candidate_manifest_paths = [
                        "service/lessonmenu.mvc", "service/menu", "api/routes", "api/menu", "routes.json", "manifest.json"
                    ]
                    manifest_targets = []
                    for s in crawl_seeds:
                        p_s = urlparse(s)
                        base_p = p_s.path.rstrip("/")
                        for mp in candidate_manifest_paths:
                            manifest_targets.append(urljoin(s, mp))
                            if base_p:
                                manifest_targets.append(f"{p_s.scheme}://{p_s.netloc}{base_p}/{mp}")

                    # Extract candidate service/route strings from discovered JS files
                    for ep_u in list(discovered_endpoints)[:30]:
                        if ep_u.lower().endswith(".js"):
                            try:
                                js_req = urllib.request.Request(ep_u, headers=active_auth_headers or {})
                                with urllib.request.urlopen(js_req, timeout=3) as js_resp:
                                    if js_resp.status == 200:
                                        js_txt = js_resp.read().decode("utf-8", errors="ignore")
                                        for m_route in re.findall(r'["\']([a-zA-Z0-9_\-\./]*(?:service|api|routes)/[a-zA-Z0-9_\-\./]+)["\']', js_txt):
                                            manifest_targets.append(urljoin(ep_u, m_route))
                            except Exception:
                                pass

                    seen_mf = set()
                    for mf_url in manifest_targets:
                        if mf_url in seen_mf:
                            continue
                        seen_mf.add(mf_url)
                        try:
                            mf_req = urllib.request.Request(
                                mf_url,
                                headers={**(active_auth_headers or {}), "Accept": "application/json"}
                            )
                            with urllib.request.urlopen(mf_req, timeout=3) as mf_resp:
                                if mf_resp.status == 200:
                                    ct = mf_resp.headers.get("Content-Type", "").lower()
                                    if "json" in ct or "text" in ct:
                                        raw_txt = mf_resp.read().decode("utf-8", errors="ignore")
                                        mf_data = json.loads(raw_txt)

                                        def _extract_nested_links(data: Any, origin_url: str) -> List[str]:
                                            found_l = []
                                            if isinstance(data, dict):
                                                for k, v in data.items():
                                                    if k.lower() in ("link", "url", "href", "path", "route", "target") and isinstance(v, str) and v:
                                                        clean_v = v.strip()
                                                        if clean_v.startswith("#lesson/"):
                                                            clean_v = clean_v.replace("#lesson/", "")
                                                        if clean_v and not clean_v.startswith("#"):
                                                            resolved = urljoin(origin_url, clean_v)
                                                            found_l.append(resolved)
                                                    else:
                                                        found_l.extend(_extract_nested_links(v, origin_url))
                                            elif isinstance(data, list):
                                                for it in data:
                                                    found_l.extend(_extract_nested_links(it, origin_url))
                                            return found_l

                                        extracted = _extract_nested_links(mf_data, mf_url)
                                        new_routes = [
                                            r for r in extracted
                                            if r not in discovered_endpoints and is_host_in_target_scope(urlparse(r).hostname or "")
                                        ]
                                        if new_routes:
                                            logger.info(f"[SPA Route Manifest] Discovered {len(new_routes)} routes via dynamic manifest: {mf_url}")
                                            event_bus.emit("terminal_log", {"line": f"[+] [SPA Route Manifest] Discovered {len(new_routes)} routes via dynamic manifest: {mf_url}"})
                                            discovered_endpoints.extend(new_routes)
                                            from models.observation import EndpointObservation
                                            correlator.add_endpoint_observations([
                                                EndpointObservation(target=clean_domain, source_tool="spa_manifest", source_url=nr, url=nr, method="GET")
                                                for nr in new_routes
                                            ])
                        except Exception:
                            pass
                except Exception as spa_err:
                    logger.debug(f"Dynamic route manifest discovery notice: {spa_err}")

            # =========================================================================
            # EASM ROUTE-BOUNDARY FINGERPRINTING & PER-ROUTE SOFTWARE DETECTION (HTTPX)
            # Filter non-static endpoints and probe unique route boundaries to detect
            # per-route server banners, frameworks, and versions across sub-applications.
            # =========================================================================
            if discovered_endpoints:
                from urllib.parse import urlparse
                STATIC_ROUTING_EXTS = (
                    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
                    ".mp4", ".mp3", ".pdf", ".zip", ".gz", ".tar",
                )
                easm_dynamic_routes = []
                for ep_u in discovered_endpoints:
                    p = urlparse(ep_u)
                    host_ep = (p.hostname or "").lower()
                    if not is_host_in_target_scope(host_ep):
                        continue
                    p_p = p.path.lower()
                    if not any(p_p.endswith(ext) for ext in STATIC_ROUTING_EXTS):
                        if not any(kw in p_p for kw in ("logout", "logoff", "signout", "exit")):
                            easm_dynamic_routes.append(ep_u)

                # Group by route boundary: (netloc, top_level_directory)
                boundary_seen = set()
                easm_probe_targets = []
                for ep_u in easm_dynamic_routes:
                    p = urlparse(ep_u)
                    clean_path = p.path.strip("/")
                    top_dir = clean_path.split("/")[0] if clean_path else ""
                    b_key = (p.netloc, top_dir)
                    if b_key not in boundary_seen:
                        boundary_seen.add(b_key)
                        easm_probe_targets.append(ep_u)

                easm_probe_targets = easm_probe_targets[:50]
                if easm_probe_targets:
                    event_bus.emit("terminal_log", {
                        "line": f"\x1b[36m[*] [EASM Route Fingerprint] Probing {len(easm_probe_targets)} unique route boundaries via HTTPX (-td -server)...\x1b[0m"
                    })
                    try:
                        route_res = await asyncio.to_thread(
                            discover_live_urls_raw,
                            easm_probe_targets,
                            root_domain=target_output_dir,
                            proxy=proxy,
                            headers=active_auth_headers,
                        )
                        r_assets = getattr(route_res, "assets", []) if hasattr(route_res, "assets") else (route_res if isinstance(route_res, list) else [])
                        route_obs = []
                        for ra in r_assets:
                            ra_url = getattr(ra, "url", None) or (ra.urls[0] if getattr(ra, "urls", None) else None)
                            if ra_url:
                                p_ra = urlparse(ra_url)
                                host_ra = (p_ra.hostname or "").lower()
                                if not is_host_in_target_scope(host_ra):
                                    continue
                            ra_server = getattr(ra, "webserver", None)
                            ra_techs = getattr(ra, "technologies", []) or getattr(ra, "tech", []) or []
                            for t in ra_techs:
                                if t and t not in discovered_technologies:
                                    discovered_technologies.append(t)
                            if ra_server and ra_server not in discovered_technologies:
                                discovered_technologies.append(ra_server)
                            if ra_url and (ra_server or ra_techs):
                                p_ra = urlparse(ra_url)
                                graph.add_service(p_ra.hostname or clean_domain, p_ra.port or (443 if p_ra.scheme == "https" else 80), scheme=p_ra.scheme, technologies=ra_techs)

                            # Preserve route-level observations for downstream CVE correlation and asset inventory
                            if ra_url:
                                p_ra = urlparse(ra_url)
                                obs_item = HTTPObservation(
                                    run_id=run_id,
                                    source_tool="httpx_route_probe",
                                    target=clean_domain,
                                    url=ra_url,
                                    host=p_ra.hostname or clean_domain,
                                    scheme=p_ra.scheme or "https",
                                    port=p_ra.port or (443 if p_ra.scheme == "https" else 80),
                                    status_code=getattr(ra, "status_code", 200),
                                    title=getattr(ra, "title", None),
                                    webserver=ra_server,
                                    technologies=ra_techs,
                                )
                                route_obs.append(obs_item)
                                http_obs.append(obs_item)

                        if route_obs:
                            correlator.add_http_observations(route_obs)
                    except Exception as r_err:
                        logger.debug(f"EASM route probe notice: {r_err}")

        # =========================================================================
        # PILLAR 4: HEADLESS BROWSER & CLIENT-SIDE SPA AUDITING (Playwright DOM + Sourcemap Engine)
        # =========================================================================
        all_spa_forms: List[Dict[str, Any]] = []
        if enable_browser_spa and live_urls:
            dag_state["executor"]["task"] = "Headless Chromium SPA DOM, Modal & Sourcemap Extraction"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="BrowserSwarm")
            event_bus.emit(
                "agent_thought",
                {"thought": "Pillar 4: Headless Playwright Chromium analyzing dynamic client-side SPA rendering, button interactions, XHR/Fetch routes & source maps."},
                agent_name="BrowserSwarm",
            )
            event_bus.emit("terminal_log", {"line": "\x1b[35m[*] [Playwright SPA Engine] Crawling dynamic DOM, dismissing banners, fuzzing forms & mining sourcemaps...\x1b[0m"})
            spa_targets = []
            if seed_url:
                spa_targets.append(seed_url)
            for u in live_urls:
                if (not app_scope_prefix or u.startswith(app_scope_prefix)) and u not in spa_targets:
                    spa_targets.append(u)
            spa_targets = spa_targets[:5] or live_urls[:5]
            logger.info(f"[*] [Playwright SPA Engine] Crawling dynamic DOM across {len(spa_targets)} targets...")
            for target_url in spa_targets:
                try:
                    logger.info(f"[*] [Playwright SPA Engine] Launching headless browser crawl on {target_url}...")
                    crawler = SPACrawler(
                        base_url=target_url,
                        timeout_seconds=12,
                        max_interactions=15,
                        headers=active_auth_headers,
                        credentials=credentials,
                        proxy=proxy,
                    )
                    spa_res = await crawler.crawl_async()

                    # 1. Integrate uncovered dynamic routes & SPA hashes into live_urls and discovered_endpoints
                    for route in spa_res.discovered_routes:
                        if route not in live_urls and route not in discovered_endpoints:
                            discovered_endpoints.append(route)
                            graph.add_endpoint(clean_domain, route)

                    # 2. Integrate intercepted backend API endpoints
                    for api in spa_res.api_endpoints:
                        api_url = api.get("url")
                        if api_url and api_url not in live_urls and api_url not in discovered_endpoints:
                            discovered_endpoints.append(api_url)
                            graph.add_endpoint(clean_domain, api_url)

                    # 3. Process Exposed Source Map (.map) findings
                    if spa_res.sourcemap_findings:
                        for sm in spa_res.sourcemap_findings:
                            event_bus.emit("terminal_log", {
                                "line": f"\x1b[31m[🚨 SOURCE MAP EXPOSURE] Found uncompiled frontend source map: {sm.get('map_url')} ({sm.get('sources_count')} source files)!\x1b[0m"
                            })
                            findings.append({
                                "name": "Exposed JavaScript Source Map (.map)",
                                "template_id": "exposed-source-map",
                                "severity": "MEDIUM",
                                "matched_at": sm.get("map_url"),
                                "type": "information_disclosure",
                                "details": {
                                    "script_url": sm.get("script_url"),
                                    "sources_count": sm.get("sources_count"),
                                    "sample_sources": sm.get("sample_sources", []),
                                    "uncovered_routes": sm.get("uncovered_routes", []),
                                },
                            })
                            for uncov in sm.get("uncovered_routes", []):
                                if uncov not in discovered_endpoints:
                                    discovered_endpoints.append(uncov)

                    # 4. Process Form and Interactive Elements
                    if spa_res.forms_detected:
                        all_spa_forms.extend(spa_res.forms_detected)
                        global_blackboard.post("spa_form", {"url": target_url, "forms": spa_res.forms_detected}, producer="BrowserSwarm", weight=3.0)

                    # 5. Export dynamic captured transactions to katana.jsonl for downstream DAST engines
                    if getattr(spa_res, "captured_transactions", None):
                        k_target_path = config.output_dir / target_output_dir / "raw" / "katana.jsonl"
                        new_tx_count = SPACrawler.export_transactions_to_katana_jsonl(spa_res.captured_transactions, k_target_path)
                        if new_tx_count > 0:
                            event_bus.emit("terminal_log", {
                                "line": f"\x1b[32m[+] [SPA -> DAST Pipeline] Exported {new_tx_count} dynamic browser HTTP transactions to katana.jsonl\x1b[0m"
                            })

                    event_bus.emit("terminal_log", {
                        "line": f"[+] [SPA Crawler: {target_url}] Interacted with {spa_res.buttons_interacted} buttons | Dismissed {spa_res.modals_dismissed} modals | Uncovered {len(spa_res.discovered_routes)} routes & {len(spa_res.api_endpoints)} APIs."
                    })
                except Exception as e:
                    logger.debug(f"Browser SPA inspect error on {target_url}: {e}")

        # =========================================================================
        # 🤖 BRAINSTORM AI-GUIDED CONTEXT-AWARE FUZZING & PATH PREDICTION
        # =========================================================================
        if enable_brainstorm_fuzzing and live_urls:
            dag_state["fuzzer"]["status"] = "running"
            dag_state["fuzzer"]["task"] = "Predicting high-risk endpoints (.env, backup.sql, admin APIs)"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="BrainstormFuzzer")
            event_bus.emit(
                "agent_thought",
                {"thought": f"Brainstorm AI: Predicting hidden sensitive files (.env, backups, admin APIs) based on detected technologies ({', '.join(discovered_technologies[:4])})."},
                agent_name="BrainstormFuzzer",
            )
            event_bus.emit("terminal_log", {"line": f"\x1b[34m[🤖 Brainstorm Fuzzer] Predicting sensitive routes across all {len(live_urls)} live subdomains...\x1b[0m"})
            all_probe_hits = []
            try:
                # 1. Determine unique application roots to fuzz (never fuzz individual files)
                from urllib.parse import urlparse
                fuzz_roots = set()
                for u in live_urls:
                    p = urlparse(u)
                    fuzz_roots.add(f"{p.scheme}://{p.netloc}")
                    clean_p = p.path.strip("/")
                    if clean_p:
                        top_dir = clean_p.split("/")[0]
                        if not any(top_dir.endswith(ext) for ext in (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".json", ".env")):
                            fuzz_roots.add(f"{p.scheme}://{p.netloc}/{top_dir}")
                fuzz_targets = sorted(list(fuzz_roots))

                # 2. Predict high-risk paths based on discovered tech stack
                predicted_paths = await BrainstormAIFuzzer.predict_paths(
                    target=clean_domain,
                    existing_paths=fuzz_targets,
                    tech_stack=discovered_technologies,
                )
                
                # 3. Probe predicted paths across unique base application roots
                for base_app_url in fuzz_targets:
                    probe_hits = await asyncio.to_thread(BrainstormAIFuzzer.probe_paths, base_app_url, predicted_paths, proxy, active_auth_headers)
                    all_probe_hits.extend(probe_hits)
                    for hit in probe_hits:
                        if hit.get("is_interesting"):
                            hit_url = hit.get("url")
                            if hit_url and hit_url not in discovered_endpoints:
                                discovered_endpoints.append(hit_url)
                            graph.add_endpoint(clean_domain, hit_url, metadata=hit)

                            # ONLY promote to a security finding if content signature proves sensitive exposure
                            if hit.get("is_sensitive_exposure"):
                                candidate_f = {
                                    "name": f"Sensitive Data Exposure: {hit.get('path')}",
                                    "template_id": "brainstorm-path-discovery",
                                    "severity": "HIGH",
                                    "matched_at": hit_url,
                                    "type": "sensitive_exposure",
                                    "details": hit,
                                    "proof": hit.get("exposure_proof", "Verified sensitive data in response body."),
                                    "triage_status": "NEW",
                                }
                                from core.triage_store import triage_store
                                is_supp, match_r = triage_store.is_suppressed(candidate_f, clean_domain)
                                if is_supp:
                                    logger.info(f"Suppressed Brainstorm hit on {hit_url} via rule [{match_r.get('id')}]")
                                else:
                                    findings.append(candidate_f)
                                    event_bus.emit("terminal_log", {"line": f"\x1b[31m[+] [Brainstorm CRITICAL Exposure] Verified sensitive file exposed: {hit.get('path')} on {base_app_url}\x1b[0m"})

                                    # Flag discovered secrets/tokens/credentials strictly as finding details
                                    # (enforcing binary auth: no mid-scan re-crawling or session mutation)
                                    proof = hit.get("exposure_proof", "")
                                    body_sample = hit.get("body_sample", "")
                                    import re as _cre

                                    # 1. API Key / Token patterns
                                    api_key_match = _cre.search(
                                        r'(?i)(?:api[_\-]?key|access[_\-]?token|auth[_\-]?token|bearer|token)\s*[=:]\s*["\']?([A-Za-z0-9+/\-_\.]{20,})["\']?',
                                        body_sample
                                    )
                                    if api_key_match:
                                        candidate_f["details"]["exposed_token"] = api_key_match.group(1)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[🔑 Credential Leak] Discovered API key/token in {hit.get('path')} — logged as finding.\x1b[0m"})

                                    # 2. Hardcoded/default credentials (strictly line-bounded; excludes robots.txt and path lists)
                                    hit_path_low = (hit.get('path') or '').lower()
                                    if not hit_path_low.endswith("robots.txt"):
                                        from tools.http_tools import extract_line_bounded_credentials
                                        disc_creds = extract_line_bounded_credentials(proof + "\n" + body_sample)
                                        if disc_creds:
                                            disc_user, disc_pass = disc_creds["user"], disc_creds["pass"]
                                            candidate_f["details"]["discovered_credentials"] = {"user": disc_user, "pass": disc_pass}
                                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[🔑 Credential Leak] Discovered hardcoded credentials ({disc_user}:{disc_pass}) in {hit.get('path')} — logged as finding.\x1b[0m"})

                                    # 3. JWT token
                                    jwt_match = _cre.search(r'(eyJ[A-Za-z0-9+/\-_]{20,}\.[A-Za-z0-9+/\-_]{20,}\.[A-Za-z0-9+/\-_]{10,})', body_sample)
                                    if jwt_match:
                                        candidate_f["details"]["exposed_jwt"] = jwt_match.group(1)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[🔑 Credential Leak] Discovered JWT token in {hit.get('path')} — logged as finding.\x1b[0m"})

                            else:
                                event_bus.emit("terminal_log", {"line": f"\x1b[33m[*] [Brainstorm Recon] Discovered active endpoint: {hit.get('path')} ({hit.get('status_code')}) on {base_app_url}\x1b[0m"})
                
                # Save raw fuzzer findings
                raw_dir = config.output_dir / clean_domain / "raw"
                raw_dir.mkdir(parents=True, exist_ok=True)
                fuzzer_file = raw_dir / "brainstorm_fuzzer.json"
                fuzzer_file.write_text(json.dumps(all_probe_hits, indent=2), encoding="utf-8")
                logger.info(f"Brainstorm Fuzzer saved {len(all_probe_hits)} verified responses to {fuzzer_file}")
            except Exception as e:
                logger.warning(f"Brainstorm AI path prediction error: {e}")

            dag_state["fuzzer"]["status"] = "completed"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="BrainstormFuzzer")

        # =========================================================================
        # HEURISTIC ENDPOINT RISK SCORER — Fast keyword-based prioritization
        # Ranks discovered endpoints by attack surface without LLM overhead
        # =========================================================================
        _HIGH_RISK_SIGNALS = [
            "sqli", "sql", "exec", "cmd", "upload", "file", "path", "dir",
            "admin", "debug", "config", "setup", "install", "backup",
            "api", "graphql", "rpc", "token", "auth", "login", "password",
            "redirect", "url", "next", "return", "callback", "open",
            "id=", "user=", "name=", "search=", "q=", "page=", "include=",
        ]
        def _score_url(url: str) -> int:
            u = url.lower()
            score = 0
            for sig in _HIGH_RISK_SIGNALS:
                if sig in u:
                    score += 1
            if "?" in u:      # has query params → always higher priority
                score += 2
            return score

        all_discovered = list(set(live_urls + discovered_endpoints))
        if len(all_discovered) > 3:
            all_discovered.sort(key=_score_url, reverse=True)
            live_urls = [u for u in all_discovered if u in set(live_urls)] or live_urls
            logger.info(f"[Heuristic Scorer] Prioritized {len(all_discovered)} endpoints by attack-surface score.")

        # =========================================================================
        # FFUF: HIGH-SPEED UNLINKED DIRECTORY & SENSITIVE FILE DISCOVERY
        # (Executed in Pillar 3 prior to Katana crawl to seed crawl frontier)
        # =========================================================================

        # =========================================================================
        # PILLAR 5: NVD CVE INTELLIGENCE & DYNAMIC TEMPLATE SYNTHESIZER
        # =========================================================================
        custom_synthesized_templates = []
        if enable_cve_scan and discovered_technologies and (live_urls or discovered_endpoints):
            dag_state["researcher"]["status"] = "running"
            dag_state["researcher"]["task"] = "Correlating NVD CVE intelligence & software version vulnerabilities"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ResearcherAgent")
            event_bus.emit("terminal_log", {
                "line": f"\x1b[36m[*] [EASM NVD Mapper] Correlating CVE advisories for {len(discovered_technologies)} detected technologies/servers...\x1b[0m"
            })

            mapped_cve_ids = set()
            from tools.search_tools import GENERIC_NON_PRODUCT_TOKENS

            # Build deterministic (url, tech_name, tech_ver, evidence) tuples directly from HTTP observations
            observed_software_targets = []
            seen_target_keys = set()

            for obs in http_obs:
                obs_url = obs.url or (f"https://{obs.host}" if obs.host else f"https://{clean_domain}")
                status_code = getattr(obs, "status_code", 200) or 200

                # If scanning a specific seed_url, restrict tech mapping strictly to that target's host and port
                if seed_url:
                    from urllib.parse import urlparse
                    p_obs = urlparse(obs_url)
                    p_seed = urlparse(seed_url)
                    seed_port = p_seed.port or (443 if p_seed.scheme == "https" else 80)
                    obs_port = p_obs.port or (443 if p_obs.scheme == "https" else (80 if p_obs.scheme == "http" else None))
                    if (p_obs.hostname or "").lower() != (p_seed.hostname or "").lower() or (obs_port is not None and obs_port != seed_port):
                        continue

                # 1. From Webserver banner (e.g. Apache/2.4.41, nginx/1.18.0, Microsoft-IIS/8.5)
                if obs.webserver:
                    w_name, w_ver = parse_tech_and_version(obs.webserver)
                    if w_name and len(w_name) >= 3 and w_name.lower() not in GENERIC_NON_PRODUCT_TOKENS:
                        t_key = (obs_url, w_name.lower(), w_ver)
                        if t_key not in seen_target_keys:
                            seen_target_keys.add(t_key)
                            observed_software_targets.append({
                                "url": obs_url,
                                "name": w_name,
                                "version": w_ver,
                                "evidence": f"Server: {obs.webserver}",
                                "status_code": status_code,
                            })

                # 2. From technology signatures (e.g. jQuery:3.7.1, PHP:7.4.3, WordPress:5.8.1)
                for t in (obs.technologies or []):
                    t_name, t_ver = parse_tech_and_version(t)
                    if t_name and len(t_name) >= 3 and t_name.lower() not in GENERIC_NON_PRODUCT_TOKENS:
                        t_key = (obs_url, t_name.lower(), t_ver)
                        if t_key not in seen_target_keys:
                            seen_target_keys.add(t_key)
                            observed_software_targets.append({
                                "url": obs_url,
                                "name": t_name,
                                "version": t_ver,
                                "evidence": f"Web signature: {t}",
                                "status_code": status_code,
                            })

            # 3. From crawled script endpoints (e.g. /js/jquery-1.12.4.min.js, /vendor/bootstrap-3.3.7.js)
            js_lib_regex = re.compile(
                r"/(?P<lib>jquery(?:-ui)?|bootstrap|angular(?:js)?|vue(?:js)?|react|lodash|moment|axios|backbone|ember|handlebars)[@.\-_/](?:v)?(?P<ver>[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-zA-Z0-9.]+)?)(?:[._\-/]|\.min\.js|\.js|\.min\.css|\.css)",
                re.IGNORECASE,
            )
            for ep_url in (discovered_endpoints or [])[:1000]:
                m = js_lib_regex.search(ep_url)
                if m:
                    lib_raw = m.group("lib").lower()
                    lib_name = "jQuery" if lib_raw == "jquery" else ("jQuery-UI" if lib_raw == "jquery-ui" else ("AngularJS" if lib_raw == "angularjs" else lib_raw.capitalize()))
                    lib_ver = m.group("ver")
                    t_key = (ep_url, lib_name.lower(), lib_ver)
                    if t_key not in seen_target_keys:
                        seen_target_keys.add(t_key)
                        observed_software_targets.append({
                            "url": ep_url,
                            "name": lib_name,
                            "version": lib_ver,
                            "evidence": f"Crawled script library: {ep_url}",
                            "status_code": 200,
                        })

            for item in observed_software_targets[:20]:
                tech_name = item["name"]
                tech_ver = item["version"]
                target_url = item["url"]
                evidence_str = item["evidence"]
                status_code = item["status_code"]

                if not tech_ver:
                    # For unversioned web servers, record an informative fingerprint finding rather than hallucinating CVEs
                    if "server" in evidence_str.lower() and len(tech_name) >= 4:
                        fp_key = f"fp_{tech_name.lower()}_{target_url}"
                        if fp_key not in seen_target_keys:
                            seen_target_keys.add(fp_key)
                            fp_finding = {
                                "name": f"Technology Fingerprint: {tech_name} (Version Suppressed)",
                                "template_id": f"fingerprint-{tech_name.lower()}",
                                "severity": "INFO",
                                "matched_at": target_url,
                                "type": "technology_exposure",
                                "cve_ids": [],
                                "cvss_score": 0.0,
                                "description": f"The target endpoint {target_url} discloses running '{tech_name}' via '{evidence_str}', but the specific version number is suppressed or masked.",
                                "details": {
                                    "technology": tech_name,
                                    "version": "Suppressed / Masked",
                                    "target_url": target_url,
                                    "evidence": evidence_str,
                                    "summary": f"Component '{tech_name}' detected. Ensure ServerTokens / banner suppression is configured to prevent attacker reconnaissance.",
                                    "source": "Passive HTTP Header Inspection",
                                },
                                "proof": f"Target endpoint {target_url} discloses '{tech_name}' via {evidence_str}. Version is masked by server configuration.",
                                "raw": {
                                    "info": {
                                        "name": f"Technology Fingerprint: {tech_name} (Version Suppressed)",
                                        "description": f"Disclosed software banner '{tech_name}' on {target_url}",
                                        "severity": "info",
                                    },
                                    "matched-at": target_url,
                                    "curl-command": f"curl -i -s -k '{target_url}'",
                                    "response": f"HTTP/1.1 {status_code} OK\n{evidence_str}\n\n[Banner Disclosure: {tech_name} (version masked)]",
                                },
                                "triage_status": "NEW",
                            }
                            findings.append(fp_finding)
                    continue

                try:
                    cve_lookup_str = await asyncio.to_thread(search_cve_advisories, tech_name, tech_ver)
                    try:
                        parsed_intel = json.loads(cve_lookup_str)
                    except Exception:
                        parsed_intel = {}

                    cve_items = parsed_intel.get("cves", []) if isinstance(parsed_intel, dict) else []
                    for c_item in cve_items[:3]:
                        cve_id = c_item.get("id")
                        cve_summary = c_item.get("summary", "")
                        cvss_raw = c_item.get("cvss", "N/A")
                        cve_key = f"{cve_id}_{target_url}"
                        if not cve_id or cve_key in mapped_cve_ids:
                            continue
                        mapped_cve_ids.add(cve_key)

                        # Determine severity from CVSS
                        sev_label = "MEDIUM"
                        try:
                            cvss_f = float(cvss_raw)
                            if cvss_f >= 9.0:
                                sev_label = "CRITICAL"
                            elif cvss_f >= 7.0:
                                sev_label = "HIGH"
                            elif cvss_f >= 4.0:
                                sev_label = "MEDIUM"
                            else:
                                sev_label = "LOW"
                        except (ValueError, TypeError):
                            sev_label = "MEDIUM"

                        cve_finding = {
                            "name": f"Known CVE Exposure: {tech_name} {tech_ver} ({cve_id})",
                            "template_id": f"cve-{cve_id.lower()}",
                            "severity": sev_label,
                            "matched_at": target_url,
                            "type": "cve_exposure",
                            "cve_ids": [cve_id],
                            "cvss_score": cvss_raw,
                            "description": cve_summary,
                            "details": {
                                "technology": tech_name,
                                "version": tech_ver,
                                "target_url": target_url,
                                "evidence": evidence_str,
                                "cve_id": cve_id,
                                "summary": cve_summary,
                                "cvss": cvss_raw,
                                "source": parsed_intel.get("source", "NVD NIST + CISA KEV"),
                            },
                            "proof": f"Target endpoint {target_url} was identified running {tech_name} version {tech_ver} via '{evidence_str}'. NVD Advisory: {cve_summary}",
                            "raw": {
                                "info": {
                                    "name": f"Known CVE Exposure: {tech_name} {tech_ver} ({cve_id})",
                                    "description": cve_summary,
                                    "severity": sev_label.lower(),
                                    "classification": {"cve-id": [cve_id], "cvss-score": cvss_raw},
                                },
                                "matched-at": target_url,
                                "curl-command": f"curl -i -s -k '{target_url}'",
                                "response": f"HTTP/1.1 {status_code} OK\n{evidence_str}\n\n[Fingerprint Confirmed: {tech_name} version {tech_ver}]",
                            },
                            "triage_status": "NEW",
                        }
                        findings.append(cve_finding)
                        graph.add_finding(f"target:{clean_domain}", f"cve_{cve_id}", cve_finding["name"], sev_label, cve_ids=[cve_id], details=cve_finding)
                        event_bus.emit("terminal_log", {
                            "line": f"\x1b[31m[🚨 EASM CVE Mapped] {cve_id} (CVSS {cvss_raw}) on {tech_name} {tech_ver} at {target_url}\x1b[0m"
                        })
                except Exception as e:
                    logger.debug(f"Research lookup error on {tech_name} {tech_ver}: {e}")

            dag_state["researcher"]["status"] = "completed"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ResearcherAgent")

        # =========================================================================
        # PILLAR 6: BURP SUITE DAST & NUCLEI VULNERABILITY AUDITING (WITH HITL GATE)
        # =========================================================================
        if enable_hitl_gates and (enable_burp_dast or enable_vuln_scan) and live_urls:
            event_bus.emit(
                "decision_gate",
                {
                    "stage": "Active DAST Vulnerability Audit",
                    "target": clean_domain,
                    "live_endpoints_count": len(live_urls),
                    "action": "Execute active Nuclei templates & Burp DAST crawler on target endpoints",
                },
                agent_name="MasterOrchestrator",
            )
            event_bus.emit("terminal_log", {"line": f"\x1b[33m[⚠️ HITL DECISION GATE] Ready for DAST Vulnerability Scan on {len(live_urls)} endpoints.\x1b[0m"})
            if hitl_callback:
                approved = await hitl_callback("DAST Vulnerability Audit", clean_domain, live_urls)
                if not approved:
                    event_bus.emit("terminal_log", {"line": "[!] Operator rejected active DAST scan. Proceeding to report generation."})
                    enable_burp_dast = False
                    enable_vuln_scan = False

        if enable_burp_dast and live_urls:
            dag_state["executor"]["task"] = "Burp Suite Pro DAST Vulnerability Audit"
            event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="BurpAgent")
            event_bus.emit(
                "agent_thought",
                {"thought": f"Pillar 6: Dispatching Burp Suite DAST Active Scanner on all {len(live_urls)} live endpoints."},
                agent_name="BurpAgent",
            )
            event_bus.emit("terminal_log", {"line": f"[*] [Burp Suite] Running DAST active crawl & audit across {len(live_urls)} targets..."})
            from agents.burp_agent import run_burp_dast_scan
            try:
                burp_raw = run_burp_dast_scan(json.dumps(live_urls))
                burp_data = json.loads(burp_raw)
                for issue in burp_data.get("issues", []):
                    findings.append(issue)
                    graph.add_finding(f"target:{clean_domain}", f"burp_{issue.get('name')}", issue.get('name'), issue.get('severity', 'MEDIUM'), details=issue)
            except Exception as e:
                logger.debug(f"Burp DAST runner: {e}")

        if enable_vuln_scan and (live_urls or discovered_endpoints):
            from urllib.parse import urlparse
            STATIC_EXTENSIONS = (
                ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
                ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".webp",
            )

            def is_useless_query(u: str) -> bool:
                p = urlparse(u).path.lower()
                q = urlparse(u).query.lower()
                if "phpinfo" in p or "instructions.php" in p or "about.php" in p:
                    return True
                # Exclude Apache directory index column sorting links (?C=M;O=A, ?C=N;O=D, etc.)
                return any(s in q for s in ("c=m;", "c=n;", "c=s;", "c=d;", "c=m&", "c=n&", "c=s&", "c=d&", "o=a", "o=d"))

            # Filter out static web assets and strictly exclude logout URLs to protect session
            target_domain_clean = clean_domain.split(":")[0].lower()
            def is_in_target_scope(url_str: str) -> bool:
                try:
                    if not url_str or not isinstance(url_str, str):
                        return False
                    host = urlparse(url_str).netloc.split(":")[0].lower()
                    if not host:
                        return False
                    import ipaddress
                    try:
                        ipaddress.ip_address(target_domain_clean)
                        return host == target_domain_clean
                    except ValueError:
                        return host == target_domain_clean or host.endswith("." + target_domain_clean)
                except Exception:
                    return False

            def is_in_app_scope(url_str: str) -> bool:
                if not is_in_target_scope(url_str):
                    return False
                if not app_scope_prefix:
                    return True
                if url_str.startswith(app_scope_prefix):
                    return True
                p_u = urlparse(url_str)
                p_sc = urlparse(app_scope_prefix)
                return p_u.netloc == p_sc.netloc and any(p_u.path.startswith(pfx) for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth", "/graphiql", "/playground", "/altair", "/query"))

            clean_dynamic_endpoints = [
                u for u in discovered_endpoints
                if is_in_app_scope(u)
                and not any(urlparse(u).path.lower().endswith(ext) for ext in STATIC_EXTENSIONS)
                and not any(kw in u.lower() for kw in ("logout", "logoff", "signout", "exit"))
            ]

            # Primary web roots and top-level application paths for Phase 1
            primary_app_roots = [
                u for u in live_urls + [u for u in clean_dynamic_endpoints if not urlparse(u).query]
                if is_in_app_scope(u)
                and not any(kw in u.lower() for kw in ("logout", "logoff", "signout", "exit"))
            ]
            if not primary_app_roots:
                primary_app_roots = [seed_url] if seed_url else live_urls

            known_tech_tokens = (
                "apache", "nginx", "iis", "tomcat", "jetty", "nexus", "activemq", "geoserver",
                "argocd", "keycloak", "grafana", "jenkins", "php", "python", "node", "django",
                "flask", "express", "spring", "laravel", "rails", "asp", "wordpress", "drupal",
                "joomla", "linux",
            )
            tech_tags: List[str] = []
            all_tech_candidates = list(discovered_technologies)
            for obs in http_obs:
                if obs.webserver:
                    all_tech_candidates.append(obs.webserver)
            for t in all_tech_candidates:
                t_lower = t.lower()
                for kw in known_tech_tokens:
                    if kw in t_lower and kw not in tech_tags:
                        tech_tags.append(kw)

            # Autonomous dynamic script surface detection
            if any(any(ext in u.lower() for ext in (".cgi", ".sh", "/cgi-bin/", "/cgi/")) for u in (live_urls + discovered_endpoints)):
                if "cgi" not in tech_tags:
                    tech_tags.append("cgi")

            if tech_tags:
                stage1_tags = tech_tags
            else:
                stage1_tags = None

            # Stage 1: Targeted Technology CVE Scan on primary application roots (CLI Mode)
            if enable_vuln_scan and enable_cve_scan:
                all_audit_targets = [seed_url] if seed_url else list(dict.fromkeys(primary_app_roots))
                all_audit_targets = [u for u in all_audit_targets if not any(kw in u.lower() for kw in ("logout", "logoff", "signout", "exit"))]
                dag_state["executor"]["task"] = f"Executing Nuclei CVE Scanner on {len(all_audit_targets)} application endpoints"
                event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="VulnAssessor")
                tag_label = f"(tags: {', '.join(stage1_tags)})" if stage1_tags else "(Dense Vector RAG)"
                event_bus.emit(
                    "agent_thought",
                    {"thought": f"Pillar 7 (Stage 1): Running targeted tech templates on {len(all_audit_targets)} application endpoints {tag_label}."},
                    agent_name="VulnAssessor",
                )
                event_bus.emit("terminal_log", {"line": f"\x1b[33m[*] [Nuclei Stage 1] Running targeted scan on {len(all_audit_targets)} endpoints {tag_label}...\x1b[0m"})
                vuln_findings = await asyncio.to_thread(
                    run_nuclei_vulnerability_scan_raw,
                    all_audit_targets,
                    root_domain=target_output_dir,
                    severities=["low", "medium", "high", "critical"],
                    tags=stage1_tags,
                    proxy=proxy,
                    headers=active_auth_headers,
                    dast=False,
                    concurrency=concurrency,
                    rate_limit=rate_limit,
                    timeout=180,
                )
                if vuln_findings:
                    findings.extend(vuln_findings)
                    for f in vuln_findings:
                        graph.add_finding(f"target:{clean_domain}", f.get("template_id", "vuln"), f.get("name", "Finding"), f.get("severity", "MEDIUM"), cve_ids=f.get("cve_ids", []), details=f)
                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[🚨 FINDING] {f.get('name')} | Severity: {f.get('severity')} | URL: {f.get('matched_at')}\x1b[0m"})

                # Live partial persistence for Web UI
                try:
                    p_dir = config.output_dir / target_output_dir
                    p_dir.mkdir(parents=True, exist_ok=True)
                    with open(p_dir / "findings.json", "w", encoding="utf-8") as pf:
                        json.dump(findings, pf, indent=2)
                    pass
                except Exception:
                    pass

                event_bus.emit(
                    "tool_done",
                    {"tool": "nuclei", "finding_count": len(findings)},
                    agent_name="VulnAssessor",
                )

            # Stage 2: Dynamic Application Security Testing (DAST Parameter Fuzzing)
            synthesized_form_urls = []
            if enable_vuln_scan and enable_dast:
                # Active Session Heartbeat: verify authentication cookie before firing DAST
                if active_auth_headers and "Cookie" in active_auth_headers:
                    try:
                        import urllib.request
                        import urllib.error
                        from urllib.parse import urlparse
                        from tools.http_tools import merge_cookie_headers

                        ignorable_static_probe_exts = (
                            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
                            ".woff", ".woff2", ".ttf", ".eot", ".map", ".txt", ".xml", ".pdf", ".zip"
                        )

                        def _is_login_endpoint(u_str: str) -> bool:
                            p_path = urlparse(u_str).path.lower()
                            return any(kw in p_path for kw in ("/login", "/signin", "/auth", "/logout", "/logoff", "/signout", "/destroy", "/invalidate", "/exit"))

                        def _is_static_probe_endpoint(u_str: str) -> bool:
                            p_path = urlparse(u_str).path.lower()
                            return any(p_path.endswith(ext) for ext in ignorable_static_probe_exts)

                        # Select an in-app non-login dynamic endpoint for the session verification probe
                        test_u = None
                        all_probe_candidates = clean_dynamic_endpoints + discovered_endpoints + live_urls
                        # 1. First priority: Dynamic script endpoints (e.g. .php, .jsp, .aspx, /api/)
                        for cand in all_probe_candidates:
                            if not _is_login_endpoint(cand) and not _is_static_probe_endpoint(cand):
                                p_p = urlparse(cand).path.lower()
                                if any(p_p.endswith(s_ext) for s_ext in (".php", ".jsp", ".asp", ".aspx", ".do", ".action")) or "/api/" in p_p or "/rest/" in p_p:
                                    test_u = cand
                                    break

                        # 2. Second priority: Any non-static, non-login path
                        if not test_u:
                            for cand in all_probe_candidates:
                                if not _is_login_endpoint(cand) and not _is_static_probe_endpoint(cand):
                                    test_u = cand
                                    break

                        if not test_u and seed_url and not _is_login_endpoint(seed_url) and not _is_static_probe_endpoint(seed_url):
                            test_u = seed_url

                        if not test_u and seed_url:
                            p_parsed = urlparse(seed_url)
                            parent_dir = p_parsed.path.rsplit("/", 1)[0]
                            derived_base = f"{p_parsed.scheme}://{p_parsed.netloc}{parent_dir}/"
                            if not _is_login_endpoint(derived_base):
                                test_u = derived_base

                        if test_u:
                            h_req = urllib.request.Request(
                                test_u,
                                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", **active_auth_headers}
                            )
                            is_expired_login = False
                            try:
                                with urllib.request.urlopen(h_req, timeout=5) as h_resp:
                                    h_body = h_resp.read().decode("utf-8", errors="ignore")
                                    resp_url = h_resp.geturl().lower()
                                    is_expired_login = (
                                        "/login" in resp_url
                                        or "/signin" in resp_url
                                        or "/auth" in resp_url
                                        or (
                                            any(kw in h_body.lower() for kw in ('type="password"', "type='password'", 'name="password"', "name='password'"))
                                            and any(kw in h_body.lower() for kw in ("login", "sign in", "signin", "authenticate", "auth"))
                                        )
                                    )
                            except urllib.error.HTTPError as h_err:
                                if h_err.code in (401, 403):
                                    is_expired_login = True
                                elif h_err.code in (301, 302, 303, 307, 308):
                                    loc = (h_err.headers.get("Location") or "").lower()
                                    if any(k in loc for k in ("login", "signin", "auth")):
                                        is_expired_login = True
                            except Exception:
                                pass

                            if is_expired_login:
                                event_bus.emit("terminal_log", {"line": "\x1b[33m[!] [Session Heartbeat] Session cookie appears invalid or expired. Re-authenticating...\x1b[0m"})
                                login_endpoint = login_target or seed_url
                                if credentials and login_endpoint:
                                    from tools.browser_tools import perform_programmatic_login
                                    hb_res = perform_programmatic_login(login_endpoint, credentials, existing_headers=active_auth_headers)
                                    c_raw = hb_res.get("auth_headers", {}).get("Cookie", "")
                                    if c_raw:
                                        from tools.http_tools import merge_authenticated_cookies
                                        active_auth_headers["Cookie"] = merge_authenticated_cookies(active_auth_headers["Cookie"], c_raw)
                                        session_manager.update_headers(active_auth_headers)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Session Heartbeat] Refreshed session cookie: {active_auth_headers['Cookie'][:35]}...\x1b[0m"})
                    except Exception as hb_err:
                        logger.debug(f"Session heartbeat check: {hb_err}")

                # Synthesize HTML Form parameters for DAST parameter fuzzing
                from core.form_synthesizer import FormSynthesizer
                k_path = config.output_dir / target_output_dir / "raw" / "katana.jsonl"
                if not k_path.exists():
                    k_path = config.output_dir / clean_domain / "raw" / "katana.jsonl"
                katana_raw_path = str(k_path)
                synthesized_form_urls = FormSynthesizer.extract_and_parameterize_from_crawl_artifacts(
                    katana_jsonl_path=katana_raw_path,
                    live_urls=live_urls,
                    active_headers=active_auth_headers,
                    pre_extracted_forms=all_spa_forms,
                    dynamic_endpoints=discovered_endpoints,
                    app_scope_prefix=app_scope_prefix,
                    target_host=clean_domain,
                )
                synthesized_form_urls = [u for u in synthesized_form_urls if is_in_app_scope(u)]
                if synthesized_form_urls:
                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Form Synthesizer] Extracted & synthesized {len(synthesized_form_urls)} parameterized form endpoints for DAST fuzzing!\x1b[0m"})

                # 1. Discovered parameterized query endpoints (excluding Apache directory index sorting queries)
                param_endpoints = [
                    u for u in clean_dynamic_endpoints
                    if "?" in u and not is_useless_query(u) and u not in synthesized_form_urls
                ]
                
                # 2. Interactive action forms & state-changing endpoints
                action_endpoints = [
                    u for u in clean_dynamic_endpoints
                    if any(k in u.lower() for k in ("login", "admin", "setup", "search", "submit", "account", "profile", "cart", "checkout", "transfer", "upload"))
                    and u not in param_endpoints and u not in synthesized_form_urls
                ]
                
                # =========================================================================
                # API MODE DECISION ENGINE (Explicit flag or Adaptive Auto-Detection)
                # =========================================================================
                api_route_prefixes = ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/", "/swagger", "/openapi", "/api-docs")
                observed_api_endpoints = [
                    u for u in (clean_dynamic_endpoints + discovered_endpoints + live_urls)
                    if any(pfx in urlparse(u).path.lower() for pfx in api_route_prefixes)
                ]

                has_dynamic_api_spec = bool(api_spec)
                has_spa_api_transactions = False
                if "spa_res" in locals() and hasattr(spa_res, "api_endpoints") and spa_res.api_endpoints:
                    has_spa_api_transactions = True

                has_observed_api_surface = bool(observed_api_endpoints or has_dynamic_api_spec or has_spa_api_transactions)

                if enable_api is True:
                    should_run_api = True
                    event_bus.emit("terminal_log", {"line": "\x1b[36m[*] [DAST] API testing explicitly enabled (--api). Running API parameter mining and contract audits.\x1b[0m"})
                elif enable_api is False:
                    should_run_api = False
                    event_bus.emit("terminal_log", {"line": "\x1b[33m[*] [DAST] API testing disabled (--no-api). Confining DAST strictly to standard web application attack surface.\x1b[0m"})
                else:
                    # Adaptive Auto-Detection (Default)
                    if has_observed_api_surface:
                        should_run_api = True
                        event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [DAST Auto-Detect] Active API surface detected ({len(observed_api_endpoints)} API endpoints / transactions). Activating API components.\x1b[0m"})
                    else:
                        should_run_api = False
                        event_bus.emit("terminal_log", {"line": "\x1b[33m[*] [DAST Auto-Detect] Target identified as standard web application (0 API routes detected). Skipping API fuzzing and parameter mining.\x1b[0m"})

                # =========================================================================
                # ARJUN: DYNAMIC PARAMETER MINING ON BARE UNPARAMETERIZED ENDPOINTS
                # =========================================================================
                from tools.arjun_tools import run_arjun_parameter_discovery
                ignorable_static_mining_exts = (
                    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
                    ".woff", ".woff2", ".ttf", ".eot", ".map", ".txt", ".xml", ".pdf", ".zip",
                    ".json", ".yaml", ".yml", ".wsdl", ".xsd", ".sql", ".log", ".bak", ".swp",
                    ".php", ".asp", ".aspx", ".jsp", ".html", ".htm"
                )
                arjun_parameterized_urls: List[str] = []
                if should_run_api:
                    bare_candidate_endpoints = [
                        u for u in clean_dynamic_endpoints
                        if is_in_app_scope(u)
                        and "?" not in u
                        and not any(seg.startswith(".") for seg in urlparse(u).path.split("/") if seg)
                        and not any(u.lower().split("?")[0].endswith(ext) for ext in ignorable_static_mining_exts)
                        and not any(u.rstrip("/") in fu for fu in synthesized_form_urls)
                    ]
                    # If target has observed API routes, scope Arjun strictly to them
                    if observed_api_endpoints:
                        scoped_api_candidates = [u for u in bare_candidate_endpoints if any(pfx in urlparse(u).path.lower() for pfx in api_route_prefixes)]
                        if scoped_api_candidates:
                            bare_candidate_endpoints = scoped_api_candidates
                    bare_candidate_endpoints = bare_candidate_endpoints[:25]

                    if bare_candidate_endpoints:
                        event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Arjun] Mining hidden parameters on {len(bare_candidate_endpoints)} API endpoints in parallel (4 concurrent workers)...\x1b[0m"})
                        arjun_sem = asyncio.Semaphore(4)

                        async def _mine_single_endpoint(target_u: str) -> List[str]:
                            async with arjun_sem:
                                try:
                                    return await asyncio.to_thread(
                                        run_arjun_parameter_discovery,
                                        target_u,
                                        active_auth_headers,
                                        35,
                                        None,
                                        None,
                                        False,
                                        proxy,
                                    )
                                except Exception as arjun_err:
                                    logger.debug(f"Arjun mining error on {target_u}: {arjun_err}")
                                    return []

                        mining_results = await asyncio.gather(*[_mine_single_endpoint(u) for u in bare_candidate_endpoints])
                        for p_urls in mining_results:
                            for pu in p_urls:
                                if pu not in arjun_parameterized_urls:
                                    arjun_parameterized_urls.append(pu)
                                    logger.debug(f"[Arjun Hit] Parameterized: {pu}")
                        if arjun_parameterized_urls:
                            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Arjun] Parameter mining complete: discovered {len(arjun_parameterized_urls)} parameterized endpoints across {len(bare_candidate_endpoints)} targets.\x1b[0m"})

                # =========================================================================
                # OPENAPI / SWAGGER & POSTMAN SPECIFICATION INGESTION ENGINE
                # =========================================================================
                spec_synthesized_urls: List[str] = []
                api_structured_endpoints: List[Dict[str, Any]] = []
                if should_run_api:
                    try:
                        from core.api_spec_ingestor import APISpecIngestor
                        target_api_base = seed_url or (live_urls[0] if live_urls else canonical_fallback)
                        if api_spec:
                            event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [API Spec Ingestor] Loading specification: {api_spec}...\x1b[0m"})
                            # Support both file paths and live URLs for --spec argument
                            api_spec_str = str(api_spec)
                            if api_spec_str.startswith("http://") or api_spec_str.startswith("https://"):
                                import urllib.request as _ureq
                                with _ureq.urlopen(api_spec_str, timeout=10) as _sr:
                                    _spec_data = json.loads(_sr.read().decode("utf-8", errors="ignore"))
                                parsed_file = {"type": "openapi", "data": _spec_data}
                                if not ("paths" in _spec_data or "openapi" in _spec_data or "swagger" in _spec_data):
                                    if "item" in _spec_data or "_postman_id" in _spec_data.get("info", {}):
                                        parsed_file["type"] = "postman"
                                    else:
                                        parsed_file["type"] = "unknown"
                            else:
                                parsed_file = APISpecIngestor.parse_spec_file(api_spec)
                            if parsed_file["type"] == "openapi":
                                endpoints = APISpecIngestor.extract_endpoints_from_openapi(parsed_file["data"], target_api_base)
                            elif parsed_file["type"] == "postman":
                                endpoints = APISpecIngestor.extract_endpoints_from_postman(parsed_file["data"], target_api_base)
                            else:
                                endpoints = []
                            api_structured_endpoints = endpoints
                            logger.info(f"[API Spec Ingestor] Loaded {len(endpoints)} structured endpoints from {api_spec_str}")
                            spec_synthesized_urls = [e["url"] for e in endpoints]

                        else:
                            candidate_probe_urls = list(dict.fromkeys(clean_dynamic_endpoints + live_urls))
                            live_spec = APISpecIngestor.auto_discover_spec(target_api_base, candidate_urls=candidate_probe_urls)
                            if live_spec and live_spec.get("spec"):
                                endpoints = APISpecIngestor.extract_endpoints_from_openapi(live_spec["spec"], target_api_base)
                                api_structured_endpoints = endpoints
                                spec_synthesized_urls = [e["url"] for e in endpoints]
                                for su in spec_synthesized_urls:
                                    if su not in discovered_endpoints:
                                        discovered_endpoints.append(su)
                                    if su not in clean_dynamic_endpoints:
                                        clean_dynamic_endpoints.append(su)
                                event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [API Spec Ingestor] Autonomously discovered OpenAPI spec! Synthesized {len(endpoints)} typed REST endpoints.\x1b[0m"})
                            else:
                                try:
                                    from tools.vespasian_tools import run_vespasian_spec_discovery, reconstruct_all_api_schemas
                                    v_spec = None
                                    v_schemas = {}
                                    # 1. Try instant multi-protocol reconstruction from SPA crawler network transactions (REST, GraphQL, SOAP)
                                    if "spa_res" in locals() and hasattr(spa_res, "captured_transactions") and spa_res.captured_transactions:
                                        event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Vespasian] Reconstructing API specifications (REST, GraphQL, SOAP) directly from {len(spa_res.captured_transactions)} captured SPA transactions...\x1b[0m"})
                                        v_schemas = reconstruct_all_api_schemas(spa_res.captured_transactions, raw_dir)
                                        v_spec = v_schemas.get("openapi")
                                        if v_schemas.get("graphql"):
                                            event_bus.emit("terminal_log", {"line": "\x1b[32m[+] [Vespasian] Reconstructed GraphQL SDL schema from observed queries!\x1b[0m"})
                                        if v_schemas.get("soap"):
                                            event_bus.emit("terminal_log", {"line": "\x1b[32m[+] [Vespasian] Reconstructed SOAP WSDL service definition from observed envelopes!\x1b[0m"})

                                    # 2. Fallback to authenticated headless browser crawl
                                    if not v_spec and observed_api_endpoints:
                                        event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Vespasian] Attempting dynamic SPA exploration & OpenAPI contract discovery on {target_api_base}...\x1b[0m"})
                                        v_spec = run_vespasian_spec_discovery(target_api_base, output_dir=raw_dir, headers=active_auth_headers)

                                    if v_spec:
                                        endpoints = APISpecIngestor.extract_endpoints_from_openapi(v_spec, target_api_base)
                                        api_structured_endpoints = endpoints
                                        spec_synthesized_urls = [e["url"] for e in endpoints]
                                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Vespasian] Successfully reconstructed dynamic OpenAPI specification! Synthesized {len(endpoints)} typed REST endpoints.\x1b[0m"})
                                except Exception as v_err:
                                    logger.debug(f"Vespasian SPA discovery notice: {v_err}")


                            # If no vendor or dynamic spec was found, synthesize one only from observed REST routes
                            rest_candidates = [
                                u for u in (clean_dynamic_endpoints + discovered_endpoints)
                                if any(pfx in urlparse(u).path.lower() for pfx in api_route_prefixes)
                            ]
                            if not spec_synthesized_urls and rest_candidates:
                                try:
                                    from core.openapi_synthesizer import OpenAPISynthesizer
                                    synth = OpenAPISynthesizer()
                                    synth_spec = synth.build_spec(rest_candidates, target_title=clean_domain, base_url=target_api_base)
                                    if synth_spec.get("paths"):
                                        synth_file = raw_dir / "discovered_openapi.json"
                                        synth.export_json(rest_candidates, synth_file, target_title=clean_domain, base_url=target_api_base)
                                        endpoints = APISpecIngestor.extract_endpoints_from_openapi(synth_spec, target_api_base)
                                        api_structured_endpoints = endpoints
                                        spec_synthesized_urls = [e["url"] for e in endpoints]
                                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [API-Hunter Synthesizer] Reconstructed OpenAPI 3.0 specification from {len(rest_candidates)} discovered REST routes! Synthesized {len(endpoints)} typed REST endpoints.\x1b[0m"})
                                except Exception as synth_err:
                                    logger.debug(f"OpenAPI synthesizer notice: {synth_err}")

                        # Run Schemathesis property-based resilience auditing on discovered spec
                        try:
                            active_spec = parsed_file.get("data") if "parsed_file" in locals() and parsed_file.get("type") == "openapi" else (live_spec.get("spec") if "live_spec" in locals() and live_spec else None)
                            if not active_spec and "synth_spec" in locals() and synth_spec and synth_spec.get("paths"):
                                active_spec = synth_spec
                            if not active_spec and "v_spec" in locals() and v_spec and isinstance(v_spec, dict) and v_spec.get("paths"):
                                active_spec = v_spec

                            if active_spec:
                                from core.schemathesis_auditor import SchemathesisAuditor
                                event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Schemathesis] Executing autonomous property-based API contract fuzzing...\x1b[0m"})
                                schema_hits = SchemathesisAuditor.audit_api_spec(active_spec, base_url=target_api_base, auth_headers=active_auth_headers)
                                if schema_hits:
                                    findings.extend(schema_hits)
                                    for sh in schema_hits:
                                        graph.add_finding(f"target:{clean_domain}", sh.get("template_id", "schemathesis"), f"[API DEFECT] {sh.get('name')}", sh.get("severity", "MEDIUM"), details=sh)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[33m[⚠️ API CRASH DETECTED] {sh.get('name')} | URL: {sh.get('matched_at')}\x1b[0m"})
                        except Exception as st_err:
                            logger.debug(f"Schemathesis audit notice: {st_err}")

                        # Proactively discover & ingest GraphQL schema operations if present
                        try:
                            from core.graphql_auditor import GraphQLAuditor
                            for p in GraphQLAuditor.COMMON_GRAPHQL_PATHS:
                                gql_cand = urllib.parse.urljoin(target_api_base, p)
                                if is_in_app_scope(gql_cand):
                                    gql_hits = GraphQLAuditor.audit_endpoint(gql_cand, auth_headers=active_auth_headers)
                                    if gql_hits:
                                        findings.extend(gql_hits)
                                        for gh in gql_hits:
                                            graph.add_finding(f"target:{clean_domain}", gh.get("template_id", "graphql"), f"[GRAPHQL] {gh.get('name')}", gh.get("severity", "LOW"), details=gh)
                                            event_bus.emit("terminal_log", {"line": f"\x1b[33m[⚡ GRAPHQL AUDIT HIT] {gh.get('name')} | URL: {gh.get('matched_at')}\x1b[0m"})
                            if GraphQLAuditor.last_extracted_operations:
                                for g_op in GraphQLAuditor.last_extracted_operations:
                                    if g_op not in api_structured_endpoints:
                                        api_structured_endpoints.append(g_op)
                                event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [GraphQL Spec Ingestor] Extracted {len(GraphQLAuditor.last_extracted_operations)} query/mutation operations for DAST fuzzing!\x1b[0m"})
                        except Exception as early_gql_err:
                            logger.debug(f"Early GraphQL discovery notice: {early_gql_err}")

                        if spec_synthesized_urls:
                            for s_url in spec_synthesized_urls:
                                if s_url not in clean_dynamic_endpoints:
                                    clean_dynamic_endpoints.append(s_url)
                    except Exception as spec_err:
                        logger.debug(f"API spec ingestion notice: {spec_err}")

                # Combine all candidate attack targets:
                # 1. Synthesized forms (highest fidelity - real form inputs)
                # 2. OpenAPI / Swagger synthesized REST endpoints
                # 3. Discovered parameterized endpoints
                # 4. Arjun-mined parameters
                # 5. Interactive action paths
                all_parameterized = [
                    u for u in dict.fromkeys(synthesized_form_urls + spec_synthesized_urls + param_endpoints + arjun_parameterized_urls)
                    if is_in_app_scope(u if isinstance(u, str) else u.get("url", ""))
                ]
                dast_targets = [
                    u for u in dict.fromkeys(all_parameterized + action_endpoints)
                    if is_in_app_scope(u if isinstance(u, str) else u.get("url", ""))
                ]
                if target_subdomains:
                    for item in target_subdomains:
                        clean_item = item.strip()
                        if (clean_item.startswith("http://") or clean_item.startswith("https://")) and clean_item not in dast_targets and is_in_app_scope(clean_item):
                            dast_targets.append(clean_item)
                # Include discovered dynamic in-scope endpoints
                for dep in discovered_endpoints:
                    if is_in_app_scope(dep) and dep not in dast_targets and not any(dep.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff")):
                        dast_targets.append(dep)
                if not dast_targets:
                    dast_targets = [u for u in clean_dynamic_endpoints[:50] if is_in_app_scope(u)]

                if seed_is_valid and seed_url and seed_url not in dast_targets and is_in_app_scope(seed_url):
                    dast_targets.insert(0, seed_url)

                # Strict perimeter enforcement & filtering: Ensure all DAST targets are strictly in-scope and ignore static assets / error handler pages
                from core.redirect_resolver import NOT_FOUND_REDIRECT_PATTERNS
                ignorable_exts = (".css", ".scss", ".sass", ".less", ".js", ".ts", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip")
                ignorable_err_patterns = tuple(set(NOT_FOUND_REDIRECT_PATTERNS + ("/error-pages/", "/errorpages/", "/error_pages/", "/errors/", "/500")))
                session_term_patterns = ("logout", "logoff", "signout", "destroy", "invalidate", "exit")

                def _is_valid_dast_candidate(url_str: str) -> bool:
                    u_low = (url_str or "").lower()
                    if any(u_low.endswith(ext) or f"{ext}?" in u_low for ext in ignorable_exts):
                        return False
                    if any(err in u_low for err in ignorable_err_patterns):
                        return False
                    if any(term in u_low for term in session_term_patterns):
                        return False
                    return True

                dast_targets = [u for u in dast_targets if is_in_app_scope(u) and _is_valid_dast_candidate(u)]
                all_parameterized = [u for u in all_parameterized if is_in_app_scope(u if isinstance(u, str) else u.get("url", "")) and _is_valid_dast_candidate(u if isinstance(u, str) else u.get("url", ""))]

                # =========================================================================
                # ENDPOINT CAPABILITY MODEL & SEMANTIC MAPPING
                # =========================================================================
                endpoint_capabilities = []
                proving_grounds = []
                try:
                    from core.capability_mapper import CapabilityMapper
                    endpoint_capabilities = CapabilityMapper.build_capability_map(
                        dast_targets,
                        api_structured_endpoints=api_structured_endpoints,
                    )
                    proving_grounds = CapabilityMapper.find_proving_grounds(endpoint_capabilities)
                    event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Capability Mapper] Mapped {len(endpoint_capabilities)} endpoints ({len(proving_grounds)} identity proving grounds identified).\x1b[0m"})
                except Exception as cap_err:
                    logger.debug(f"Capability mapping notice: {cap_err}")

                # =========================================================================
                # AUTH GATE TRIAGE (API-Hunter Pattern)
                # =========================================================================
                try:
                    from core.auth_gate_prober import AuthGateProber
                    prober = AuthGateProber()
                    probe_targets = dast_targets[:60]
                    auth_findings = prober.probe_all(probe_targets, concurrency=8)
                    auth_summary = prober.generate_summary(auth_findings)
                    if auth_summary["exposed_endpoints_count"] > 0:
                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[!] [AuthGate Prober] Detected {auth_summary['exposed_endpoints_count']} unauthenticated exposed endpoints returning 2xx data!\x1b[0m"})
                    elif auth_summary["reached_noauth_count"] > 0:
                        event_bus.emit("terminal_log", {"line": f"\x1b[33m[*] [AuthGate Prober] {auth_summary['reached_noauth_count']} endpoints reached application validation without authentication.\x1b[0m"})
                except Exception as p_err:
                    logger.debug(f"AuthGate prober notice: {p_err}")

                # =========================================================================
                # BEHAVIORAL PIPELINE: Discover → Classify → Hypothesize → Probe → Verify
                # Routes capability-classified endpoints to typed ExperimentPlanner methods,
                # executes probes via ExperimentExecutor, and collects verified findings.
                # Zero hardcoded targets — all routing derived from CapabilityMapper output.
                # =========================================================================
                try:
                    from core.experiment.planner import ExperimentPlanner
                    from core.experiment.executor import ExperimentExecutor
                    from models.endpoint import SemanticRole

                    # Two executors: unauthenticated (for BFLA/entity-exposure) and authenticated (for BOLA)
                    behavioral_executor_unauth = ExperimentExecutor(
                        default_headers={},  # No auth — BFLA / entity exposure probes
                        timeout=10,
                    )
                    behavioral_executor_auth = ExperimentExecutor(
                        default_headers=dict(active_auth_headers) if active_auth_headers else {},  # Auth — BOLA probes
                        timeout=10,
                    )
                    behavioral_findings: list = []
                    behavioral_plans_queued = 0

                    logger.info(f"[Behavioral Pipeline] Starting — {len(endpoint_capabilities)} capabilities to route.")
                    for cap in endpoint_capabilities:
                        try:
                            ep_url = cap.url
                            ep_method = cap.method.upper()
                            role = cap.semantic_role
                            path_params = getattr(cap, "path_params", [])
                            path_template = getattr(cap, "path_template", None)
                            body_keys = cap.parameter_locations.get("body", [])
                            body_template = {k: "test" for k in body_keys} if body_keys else None

                            plans_to_run: List[Tuple[Any, bool]] = []

                            logger.debug(f"[Behavioral Pipeline] Routing: {ep_method} {ep_url} | role={role} | path_params={path_params}")

                            # ---- ENTITY EXPOSURE: unauthenticated GET on identity/user collection ----
                            if role in (
                                SemanticRole.USER_COLLECTION.value,
                                SemanticRole.ENTITY_COLLECTION.value,
                            ) and ep_method == "GET":
                                plans_to_run.append((
                                    ExperimentPlanner.plan_entity_exposure(
                                        target_url=ep_url,
                                        method="GET",
                                    ),
                                    False
                                ))

                            # ---- BOLA: cross-user object access / mutation on entity singletons ----
                            if (role in (SemanticRole.ENTITY_SINGLETON.value, SemanticRole.SUBRESOURCE_MUTATION.value) or path_params) and path_params and (active_auth_headers or active_auth_headers2):
                                # Determine active requesting principal
                                creds_dict = getattr(self, "auth_credentials", None)
                                u_own = getattr(self, "active_user", None) or (creds_dict.get("username") if isinstance(creds_dict, dict) else None) or "1"

                                # Dynamic Victim/Target Identity Resolution:
                                # 1. Secondary credentials if configured for dual-principal testing
                                u_target = None
                                if hasattr(self, "auth_credentials2") and isinstance(self.auth_credentials2, dict) and self.auth_credentials2.get("username"):
                                    u_target = str(self.auth_credentials2["username"])

                                # 2. Discovered entity identifiers from World Model / prior endpoint observations
                                if not u_target:
                                    observed_ids = getattr(cap, "discovered_identifiers", [])
                                    foreign_ids = [str(eid) for eid in observed_ids if str(eid) != str(u_own)]
                                    if foreign_ids:
                                        u_target = foreign_ids[0]

                                # 3. OpenAPI Schema Default or Example for this path parameter
                                if not u_target and getattr(cap, "path_defaults", None):
                                    default_val = cap.path_defaults.get(path_params[0])
                                    if default_val and str(default_val) != str(u_own):
                                        u_target = str(default_val)

                                # 4. Technical Wire Differential fallback (neutral scalar mutation)
                                if not u_target:
                                    if str(u_own).isdigit():
                                        u_target = str(int(u_own) + 1)
                                    else:
                                        u_target = f"{u_own}_alt"

                                plans_to_run.append((
                                    ExperimentPlanner.plan_bola(
                                        target_url=ep_url,
                                        param_name=path_params[0],
                                        path_template=path_template,
                                        user1_val=u_target,
                                        user2_val=u_own,
                                        method=ep_method,
                                        body_template=body_template,
                                    ),
                                    True
                                ))

                            # ---- SQLi: path-parameter injection on entity singleton / parameterized endpoints ----
                            if (role == SemanticRole.ENTITY_SINGLETON.value or path_params) and path_params and ep_method in ("GET", "POST"):
                                base_seed = "sample"
                                if ep_url:
                                    parsed_ep = urllib.parse.urlparse(ep_url)
                                    path_segs = [s for s in parsed_ep.path.split("/") if s]
                                    if path_segs:
                                        base_seed = path_segs[-1]
                                plans_to_run.append((
                                    ExperimentPlanner.plan_boolean_sqli(
                                        target_url=ep_url,
                                        param_name=path_params[0],
                                        method=ep_method,
                                        baseline_val=base_seed,
                                        param_location="path",
                                        path_template=path_template,
                                    ),
                                    bool(active_auth_headers)
                                ))

                            # ---- SQLi & NoSQLi: search, filter, query, and body parameterized endpoints ----
                            query_params = cap.parameter_locations.get("query", [])
                            all_cand_params = query_params + body_keys
                            if role == SemanticRole.SEARCH.value or any(p in all_cand_params for p in ("q", "search", "query", "id", "filter", "name", "category")):
                                cand_param = next((p for p in all_cand_params if p in ("q", "search", "query", "id", "filter", "name", "category")), query_params[0] if query_params else (body_keys[0] if body_keys else "q"))
                                plans_to_run.append((
                                    ExperimentPlanner.plan_boolean_sqli(
                                        target_url=ep_url,
                                        param_name=cand_param,
                                        method=ep_method,
                                        body_template=body_template if ep_method in ("POST", "PUT") else None,
                                    ),
                                    bool(active_auth_headers)
                                ))
                                plans_to_run.append((
                                    ExperimentPlanner.plan_nosql_injection(
                                        target_url=ep_url,
                                        param_name=cand_param,
                                        method=ep_method,
                                        body_template=body_template if ep_method in ("POST", "PUT") else None,
                                    ),
                                    bool(active_auth_headers)
                                ))

                            # ---- AUTH BYPASS & NoSQL AUTH BYPASS: credential login endpoints ----
                            if role == SemanticRole.AUTHENTICATION.value and ep_method in ("POST", "PUT"):
                                ident_param = next((k for k in body_keys if k in ("email", "username", "user", "login")), "username" if "username" in body_keys else (body_keys[0] if body_keys else "username"))
                                pwd_param = next((k for k in body_keys if "pass" in k), "password")
                                plans_to_run.append((
                                    ExperimentPlanner.plan_auth_bypass(
                                        target_url=ep_url,
                                        identity_param=ident_param,
                                        password_param=pwd_param,
                                        method=ep_method,
                                        body_template=body_template,
                                    ),
                                    False
                                ))
                                plans_to_run.append((
                                    ExperimentPlanner.plan_nosql_auth_bypass(
                                        target_url=ep_url,
                                        identity_param=ident_param,
                                        password_param=pwd_param,
                                        method=ep_method,
                                        body_template=body_template,
                                    ),
                                    False
                                ))

                            # ---- BFLA: unauthenticated state mutation on non-registration endpoints ----
                            if role in (
                                SemanticRole.STATE_MUTATING.value,
                                SemanticRole.SUBRESOURCE_MUTATION.value,
                            ) and ep_method in ("PUT", "DELETE", "PATCH", "POST"):
                                plans_to_run.append((
                                    ExperimentPlanner.plan_bfla_mutation(
                                        target_url=ep_url,
                                        method=ep_method,
                                        param_name=path_params[0] if path_params else None,
                                        body_template=body_template,
                                    ),
                                    False
                                ))

                            # ---- BFLA: entity_singleton DELETE without auth ----
                            if role == SemanticRole.ENTITY_SINGLETON.value and ep_method == "DELETE" and path_params:
                                plans_to_run.append((
                                    ExperimentPlanner.plan_bfla_mutation(
                                        target_url=ep_url,
                                        method="DELETE",
                                        param_name=path_params[0],
                                        body_template=None,
                                    ),
                                    False
                                ))

                            # ---- MASS ASSIGNMENT: registration endpoints with model attribute injection ----
                            if role == SemanticRole.REGISTRATION.value and ep_method == "POST":
                                # Find entity proving ground URL if available
                                pg_url = None
                                proving_cap = None
                                for c in endpoint_capabilities:
                                    if c.semantic_role in (SemanticRole.ENTITY_SINGLETON.value, SemanticRole.USER_COLLECTION.value) and c.method.upper() == "GET":
                                        pg_url = c.url
                                        proving_cap = c
                                        break

                                # Schema Property Differential:
                                # Identify model attributes present in entity schema but omitted from registration form
                                candidate_escalations: List[str] = []
                                if proving_cap:
                                    entity_keys = proving_cap.parameter_locations.get("body", []) or getattr(proving_cap, "response_schema_properties", [])
                                    hidden_keys = [k for k in entity_keys if k not in body_keys]
                                    if hidden_keys:
                                        candidate_escalations.extend(hidden_keys)

                                # If no schema differential is available, test non-standard/untrusted body properties
                                if not candidate_escalations:
                                    candidate_escalations = [k for k in body_keys if k not in ("username", "password", "email")]
                                if not candidate_escalations and body_keys:
                                    candidate_escalations = [body_keys[-1]]
                                if not candidate_escalations:
                                    candidate_escalations = ["role"]

                                base = dict(body_template) if body_template else {}
                                if not base:
                                    rnd_tag = uuid.uuid4().hex[:6]
                                    base = {"username": f"user_{rnd_tag}", "password": f"Pass_{rnd_tag}!", "email": f"user_{rnd_tag}@test.local"}

                                plans_to_run.append((
                                    ExperimentPlanner.plan_mass_assignment(
                                        registration_url=ep_url,
                                        proving_ground_url=pg_url,
                                        escalation_param=candidate_escalations[0],
                                        base_body=base,
                                        method=ep_method,
                                    ),
                                    False
                                ))

                            for plan, use_auth_executor in plans_to_run:
                                behavioral_plans_queued += 1
                                executor = behavioral_executor_auth if use_auth_executor else behavioral_executor_unauth
                                b_result, b_evidence, b_findings = await asyncio.to_thread(
                                    executor.execute_plan, plan
                                )
                                for bf in b_findings:
                                    if not any(
                                        ex.get("matched_at") == bf.get("matched_at")
                                        and ex.get("template_id") == bf.get("template_id")
                                        for ex in findings
                                    ):
                                        findings.append(bf)
                                        graph.add_finding(
                                            f"target:{clean_domain}",
                                            bf.get("template_id", "behavioral"),
                                            f"[BEHAVIORAL] {bf.get('name')}",
                                            bf.get("severity", "HIGH"),
                                            details=bf,
                                        )
                                        event_bus.emit("terminal_log", {
                                            "line": f"\x1b[31m[💥 BEHAVIORAL INVARIANT CONFIRMED] {bf.get('name')} | {bf.get('matched_at')}\x1b[0m"
                                        })
                                behavioral_findings.extend(b_findings)
                        except Exception as bp_ep_err:
                            logger.warning(f"[Behavioral Pipeline] Endpoint routing notice for {cap.url}: {bp_ep_err}")

                    logger.info(f"[Behavioral Pipeline] Complete — {behavioral_plans_queued} plans queued, {len(behavioral_findings)} invariant-verified findings.")
                    event_bus.emit("terminal_log", {
                        "line": f"\x1b[36m[*] [Behavioral Pipeline] Queued {behavioral_plans_queued} experiments — {len(behavioral_findings)} invariant-verified findings.\x1b[0m"
                    })

                    # ---- JWT SECURITY & SIGNATURE FORGERY AUDIT ----
                    auth_hdr_val = active_auth_headers.get("Authorization", "")
                    if "Bearer eyJ" in auth_hdr_val:
                        jwt_token = auth_hdr_val.split("Bearer ", 1)[-1].strip()
                        jwt_target = seed_url or (live_urls[0] if live_urls else canonical_fallback)
                        jwt_cand_secrets = ["secret", "secret_key", "jwt_secret", "key", "password", "123456", "admin"]
                        for f_item in findings:
                            f_proof = f_item.get("proof", "") + str(f_item.get("details", ""))
                            for s_match in re.findall(r'["\'](?:secret_key|secret|jwt_secret)["\']\s*:\s*["\']([^"\']+)["\']', f_proof):
                                if s_match not in jwt_cand_secrets:
                                    jwt_cand_secrets.insert(0, s_match)
                        from core.api_auth_engine import APIAuthEngine
                        jwt_findings = await asyncio.to_thread(
                            APIAuthEngine.audit_jwt_vulnerabilities,
                            jwt_token,
                            jwt_target,
                            base_headers=active_auth_headers,
                            candidate_secrets=jwt_cand_secrets,
                        )
                        if jwt_findings:
                            for jf in jwt_findings:
                                if not any(ex.get("name") == jf.get("name") for ex in findings):
                                    findings.append(jf)
                                    graph.add_finding(
                                        f"target:{clean_domain}",
                                        jf.get("vuln_type", "jwt_vuln"),
                                        jf.get("name"),
                                        jf.get("severity", "CRITICAL"),
                                        details=jf,
                                    )
                                    event_bus.emit("terminal_log", {
                                        "line": f"\x1b[31m[🚨 JWT SECURITY FLAW CONFIRMED] {jf.get('name')} | Target: {jf.get('matched_at')}\x1b[0m"
                                    })
                except Exception as bp_err:
                    logger.warning(f"[Behavioral Pipeline Warning] Pipeline encountered non-fatal notice: {bp_err}")

                # =========================================================================
                # HYBRID OUT-OF-BAND (OAST) TESTING ENGINE

                # =========================================================================
                oast_instance = None
                try:
                    from core.oast_engine import OASTEngine
                    oast_instance = OASTEngine(custom_oast_url=custom_oast_url, local_port=oast_port)
                    if not custom_oast_url:
                        if oast_instance.start_local_listener():
                            event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [OAST Engine] Local callback listener active on port {oast_port} for Blind SSRF & Blind RCE\x1b[0m"})
                    else:
                        event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [OAST Engine] Connected to external OOB callback URL: {custom_oast_url}\x1b[0m"})
                except Exception as oast_init_err:
                    logger.debug(f"OAST init notice: {oast_init_err}")

                # =========================================================================
                # DYNAMIC WAF FINGERPRINTING & CONTEXTUAL ADAPTIVE EVASION ENGINE
                # =========================================================================
                waf_instance = None
                try:
                    from core.waf_engine import WAFEngine
                    waf_target = seed_url or (live_urls[0] if live_urls else canonical_fallback)
                    waf_instance = WAFEngine(waf_target, custom_headers=active_auth_headers)
                    waf_res = waf_instance.fingerprint_waf()
                    if waf_res.get("detected"):
                        event_bus.emit("terminal_log", {
                            "line": f"\x1b[33m[🛡️ WAF DETECTED] Identified {waf_res['waf_name']} WAF on {waf_target} (Confidence: {waf_res['confidence']})! Activating contextual adaptive evasion...\x1b[0m"
                        })
                    else:
                        event_bus.emit("terminal_log", {
                            "line": f"[+] [WAF Fingerprint] Perimeter is unshielded (No active WAF detected on {waf_target})."
                        })
                except Exception as waf_err:
                    logger.debug(f"WAF fingerprinting notice: {waf_err}")

                # Live partial persistence for Web UI
                try:
                    p_dir = config.output_dir / target_output_dir
                    p_dir.mkdir(parents=True, exist_ok=True)
                    with open(p_dir / "findings.json", "w", encoding="utf-8") as pf:
                        json.dump(findings, pf, indent=2)
                    pass
                except Exception:
                    pass

                # Nuclei Live DAST Server Daemon Streaming
                if enable_dast_server:
                    try:
                        from core.nuclei_dast_server import nuclei_dast_server
                        dast_report_file = config.output_dir / target_output_dir / "raw" / "nuclei_dast_server_report.json"
                        dast_report_file.parent.mkdir(parents=True, exist_ok=True)
                        if not nuclei_dast_server.is_running():
                            event_bus.emit("terminal_log", {"line": "\x1b[36m[*] [DAST Server] Activating persistent Nuclei DAST daemon on 127.0.0.1:9055...\x1b[0m"})
                            nuclei_dast_server.start(
                                report_path=dast_report_file,
                                concurrency=concurrency or 25,
                                rate_limit=rate_limit or 100,
                            )
                        else:
                            nuclei_dast_server.report_path = dast_report_file
                        
                        streamed_endpoints = set()
                        # 1. Forward structured OpenAPI/Swagger routes (preserving POST/PUT methods, JSON bodies, Content-Type)
                        for api_ep in api_structured_endpoints:
                            ep_u = api_ep.get("url")
                            if ep_u and ep_u not in streamed_endpoints:
                                if nuclei_dast_server.forward_structured_request(api_ep, default_headers=active_auth_headers):
                                    streamed_endpoints.add(ep_u)

                            # Synthesize and stream JSON mutations if endpoint has a structured body
                            if api_ep.get("body") and api_ep.get("method", "GET").upper() in ("POST", "PUT", "PATCH"):
                                try:
                                    from core.form_synthesizer import FormSynthesizer
                                    json_mutations = FormSynthesizer.synthesize_json_mutations(
                                        api_ep.get("body"),
                                        method=api_ep.get("method", "POST"),
                                        url=ep_u or api_ep.get("raw_url", ""),
                                        headers=active_auth_headers,
                                    )
                                    for mut_req in json_mutations:
                                        nuclei_dast_server.forward_structured_request(mut_req, default_headers=active_auth_headers)
                                except Exception as json_mut_err:
                                    logger.debug(f"JSON mutation streaming error: {json_mut_err}")

                        # 2. Forward synthesized form structured requests (preserving POST bodies & forms)
                        from core.form_synthesizer import FormSynthesizer
                        for form_req in FormSynthesizer.get_last_structured_requests():
                            f_u = form_req.get("url") or form_req.get("base_url")
                            if f_u and is_in_app_scope(f_u) and f_u not in streamed_endpoints:
                                if nuclei_dast_server.forward_structured_request(form_req, default_headers=active_auth_headers):
                                    streamed_endpoints.add(f_u)

                        # 3. Forward prioritized DAST target URLs
                        for dt in dast_targets[:50]:
                            if dt not in streamed_endpoints and is_in_app_scope(dt):
                                if nuclei_dast_server.forward_request("GET", dt, headers=active_auth_headers):
                                    streamed_endpoints.add(dt)

                        # 3. Parse Katana JSONL crawl output and stream discovered endpoints
                        if katana_raw_path and Path(katana_raw_path).exists():
                            try:
                                with open(katana_raw_path, "r", encoding="utf-8", errors="ignore") as kf:
                                    for k_line in kf:
                                        if not k_line.strip():
                                            continue
                                        try:
                                            k_obj = json.loads(k_line)
                                            req_sub = k_obj.get("request", {})
                                            k_ep = req_sub.get("endpoint") or k_obj.get("response", {}).get("url")
                                            if k_ep:
                                                from tools.crawl_tools import sanitize_pseudo_script_path
                                                k_ep = sanitize_pseudo_script_path(k_ep)
                                            k_meth = req_sub.get("method") or "GET"
                                            k_body = req_sub.get("body")
                                            if k_ep and is_in_target_scope(k_ep) and _is_valid_dast_candidate(k_ep):
                                                if k_ep not in streamed_endpoints:
                                                    if nuclei_dast_server.forward_request(k_meth, k_ep, headers=active_auth_headers, body=k_body):
                                                        streamed_endpoints.add(k_ep)
                                        except Exception:
                                            pass
                            except Exception as k_stream_err:
                                logger.debug(f"Katana stream parse notice: {k_stream_err}")

                        event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [DAST Server] Streamed {len(streamed_endpoints)} target endpoints into live fuzzing queue.\x1b[0m"})
                    except Exception as dast_srv_err:
                        logger.debug(f"DAST server stream notice: {dast_srv_err}")

                # =========================================================================
                # SOTA INTELLIGENT DAST ENGINE (RESTler ODG, LAYA Schema Fuzzing & UCB1 Bandit)
                # Precision parameter exploration, inert arm pruning, and Universal Oracles
                # =========================================================================
                try:
                    # Pre-DAST Session Heartbeat & Auto-Reauthentication
                    login_endpoint = login_target or seed_url
                    if credentials and login_endpoint and active_auth_headers:
                        try:
                            import urllib.request
                            probe_test_url = seed_url or login_endpoint
                            h_req = urllib.request.Request(
                                probe_test_url,
                                headers={
                                    "User-Agent": "Mozilla/5.0",
                                    **active_auth_headers,
                                }
                            )
                            is_expired_session = False
                            try:
                                with urllib.request.urlopen(h_req, timeout=5) as h_resp:
                                    resp_url = (h_resp.geturl() or "").lower()
                                    if any(k in resp_url for k in ("login", "signin", "auth")):
                                        is_expired_session = True
                            except urllib.error.HTTPError as h_err:
                                if h_err.code in (401, 403):
                                    is_expired_session = True
                                elif h_err.code in (301, 302, 303, 307, 308):
                                    loc = (h_err.headers.get("Location") or "").lower()
                                    if any(k in loc for k in ("login", "signin", "auth")):
                                        is_expired_session = True
                            except Exception:
                                pass

                            if is_expired_session:
                                event_bus.emit("terminal_log", {"line": "\x1b[33m[!] [Session Heartbeat] Session expired prior to Intelligent DAST. Re-authenticating...\x1b[0m"})
                                from tools.browser_tools import perform_programmatic_login
                                hb_res = perform_programmatic_login(login_endpoint, credentials, existing_headers=active_auth_headers)
                                c_raw = hb_res.get("auth_headers", {}).get("Cookie", "")
                                if c_raw:
                                    from tools.http_tools import merge_authenticated_cookies
                                    active_auth_headers["Cookie"] = merge_authenticated_cookies(active_auth_headers.get("Cookie", ""), c_raw)
                                    session_manager.update_headers(active_auth_headers)
                                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [Session Heartbeat] Refreshed session cookie for Intelligent DAST: {active_auth_headers['Cookie'][:35]}...\x1b[0m"})
                        except Exception as hb_err:
                            logger.debug(f"Pre-DAST session heartbeat check: {hb_err}")

                    # Filter out session destruction URLs from DAST candidates
                    safe_dast_targets = [
                        u for u in dast_targets
                        if not any(k in (u if isinstance(u, str) else u.get("url", "")).lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate", "exit", "deauth"))
                    ]

                    event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Intelligent DAST] Executing RESTler ODG & UCB1 Bandit fuzzing across {len(safe_dast_targets)} endpoints...\x1b[0m"})
                    from core.dast_intelligent.engine import IntelligentDASTEngine
                    verified_live_base = next((u for u in live_urls if u.startswith("https://")), None) or (live_urls[0] if live_urls else seed_url) or f"https://{clean_domain}"
                    target_api_base = verified_live_base or seed_url
                    intel_engine = IntelligentDASTEngine(
                        base_url=target_api_base,
                        auth_headers=active_auth_headers,
                        proxy=proxy,
                        probe_budget_per_endpoint=12,
                        output_dir=target_output_dir,
                    )
                    from core.form_synthesizer import FormSynthesizer
                    structured_forms = [
                        f for f in FormSynthesizer.get_last_structured_requests()
                        if is_in_app_scope(f.get("url") or f.get("base_url") or "")
                        and not any(k in (f.get("url") or f.get("base_url") or "").lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate"))
                    ]
                    intel_findings = await asyncio.to_thread(
                        intel_engine.run_assessment,
                        candidate_endpoints=safe_dast_targets,
                        api_structured_endpoints=api_structured_endpoints,
                        structured_forms=structured_forms,
                    )
                    if intel_findings:
                        for if_item in intel_findings:
                            if not any(ex.get("matched_at") == if_item.get("matched_at") and ex.get("template_id") == if_item.get("template_id") for ex in findings):
                                findings.append(if_item)
                                graph.add_finding(
                                    f"target:{clean_domain}",
                                    if_item.get("template_id", "intel_dast"),
                                    f"[DAST] {if_item.get('name')}",
                                    if_item.get("severity", "HIGH"),
                                    details=if_item,
                                )
                                event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 INTELLIGENT DAST FINDING] {if_item.get('name')} | Severity: {if_item.get('severity')} | URL: {if_item.get('matched_at')}\x1b[0m"})
                except Exception as intel_err:
                    logger.debug(f"Intelligent DAST notice: {intel_err}")

                # =========================================================================
                # NUCLEI DAST TEMPLATE SUITE (Server Daemon Collection & CLI Fuzzing)
                # Specialized injection fuzzing (SQLi, XSS, LFI, SSTI, SSRF, RCE, XXE, etc.)
                # =========================================================================
                try:
                    dag_state["executor"]["task"] = "Executing Nuclei DAST Fuzzing Suite"
                    event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="VulnAssessor")
                    event_bus.emit(
                        "agent_thought",
                        {"thought": "Pillar 7 (Stage 2b): Processing Nuclei DAST fuzzing suite against crawled stream & endpoints."},
                        agent_name="VulnAssessor",
                    )
                    event_bus.emit("terminal_log", {"line": "\x1b[35m[*] [Nuclei DAST Suite] Processing specialized injection fuzzing (101 templates: SQLi, XSS, LFI, SSTI, SSRF, RCE, XXE)...\x1b[0m"})
                    
                    from core.nuclei_dast_server import nuclei_dast_server
                    if nuclei_dast_server.is_running():
                        event_bus.emit("terminal_log", {"line": "\x1b[36m[*] [Nuclei DAST Server] Draining live fuzzing queue...\x1b[0m"})
                        await asyncio.to_thread(nuclei_dast_server.wait_for_idle, 40)
                        dast_server_findings = nuclei_dast_server.get_findings()
                        if dast_server_findings:
                            findings.extend(dast_server_findings)
                            for f in dast_server_findings:
                                graph.add_finding(
                                    f"target:{clean_domain}",
                                    f"dast_{f.get('template_id', 'vuln')}",
                                    f"[DAST] {f.get('name', 'Finding')}",
                                    f.get("severity", "HIGH"),
                                    cve_ids=f.get("cve_ids", []),
                                    details=f,
                                )
                                event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 NUCLEI DAST FINDING] {f.get('name')} | Severity: {f.get('severity')} | URL: {f.get('matched_at')}\x1b[0m"})
                except Exception as nd_err:
                    logger.debug(f"Nuclei DAST suite execution notice: {nd_err}")

                # =========================================================================
                # JWT SECURITY AUDIT (alg:none, weak HMAC secrets, expiration)
                # =========================================================================
                try:
                    from core.jwt_tester import run_jwt_audit
                    target_api_base = seed_url or (live_urls[0] if live_urls else canonical_fallback)
                    jwt_hits = run_jwt_audit(target_api_base, active_auth_headers)
                    if jwt_hits:
                        findings.extend(jwt_hits)
                        for jh in jwt_hits:
                            graph.add_finding(f"target:{clean_domain}", jh.get("template_id", "jwt"), f"[JWT] {jh.get('name')}", jh.get("severity", "HIGH"), details=jh)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 JWT VULNERABILITY] {jh.get('name')} | URL: {jh.get('matched_at')}\x1b[0m"})
                except Exception as j_err:
                    logger.debug(f"JWT audit notice: {j_err}")

                # =========================================================================
                # CORS MISCONFIGURATION AUDIT
                # =========================================================================
                try:
                    from core.cors_checker import run_cors_audit
                    cors_hits = run_cors_audit(dast_targets, auth_headers=active_auth_headers)
                    if cors_hits:
                        findings.extend(cors_hits)
                        for ch in cors_hits:
                            graph.add_finding(f"target:{clean_domain}", ch.get("template_id", "cors"), f"[CORS] {ch.get('name')}", ch.get("severity", "HIGH"), details=ch)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 CORS MISCONFIGURATION] {ch.get('name')} | URL: {ch.get('matched_at')}\x1b[0m"})
                except Exception as c_err:
                    logger.debug(f"CORS audit notice: {c_err}")

                # =========================================================================
                # GRAPHQL SECURITY AUDIT
                # =========================================================================
                try:
                    from core.graphql_auditor import GraphQLAuditor
                    target_api_base = seed_url or (live_urls[0] if live_urls else canonical_fallback)
                    gql_candidates = set()
                    for p in GraphQLAuditor.COMMON_GRAPHQL_PATHS:
                        gql_candidates.add(urllib.parse.urljoin(target_api_base, p))
                    for ep in (dast_targets + clean_dynamic_endpoints):
                        if "graphql" in ep.lower() or "query" in ep.lower():
                            gql_candidates.add(ep.split("?")[0])

                    for gql_u in gql_candidates:
                        if is_in_app_scope(gql_u):
                            gql_hits = GraphQLAuditor.audit_endpoint(gql_u, auth_headers=active_auth_headers)
                            if gql_hits:
                                for gh in gql_hits:
                                    if not any(f.get("template_id") == gh.get("template_id") and f.get("matched_at") == gh.get("matched_at") for f in findings):
                                        findings.append(gh)
                                        graph.add_finding(f"target:{clean_domain}", gh.get("template_id", "graphql"), f"[GRAPHQL] {gh.get('name')}", gh.get("severity", "LOW"), details=gh)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[33m[⚡ GRAPHQL AUDIT HIT] {gh.get('name')} | URL: {gh.get('matched_at')}\x1b[0m"})
                except Exception as gql_err:
                    logger.debug(f"GraphQL audit notice: {gql_err}")

                # =========================================================================
                # PASSIVE SECRET & INFORMATION DISCLOSURE SCANNER (Full Crawl Corpus)
                # =========================================================================
                try:
                    from core.secret_scanner import SecretScanner
                    import concurrent.futures

                    corpus_to_scan = []
                    # 1. Probe hits from fuzzer
                    for h in all_probe_hits:
                        if isinstance(h, dict) and h.get("body_sample"):
                            corpus_to_scan.append({"url": h.get("path") or clean_domain, "body": h.get("body_sample"), "headers": {}})

                    # 2. Concurrently fetch baseline GET responses of all discovered/crawled endpoints
                    endpoints_to_inspect = list(dict.fromkeys(dast_targets + clean_dynamic_endpoints))
                    event_bus.emit("terminal_log", {"line": f"\x1b[36m[*] [Passive Corpus Scanner] Ingesting & analyzing full response bodies across {len(endpoints_to_inspect)} discovered endpoints...\x1b[0m"})

                    def _fetch_endpoint_content(ep_u: str):
                        try:
                            _req = urllib.request.Request(
                                ep_u,
                                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AIAssetDiscovery/1.0", **(active_auth_headers or {})}
                            )
                            with urllib.request.urlopen(_req, timeout=4) as _r:
                                _b = _r.read().decode("utf-8", errors="ignore")
                                _hdrs = dict(_r.headers)
                                return {"url": ep_u, "body": _b, "headers": _hdrs}
                        except Exception:
                            return None

                    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as fetch_exec:
                        fetched_results = list(fetch_exec.map(_fetch_endpoint_content, endpoints_to_inspect))
                        for fr in fetched_results:
                            if fr:
                                corpus_to_scan.append(fr)

                    if corpus_to_scan:
                        secret_hits = SecretScanner.scan_corpus(corpus_to_scan)
                        if secret_hits:
                            for sh in secret_hits:
                                if not any(ex.get("matched_at") == sh.get("matched_at") and ex.get("template_id") == sh.get("template_id") for ex in findings):
                                    findings.append(sh)
                                    graph.add_finding(f"target:{clean_domain}", sh.get("template_id", "secret"), f"[PASSIVE] {sh.get('name')}", sh.get("severity", "HIGH"), details=sh)
                                    event_bus.emit("terminal_log", {"line": f"\x1b[31m[🔍 PASSIVE LEAK DETECTED] {sh.get('name')} | At: {sh.get('matched_at')}\x1b[0m"})
                except Exception as s_err:
                    logger.debug(f"Secret scanner notice: {s_err}")

                # Target-Agnostic Parameter Candidate Selection:
                # Dispatches parameterized query endpoints and structured request bodies (POST, PUT, PATCH with form/JSON/XML data)
                # Static assets and parameter-less bare routes are strictly excluded to prevent scan stalls
                def _is_fuzzable_candidate(item: Any) -> bool:
                    if not item:
                        return False
                    cand_u = item if isinstance(item, str) else item.get("url", "")
                    if not is_in_app_scope(cand_u):
                        return False
                    cand_low = cand_u.lower()
                    if any(cand_low.endswith(ext) or f"{ext}?" in cand_low for ext in ignorable_exts):
                        return False
                    if any(k in cand_low for k in ("logout", "logoff", "signout", "destroy", "exit")):
                        return False
                    if isinstance(item, dict):
                        # Accept structured requests with body (JSON, XML, multipart, form-encoded, or raw post_data)
                        has_body = bool(
                            item.get("data")
                            or item.get("body")
                            or item.get("post_data")
                            or item.get("json")
                            or item.get("params")
                        )
                        is_state_mutation = item.get("method", "").upper() in ("POST", "PUT", "PATCH", "DELETE")
                        has_query = "?" in cand_u and "=" in cand_u
                        return has_body or (is_state_mutation and cand_u) or has_query
                    # Raw string URL candidate requires query parameter assignment
                    return "?" in cand_u and "=" in cand_u

                # =========================================================================
                # PARALLEL WORKER POOL & MULTI-LANE DAST CONCURRENCY (Phases 7 & 8)
                # Dispatches independent workers: Nuclei DAST, Dalfox XSS, SQLMap,
                # BOLA/BFLA, Surgical Forms, and Tactical RAG Evasion concurrently.
                # =========================================================================
                try:
                    from agents.parallel_workers.worker_pool import ParallelWorkerPool
                    from core.form_synthesizer import FormSynthesizer

                    structured_forms = [
                        f for f in FormSynthesizer.get_last_structured_requests()
                        if is_in_app_scope(f.get("url") or f.get("base_url") or "")
                        and not any(k in (f.get("url") or f.get("base_url") or "").lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate"))
                    ]

                    # Deduplicate candidate endpoints for Nuclei DAST
                    ignorable_dast_exts = (
                        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
                        ".woff", ".woff2", ".ttf", ".eot", ".map", ".txt", ".xml", ".pdf", ".zip"
                    )
                    raw_fuzzable = [
                        u for u in dast_targets
                        if is_in_app_scope(u)
                        and not any(u.lower().split("?")[0].endswith(ext) for ext in ignorable_dast_exts)
                    ]
                    seen_sigs = set()
                    fuzzable_dast_targets = []
                    for u in raw_fuzzable:
                        try:
                            p = urlparse(u)
                            qs_keys = tuple(sorted(urllib.parse.parse_qs(p.query).keys()))
                            sig = (p.path.rstrip("/").lower(), qs_keys)
                            if sig not in seen_sigs:
                                seen_sigs.add(sig)
                                fuzzable_dast_targets.append(u)
                        except Exception:
                            if u not in fuzzable_dast_targets:
                                fuzzable_dast_targets.append(u)

                    for s_req in structured_forms:
                        req_u = s_req.get("url") or s_req.get("base_url") or ""
                        if req_u and is_in_app_scope(req_u) and req_u not in fuzzable_dast_targets:
                            fuzzable_dast_targets.append(req_u)

                    # Normalized parameterized endpoints for Dalfox, SQLMap, and RAG Evasion
                    parameterized_candidates = [
                        u for u in (all_parameterized + fuzzable_dast_targets)
                        if _is_fuzzable_candidate(u)
                    ]
                    for s_req in structured_forms:
                        if _is_fuzzable_candidate(s_req) and s_req not in parameterized_candidates:
                            parameterized_candidates.append(s_req)

                    # Proactively synthesize JSON POST candidates for discovered auth & stateful endpoints
                    for ep_u in fuzzable_dast_targets:
                        ep_low = ep_u.lower()
                        if any(k in ep_low for k in ("/login", "/signin", "/auth")) and not any(k in ep_low for k in ("logout", "destroy", "whoami", "details")):
                            login_post_candidate = {
                                "url": ep_u,
                                "method": "POST",
                                "data": {"email": "test@test.com", "password": "password123"},
                                "headers": {"Content-Type": "application/json"}
                            }
                            if not any(isinstance(c, dict) and c.get("url") == ep_u for c in parameterized_candidates):
                                parameterized_candidates.append(login_post_candidate)

                    k_file = str(katana_raw_path) if katana_raw_path and Path(katana_raw_path).exists() and Path(katana_raw_path).stat().st_size > 0 else None

                    worker_pool = ParallelWorkerPool(
                        target_domain=clean_domain,
                        target_output_dir=target_output_dir,
                        seed_url=seed_url or (live_urls[0] if live_urls else canonical_fallback),
                        proxy=proxy,
                        concurrency=concurrency or 4,
                        katana_jsonl_path=k_file,
                        user2_auth=active_auth_headers2,
                        technologies=technologies if "technologies" in locals() else [],
                        waf_detected=waf_res.get("detected", False) if "waf_res" in locals() and waf_res else False,
                    )

                    pool_findings = await worker_pool.run_all_workers(
                        discovered_endpoints=fuzzable_dast_targets,
                        structured_forms=structured_forms,
                        parameterized_endpoints=parameterized_candidates,
                        active_auth_headers=active_auth_headers,
                        enable_nuclei=True,
                        enable_dalfox=True,
                        enable_sqlmap=True,
                        enable_bola=True,
                        enable_forms=True,
                        enable_rag_evasion=True,
                    )

                    if pool_findings:
                        for pf in pool_findings:
                            if not any(ex.get("matched_at") == pf.get("matched_at") and ex.get("template_id") == pf.get("template_id") for ex in findings):
                                findings.append(pf)
                                graph.add_finding(
                                    f"target:{clean_domain}",
                                    pf.get("template_id", "parallel_worker_vuln"),
                                    f"[{pf.get('discovered_by_worker', 'DAST').upper()}] {pf.get('name', 'Vulnerability')}",
                                    pf.get("severity", "HIGH"),
                                    cve_ids=pf.get("cve_ids", []),
                                    details=pf,
                                )
                except Exception as pool_err:
                    logger.error(f"[ParallelWorkerPool] Execution error: {pool_err}", exc_info=True)


                # Persist verified DAST findings immediately to disk
                try:
                    p_dir = config.output_dir / target_output_dir
                    p_dir.mkdir(parents=True, exist_ok=True)
                    with open(p_dir / "findings.json", "w", encoding="utf-8") as pf:
                        json.dump(findings, pf, indent=2)
                    pass
                except Exception:
                    pass

                # =========================================================================
                # PROTOCOL & CONTENT-TYPE SPECIFIC ADAPTERS
                # (GraphQL Introspection, XML/SOAP/XXE, AI/LLM Route Prober)
                # =========================================================================
                try:
                    from core.protocol_adapters import GraphQLAdapter, XMLXXEAdapter, AILlmAdapter
                    protocol_targets = dast_targets or live_urls

                    # 1. GraphQL Adapter
                    graphql_candidates = [u for u in protocol_targets if "/graphql" in u.lower()]
                    if not graphql_candidates and live_urls:
                        from urllib.parse import urlparse
                        base_origin = f"{urlparse(live_urls[0]).scheme}://{urlparse(live_urls[0]).netloc}"
                        graphql_candidates.append(f"{base_origin}/graphql")

                    for g_url in graphql_candidates:
                        g_finding, g_ops = await asyncio.to_thread(GraphQLAdapter.test_endpoint, g_url, active_auth_headers)
                        if g_finding:
                            findings.append(g_finding)
                            graph.add_finding(f"target:{clean_domain}", g_finding.get("template_id"), f"[GraphQL] {g_finding.get('name')}", g_finding.get("severity", "MEDIUM"), details=g_finding)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 GRAPHQL INTROSPECTION] Disclosed {len(g_ops)} operations on {g_url}\x1b[0m"})

                    # 2. XML / SOAP / XXE Adapter
                    xml_candidates = [u for u in protocol_targets if any(k in u.lower() for k in ("/parse", "/upload", "/soap", "/xxe", "/xml"))]
                    for x_url in xml_candidates:
                        x_finds = await asyncio.to_thread(XMLXXEAdapter.test_endpoint, x_url, oast_instance, active_auth_headers)
                        for xf in x_finds:
                            findings.append(xf)
                            graph.add_finding(f"target:{clean_domain}", xf.get("template_id"), f"[XXE] {xf.get('name')}", xf.get("severity", "HIGH"), details=xf)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 XXE CONFIRMED] {xf.get('name')} | URL: {xf.get('matched_at')}\x1b[0m"})

                    # 3. AI / LLM Route Prober
                    ai_candidates = [u for u in protocol_targets if any(k in u.lower() for k in ("/v1/chat/completions", "/v1/models", "/mcp/", "/ai/"))]
                    for ai_url in ai_candidates:
                        ai_finds = await asyncio.to_thread(AILlmAdapter.test_endpoint, ai_url, active_auth_headers)
                        for af in ai_finds:
                            findings.append(af)
                            graph.add_finding(f"target:{clean_domain}", af.get("template_id"), f"[AI] {af.get('name')}", af.get("severity", "HIGH"), details=af)
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 AI GATEWAY EXPOSURE] {af.get('name')} | URL: {af.get('matched_at')}\x1b[0m"})
                except Exception as proto_err:
                    logger.debug(f"Protocol adapters notice: {proto_err}")

                # =========================================================================
                # HTTP REQUEST SMUGGLING & DESYNCHRONIZATION AUDIT (CL.TE, TE.CL, h2c)
                # =========================================================================
                try:
                    from core.smuggler_auditor import SmugglerAuditor
                    smuggle_targets = list(dict.fromkeys(live_urls + ([seed_url] if seed_url else [])))
                    if smuggle_targets:
                        event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [SmugglerAuditor] Auditing {len(smuggle_targets[:4])} edge gateways for HTTP Request Smuggling (CL.TE, TE.CL, h2c)...\x1b[0m"})
                        smuggler = SmugglerAuditor()
                        for s_target in smuggle_targets[:4]:
                            s_findings = await smuggler.audit_endpoint(s_target)
                            for sf in s_findings:
                                f_dict = sf.to_finding_dict()
                                findings.append(f_dict)
                                graph.add_finding(f"target:{clean_domain}", f_dict["template_id"], f_dict["name"], f_dict["severity"], details=f_dict)
                                event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 HTTP REQUEST SMUGGLING CONFIRMED] {f_dict['name']} on {sf.target_url}\x1b[0m"})
                except Exception as smuggle_err:
                    logger.debug(f"SmugglerAuditor notice: {smuggle_err}")

                # =========================================================================
                # ACTIVE OAST & BURP COLLABORATOR PARAMETER / HEADER FUZZER
                # =========================================================================
                if oast_instance:
                    try:
                        from core.oast_fuzzer import OASTFuzzer
                        oast_targets = list(dict.fromkeys(all_parameterized + dast_targets))
                        event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [OAST Fuzzer] Injecting Burp Collaborator / OAST payloads across {len(oast_targets)} candidate endpoints & headers...\x1b[0m"})
                        oast_fuzzer = OASTFuzzer(oast_instance, auth_headers=active_auth_headers)
                        await asyncio.to_thread(oast_fuzzer.run_fuzzer, oast_targets)
                    except Exception as oast_fuzz_err:
                        logger.debug(f"OAST fuzzer dispatch notice: {oast_fuzz_err}")

                # =========================================================================
                # UNIFIED BEHAVIORAL TESTING & INVARIANT VERIFICATION PIPELINE
                # (Capability A: Input/Auth Mutation, Capability B: Identity Boundary, Capability C: Entity Exposure)
                # =========================================================================
                try:
                    from core.experiment.executor import ExperimentExecutor
                    from core.experiment.planner import ExperimentPlanner
                    from core.jwt_tester import JWTTester
                    from models.endpoint import SemanticRole

                    behavioral_executor = ExperimentExecutor(default_headers=active_auth_headers)
                    event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Behavioral Invariant Pipeline] Executing differential experiments across {len(endpoint_capabilities)} mapped capabilities...\x1b[0m"})

                    for cap in endpoint_capabilities:
                        # Capability A1: Differential SQLi on Search / Filter Endpoints
                        if cap.semantic_role == SemanticRole.SEARCH.value or any(p in cap.parameters for p in ("q", "search", "query", "id")):
                            candidate_param = next((p for p in cap.parameters if p in ("q", "search", "query", "id")), (cap.parameters[0] if cap.parameters else "q"))
                            plan = ExperimentPlanner.plan_boolean_sqli(
                                target_url=cap.url,
                                param_name=candidate_param,
                                method=cap.method,
                                body_template=cap.request_body if cap.method == "POST" else None,
                            )
                            res, ev, b_finds = await asyncio.to_thread(behavioral_executor.execute_plan, plan)
                            if res.is_confirmed:
                                for bf in b_finds:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "sqli"), f"[Behavioral SQLi] {bf.get('name')}", bf.get("severity", "HIGH"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 BEHAVIORAL SQLi CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                            # Capability A1.1: Differential NoSQLi on Search / Filter Endpoints
                            plan_nosql = ExperimentPlanner.plan_nosql_injection(
                                target_url=cap.url,
                                param_name=candidate_param,
                                method=cap.method,
                                body_template=cap.request_body if cap.method == "POST" else None,
                            )
                            res_n, ev_n, b_finds_n = await asyncio.to_thread(behavioral_executor.execute_plan, plan_nosql)
                            if res_n.is_confirmed:
                                for bf in b_finds_n:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "nosqli"), f"[Behavioral NoSQLi] {bf.get('name')}", bf.get("severity", "HIGH"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 BEHAVIORAL NoSQLi CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                        # Capability A2: Authentication Bypass on Credential Login Endpoints
                        if cap.semantic_role == SemanticRole.AUTHENTICATION.value and cap.method in ("POST", "PUT"):
                            ident_param = next((p for p in cap.parameters if p in ("email", "username", "user", "login")), "email")
                            plan = ExperimentPlanner.plan_auth_bypass(
                                target_url=cap.url,
                                identity_param=ident_param,
                                password_param="password",
                                method=cap.method,
                                body_template=cap.request_body,
                            )
                            res, ev, b_finds = await asyncio.to_thread(behavioral_executor.execute_plan, plan)
                            if res.is_confirmed:
                                for bf in b_finds:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "auth_bypass"), f"[Auth Bypass] {bf.get('name')}", bf.get("severity", "CRITICAL"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 AUTH BYPASS CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                            # Capability A2.1: NoSQL Authentication Bypass on Login Endpoints
                            plan_nosql_auth = ExperimentPlanner.plan_nosql_auth_bypass(
                                target_url=cap.url,
                                identity_param=ident_param,
                                password_param="password",
                                method=cap.method,
                                body_template=cap.request_body,
                            )
                            res_na, ev_na, b_finds_na = await asyncio.to_thread(behavioral_executor.execute_plan, plan_nosql_auth)
                            if res_na.is_confirmed:
                                for bf in b_finds_na:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "nosqli_auth_bypass"), f"[NoSQL Auth Bypass] {bf.get('name')}", bf.get("severity", "CRITICAL"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 NoSQL AUTH BYPASS CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                        # Capability B2: Mass Assignment Privilege Escalation
                        if cap.semantic_role == SemanticRole.REGISTRATION.value and cap.method in ("POST", "PUT"):
                            plan = ExperimentPlanner.plan_mass_assignment(
                                registration_url=cap.url,
                                escalation_param="role",
                                escalation_val="admin",
                                method=cap.method,
                            )
                            res, ev, b_finds = await asyncio.to_thread(behavioral_executor.execute_plan, plan)
                            if res.is_confirmed:
                                for bf in b_finds:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "mass_assignment"), f"[Mass Assignment] {bf.get('name')}", bf.get("severity", "HIGH"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 MASS ASSIGNMENT CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                        # Capability C: Unauthenticated Entity Collection Exposure
                        # Capability C: Unauthenticated Entity Collection Exposure
                        if cap.method == "GET" and cap.semantic_role == SemanticRole.ENTITY_COLLECTION.value:
                            plan = ExperimentPlanner.plan_entity_exposure(target_url=cap.url, method="GET")
                            res, ev, b_finds = await asyncio.to_thread(behavioral_executor.execute_plan, plan)
                            if res.is_confirmed:
                                for bf in b_finds:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "entity_exposure"), f"[Entity Leak] {bf.get('name')}", bf.get("severity", "HIGH"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 ENTITY LEAK CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                    # Capability B1: JWT Signature Verification Bypass on Proving Grounds
                    discovered_jwts = JWTTester.extract_jwts_from_headers(active_auth_headers)
                    if not discovered_jwts:
                        for bf in findings:
                            t_val = (bf.get("details", {}) or {}).get("token") or (bf.get("details", {}) or {}).get("jwt")
                            if t_val and isinstance(t_val, str) and t_val.startswith("eyJ"):
                                discovered_jwts.append(t_val)
                    if discovered_jwts and proving_grounds:
                        raw_jwt = discovered_jwts[0]
                        none_jwt = JWTTester.forge_alg_none_token(raw_jwt)
                        for pg in proving_grounds[:3]:
                            plan = ExperimentPlanner.plan_jwt_verification(
                                proving_ground_url=pg.url,
                                valid_jwt=raw_jwt,
                                tampered_none_jwt=none_jwt,
                                method=pg.method,
                            )
                            res, ev, b_finds = await asyncio.to_thread(behavioral_executor.execute_plan, plan)
                            if res.is_confirmed:
                                for bf in b_finds:
                                    if not any(ex.get("matched_at") == bf.get("matched_at") and ex.get("template_id") == bf.get("template_id") for ex in findings):
                                        findings.append(bf)
                                        graph.add_finding(f"target:{clean_domain}", bf.get("template_id", "jwt"), f"[JWT] {bf.get('name')}", bf.get("severity", "CRITICAL"), details=bf)
                                        event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 JWT BYPASS CONFIRMED] {bf.get('name')} | URL: {bf.get('matched_at')}\x1b[0m"})

                except Exception as beh_err:
                    logger.warning(f"[Behavioral Pipeline Warning] Pipeline encountered non-fatal notice: {beh_err}")

            # Hypothesis-Driven Exploit Escalation & Lateral Movement Loop
            escalation_hypotheses = []
            for f in findings:
                chain_hyp = HypothesisReasoningEngine.chain_hypothesis(f)
                if chain_hyp and chain_hyp.id not in [h.id for h in escalation_hypotheses]:
                    escalation_hypotheses.append(chain_hyp)

            if escalation_hypotheses:
                event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [Exploit Escalation Loop] Formulated {len(escalation_hypotheses)} post-exploitation hypotheses...\x1b[0m"})
                for eh in escalation_hypotheses[:3]:
                    event_bus.emit("terminal_log", {"line": f"    -> [{eh.vulnerability_class}] {eh.rationale} on {eh.target}"})

        dag_state["executor"]["status"] = "completed"
        dag_state["executor"]["task"] = "Scanners completed"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ExecutorAgent")

        # =========================================================================
        # OAST INTERACTION POLLING & ASYNC CALLBACK CORRELATION
        # =========================================================================
        if oast_instance:
            try:
                event_bus.emit("terminal_log", {"line": "[*] [OAST Correlator] Polling Burp Collaborator / Interactsh for asynchronous callbacks..."})
                oast_hits = await asyncio.to_thread(oast_instance.poll_callbacks, wait_seconds=6.0)
                if oast_hits:
                    event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 OAST CALLBACKS VERIFIED] Detected {len(oast_hits)} out-of-band triggers!\x1b[0m"})
                    for oh in oast_hits:
                        if not any(ex.get("matched_at") == oh.get("matched_at") and ex.get("template_id") == oh.get("template_id") for ex in findings):
                            findings.append(oh)
                            graph.add_finding(f"target:{clean_domain}", oh.get("template_id", "oast"), f"[OAST] {oh.get('name')}", oh.get("severity", "HIGH"), details=oh)
                oast_instance.stop_local_listener()
            except Exception as oast_poll_err:
                logger.debug(f"OAST polling notice: {oast_poll_err}")

        # =========================================================================
        # UNIFIED FINDING DEDUPLICATION & PROOF CONSOLIDATION
        # =========================================================================
        try:
            from core.finding_deduplicator import FindingDeduplicator
            pre_dedup_count = len(findings)
            findings = FindingDeduplicator.consolidate_findings(findings)
            if len(findings) < pre_dedup_count:
                event_bus.emit("terminal_log", {
                    "line": f"\x1b[32m[+] [Finding Deduplicator] Consolidated {pre_dedup_count} raw findings into {len(findings)} verified, deduplicated findings.\x1b[0m"
                })
        except Exception as dedup_err:
            logger.debug(f"Finding deduplication notice: {dedup_err}")

        # =========================================================================
        # AUTOMATED PYTHON POC SYNTHESIS & REPRODUCIBILITY VERIFICATION (AIPoCVerifier)
        # =========================================================================
        try:
            from core.poc_verifier import AIPoCVerifier
            high_sev_findings = [f for f in findings if (f.get("severity") or "").upper() in ("CRITICAL", "HIGH")][:5]
            if high_sev_findings:
                event_bus.emit("terminal_log", {"line": f"\x1b[35m[*] [AIPoCVerifier] Synthesizing & executing deterministic Python PoC verifications for top {len(high_sev_findings)} Critical/High findings...\x1b[0m"})
                for h_f in high_sev_findings:
                    f_name = h_f.get("name", "Vulnerability")
                    f_url = h_f.get("matched_at", "")
                    if f_url:
                        try:
                            poc_gen = await AIPoCVerifier.generate_poc_script(
                                finding_name=f_name,
                                target_url=f_url,
                                finding_details=h_f.get("details"),
                                severity=h_f.get("severity", "HIGH"),
                            )
                            if poc_gen.get("status") == "success" and poc_gen.get("script_code"):
                                h_f["poc_script"] = poc_gen["script_code"]
                                exec_res = await AIPoCVerifier.execute_poc_script(poc_gen["script_code"], timeout=10)
                                h_f["poc_verified"] = exec_res.get("is_confirmed", False)
                                if exec_res.get("is_confirmed"):
                                    event_bus.emit("terminal_log", {"line": f"\x1b[32m[+] [PoC Verified] Standalone Python script successfully confirmed {f_name} on {f_url}!\x1b[0m"})
                        except Exception as poc_err:
                            logger.debug(f"PoC verification notice for {f_name}: {poc_err}")
        except Exception as poc_engine_err:
            logger.debug(f"AIPoCVerifier engine notice: {poc_engine_err}")


        # =========================================================================
        # PILLAR 7: ATTACK-PATH CHAINING & MULTI-STEP CORRELATION
        # =========================================================================
        dag_state["chaining"]["status"] = "running"
        dag_state["chaining"]["task"] = "Chaining multi-step signals into attack paths"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ChainingEngine")
        event_bus.emit(
            "agent_thought",
            {"thought": "Pillar 7: Chaining multi-domain signals into validated attack paths."},
            agent_name="ChainingEngine",
        )
        event_bus.emit("terminal_log", {"line": "[*] [Chaining Engine] Correlating discovered vulnerabilities into multi-hop exploit paths..."})
        assets = correlator.finalize()
        attack_chains = AttackPathChainingEngine.identify_attack_chains(
            assets=[a.model_dump() for a in assets],
            findings=findings,
        )
        blast_radius = AttackPathChainingEngine.compute_blast_radius(findings, attack_chains)
        attack_graph_cytoscape = AttackPathChainingEngine.build_cytoscape_attack_graph(attack_chains)
        event_bus.emit("terminal_log", {
            "line": f"\x1b[35m[💥 Blast Radius Synthesis] Score: {blast_radius['blast_radius_score']}/100 ({blast_radius['risk_tier']}) | Impact: {blast_radius['classification']}\x1b[0m"
        })
        for ch in attack_chains:
            event_bus.emit("terminal_log", {
                "line": f"    -> [{ch.get('chain_id')}] {ch.get('chain_name')} (Blast: {ch.get('blast_radius_score')}/100)"
            })
        dag_state["chaining"]["status"] = "completed"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ChainingEngine")

        # =========================================================================
        # PILLAR 8: SYNTHESIS, GRAPH PERSISTENCE & REPORT STUDIO
        # =========================================================================
        dag_state["reporter"]["status"] = "running"
        dag_state["reporter"]["task"] = "Generating Executive CTEM Report & DevSecOps Patches"
        dag_state["orchestrator"]["status"] = "completed"
        dag_state["orchestrator"]["task"] = "Mission Accomplished"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ReportStudio")
        event_bus.emit(
            "agent_thought",
            {"thought": "Pillar 8: Generating Executive CTEM Report & DevSecOps Auto-Remediation Patches."},
            agent_name="ReportStudio",
        )
        event_bus.emit("terminal_log", {"line": "\x1b[32m[+] [Report Studio] Synthesizing executive report & remediation diffs...\x1b[0m"})

        domain_dir = config.output_dir / target_output_dir
        domain_dir.mkdir(parents=True, exist_ok=True)
        self.store.save_inventory(target_output_dir, assets)

        # Report-phase LLM Triage on ambiguous findings (non-blocking post-scan pass)
        try:
            from agents.report_agent import run_triage_pass, summarise_triage_results
            active_llm = getattr(self, "client", getattr(self, "llm_client", None))
            findings = await run_triage_pass(findings, client=active_llm)
            triage_summary = summarise_triage_results(findings)
            logger.info(f"[Report Studio] Laya Triage Summary: {triage_summary}")
        except Exception as triage_err:
            logger.debug(f"Report triage pass notice: {triage_err}")

        # Harvest any remaining background findings from Nuclei DAST Server Daemon
        try:
            from core.nuclei_dast_server import nuclei_dast_server
            if nuclei_dast_server.is_running():
                remaining_dast_hits = nuclei_dast_server.get_findings()
                if remaining_dast_hits:
                    for rf in remaining_dast_hits:
                        rf_match = rf.get("matched_at") or ""
                        if seed_url:
                            from urllib.parse import urlparse
                            p_rf = urlparse(rf_match)
                            p_seed = urlparse(seed_url)
                            seed_port = p_seed.port or (443 if p_seed.scheme == "https" else 80)
                            rf_port = p_rf.port or (443 if p_rf.scheme == "https" else (80 if p_rf.scheme == "http" else None))
                            if (p_rf.hostname or "").lower() != (p_seed.hostname or "").lower() or (rf_port is not None and rf_port != seed_port):
                                continue
                        if not any(ex.get("matched_at") == rf.get("matched_at") and ex.get("template_id") == rf.get("template_id") for ex in findings):
                            findings.append(rf)
                            graph.add_finding(
                                f"target:{clean_domain}",
                                f"dast_{rf.get('template_id', 'vuln')}",
                                f"[DAST] {rf.get('name', 'Finding')}",
                                rf.get("severity", "HIGH"),
                                cve_ids=rf.get("cve_ids", []),
                                details=rf,
                            )
                            event_bus.emit("terminal_log", {"line": f"\x1b[31m[💥 NUCLEI DAST FINDING] {rf.get('name')} | Severity: {rf.get('severity')} | URL: {rf.get('matched_at')}\x1b[0m"})
        except Exception as d_harvest_err:
            logger.debug(f"DAST server final harvest notice: {d_harvest_err}")

        # Apply Triage Store active learning rules & ensure triage status
        from core.triage_store import triage_store
        for f in findings:
            if "triage_status" not in f:
                is_supp, match_r = triage_store.is_suppressed(f, clean_domain)
                if is_supp:
                    f["triage_status"] = "FALSE_POSITIVE"
                    f["triage_notes"] = f"Auto-suppressed via learned rule [{match_r.get('id')}]: {match_r.get('reason')}"
                    f["suppressed_by_rule"] = match_r.get("id")
                else:
                    f["triage_status"] = "NEW"

        if enable_burp_mcp:
            try:
                from core.repeater_playbook import RepeaterPlaybookEngine
                findings = RepeaterPlaybookEngine.seed_repeater_tabs(
                    findings,
                    auth_headers=active_auth_headers,
                    technologies=discovered_technologies,
                )
                seeded_tabs = [f for f in findings if f.get("burp_repeater_tab")]
                if seeded_tabs:
                    event_bus.emit("terminal_log", {
                        "line": f"\x1b[32m[🎯 Burp Repeater] Pre-populated {len(seeded_tabs)} named tabs in Burp Suite Repeater with manual verification playbooks!\x1b[0m"
                    })
                    for sf in seeded_tabs[:8]:
                        tab_name = sf.get("burp_repeater_tab")
                        playbook = sf.get("manual_playbook", {})
                        action_summary = playbook.get("steps", ["Replay in Repeater"])[1] if len(playbook.get("steps", [])) > 1 else "Replay in Repeater"
                        event_bus.emit("terminal_log", {
                            "line": f"  -> \x1b[36m[{tab_name}]\x1b[0m | Action: {action_summary}"
                        })
            except Exception as rep_err:
                logger.debug(f"Burp Repeater seeding notice: {rep_err}")

        # Strict finding scoping: if targeting a specific seed_url or port, exclude any out-of-scope/other-port bleed findings
        if seed_url:
            from urllib.parse import urlparse
            p_seed = urlparse(seed_url)
            seed_port = p_seed.port or (443 if p_seed.scheme == "https" else 80)
            seed_host = (p_seed.hostname or clean_domain).lower()

            def is_scoped_to_seed(f: dict) -> bool:
                matched = (f.get("matched_at") or "").lower()
                if not matched:
                    return True
                try:
                    p_m = urlparse(matched)
                    if p_m.hostname and p_m.hostname.lower() != seed_host:
                        return False
                    m_port = p_m.port or (443 if p_m.scheme == "https" else (80 if p_m.scheme == "http" else None))
                    if m_port is not None and m_port != seed_port:
                        return False
                    return True
                except Exception:
                    return True

            findings = [f for f in findings if is_scoped_to_seed(f)]

        # Save findings, research, graph, attack chains, and synthesized templates
        with open(domain_dir / "findings.json", "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)

        # Merge findings into root domain ledger without destructive overwrite
        if target_output_dir != clean_domain:
            try:
                c_dir = config.output_dir / clean_domain
                c_dir.mkdir(parents=True, exist_ok=True)
                parent_findings_file = c_dir / "findings.json"
                existing_p_findings = []
                if parent_findings_file.is_file():
                    try:
                        with open(parent_findings_file, "r", encoding="utf-8") as pf_in:
                            existing_p_findings = json.load(pf_in)
                    except Exception:
                        existing_p_findings = []
                merged = list(findings)
                for ef in existing_p_findings:
                    if not any(mf.get("matched_at") == ef.get("matched_at") and mf.get("template_id") == ef.get("template_id") for mf in merged):
                        merged.append(ef)
                with open(parent_findings_file, "w", encoding="utf-8") as pf_out:
                    json.dump(merged, pf_out, indent=2)
            except Exception as m_err:
                logger.debug(f"Parent findings merge notice: {m_err}")
        with open(domain_dir / "research_intel.json", "w", encoding="utf-8") as f:
            json.dump(research_intel, f, indent=2)
        with open(domain_dir / "attack_chains.json", "w", encoding="utf-8") as f:
            json.dump(attack_chains, f, indent=2)
        with open(domain_dir / "blast_radius.json", "w", encoding="utf-8") as f:
            json.dump(blast_radius, f, indent=2)
        with open(domain_dir / "attack_graph_cytoscape.json", "w", encoding="utf-8") as f:
            json.dump(attack_graph_cytoscape, f, indent=2)
        with open(domain_dir / "graph.json", "w", encoding="utf-8") as f:
            json.dump(graph.to_cytoscape_json(), f, indent=2)
        with open(domain_dir / "synthesized_templates.json", "w", encoding="utf-8") as f:
            json.dump(custom_synthesized_templates, f, indent=2)

        # Export DevSecOps Bundle (OASIS SARIF v2.1.0, Jira, ServiceNow)
        try:
            from core.sarif_exporter import DevSecOpsFormatter
            DevSecOpsFormatter.export_devsecops_bundle(findings, domain_dir, target_name=clean_domain)
            event_bus.emit("terminal_log", {
                "line": "\x1b[32m[+] [DevSecOps Integration] Exported OASIS SARIF v2.1.0, Jira tickets, and ServiceNow incidents!\x1b[0m"
            })
        except Exception as d_err:
            logger.debug(f"DevSecOps export notice: {d_err}")

        # Generate HTML Dashboard Report
        report_path = HTMLReporter.generate_report(domain_dir, target_output_dir)
        dag_state["reporter"]["status"] = "completed"
        event_bus.emit("dag_update", {"dag": dag_state, "target": clean_domain}, agent_name="ReportStudio")

        duration = round(time.time() - start_time, 2)
        summary = {
            "run_id": run_id,
            "target": clean_domain,
            "profile": profile,
            "duration_seconds": duration,
            "total_assets": len(assets),
            "live_services": len(live_urls),
            "findings_count": len(findings),
            "attack_chains_count": len(attack_chains),
            "synthesized_templates_count": len(custom_synthesized_templates),
            "findings": findings,
            "attack_chains": attack_chains,
            "report_path": str(report_path),
        }

        event_bus.emit("mission_completed", summary, agent_name="MasterOrchestrator")
        event_bus.emit("terminal_log", {"line": f"\x1b[32m[✅ MISSION COMPLETE] Scanned {clean_domain} in {duration}s. Identified {len(assets)} assets, {len(findings)} findings, {len(attack_chains)} attack chains.\x1b[0m"})
        logger.info(f"Master Mission {run_id} complete in {duration}s. {len(assets)} assets, {len(findings)} findings, {len(attack_chains)} attack chains.")

        # Clean up persistent DAST daemon if active
        try:
            from core.nuclei_dast_server import nuclei_dast_server
            if nuclei_dast_server.is_running():
                nuclei_dast_server.stop()
        except Exception:
            pass

        if proxy_sync_daemon:
            try:
                proxy_sync_daemon.stop()
                logger.info("[Orchestrator] Stopped Burp Proxy History Sync Daemon.")
            except Exception:
                pass

        return summary
