import asyncio
import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Dict, List, Any, Optional
import urllib.parse
from urllib.parse import urlparse
import uuid

from .models import (
    ApplicationBlueprint,
    WorkflowJourney,
    WorkflowStep,
    StateTransition,
    LogicFinding,
    ContextEnvelope,
    FrontierClass,
    FrontierItemStatus,
    AuditCompletionStatus,
)
from .safety_firewall import SafetyFirewall
from .browsergym_adapter import BrowserGymAdapter
from .workflow_planner import MagenticLitePlanner
from .triage import DeterministicTriageEngine
from .investigator import HypothesisInvestigator
from .discovery_sensor import DiscoverySensor, FrontierConvergenceTracker
from .normalizer import EndpointNormalizer
from .world_model import ApplicationWorldModel
from .exploration_controller import ExplorationController, ExplorationCandidate, ExplorationStatus
from .session_manager import SessionManager
from .spa_adapter import SPAObservationAdapter

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor")


class LogicAuditor:
    """
    Main Orchestrator for Phase 2:
    Autonomous Application Understanding, Workflow Mapping, and Scalpel Security Audit.
    Backed by the Graph-Backed Application World Model and Coverage-Aware Exploration Controller.
    """

    def __init__(
        self,
        target_url: str,
        auth_headers: Optional[Dict[str, str]] = None,
        secondary_auth_headers: Optional[Dict[str, str]] = None,
        allow_destructive: bool = False,
        max_steps: int = 30,
        headless: bool = True,
        llm_client: Any = None,
        mode: str = "auto",
        cdp_url: Optional[str] = None,
        seed_endpoints: Optional[List[str]] = None,
        api_spec: Optional[str] = None,
        credentials: Optional[str] = None,
        credentials2: Optional[str] = None,
        katana_output: Optional[Any] = None,
        burp_history: bool = False,
        spa_crawl_result: Optional[Any] = None,
        exploration_hard_limit: int = 200,
        proxy_url: Optional[str] = None,
        use_crawler: bool = False,
        exploration_phase_ratio: float = 0.35,
        target_timeout: int = 1800,
        cve_offline: bool = False,
        use_spa_crawler: bool = True,
        use_chrome_profile: bool = False,
        chrome_profile_dir: Optional[str] = None,
    ):
        p = urlparse(target_url)
        if p.path and not p.path.endswith("/") and "." not in p.path.split("/")[-1]:
            self.target_url = f"{target_url}/"
        else:
            self.target_url = target_url.rstrip("/") if not p.path or p.path == "/" else target_url
        self.auth_headers = dict(auth_headers or {})
        self.secondary_auth = dict(secondary_auth_headers or {})
        self.allow_destructive = allow_destructive
        self.max_steps = max_steps  # Retained for security investigation / experiment budget
        self.exploration_hard_limit = exploration_hard_limit
        self.llm_client = llm_client
        if self.llm_client is None:
            try:
                from services.llm_factory import get_llm_client
                self.llm_client = get_llm_client()
            except Exception as e:
                logger.debug(f"[LogicAuditor] LLM client initialization notice: {e}")
        self.mode = "semi-auto" if mode.lower() in ("semi-auto", "semi_auto", "hybrid", "interactive") else "auto"
        self.cdp_url = cdp_url
        from config import config
        self.proxy_url = proxy_url or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        if self.proxy_url:
            self.proxy_url = self.proxy_url.strip()
            if not (self.proxy_url.startswith("http://") or self.proxy_url.startswith("https://") or self.proxy_url.startswith("socks5://")):
                self.proxy_url = f"http://{self.proxy_url}"
        self.headless = False if (self.mode == "semi-auto" and not self.cdp_url) else headless
        self.seed_endpoints = list(seed_endpoints or [])
        self.api_spec = api_spec
        self.credentials = credentials
        self.credentials2 = credentials2
        self.katana_output = katana_output
        self.burp_history = burp_history
        self.spa_crawl_result = spa_crawl_result
        self.use_crawler = use_crawler
        self.exploration_phase_ratio = exploration_phase_ratio
        self.target_timeout = target_timeout
        self.cve_offline = cve_offline or os.getenv("CVE_OFFLINE_MODE", "0").lower() in ("1", "true", "yes")
        self.use_spa_crawler = use_spa_crawler
        self.use_chrome_profile = use_chrome_profile
        self.chrome_profile_dir = chrome_profile_dir

        parsed = urlparse(self.target_url)
        self.domain = parsed.netloc

        # Graph-Backed Application World Model & Exploration Controller
        self.normalizer = EndpointNormalizer()
        self.world_model = ApplicationWorldModel(target_url=self.target_url)
        self.controller = ExplorationController(
            world_model=self.world_model,
            exploration_hard_limit=self.exploration_hard_limit,
        )
        self.spa_adapter = SPAObservationAdapter(world_model=self.world_model)
        self.session_manager = SessionManager()
        self.session_manager.register_session(
            "active_user",
            identity_id="active_user",
            role="standard_user" if self.auth_headers else "anonymous",
            auth_headers=self.auth_headers,
        )

        self.safety = SafetyFirewall(
            allowed_domain=self.domain,
            allow_destructive=self.allow_destructive,
            max_steps_per_workflow=self.exploration_hard_limit,
        )
        self.adapter = BrowserGymAdapter(
            base_url=self.target_url,
            headless=self.headless,
            headers=self.auth_headers,
            cdp_url=self.cdp_url,
            proxy_url=self.proxy_url,
        )
        nav_client = None
        try:
            from services.llm_factory import get_nav_client
            nav_client = get_nav_client()
        except Exception:
            nav_client = self.llm_client
        self.planner = MagenticLitePlanner(llm_client=nav_client, credentials=self.credentials)
        self.triage = DeterministicTriageEngine(target_domain=self.domain)
        self.investigator = HypothesisInvestigator(
            secondary_auth_headers=self.secondary_auth,
            session_headers=self.auth_headers,
            allow_destructive=self.allow_destructive,
            llm_client=self.llm_client,
            session_manager=self.session_manager,
            world_model=self.world_model,
        )

        # Exploration, investigation and graph decisions share the actual probe executor.
        self.scalpel = self.investigator.scalpel
        self.scalpel.session_refresh_callback = self.reauthenticate_session

        self.discovery = DiscoverySensor(target_domain=self.domain)
        self.convergence_tracker = FrontierConvergenceTracker(safety_limit=self.exploration_hard_limit)
        self._browser_engine: Optional[Any] = None

    @property
    def browser_engine(self) -> Any:
        if self._browser_engine is None:
            from core.browser.browser_engine import BrowserEngine
            self._browser_engine = BrowserEngine(
                headless=self.headless,
                proxy_url=self.proxy_url,
                timeout_ms=15000,
                max_pages_ceiling=self.exploration_hard_limit if self.exploration_hard_limit > 0 else 50,
                enable_stealth=True,
                allow_destructive=self.allow_destructive,
                use_chrome_profile=self.use_chrome_profile,
                chrome_profile_dir=self.chrome_profile_dir,
                world_model=self.world_model,
                controller=self.controller,
            )
            if hasattr(self, "investigator") and self.investigator:
                self.investigator.browser_engine = self._browser_engine
            if hasattr(self, "scalpel") and self.scalpel:
                self.scalpel.browser_engine = self._browser_engine
        return self._browser_engine


    def reauthenticate_session(self) -> Dict[str, str]:
        """
        Active re-authentication coordinator for LogicAuditor.
        1. Synchronizes live browser cookies from adapter when available.
        2. If credentials exist and session is invalidated, re-executes API or form authentication.
        3. Persists fresh session tokens to auth_headers and session_manager.
        Returns a dictionary of active HTTP headers (e.g. {"Cookie": ..., "Authorization": ...}).
        """
        # In pure black-box mode with no credentials, auth headers, browser cookies, or API spec, no session to reauthenticate
        has_browser_cookie = bool(hasattr(self.adapter, "last_cookie_header") and self.adapter.last_cookie_header)
        if not self.credentials and not self.auth_headers and not has_browser_cookie and not self.api_spec:
            return {}

        # 1. Check live browser adapter for updated session cookies
        if hasattr(self.adapter, "last_cookie_header") and self.adapter.last_cookie_header:
            live_cookie = self.adapter.last_cookie_header
            if live_cookie and live_cookie != self.auth_headers.get("Cookie"):
                self.auth_headers["Cookie"] = live_cookie
                self.session_manager.update_session("active_user", cookies=live_cookie)

        # 2. Attempt active API JWT authentication if credentials are provided, target is recognized as an API endpoint, or API spec exists
        if self.credentials or self.normalizer.is_api_endpoint(self.target_url) or self.api_spec:
            try:
                from core.api_auth_engine import APIAuthEngine
                api_auth = APIAuthEngine(base_url=self.target_url)
                auth_res = api_auth.auto_discover_and_authenticate(
                    credentials=self.credentials,
                    api_spec=self.api_spec,
                    discovered_endpoints=self.seed_endpoints,
                )
                if auth_res.get("is_authenticated") and auth_res.get("token"):
                    bearer_hdr = f"Bearer {auth_res['token']}"
                    self.auth_headers["Authorization"] = bearer_hdr
                    self.session_manager.update_session("active_user", headers={"Authorization": bearer_hdr})
                    if hasattr(self, "scalpel") and self.scalpel:
                        self.scalpel.session_headers["Authorization"] = bearer_hdr
                    if hasattr(self, "investigator") and self.investigator and hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.session_headers["Authorization"] = bearer_hdr
                    self._active_username = auth_res.get("username") or auth_res.get("registered_account", {}).get("username") or (self.credentials.split(":", 1)[0].strip() if self.credentials and ":" in self.credentials else "admin")
                    logger.info(f"[LogicAuditor 🔑] Successfully acquired and synchronized API session token for user '{self._active_username}'")
                    if auth_res.get("transaction"):
                        tx = auth_res["transaction"]
                        self.adapter.captured_network_calls.append(tx)
                        self.world_model.ingest_observation(tx, source="api_auth_engine")
            except Exception as e:
                logger.debug(f"[LogicAuditor] API auth attempt notice: {e}")

        # 3. HTTP Basic Auth Synthesis fallback if credentials provided in user:pass format
        if self.credentials and ":" in self.credentials and not self.auth_headers.get("Authorization"):
            try:
                import base64
                b64_token = base64.b64encode(self.credentials.encode()).decode()
                basic_hdr = f"Basic {b64_token}"
                self.auth_headers["Authorization"] = basic_hdr
                self.session_manager.update_session("active_user", headers={"Authorization": basic_hdr})
                if hasattr(self, "scalpel") and self.scalpel:
                    self.scalpel.session_headers["Authorization"] = basic_hdr
                if hasattr(self, "investigator") and self.investigator:
                    self.investigator.session_headers["Authorization"] = basic_hdr
                    if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.session_headers["Authorization"] = basic_hdr
            except Exception as be:
                logger.debug(f"[LogicAuditor] HTTP Basic auth synthesis notice: {be}")

        # 4. Attempt active API / Cookie authentication for Role B (credentials2 or autonomous registration) for cross-tenant BOLA testing
        if self.credentials2:
            try:
                from core.api_auth_engine import APIAuthEngine
                api_auth_b = APIAuthEngine(base_url=self.target_url)
                auth_res_b = api_auth_b.auto_discover_and_authenticate(
                    credentials=self.credentials2,
                    api_spec=self.api_spec,
                    discovered_endpoints=self.seed_endpoints,
                )
                if auth_res_b.get("is_authenticated") and auth_res_b.get("token"):
                    bearer_hdr_b = f"Bearer {auth_res_b['token']}"
                    self.secondary_auth["Authorization"] = bearer_hdr_b
                if auth_res_b.get("cookies"):
                    self.secondary_auth["Cookie"] = auth_res_b["cookies"]

                # HTTP Basic fallback for Role B
                if self.credentials2 and ":" in self.credentials2 and not self.secondary_auth.get("Authorization"):
                    import base64
                    b64_token_b = base64.b64encode(self.credentials2.encode()).decode()
                    self.secondary_auth["Authorization"] = f"Basic {b64_token_b}"

                self.session_manager.register_session(
                    "role_b_user",
                    identity_id="role_b_user",
                    role="standard_tenant_b",
                    auth_headers=self.secondary_auth,
                )
                if hasattr(self, "scalpel") and self.scalpel:
                    self.scalpel.secondary_auth.update(self.secondary_auth)
                if hasattr(self, "investigator") and self.investigator and hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                    self.investigator.scalpel.secondary_auth.update(self.secondary_auth)
                logger.info(f"[LogicAuditor 🔑] Successfully acquired and synchronized Role B session headers for cross-tenant BOLA testing: {list(self.secondary_auth.keys())}")
            except Exception as e_b:
                logger.debug(f"[LogicAuditor] Role B API auth attempt notice: {e_b}")
        else:
            # SOTA Autonomous Peer Identity Provisioning (Autorize / Multi-Account Mesh)
            try:
                from core.api_auth_engine import APIAuthEngine
                api_auth_b = APIAuthEngine(base_url=self.target_url)
                auth_res_b = api_auth_b.auto_discover_and_authenticate(
                    credentials=None,
                    api_spec=self.api_spec,
                    discovered_endpoints=self.seed_endpoints,
                )
                if auth_res_b.get("is_authenticated") and auth_res_b.get("token"):
                    bearer_hdr_b = f"Bearer {auth_res_b['token']}"
                    self.secondary_auth["Authorization"] = bearer_hdr_b
                if auth_res_b.get("cookies"):
                    self.secondary_auth["Cookie"] = auth_res_b["cookies"]
                if self.secondary_auth:
                    self.session_manager.register_session(
                        "role_b_user",
                        identity_id="role_b_user",
                        role="standard_tenant_b",
                        auth_headers=self.secondary_auth,
                    )
                    if hasattr(self, "scalpel") and self.scalpel:
                        self.scalpel.secondary_auth.update(self.secondary_auth)
                    if hasattr(self, "investigator") and self.investigator and hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.secondary_auth.update(self.secondary_auth)
                    logger.info(f"[LogicAuditor 🔑] Auto-registered and synchronized Role B peer account for BOLA testing: {list(self.secondary_auth.keys())}")
            except Exception as e_b_auto:
                logger.debug(f"[LogicAuditor] Autonomous Role B provisioning notice: {e_b_auto}")

        # Update SessionHealer internal state if configured
        if hasattr(self, "session_healer") and self.session_healer:
            self.session_healer.headers.update(self.auth_headers)

        return dict(self.auth_headers)

    def _checkpoint_finding(self, finding: LogicFinding):
        """
        Incrementally persists verified findings directly to disk (Flaw #13).
        Guarantees that watchdog timeouts or abrupt process termination never lose findings.
        """
        try:
            from config import config
            import json
            p_url = urllib.parse.urlparse(self.target_url)
            p_path_slug = p_url.path.strip("/").split("/")[0] if p_url.path.strip("/") else ""
            host_slug = p_url.netloc.replace(":", "_")
            folder_name = f"{host_slug}_{p_path_slug}" if p_path_slug else host_slug
            out_dir = config.output_dir / folder_name
            out_dir.mkdir(parents=True, exist_ok=True)

            findings_file = out_dir / "logic_findings.json"
            existing_findings = []
            if findings_file.exists():
                try:
                    with open(findings_file, "r", encoding="utf-8") as f:
                        existing_findings = json.load(f)
                except Exception:
                    existing_findings = []

            existing_ids = {ef.get("finding_id") for ef in existing_findings if isinstance(ef, dict)}
            if finding.finding_id not in existing_ids:
                existing_findings.append(finding.model_dump())
                with open(findings_file, "w", encoding="utf-8") as f:
                    json.dump(existing_findings, f, indent=2)
                logger.info(f"[LogicAuditor 💾 Checkpoint] Flushed finding '{finding.title}' to {findings_file}")

            # Also persist PoV reproduction script immediately
            if getattr(finding, "executable_reproduction", None):
                pocs_dir = out_dir / "pocs"
                pocs_dir.mkdir(parents=True, exist_ok=True)
                poc_file = pocs_dir / f"{finding.finding_id}.py"
                poc_file.write_text(finding.executable_reproduction, encoding="utf-8")
        except Exception as ckpt_err:
            logger.debug(f"[LogicAuditor] Checkpoint persistence notice: {ckpt_err}")

    async def _run_autonomous_browser_exploration(
        self,
        current_url: str,
        current_page_title: str,
        captured_routes: List[str],
        visited_routes: set,
        route_frontier: set,
        transitions: List[StateTransition],
        blueprint: ApplicationBlueprint,
        all_text_corpus: Optional[List[str]] = None,
        metadata_sink: Optional[Dict[str, Any]] = None,
    ) -> Optional[WorkflowJourney]:
        """
        Executes autonomous browser exploration powered by core.browser.BrowserEngine.
        Capabilities:
        - Target-agnostic SPA hash route & deep link crawl.
        - Strict Playwright route guard preventing external domain drift.
        - Form population, multi-type field synthesis, multipart file upload, and submission.
        - Orphan input & modern React/Vue/Angular component stimulation.
        - Anti-logout session protection.
        - Live CDP & wire-level network interception via WireInterceptor.
        - Automatic session cookie, CSRF token, and client storage (JWT/Bearer) harvesting.
        - Automatic session watchdog and re-authentication on involuntary kickout.
        """
        from core.browser.browser_engine import BrowserEngine

        logger.info(f"[LogicAuditor 🌐] Initializing Autonomous BrowserEngine on {self.target_url}...")
        try:
            await self.adapter.close()
        except Exception:
            pass

        seed_cookie_dict = {}
        if self.auth_headers.get("Cookie"):
            for item in self.auth_headers["Cookie"].split(";"):
                if "=" in item:
                    ck, cv = item.strip().split("=", 1)
                    seed_cookie_dict[ck] = cv

        engine = self.browser_engine

        exploration_budget = float(self.target_timeout) * float(self.exploration_phase_ratio)
        exploration_result = None
        storage_state_dir = Path("output/sessions")
        storage_state_dir.mkdir(parents=True, exist_ok=True)
        target_slug = urllib.parse.urlparse(self.target_url).netloc.replace(":", "_")
        storage_state_file = storage_state_dir / f"storage_state_{target_slug}.json"
        storage_in = str(storage_state_file) if storage_state_file.exists() else None
        storage_out = str(storage_state_file)

        try:
            exploration_result = await engine.explore(
                target_url=self.target_url,
                credentials=self.credentials,
                seed_cookies=seed_cookie_dict if seed_cookie_dict else None,
                seed_headers=dict(self.auth_headers) if self.auth_headers else None,
                max_exploration_seconds=exploration_budget,
                storage_state_path=storage_in,
                save_storage_state_path=storage_out,
            )
        except (asyncio.CancelledError, Exception) as exp_err:
            logger.warning(f"[LogicAuditor ⚠️] Browser exploration stopped or interrupted ({exp_err}); preserving intercepted wire state...")
            from core.browser.browser_engine import BrowserExplorationResult
            from core.domain.models import SessionIdentity
            interceptor = getattr(engine, "interceptor", None)
            ops = interceptor.get_discovered_operations() if interceptor else []
            obs = interceptor.get_observations() if interceptor else []
            exploration_result = BrowserExplorationResult(
                target_url=self.target_url,
                visited_routes=list(getattr(engine, "visited_urls", [])),
                discovered_operations=ops,
                observations=obs,
                session_identity=getattr(engine, "last_session_identity", None) or SessionIdentity(context_id="active_user"),
                disposition="interrupted",
                termination_reason=str(exp_err) or "interrupted",
            )

        # Synchronize harvested session cookies, auth tokens, and CSRF headers
        if exploration_result.session_identity:
            sess_id = exploration_result.session_identity
            if sess_id.cookies:
                from tools.http_tools import merge_authenticated_cookies
                browser_cookie_str = "; ".join(f"{k}={v}" for k, v in sess_id.cookies.items())
                merged_cookie = merge_authenticated_cookies(self.auth_headers.get("Cookie", ""), browser_cookie_str)
                self.auth_headers["Cookie"] = merged_cookie
                self.session_manager.sync_from_browser_cookies(merged_cookie, session_ref="active_user")
                self.scalpel.session_headers["Cookie"] = merged_cookie
                self.investigator.session_headers["Cookie"] = merged_cookie
                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                    self.investigator.scalpel.session_headers["Cookie"] = merged_cookie
                self.adapter.last_cookie_header = merged_cookie
                logger.info(f"[LogicAuditor 🔑] Synchronized live browser cookies: {merged_cookie[:60]}...")
            if sess_id.headers:
                for hk, hv in sess_id.headers.items():
                    self.auth_headers[hk] = hv
                    self.session_manager.update_session("active_user", headers={hk: hv})
                    self.scalpel.session_headers[hk] = hv
                    self.investigator.session_headers[hk] = hv
                    if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.session_headers[hk] = hv
                logger.info(f"[LogicAuditor 🔑] Synchronized harvested authorization headers: {list(sess_id.headers.keys())}")
            if sess_id.client_storage and "Authorization" not in self.auth_headers:
                for store_name in ("local", "session"):
                    store_dict = sess_id.client_storage.get(store_name, {})
                    if isinstance(store_dict, dict):
                        for sk, sv in store_dict.items():
                            if any(tk in sk.lower() for tk in ("token", "jwt", "auth", "access", "id_token")) and isinstance(sv, str) and len(sv) > 20:
                                clean_t = sv.replace("Bearer ", "").strip().strip('"')
                                b_hdr = f"Bearer {clean_t}"
                                self.auth_headers["Authorization"] = b_hdr
                                self.session_manager.update_session("active_user", headers={"Authorization": b_hdr})
                                self.scalpel.session_headers["Authorization"] = b_hdr
                                self.investigator.session_headers["Authorization"] = b_hdr
                                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                                    self.investigator.scalpel.session_headers["Authorization"] = b_hdr
                                logger.info(f"[LogicAuditor 🔑] Synchronized client storage Bearer token: {b_hdr[:30]}...")
                                break

            if sess_id.csrf_token:
                self.auth_headers["X-CSRFToken"] = sess_id.csrf_token
                self.auth_headers["X-XSRF-TOKEN"] = sess_id.csrf_token

        # Fallback API authentication using browser-discovered operations if credentials provided but token missing
        if not self.auth_headers.get("Authorization") and self.credentials:
            try:
                from core.api_auth_engine import APIAuthEngine
                api_auth = APIAuthEngine(base_url=self.target_url)
                discovered_urls = [op.url for op in exploration_result.discovered_operations]
                auth_res = api_auth.auto_discover_and_authenticate(
                    discovered_endpoints=discovered_urls,
                    credentials=self.credentials,
                    api_spec=self.api_spec,
                )
                if auth_res.get("is_authenticated") and auth_res.get("token"):
                    b_hdr = f"Bearer {auth_res['token']}"
                    self.auth_headers["Authorization"] = b_hdr
                    self.session_manager.update_session("active_user", headers={"Authorization": b_hdr})
                    self.scalpel.session_headers["Authorization"] = b_hdr
                    self.investigator.session_headers["Authorization"] = b_hdr
                    if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.session_headers["Authorization"] = b_hdr
                    logger.info(f"[LogicAuditor 🔑] Post-exploration API auth acquired session token: {b_hdr[:30]}...")

                    # Ingest the verified authentication operation into World Model so its parameters enter security triage
                    tx = auth_res.get("transaction") or getattr(auth_engine, "last_login_transaction", None)
                    if tx:
                        login_op_id = f"{tx['method']}:{urllib.parse.urlparse(tx['url']).path}"
                        from core.world_model.request_ingestor import RequestIngestor
                        login_op = RequestIngestor.from_wire_intercept(
                            method=tx["method"],
                            url=tx["url"],
                            headers=tx.get("headers") or {"Content-Type": "application/json"},
                            post_data=tx.get("post_data"),
                        )
                        login_op.id = login_op_id
                        self.world_model.operations[login_op_id] = login_op
                        self.world_model.graph.add_node(login_op_id, type="operation", data=login_op.model_dump())
                        self.world_model.observations.append(
                            Observation(
                                operation_id=login_op_id,
                                status_code=tx.get("status", 200),
                                elapsed_seconds=0.05,
                                headers=tx.get("response_headers") or {},
                                body_text=tx.get("response_body") or "",
                                timestamp=time.time(),
                            )
                        )
                        logger.info(f"[LogicAuditor 📋] Ingested verified authentication operation into World Model: {login_op_id}")
            except Exception as ae:
                logger.debug(f"[LogicAuditor] Post-exploration API auth notice: {ae}")

        # Ingest visited routes into World Model and coverage tracking
        for r in exploration_result.visited_routes:
            if r not in captured_routes:
                captured_routes.append(r)
            visited_routes.add(r)
            visited_routes.add(r.split("#")[0])
            route_frontier.discard(r)
            route_frontier.discard(r.split("#")[0])
            self.controller.mark_route_visited(r)
            if self.normalizer.is_api_endpoint(r):
                self.world_model.add_http_operation(method="GET", raw_url=r, discovered=True, executed=True, source="browser_engine")
            else:
                self.world_model.add_ui_route(route_or_url=r, full_url=r, discovered=True, visited=True, source="browser_engine")

        # Ingest discovered operations into World Model
        ops_by_id = {}
        for op in exploration_result.discovered_operations:
            ops_by_id[op.id] = op
            self.world_model.operations[op.id] = op
            q_params = getattr(op, "query_params", None) or getattr(op, "parameters", None) or {}
            s_body = getattr(op, "body", None)
            if isinstance(s_body, str) and s_body.strip():
                from .triage import parse_body_payload
                ct_hdr = getattr(op, "headers", {}).get("content-type", "")
                parsed_b = parse_body_payload(s_body, ct_hdr)
                if isinstance(parsed_b, dict):
                    s_body = parsed_b

            self.world_model.add_http_operation(
                method=op.method,
                raw_url=op.url,
                discovered=True,
                executed=True,
                source="browser_engine",
                query_params=q_params,
                sample_body=s_body if isinstance(s_body, dict) else None,
            )

        # Ingest observations into World Model and captured network calls
        extracted_title = current_page_title
        extracted_desc = ""
        extracted_h1 = ""
        for obs in exploration_result.observations:
            op = ops_by_id.get(getattr(obs, "operation_id", ""))
            if op:
                obs_url = op.url
                obs_method = op.method.upper()
                req_headers = dict(op.headers) if op.headers else {}
                if isinstance(op.body, dict):
                    op_ct = (req_headers.get("content-type") or req_headers.get("Content-Type") or "").lower()
                    if "json" in op_ct:
                        post_data = json.dumps(op.body)
                    else:
                        post_data = urllib.parse.urlencode(op.body)
                else:
                    post_data = op.body if op.body is not None else ""
            else:
                op_id_str = getattr(obs, "operation_id", "")
                if ":" in op_id_str:
                    p_method, p_route = op_id_str.split(":", 1)
                    obs_method = p_method.upper()
                    obs_url = urllib.parse.urljoin(self.target_url, p_route.split("?")[0])
                else:
                    obs_method = (getattr(obs, "method", "GET") or "GET").upper()
                    obs_url = getattr(obs, "url", self.target_url)
                post_data = getattr(obs, "request_body", "") or getattr(obs, "body", "") or ""
                req_headers = getattr(obs, "request_headers", {}) or {}

            body_str = getattr(obs, "body_text", "") or getattr(obs, "body_sample", "") or ""
            if not body_str and getattr(obs, "body_json", None):
                try:
                    body_str = json.dumps(obs.body_json)
                except Exception:
                    pass

            latency = int(getattr(obs, "elapsed_seconds", 0.015) * 1000)
            if latency <= 0:
                latency = int(getattr(obs, "response_time_ms", 15) or 15)

            tx = {
                "url": obs_url,
                "method": obs_method,
                "post_data": post_data,
                "headers": req_headers,
                "response_headers": getattr(obs, "headers", {}) or {},
                "status": getattr(obs, "status_code", 200),
                "response_body": body_str,
                "latency_ms": latency,
                "source": "browser_engine",
            }
            self.adapter.captured_network_calls.append(tx)
            self.world_model.ingest_observation(tx, source="browser_engine")
            self.world_model.observations.append(obs)

            if body_str and ("<html" in body_str.lower() or "<body" in body_str.lower()):
                if not extracted_title:
                    m_title = re.search(r"<title[^>]*>(.*?)</title>", body_str, re.IGNORECASE | re.DOTALL)
                    if m_title:
                        extracted_title = m_title.group(1).strip()
                if not extracted_desc:
                    m_desc = re.search(r'<meta\s+name=["\']description["\']\s+content=["\'](.*?)["\']', body_str, re.IGNORECASE)
                    if m_desc:
                        extracted_desc = m_desc.group(1).strip()
                if not extracted_h1:
                    m_h1 = re.search(r'<h1[^>]*>(.*?)</h1>', body_str, re.IGNORECASE | re.DOTALL)
                    if m_h1:
                        extracted_h1 = re.sub(r'<[^>]+>', '', m_h1.group(1)).strip()
                if all_text_corpus is not None:
                    text_clean = re.sub(r"<[^>]+>", " ", body_str[:4000])
                    text_clean = " ".join(text_clean.split())
                    if text_clean:
                        all_text_corpus.append(text_clean)

        # For statically extracted operations (DOM forms, AST endpoints) not yet intercepted on the wire,
        # perform an active baseline verification probe instead of synthesizing a fake 200 (Flaw #20).
        observed_op_ids = {getattr(obs, "operation_id", "") for obs in exploration_result.observations}
        for op_id, op in ops_by_id.items():
            if op_id not in observed_op_ids:
                try:
                    m = op.method.upper()
                    u = op.url
                    req_hdrs = dict(op.headers) if op.headers else {}
                    if "user-agent" not in {k.lower() for k in req_hdrs}:
                        req_hdrs["User-Agent"] = "N-Astra/1.0"
                    if self.auth_headers.get("Cookie") and "cookie" not in {k.lower() for k in req_hdrs}:
                        req_hdrs["Cookie"] = self.auth_headers["Cookie"]
                    if self.auth_headers.get("Authorization") and "authorization" not in {k.lower() for k in req_hdrs}:
                        req_hdrs["Authorization"] = self.auth_headers["Authorization"]

                    req_data = None
                    if isinstance(op.body, dict):
                        op_ct = (req_hdrs.get("content-type") or "").lower()
                        if "json" in op_ct:
                            req_data = json.dumps(op.body).encode("utf-8")
                        else:
                            req_data = urllib.parse.urlencode(op.body).encode("utf-8")
                    elif isinstance(op.body, str) and op.body:
                        req_data = op.body.encode("utf-8")

                    t_start = time.perf_counter()
                    req_obj = urllib.request.Request(u, data=req_data, headers=req_hdrs, method=m)
                    try:
                        with urllib.request.urlopen(req_obj, timeout=4.0) as probe_res:
                            p_status = probe_res.status
                            p_headers = dict(probe_res.info())
                            p_body = probe_res.read().decode("utf-8", errors="ignore")
                    except urllib.error.HTTPError as he:
                        p_status = he.code
                        p_headers = dict(he.headers)
                        p_body = he.read().decode("utf-8", errors="ignore")
                    except Exception:
                        p_status = 0
                        p_headers = {}
                        p_body = ""
                    p_latency = (time.perf_counter() - t_start) * 1000.0

                    # Only register into world model if endpoint actually exists on wire (not 404, not connection refused)
                    if p_status not in (0, 404, 405):
                        tx = {
                            "url": u,
                            "method": m,
                            "post_data": req_data.decode("utf-8", errors="ignore") if req_data else "",
                            "headers": req_hdrs,
                            "response_headers": p_headers,
                            "status": p_status,
                            "response_body": p_body,
                            "latency_ms": p_latency,
                            "source": "active_baseline_probe",
                        }
                        self.adapter.captured_network_calls.append(tx)
                        self.world_model.ingest_observation(tx, source="active_baseline_probe")
                except Exception as probe_err:
                    logger.debug(f"[LogicAuditor] Active baseline probe skipped for {op.url}: {probe_err}")

        if metadata_sink is not None:
            if extracted_title:
                metadata_sink["title"] = extracted_title
            if extracted_desc:
                metadata_sink["meta_desc"] = extracted_desc
            if extracted_h1:
                metadata_sink["h1"] = extracted_h1

        # Construct primary workflow journey and state transitions from explored paths
        current_journey = WorkflowJourney(
            workflow_id="wf_browser_ai_exploration",
            title=f"Browser AI Autonomous Exploration: {extracted_title or 'Application'}",
            category="operational",
            initial_url=self.target_url,
        )
        last_url = self.target_url
        for idx, r in enumerate(exploration_result.visited_routes, 1):
            step = WorkflowStep(
                step_number=idx,
                page_url=r,
                action_type="navigate",
                target_element_id="route",
                target_description=f"Autonomous route traversal: {r}",
                input_value=None,
                resulting_url=r,
                xhr_calls=[],
            )
            current_journey.steps.append(step)
            if r != last_url:
                from_p = urlparse(last_url).path or "/"
                to_p = urlparse(r).path or "/"
                transitions.append(StateTransition(
                    from_state=from_p,
                    to_state=to_p,
                    trigger_action=f"Navigate to {r}",
                ))
                self.world_model.record_state_transition(
                    from_state=from_p,
                    to_state=to_p,
                    trigger_action=f"Navigate to {r}",
                )
                last_url = r

        if current_journey.steps:
            blueprint.workflows.append(current_journey)

        logger.info(
            f"[LogicAuditor 🎯] BrowserEngine exploration complete: {len(exploration_result.visited_routes)} routes visited, "
            f"{exploration_result.interaction_count} form interactions, {len(exploration_result.discovered_operations)} operations discovered, "
            f"{len(exploration_result.observations)} wire observations captured."
        )
        return current_journey

    async def run_audit(self) -> ApplicationBlueprint:
        """
        Executes exploration, workflow mapping, and surgical vulnerability probing in either
        semi-autonomous (human-guided) or fully autonomous self-exploration mode.
        """
        logger.info(f"[LogicAuditor] Starting audit in '{self.mode}' mode for target: {self.target_url}")
        blueprint = ApplicationBlueprint(
            target_url=self.target_url,
            application_name="Analyzing...",
            domain_purpose="Dynamic inspection in progress",
            audit_mode=self.mode,
        )

        # Pre-flight TCP connectivity probe: fail fast with clear diagnostic if target/proxy is unreachable
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3.0)
            if self.proxy_url:
                p_proxy = urllib.parse.urlparse(self.proxy_url)
                proxy_host = p_proxy.hostname or "127.0.0.1"
                proxy_port = p_proxy.port or 8080
                res = sock.connect_ex((proxy_host, proxy_port))
                sock.close()
                if res != 0:
                    logger.error(f"[LogicAuditor 🛑] Pre-flight failed: Upstream proxy {proxy_host}:{proxy_port} is unreachable.")
                    blueprint.domain_purpose = f"Upstream proxy {proxy_host}:{proxy_port} is unreachable"
                    return blueprint
            else:
                p = urllib.parse.urlparse(self.target_url)
                host = p.hostname or "127.0.0.1"
                port = p.port or (443 if p.scheme == "https" else 80)
                res = sock.connect_ex((host, port))
                sock.close()
                if res != 0:
                    logger.error(f"[LogicAuditor 🛑] Pre-flight failed: Unable to connect to {host}:{port} (error code {res}). Target is unreachable.")
                    blueprint.domain_purpose = f"Target {host}:{port} is unreachable or connection refused"
                    return blueprint
        except Exception as pe:
            logger.debug(f"[LogicAuditor] Pre-flight connectivity notice: {pe}")

        # Upfront active session acquisition: If credentials provided, acquire initial session token
        # before beginning crawler, discovery, and probing.
        if self.credentials and not self.auth_headers.get("Authorization") and not self.auth_headers.get("Cookie"):
            logger.info("[LogicAuditor 🔑] Attempting upfront session authentication with supplied credentials...")

            # HTTP Basic Auth probe: if server returns 401 + WWW-Authenticate: Basic
            # and we have credentials, synthesize Authorization: Basic <b64> immediately.
            # This covers ActiveMQ, Tomcat Manager, Jenkins, APISIX, and any RFC 7617 target.
            if ":" in self.credentials:
                try:
                    import base64
                    import urllib.request as _req
                    probe_req = _req.Request(self.target_url, headers={"User-Agent": "N-Astra/1.0"})
                    try:
                        _req.urlopen(probe_req, timeout=5)
                    except Exception as probe_exc:
                        # urllib raises HTTPError for 401 — check for WWW-Authenticate: Basic
                        www_auth = ""
                        if hasattr(probe_exc, "headers") and probe_exc.headers:
                            www_auth = probe_exc.headers.get("WWW-Authenticate", "")
                        http_code = getattr(probe_exc, "code", 0)
                        if http_code == 401 and "basic" in www_auth.lower():
                            b64_token = base64.b64encode(self.credentials.encode()).decode()
                            basic_hdr = f"Basic {b64_token}"
                            self.auth_headers["Authorization"] = basic_hdr
                            self.session_manager.update_session("active_user", headers={"Authorization": basic_hdr})
                            if hasattr(self, "scalpel") and self.scalpel:
                                self.scalpel.session_headers["Authorization"] = basic_hdr
                            if hasattr(self, "investigator") and self.investigator:
                                self.investigator.session_headers["Authorization"] = basic_hdr
                                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                                    self.investigator.scalpel.session_headers["Authorization"] = basic_hdr
                            logger.info(
                                f"[LogicAuditor 🔑] HTTP Basic Auth synthesized for {self.target_url} "
                                f"(WWW-Authenticate: {www_auth[:60]})"
                            )
                except Exception as basic_probe_exc:
                    logger.debug(f"[LogicAuditor] HTTP Basic Auth probe notice: {basic_probe_exc}")

            try:
                init_auth = self.reauthenticate_session()
                if init_auth:
                    logger.info(f"[LogicAuditor 🔑] Successfully acquired initial session: {list(init_auth.keys())}")
            except Exception as ae:
                logger.debug(f"[LogicAuditor] Upfront session acquisition notice: {ae}")

        visited_elements: List[str] = []
        visited_routes: set = {self.target_url}
        route_frontier: set = set()
        transitions: List[StateTransition] = []
        captured_routes: List[str] = []
        all_text_corpus: List[str] = []

        # Autonomous Dynamic SPA Crawl & DOM Interaction Engine
        if not self.spa_crawl_result and getattr(self, "use_spa_crawler", True) and self.mode != "semi-auto":
            try:
                from core.spa_crawler import SPACrawler
                logger.info(f"[LogicAuditor 🌐] Launching Dynamic SPA & DOM Interaction Crawler for {self.target_url}...")
                parsed_creds = None
                if self.credentials:
                    if isinstance(self.credentials, dict):
                        parsed_creds = self.credentials
                    elif ":" in self.credentials:
                        parts = self.credentials.split(":", 1)
                        parsed_creds = {"username": parts[0].strip(), "password": parts[1].strip()}

                # C.3: Leverage consolidated persistent browser runtime continuity
                seed_cookie_dict = {}
                if self.auth_headers.get("Cookie"):
                    for item in self.auth_headers["Cookie"].split(";"):
                        if "=" in item:
                            ck, cv = item.strip().split("=", 1)
                            seed_cookie_dict[ck] = cv

                p_page, p_context = await self.browser_engine.get_or_create_runtime(
                    target_url=self.target_url,
                    credentials=parsed_creds,
                    seed_cookies=seed_cookie_dict if seed_cookie_dict else None,
                    seed_headers=dict(self.auth_headers) if self.auth_headers else None,
                )

                spa_crawler_inst = SPACrawler(
                    base_url=self.target_url,
                    timeout_seconds=20,
                    max_interactions=20,
                    headers=self.auth_headers,
                    credentials=parsed_creds,
                    proxy=self.proxy_url,
                )
                self.spa_crawl_result = await spa_crawler_inst.crawl_async(
                    existing_page=p_page,
                    existing_context=p_context,
                )
            except Exception as spa_exc:
                logger.warning(f"[LogicAuditor] Autonomous SPA crawler encounter: {spa_exc}", exc_info=True)

        # Ingest SPA Crawl Result via adapter if provided or discovered
        if self.spa_crawl_result:
            counts = self.spa_adapter.ingest_crawl_result(self.spa_crawl_result)
            for r_data in self.world_model.get_unexplored_ui_routes():
                route_frontier.add(r_data.get("full_url") or r_data.get("route"))
            for op_data in self.world_model.get_http_operations():
                raw_u = op_data.get("raw_url") or op_data.get("url")
                if raw_u:
                    route_frontier.add(raw_u)
            logger.info(
                f"[SPAObservationAdapter 🚀] Dynamic SPA Crawl mapped: "
                f"{counts.get('routes', 0)} UI routes, {counts.get('api_endpoints', 0)} API operations, "
                f"{counts.get('transactions', 0)} transactions ingested into World Model."
            )

        # Pre-seed route frontier and World Model from discovery sensor if available
        if self.seed_endpoints:
            candidates = self.discovery.ingest_urls(self.seed_endpoints)
            for c in candidates:
                route_frontier.add(c["url"])
                if self.normalizer.is_api_endpoint(c["url"]):
                    self.world_model.add_http_operation(method="GET", raw_url=c["url"], discovered=True, executed=False, source="seed")
                else:
                    self.world_model.add_ui_route(route_or_url=c["url"], full_url=c["url"], discovered=True, visited=False, source="seed")
            logger.info(f"[DiscoverySensor] Ingested {len(candidates)} seed endpoints into World Model.")

        # API Specification Ingestion
        openapi_candidates = []
        if self.api_spec:
            openapi_candidates = self.discovery.ingest_openapi_spec(self.api_spec, base_url=self.target_url)
            if not openapi_candidates and self.api_spec.lower() not in ("auto", "discover"):
                logger.warning(f"[LogicAuditor] Supplied api_spec '{self.api_spec}' yielded 0 operations.")

        # Fall back to autonomous API spec discovery ONLY if explicitly requested via api_spec='auto' or 'discover'
        if not openapi_candidates and self.api_spec and self.api_spec.lower() in ("auto", "discover"):
            try:
                discovered_ops, spec_loc = self.discovery.auto_discover_api_specs(
                    self.target_url,
                    auth_headers=self.auth_headers if self.auth_headers else None,
                )
                if discovered_ops:
                    openapi_candidates = discovered_ops
                    self.api_spec = spec_loc or "auto_discovered_spec"
                    logger.info(f"[DiscoverySensor 🚀] Auto-discovered API specification contract at '{spec_loc}' ({len(discovered_ops)} operations)")
                    if self.credentials and not self.auth_headers.get("Authorization"):
                        self.reauthenticate_session()
            except Exception as se:
                logger.debug(f"[LogicAuditor] Auto spec discovery notice: {se}")

        if openapi_candidates:
            for c in openapi_candidates:
                route_frontier.add(c["url"])
                m = c.get("method", "GET")
                self.world_model.add_http_operation(
                    method=m,
                    raw_url=c["url"],
                    discovered=True,
                    executed=False,
                    source="openapi",
                    sample_body=c.get("sample_body"),
                    path_defaults=c.get("path_defaults"),
                )
            logger.info(f"[DiscoverySensor] Ingested {len(openapi_candidates)} API endpoints into World Model.")

        if self.katana_output:
            candidates = self.discovery.ingest_katana_output(self.katana_output)
            for c in candidates:
                route_frontier.add(c["url"])
                if self.normalizer.is_api_endpoint(c["url"]):
                    self.world_model.add_http_operation(method="GET", raw_url=c["url"], discovered=True, executed=False, source="katana")
                else:
                    self.world_model.add_ui_route(route_or_url=c["url"], full_url=c["url"], discovered=True, visited=False, source="katana")
            logger.info(f"[DiscoverySensor] Ingested {len(candidates)} Katana endpoints into World Model.")

        if self.burp_history:
            candidates = self.discovery.ingest_burp_mcp_history(self.investigator.burp_client)
            for c in candidates:
                route_frontier.add(c["url"])
                if self.normalizer.is_api_endpoint(c["url"]):
                    self.world_model.add_http_operation(method="GET", raw_url=c["url"], discovered=True, executed=False, source="burp")
                else:
                    self.world_model.add_ui_route(route_or_url=c["url"], full_url=c["url"], discovered=True, visited=False, source="burp")
            logger.info(f"[DiscoverySensor] Ingested {len(candidates)} endpoints from Burp MCP Proxy history into World Model.")

        # Autonomous Crawler Agent (Optional decoupled spidering, bypassed by default to prioritize unified BrowserGym perception)
        crawl_data = {}
        if self.use_crawler and self.mode != "semi-auto":
            try:
                from .crawler_agent import AutonomousCrawlerAgent
                crawler = AutonomousCrawlerAgent(
                    target_url=self.target_url,
                    auth_headers=self.auth_headers,
                    headless=self.headless,
                    proxy_url=self.proxy_url,
                    credentials=self.credentials,
                )
                crawl_data = await crawler.run()
            except Exception as ce:
                logger.debug(f"[LogicAuditor] Crawler agent execution encounter: {ce}")
            crawler_cookie = crawl_data.get("cookie_header", "")
            if crawler_cookie:
                from tools.http_tools import merge_authenticated_cookies
                merged_cookie = merge_authenticated_cookies(self.auth_headers.get("Cookie", ""), crawler_cookie)
                self.auth_headers["Cookie"] = merged_cookie
                self.session_manager.sync_from_browser_cookies(merged_cookie, session_ref="active_user")
                self.scalpel.session_headers["Cookie"] = merged_cookie
                self.investigator.session_headers["Cookie"] = merged_cookie
                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                    self.investigator.scalpel.session_headers["Cookie"] = merged_cookie
                logger.info(f"[LogicAuditor] Synchronized crawler session cookies to audit pipeline: {merged_cookie}")

            crawler_auth = crawl_data.get("auth_header", "")
            if crawler_auth:
                self.auth_headers["Authorization"] = crawler_auth
                self.session_manager.update_session("active_user", headers={"Authorization": crawler_auth})
                self.scalpel.session_headers["Authorization"] = crawler_auth
                self.investigator.session_headers["Authorization"] = crawler_auth
                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                    self.investigator.scalpel.session_headers["Authorization"] = crawler_auth
                logger.info(f"[LogicAuditor 🔑] Synchronized crawler session authorization header to audit pipeline: {crawler_auth[:30]}...")

            # If session token not yet acquired, execute dynamic API authentication using crawler-discovered surfaces
            if not self.auth_headers.get("Authorization"):
                try:
                    from core.api_auth_engine import APIAuthEngine
                    api_auth = APIAuthEngine(base_url=self.target_url)
                    auth_res = api_auth.auto_discover_and_authenticate(
                        discovered_endpoints=crawl_data.get("endpoints", []),
                        credentials=self.credentials,
                    )
                    if auth_res.get("is_authenticated") and auth_res.get("token"):
                        bearer_hdr = f"Bearer {auth_res['token']}"
                        self.auth_headers["Authorization"] = bearer_hdr
                        self.session_manager.update_session("active_user", headers={"Authorization": bearer_hdr})
                        self.scalpel.session_headers["Authorization"] = bearer_hdr
                        self.investigator.session_headers["Authorization"] = bearer_hdr
                        if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                            self.investigator.scalpel.session_headers["Authorization"] = bearer_hdr
                        self._active_username = auth_res.get("username") or auth_res.get("registered_account", {}).get("username") or "admin"
                        logger.info(f"[LogicAuditor 🔑] Dynamic API auth acquired session token for user '{self._active_username}': {bearer_hdr[:30]}...")
                except Exception as ae:
                    logger.debug(f"[LogicAuditor] Crawler-assisted API auth notice: {ae}")

            for ep in crawl_data.get("endpoints", []):
                if not self.normalizer.is_in_scope(ep, self.target_url) or self.normalizer.is_unrendered_template_route(ep):
                    continue
                route_frontier.add(ep)
                if self.normalizer.is_api_endpoint(ep):
                    self.world_model.add_http_operation(method="GET", raw_url=ep, discovered=True, executed=False, source="crawler_agent")
                else:
                    self.world_model.add_ui_route(route_or_url=ep, full_url=ep, discovered=True, visited=False, source="crawler_agent")

                # Auto-ingest dynamically discovered OpenAPI / Swagger specifications into World Model
                ep_lower = ep.lower()
                if any(spec_k in ep_lower for spec_k in ("openapi.yaml", "openapi.json", "swagger.json", "swagger.yaml", "properties.json")):
                    try:
                        spec_candidates = self.discovery.ingest_openapi_spec(ep, base_url=self.target_url)
                        if spec_candidates:
                            logger.info(f"[DiscoverySensor 🚀] Auto-ingested {len(spec_candidates)} API operations from discovered contract: {ep}")
                            for sc in spec_candidates:
                                route_frontier.add(sc["url"])
                                m = sc.get("method", "GET")
                                self.world_model.add_http_operation(
                                    method=m,
                                    raw_url=sc["url"],
                                    discovered=True,
                                    executed=False,
                                    source="dynamic_openapi",
                                    sample_body=sc.get("sample_body"),
                                    path_defaults=sc.get("path_defaults"),
                                )
                    except Exception as e:
                        logger.debug(f"[DiscoverySensor] Auto-ingestion of {ep} skipped: {e}")

                # Auto-probe discovered GraphQL endpoints for Introspection exposure & operations
                if "/graphql" in ep_lower:
                    try:
                        g_schema, g_candidates = self.discovery.probe_graphql_introspection(ep)
                        if g_schema:
                            blueprint.findings.append(LogicFinding(
                                finding_id=f"finding_graphql_intro_{uuid.uuid4().hex[:6]}",
                                title=f"Exposed GraphQL Introspection Schema at '{ep}'",
                                severity="MEDIUM",
                                vulnerability_type="sensitive_data_exposure",
                                workflow_id="graphql_discovery",
                                endpoint=ep,
                                description=f"GraphQL endpoint at '{ep}' has full Introspection queries enabled, exposing {len(g_candidates)} queries and mutations without authentication.",
                                proof_of_concept=f"POST {ep}\nPayload: {{ __schema {{ queryType {{ name }} }} }}\nStatus: 200\nEvidence: Full GraphQL schema definition returned.",
                                remediation="Disable GraphQL introspection in production environments or require authentication.",
                            ))
                            for gc in g_candidates:
                                q_name = gc.get("field_name")
                                q_type = gc.get("field_type", "query")
                                synth_url = f"{ep}?{q_type}={q_name}"
                                route_frontier.add(synth_url)
                                self.world_model.add_http_operation(
                                    method="POST",
                                    raw_url=synth_url,
                                    parameters={a: "" for a in gc.get("arguments", [])},
                                    discovered=True,
                                    executed=False,
                                    source="graphql_introspection",
                                )
                    except Exception as ge:
                        logger.debug(f"[DiscoverySensor] GraphQL probe of {ep} notice: {ge}")

            for f_info in crawl_data.get("forms", []):
                if f_info.get("action"):
                    route_frontier.add(f_info["action"])
                    action_url = f_info["action"]
                    f_method = (f_info.get("method") or "POST").upper()
                    inp_list = f_info.get("inputs") or []
                    valid_inputs = [i for i in inp_list if i.get("name")]
                    if valid_inputs:
                        form_hdrs = dict(self.auth_headers)
                        if f_method == "POST":
                            is_api = self.normalizer.is_api_endpoint(action_url)
                            f_enctype = (f_info.get("enctype") or "").lower()
                            has_file_input = any(i.get("type") == "file" for i in valid_inputs)
                            if "multipart" in f_enctype or has_file_input:
                                boundary = "----WebKitFormBoundaryAuraAuditForm"
                                form_hdrs["Content-Type"] = f"multipart/form-data; boundary={boundary}"
                                parts = []
                                for i in valid_inputs:
                                    nm = i["name"]
                                    if i.get("type") == "file":
                                        parts.append(
                                            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{nm}\"; filename=\"test.txt\"\r\nContent-Type: text/plain\r\n\r\ntest_payload"
                                        )
                                    else:
                                        val = i.get("value") if i.get("value") is not None and str(i.get("value")).strip() != "" else "test"
                                        parts.append(
                                            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{nm}\"\r\n\r\n{val}"
                                        )
                                parts.append(f"--{boundary}--\r\n")
                                post_body = "\r\n".join(parts)
                            elif is_api:
                                form_hdrs["Content-Type"] = "application/json"
                                post_body = json.dumps({
                                    i["name"]: (i.get("value") if i.get("value") is not None and str(i.get("value")).strip() != "" else "test")
                                    for i in valid_inputs
                                })
                            else:
                                form_hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                                post_body = urllib.parse.urlencode({
                                    i["name"]: (i.get("value") if i.get("value") is not None and str(i.get("value")).strip() != "" else "test")
                                    for i in valid_inputs
                                })
                            self.adapter.captured_network_calls.append({
                                "url": action_url,
                                "method": "POST",
                                "status": 200,
                                "headers": form_hdrs,
                                "post_data": post_body,
                                "response_body": "",
                                "latency_ms": 10,
                                "source": "crawler_form",
                            })
                        else:
                            query_params = {
                                i["name"]: (i.get("value") if i.get("value") is not None and str(i.get("value")).strip() != "" else "test")
                                for i in valid_inputs
                            }
                            delim = "&" if "?" in action_url else "?"
                            get_url = f"{action_url}{delim}{urllib.parse.urlencode(query_params)}"
                            self.adapter.captured_network_calls.append({
                                "url": get_url,
                                "method": "GET",
                                "status": 200,
                                "headers": dict(self.auth_headers),
                                "post_data": "",
                                "response_body": "",
                                "latency_ms": 10,
                                "source": "crawler_form",
                            })

            for ast_ep in crawl_data.get("ast_endpoints", []):
                route_frontier.add(ast_ep["url"])
                m = ast_ep.get("method", "GET")
                self.world_model.add_http_operation(method=m, raw_url=ast_ep["url"], discovered=True, executed=False, source="js_ast")

            for o_spec in crawl_data.get("openapi_specs", []):
                o_cands = self.discovery.ingest_openapi_spec(o_spec, base_url=self.target_url)
                for oc in o_cands:
                    route_frontier.add(oc["url"])
                    m = oc.get("method", "GET")
                    self.world_model.add_http_operation(method=m, raw_url=oc["url"], discovered=True, executed=False, source="openapi")

            for api_call in crawl_data.get("api_calls", []):
                self.adapter.captured_network_calls.append(api_call)
            logger.info(
                f"[LogicAuditor] Autonomous Crawler Agent discovered and seeded {len(crawl_data.get('endpoints', []))} endpoints, "
                f"{len(crawl_data.get('forms', []))} forms, {len(crawl_data.get('ast_endpoints', []))} JS AST routes, and {len(crawl_data.get('api_calls', []))} API transactions."
            )

        self.convergence_tracker = FrontierConvergenceTracker(loop_threshold=3, safety_limit=self.exploration_hard_limit)

        active_journey: Optional[WorkflowJourney] = None
        current_page_title = ""
        current_url = self.target_url

        # Check if target is a pure REST API service (OpenAPI contract explicitly provided and headless mode requested)
        # Web applications without an api_spec or with visible browser must undergo full browser exploration
        http_ops = self.world_model.get_http_operations()
        # Guard: only take the pure-API fast path if spec ingestion actually
        # produced operations. An empty spec (GraphQL GET→400, broken Swagger URL)
        # must fall through to full browser exploration rather than silently exiting.
        is_pure_api = (
            bool(self.api_spec)
            and self.headless
            and len(http_ops) > 0                                     # ← new guard
            and len(self.world_model.get_unexplored_ui_routes()) == 0
        )
        if bool(self.api_spec) and len(http_ops) == 0:
            logger.warning(
                "[LogicAuditor ⚠️] API spec was provided but yielded 0 operations "
                "(possible GraphQL GET→400, broken Swagger URL, or empty contract). "
                "Falling back to full browser exploration to prevent silent false negative."
            )

        # 1. Initialize Browser Sandbox (or fast-path for pure REST APIs with explicit contract)
        meta_desc = ""
        h1_val = ""
        try:
            if is_pure_api and self.mode != "semi-auto":
                logger.info(
                    f"[LogicAuditor ⚡] Pure REST API service detected via explicit spec ({len(http_ops)} operations in World Model). "
                    f"Activating API Wire Fast-Path, bypassing browser DOM interaction."
                )
            elif self.mode == "semi-auto":
                await self.adapter.initialize()
                nav_ok = await self.adapter.navigate(self.target_url)
                if not nav_ok:
                    logger.warning(f"[LogicAuditor] Initial navigation notice for {self.target_url}. Continuing in visible browser for operator.")

                # Initial State Snapshot
                initial_state = await self.adapter.get_current_state()
                current_page_title = initial_state.get("title", "")
                current_url = initial_state.get("url", self.target_url)
                meta_desc = initial_state.get("meta_description", "")
                h1_val = initial_state.get("h1", "")
                text_sample = initial_state.get("text_sample", "")
                if text_sample:
                    all_text_corpus.append(text_sample)
                captured_routes.append(current_url)

                # -------------------------------------------------------------
                # Semi-Autonomous Mode: Human-Guided Workflow Demonstration
                # -------------------------------------------------------------
                logger.info(f"[LogicAuditor] 🟢 SEMI-AUTONOMOUS MODE ACTIVE for {self.target_url}")
                print("\n" + "=" * 80)
                print("   🟢 N-ASTRA INTERACTIVE DEMONSTRATION & AUTHENTICATION MODE")
                print("=" * 80)
                print(f"[*] Visible Chromium browser is open for: {self.target_url}")
                print("    1. Enter your User ID and Password in the browser.")
                print("    2. Solve any CAPTCHAs (Turnstile, reCAPTCHA, hCaptcha, etc.).")
                print("    3. Enter the OTP code to complete multi-factor authentication.")
                print("    4. Navigate to the pages, workflows, or account areas you want audited.")
                print("    5. When you are ready for the AI to take over:")
                print("       👉 Click '[🤖 Handover to AI & Audit]' in the floating HUD at the bottom right,")
                print("       👉 OR press [ENTER] in this terminal,")
                print("       👉 OR close the browser window.")
                print("=" * 80 + "\n")

                # In-page HUD setup
                await self.adapter.setup_hybrid_interaction_hud()

                # Wait for human demonstration handover
                await self.adapter.wait_for_human_handover(timeout_sec=600)

                human_actions = list(self.adapter.human_actions)
                logger.info(
                    f"[LogicAuditor] Handover confirmed. Ingested {len(human_actions)} human interaction events "
                    f"and {len(self.adapter.captured_network_calls)} background API transactions."
                )

                if human_actions:
                    human_journey = WorkflowJourney(
                        workflow_id="wf_human_guided",
                        title=f"Human-Guided Workflow: {current_page_title or 'Demonstration'}",
                        category="human_guided",
                        initial_url=self.target_url,
                    )
                    last_url = self.target_url
                    for idx, ha in enumerate(human_actions, 1):
                        act_url = ha.get("url") or last_url
                        act_type = ha.get("type", "action")
                        act_desc = ha.get("description") or f"Human {act_type}"
                        step = WorkflowStep(
                            step_number=idx,
                            page_url=act_url,
                            action_type=act_type,
                            target_element_id=ha.get("tag", "element"),
                            target_description=act_desc,
                            input_value=ha.get("field_name"),
                            resulting_url=act_url,
                            xhr_calls=[],
                        )
                        human_journey.steps.append(step)
                        if act_url not in captured_routes:
                            captured_routes.append(act_url)
                            visited_routes.add(act_url)
                        if act_url != last_url:
                            transitions.append(StateTransition(
                                from_state=urlparse(last_url).path or "/",
                                to_state=urlparse(act_url).path or "/",
                                trigger_action=act_desc,
                            ))
                            last_url = act_url
                    blueprint.workflows.append(human_journey)
                    active_journey = human_journey

                # Snapshot post-human state
                post_state = await self.adapter.get_current_state()
                current_url = post_state.get("url", current_url)
                current_page_title = post_state.get("title", current_page_title)
                if current_url not in captured_routes:
                    captured_routes.append(current_url)
                if post_state.get("text_sample"):
                    all_text_corpus.append(post_state["text_sample"])

                # Synchronize authenticated session cookies from human demonstration
                active_cookies = await self.adapter.get_cookie_header()
                if active_cookies:
                    if "Cookie" not in self.auth_headers:
                        self.auth_headers["Cookie"] = active_cookies
                    self.investigator.session_headers["Cookie"] = active_cookies
                    logger.info(f"[LogicAuditor] Synchronized active browser session cookies for automated probing.")

                # Demonstration complete: Close browser sandbox immediately and proceed directly to audit
                logger.info("[LogicAuditor] Human demonstration phase complete. Handover confirmed.")
                logger.info(f"[LogicAuditor] Ingested {len(self.adapter.human_actions)} human actions and {len(self.adapter.captured_network_calls)} background transactions.")
                logger.info("[LogicAuditor] Skipping autonomous crawler (semi-auto mode). Proceeding directly to triage & investigation.")
                await self.adapter.close()
            else:
                # 2. Fully Autonomous Browser AI Exploration (core/browser/browser_engine.py)
                metadata_sink = {}
                exploration_phase_start = time.monotonic()
                exploration_phase_ratio = getattr(self, "exploration_phase_ratio", 0.35)
                # watchdog_seconds is set earlier from --timeout flag; default 1800
                _watchdog_secs = getattr(self, "watchdog_seconds", 1800) or 1800
                exploration_budget_secs = _watchdog_secs * exploration_phase_ratio
                try:
                    active_journey = await asyncio.wait_for(
                        self._run_autonomous_browser_exploration(
                            current_url=current_url,
                            current_page_title=current_page_title,
                            captured_routes=captured_routes,
                            visited_routes=visited_routes,
                            route_frontier=route_frontier,
                            transitions=transitions,
                            blueprint=blueprint,
                            all_text_corpus=all_text_corpus,
                            metadata_sink=metadata_sink,
                        ),
                        timeout=exploration_budget_secs + 30.0,
                    )
                except asyncio.TimeoutError:
                    # Exploration timebox: if 35% of total watchdog budget is exhausted,
                    # force transition to vulnerability testing phase regardless of remaining frontier.
                    _elapsed_exploration = time.monotonic() - exploration_phase_start
                    logger.warning(
                        f"[LogicAuditor ⏱️] Exploration timebox exhausted "
                        f"({_elapsed_exploration:.0f}s / {exploration_budget_secs:.0f}s budget). "
                        f"Forcing transition to vulnerability testing with "
                        f"{len(self.world_model.get_http_operations())} discovered operations. "
                        f"(Remaining frontier: {len(route_frontier)} routes)"
                    )
                    active_journey = None
                if metadata_sink.get("title"):
                    current_page_title = metadata_sink["title"]
                if metadata_sink.get("meta_desc"):
                    meta_desc = metadata_sink["meta_desc"]
                if metadata_sink.get("h1"):
                    h1_val = metadata_sink["h1"]

            blueprint.state_transitions = transitions
            blueprint.mermaid_diagram = self.planner.synthesize_mermaid(transitions)

            # 3. Application Domain & Purpose Synthesis
            app_name, app_purpose = await self.planner.infer_application_domain_async(
                page_title=current_page_title,
                text_corpus=" ".join(all_text_corpus),
                routes=captured_routes,
                meta_description=meta_desc,
                h1=h1_val,
            )
            # Classify endpoints dynamically based on observed wire authorization behavior (401/403)
            protected_routes = set()
            for op_id, node_id in self.world_model._http_operations.items():
                node_data = self.world_model.graph.nodes.get(node_id, {})
                c_path = node_data.get("canonical_path") or node_data.get("raw_path")
                status = node_data.get("status_code", 200)
                if status in (401, 403) and c_path:
                    protected_routes.add(c_path)

            blueprint.protected_endpoints = sorted(list(protected_routes))
            blueprint.public_endpoints = [r for r in captured_routes if r not in protected_routes]

            if not is_pure_api and hasattr(self.adapter, "page") and self.adapter.page:
                # Synchronize active cookies prior to investigation
                active_cookies = await self.adapter.get_cookie_header()
                if active_cookies:
                    from tools.http_tools import merge_authenticated_cookies
                    merged_cookie = merge_authenticated_cookies(self.auth_headers.get("Cookie", ""), active_cookies)
                    self.auth_headers["Cookie"] = merged_cookie
                    self.session_manager.sync_from_browser_cookies(merged_cookie, session_ref="active_user")
                    self.investigator.session_headers["Cookie"] = merged_cookie
                    if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                        self.investigator.scalpel.session_headers["Cookie"] = merged_cookie

            # Autonomously provision Persona B from AWM-discovered signup flows if no secondary_auth exists
            await self._ensure_secondary_persona_async()

            # The Continuous Perception-Reasoning-Action Autonomy Loop (AGENTS.md Section 3.5 & Rule 22)
            max_audit_cycles = int(os.getenv("AUTONOMOUS_AUDIT_CYCLES", "3"))
            investigated_candidate_signatures: set = set()
            seen_finding_keys: set = set()

            for audit_cycle in range(1, max_audit_cycles + 1):
                logger.info(f"[LogicAuditor 🔁 Cycle {audit_cycle}/{max_audit_cycles}] Initiating Continuous Autonomy Loop...")
                num_investigated = await self._execute_audit_cycle(
                    audit_cycle=audit_cycle,
                    blueprint=blueprint,
                    investigated_candidate_signatures=investigated_candidate_signatures,
                    seen_finding_keys=seen_finding_keys,
                    visited_routes=visited_routes,
                    captured_routes=captured_routes,
                    all_text_corpus=all_text_corpus,
                )
                if num_investigated == 0:
                    logger.info(f"[LogicAuditor 🎯 Loop Convergence] No new operations or frontier routes discovered in Cycle {audit_cycle}. Frontier fully addressed.")
                    break

            # Post-Primary Credential-Pivot Hook (strictly after supplied-credentials pass completes)
            self._harvest_post_primary_credentials(blueprint)

            # Automatic Burp MCP Repeater Tab Seeding for verified findings
            if hasattr(self.investigator, "burp_client") and self.investigator.burp_client and self.investigator.burp_client.is_available() and blueprint.findings:
                try:
                    from core.repeater_playbook import RepeaterPlaybookEngine
                    findings_for_burp = []
                    for bf in blueprint.findings:
                        findings_for_burp.append({
                            "name": bf.title,
                            "severity": bf.severity,
                            "matched_at": bf.endpoint,
                            "matched-at": bf.endpoint,
                            "url": bf.endpoint,
                            "parameter": bf.parameter,
                            "type": bf.vulnerability_type,
                            "description": bf.description,
                            "proof": bf.proof_of_concept,
                            "remediation": bf.remediation,
                            "request_proof": getattr(bf, "request_proof", None),
                            "response_proof": getattr(bf, "response_proof", None),
                        })
                    RepeaterPlaybookEngine.seed_repeater_tabs(
                        findings=findings_for_burp,
                        burp_client=self.investigator.burp_client,
                        active_session_cookies=self.auth_headers.get("Cookie", ""),
                        tech_stack=getattr(blueprint, "tech_stack", []),
                        text_corpus="\n".join(all_text_corpus),
                        max_tabs=15,
                    )
                except Exception as b_err:
                    logger.debug(f"[LogicAuditor] Burp MCP Repeater seeding notice: {b_err}")

            # Autonomous Standalone PoV Script Generation deprecated (Reporting uses SecurityReporter with reproducible curl commands)
            pass

            # Autonomous Multi-Hop Causal Attack Chaining (DARPA / HackTricks Pattern)
            try:
                from .chaining_engine import CausalAttackChainingEngine
                blueprint.attack_chains = CausalAttackChainingEngine.synthesize_attack_chains(blueprint.findings)
            except Exception as chain_err:
                logger.debug(f"[LogicAuditor] Attack chaining notice: {chain_err}")

            # Determine formal audit completion status and frontier backlog
            pending_frontier = self.world_model.get_pending_frontier_items()
            blueprint.frontier_backlog = [item.model_dump() for item in pending_frontier]

            has_provider_blocked = any(
                item.status == FrontierItemStatus.RETRYABLE_BLOCKED
                for item in self.world_model.frontier.values()
            )

            if getattr(self.controller, "current_status", None) == ExplorationStatus.TIMEOUT:
                blueprint.audit_completion_status = AuditCompletionStatus.TIMEOUT_INCOMPLETE
            elif getattr(self.controller, "current_status", None) == ExplorationStatus.SAFETY_STOP:
                blueprint.audit_completion_status = AuditCompletionStatus.SAFETY_LIMIT_INCOMPLETE
            elif has_provider_blocked:
                blueprint.audit_completion_status = AuditCompletionStatus.PROVIDER_FAILURE_INCOMPLETE
            elif pending_frontier:
                blueprint.audit_completion_status = AuditCompletionStatus.TIMEOUT_INCOMPLETE
            else:
                blueprint.audit_completion_status = AuditCompletionStatus.COMPLETE

            logger.info(
                f"[LogicAuditor] Audit completion status: {blueprint.audit_completion_status.value}. "
                f"Pending frontier items: {len(pending_frontier)}."
            )

            # Multi-Hop Attack Path Chaining & Blast Radius Synthesis
            try:
                from core.chaining_engine import AttackPathChainingEngine
                findings_dicts = [f.model_dump() for f in blueprint.findings]
                for fd in findings_dicts:
                    if "title" in fd and "name" not in fd:
                        fd["name"] = fd["title"]
                    if "vulnerability_type" in fd and "type" not in fd:
                        fd["type"] = fd["vulnerability_type"]
                assets_meta = [{
                    "url": self.target_url,
                    "public_endpoints": blueprint.public_endpoints,
                    "protected_endpoints": blueprint.protected_endpoints,
                    "tech_stack": getattr(blueprint, "tech_stack", []),
                }]
                synthesized_chains = AttackPathChainingEngine.identify_attack_chains(
                    assets=assets_meta,
                    findings=findings_dicts,
                )
                blueprint.attack_chains = synthesized_chains
                if synthesized_chains:
                    logger.info(f"[AttackPathChainingEngine 🔗] Synthesized {len(synthesized_chains)} multi-hop attack chains.")
            except Exception as ch_err:
                logger.debug(f"[LogicAuditor] Attack path chaining synthesis notice: {ch_err}")

            # Attach serialized World Model snapshot to blueprint
            blueprint.world_model_snapshot = self.world_model.export_snapshot()

        finally:
            if hasattr(self.adapter, "page") and self.adapter.page:
                try:
                    await self.adapter.close()
                except Exception:
                    pass

            if self._browser_engine:
                try:
                    await self._browser_engine.close_runtime()
                except Exception as b_close_err:
                    logger.debug(f"[LogicAuditor] Browser runtime close notice: {b_close_err}")

            # Law 8: Ephemeral State Cleanliness & Guaranteed Teardown Integrity
            try:
                from core.ephemeral_ledger import EphemeralAssetLedger
                EphemeralAssetLedger.get_instance().teardown_all()
            except Exception as td_err:
                logger.debug(f"[LogicAuditor] Ephemeral asset teardown notice: {td_err}")

        logger.info(f"[LogicAuditor] Completed audit. Generated blueprint with {len(blueprint.workflows)} workflows and {len(blueprint.findings)} findings.")
        return blueprint

    async def _ensure_secondary_persona_async(self) -> bool:
        """
        Autonomously provisions a secondary synthetic Persona B (`user_B`) using AWM-discovered
        registration/signup operations so cross-tenant BOLA/IDOR checks run without manual setup.
        """
        if self.secondary_auth:
            return True
        if self.session_manager and hasattr(self.session_manager, "get_cross_tenant_peers"):
            if self.session_manager.get_cross_tenant_peers("active_user"):
                return True

        reg_op = None
        login_op = None
        for _, node_id in list(self.world_model._http_operations.items()):
            nd = self.world_model.graph.nodes.get(node_id, {})
            if (nd.get("method") or "").upper() != "POST":
                continue
            sb = nd.get("sample_body") or {}
            if not isinstance(sb, dict) or not sb:
                continue
            keys_low = {str(k).lower() for k in sb.keys()}
            has_pw = any("pass" in k for k in keys_low)
            has_id = any(k in keys_low for k in ("email", "username", "user", "login"))
            raw_u = str(nd.get("raw_url") or "")
            path_low = urllib.parse.urlparse(raw_u).path.lower()
            if has_pw and has_id:
                if any(tok in path_low for tok in ("login", "signin", "authenticate")):
                    login_op = login_op or nd
                elif any("repeat" in k or "confirm" in k or "matching" in k for k in keys_low) or not any(tok in path_low for tok in ("login", "signin", "auth")):
                    reg_op = reg_op or nd

        if not reg_op:
            return False

        peer_slug = uuid.uuid4().hex[:8]
        peer_email = f"nastra_peer_{peer_slug}@example.local"
        peer_user = f"nastra_peer_{peer_slug}"
        peer_pw = f"NAstraPeer!{peer_slug}"

        reg_payload = {}
        for k, v in (reg_op.get("sample_body") or {}).items():
            kl = str(k).lower()
            if "email" in kl:
                reg_payload[k] = peer_email
            elif "user" in kl or "login" in kl:
                reg_payload[k] = peer_user
            elif "pass" in kl:
                reg_payload[k] = peer_pw
            else:
                reg_payload[k] = v

        reg_url = reg_op.get("raw_url") or ""
        try:
            loop = asyncio.get_running_loop()
            r_status, r_body = await loop.run_in_executor(
                None,
                self.scalpel.send_probe,
                reg_url,
                "POST",
                {"Content-Type": "application/json"},
                json.dumps(reg_payload),
            )
            if r_status not in (200, 201, 202, 302):
                return False

            token_val = None
            try:
                rj = json.loads(r_body or "{}")
                if isinstance(rj, dict):
                    token_val = (
                        rj.get("token")
                        or (rj.get("authentication") or {}).get("token")
                        or (rj.get("data") or {}).get("token")
                    )
            except Exception:
                pass

            if not token_val and login_op:
                login_payload = {}
                for k, v in (login_op.get("sample_body") or {}).items():
                    kl = str(k).lower()
                    if "email" in kl:
                        login_payload[k] = peer_email
                    elif "user" in kl or "login" in kl:
                        login_payload[k] = peer_user
                    elif "pass" in kl:
                        login_payload[k] = peer_pw
                    else:
                        login_payload[k] = v
                l_status, l_body = await loop.run_in_executor(
                    None,
                    self.scalpel.send_probe,
                    login_op.get("raw_url") or "",
                    "POST",
                    {"Content-Type": "application/json"},
                    json.dumps(login_payload),
                )
                if l_status in (200, 201):
                    try:
                        lj = json.loads(l_body or "{}")
                        if isinstance(lj, dict):
                            token_val = (
                                lj.get("token")
                                or (lj.get("authentication") or {}).get("token")
                                or (lj.get("data") or {}).get("token")
                            )
                    except Exception:
                        pass

            if token_val:
                auth_hdrs = {"Authorization": f"Bearer {token_val}"}
                self.secondary_auth = dict(auth_hdrs)
                self.scalpel.secondary_auth = dict(auth_hdrs)
                self.investigator.secondary_auth = dict(auth_hdrs)
                if self.session_manager:
                    from .session_manager import PersonaContext
                    prim_sess = self.session_manager.get_session_by_identity("active_user") or self.session_manager.get_session("active_user")
                    peer_role = prim_sess.role if (prim_sess and prim_sess.role) else "tenant_user"
                    self.session_manager.register_persona(
                        PersonaContext(
                            persona_id="user_B",
                            role=peer_role,
                            tenant_id=f"tenant_{peer_slug}",
                            auth_headers=auth_hdrs,
                            is_authenticated=True,
                        )
                    )
                logger.info(f"[LogicAuditor 🔑 Autonomous Persona B] Registered and authenticated synthetic peer 'user_B' ({peer_email}).")
                return True
        except Exception as reg_err:
            logger.debug(f"[LogicAuditor] Autonomous Persona B provisioning notice: {reg_err}")
        return False

    def _harvest_post_primary_credentials(self, blueprint: ApplicationBlueprint) -> List[str]:
        """
        Records newly discovered credentials/tokens from confirmed findings strictly after the
        primary supplied-credentials pass completes so primary coverage never deviates mid-run.
        """
        harvested: List[str] = []
        for f in blueprint.findings or []:
            body = str((f.response_proof or {}).get("body") or "")
            if "token" in body.lower():
                harvested.append(f.endpoint or "")
        if harvested:
            logger.info(f"[LogicAuditor 🔑 Post-Primary Credential Pivot] Discovered {len(harvested)} elevated credential surface(s) for isolated follow-up.")
        return harvested

    async def _execute_audit_cycle(
        self,
        audit_cycle: int,
        blueprint: ApplicationBlueprint,
        investigated_candidate_signatures: set,
        seen_finding_keys: set,
        visited_routes: set,
        captured_routes: List[str],
        all_text_corpus: List[str],
    ) -> int:
        """
        Executes a single perception-reasoning-action iteration in the continuous autonomy loop.
        Returns the number of candidates investigated in this cycle.
        """
        current_url = getattr(self.adapter, "current_url", None) or self.target_url
        active_journey = getattr(self, "active_journey", None)

        # 1. Action Execution on Frontier: Explore newly discovered routes
        if audit_cycle > 1:
            pending_discovery = self.world_model.get_pending_frontier_items(FrontierClass.DISCOVERY)
            if pending_discovery:
                logger.info(f"[LogicAuditor 🌐 Frontier Exploration] Exploring {len(pending_discovery)} newly revealed routes...")
                for disc_item in pending_discovery[:10]:
                    target_route = disc_item.target_ref
                    if target_route and target_route not in visited_routes:
                        visited_routes.add(target_route)
                        try:
                            if hasattr(self.adapter, "page") and self.adapter.page:
                                await self.adapter.page.goto(target_route, timeout=10000)
                                await self.adapter.capture_state()
                            else:
                                cal_resp = await asyncio.to_thread(self.scalpel.send_probe, target_route, method="GET")
                                if cal_resp and cal_resp[0] not in (0, 404):
                                    self.adapter.captured_network_calls.append({
                                        "url": target_route,
                                        "method": "GET",
                                        "status": cal_resp[0],
                                        "response_body": cal_resp[1],
                                    })
                        except Exception as nav_err:
                            logger.debug(f"[LogicAuditor] Frontier route exploration notice for {target_route}: {nav_err}")
                        finally:
                            self.world_model.update_frontier_status(disc_item.item_id, FrontierItemStatus.EXHAUSTED)

        # 4. Context Envelope Synthesis, World Model Observation Ingestion & Triage
        current_role = "standard_user" if self.auth_headers else "anonymous"

        # Synthesize/baseline-probe unobserved HTTP operations in World Model so they are triaged
        for op_id, node_id in list(self.world_model._http_operations.items()):
            node_data = self.world_model.graph.nodes.get(node_id, {})
            raw_url = node_data.get("raw_url")
            method = (node_data.get("method") or "GET").upper()
            if not raw_url or not self.normalizer.is_valid_http_method(method) or self.normalizer.is_invalid_or_pseudo_route(raw_url):
                continue
            norm_op = self.normalizer.normalize_http_operation(method, raw_url)
            already_captured = any(
                self.normalizer.normalize_http_operation(c.get("method", "GET"), c.get("url", "")).operation_id == norm_op.operation_id
                for c in self.adapter.captured_network_calls
            )
            if not already_captured:
                try:
                    parsed_u = urllib.parse.urlparse(raw_url)

                    path_defs = node_data.get("path_defaults") or {}

                    def _resolve_path_parameter(match):
                        param_name = match.group(0).strip("{}:/")
                        if param_name in path_defs and path_defs[param_name] is not None:
                            return str(path_defs[param_name])
                        
                        # 1. World Model Entity Store: Extract entity identifiers from previously observed collection responses
                        if hasattr(self, "world_model") and self.world_model:
                            parent_prefix = re.sub(r"/\{[^}]+\}.*|/:[a-zA-Z0-9_]+.*", "", parsed_u.path)
                            for op_data in self.world_model.get_http_operations():
                                op_u = op_data.get("raw_url") or op_data.get("url") or ""
                                if op_u.startswith(parent_prefix):
                                    samp_resp = op_data.get("response_sample") or op_data.get("response_body") or ""
                                    if samp_resp and ("[" in samp_resp or "{" in samp_resp):
                                        try:
                                            parsed_json = json.loads(samp_resp) if isinstance(samp_resp, str) else samp_resp
                                            items = parsed_json if isinstance(parsed_json, list) else (
                                                next((v for v in parsed_json.values() if isinstance(v, list)), [parsed_json])
                                            )
                                            for item in items:
                                                if isinstance(item, dict) and param_name in item and item[param_name]:
                                                    return str(item[param_name])
                                                elif isinstance(item, dict):
                                                    for ik, iv in item.items():
                                                        if isinstance(iv, (int, str)) and len(str(iv)) < 50 and str(iv).isalnum():
                                                            return str(iv)
                                        except Exception:
                                            pass

                        # 2. User identity substitution only if parameter indicates user context
                        p_low = param_name.lower()
                        if getattr(self, "_active_username", None) and any(u in p_low for u in ("user", "account", "owner", "author", "me")):
                            return str(self._active_username)

                        return "1"

                    clean_path = re.sub(r"\{[^}]+\}|(?<=/):[a-zA-Z0-9_]+", _resolve_path_parameter, parsed_u.path)
                    probe_url = urllib.parse.urlunparse((parsed_u.scheme, parsed_u.netloc, clean_path, parsed_u.params, parsed_u.query, parsed_u.fragment))
                    hdrs = dict(self.auth_headers)
                    post_body = None
                    if method in ("POST", "PUT", "PATCH"):
                        s_body = node_data.get("sample_body") or {}
                        orig_ct = (node_data.get("headers", {}).get("content-type") or "").lower()
                        is_api_source = node_data.get("source") in ("openapi", "auto_openapi", "dynamic_openapi") or self.normalizer.is_api_endpoint(probe_url)
                        if "form" in orig_ct or (not is_api_source and isinstance(s_body, dict) and not any(isinstance(v, (dict, list)) for v in s_body.values()) and not orig_ct):
                            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                            post_body = urllib.parse.urlencode(s_body) if isinstance(s_body, dict) else str(s_body or "")
                        else:
                            hdrs["Content-Type"] = "application/json"
                            post_body = json.dumps(s_body) if isinstance(s_body, dict) else (str(s_body) if s_body else "{}")
                    loop = asyncio.get_running_loop()
                    s_code, b_sample = await loop.run_in_executor(
                        None,
                        self.investigator.scalpel.send_probe,
                        probe_url,
                        method,
                        hdrs,
                        post_body,
                    )
                    # Dynamic Content-Type negotiation: if 415 Unsupported Media Type, swap to alternative encoding
                    if s_code == 415 and method in ("POST", "PUT", "PATCH"):
                        alt_hdrs = dict(hdrs)
                        if "json" in (hdrs.get("Content-Type") or ""):
                            alt_hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                            alt_body = urllib.parse.urlencode(s_body) if isinstance(s_body, dict) else "{}"
                        else:
                            alt_hdrs["Content-Type"] = "application/json"
                            alt_body = json.dumps(s_body) if isinstance(s_body, dict) else "{}"
                        s_code_alt, b_sample_alt = await loop.run_in_executor(
                            None,
                            self.investigator.scalpel.send_probe,
                            probe_url,
                            method,
                            alt_hdrs,
                            alt_body,
                        )
                        if s_code_alt not in (415, 500):
                            s_code = s_code_alt
                            b_sample = b_sample_alt
                            hdrs = alt_hdrs
                            post_body = alt_body
                    # Dynamic REST method recovery: if GET returned 405 or 500, test if endpoint is a POST JSON API
                    if s_code in (405, 500) and method == "GET":
                        post_hdrs = dict(hdrs)
                        post_hdrs["Content-Type"] = "application/json"
                        s_code_post, b_sample_post = await loop.run_in_executor(
                            None,
                            self.investigator.scalpel.send_probe,
                            probe_url,
                            "POST",
                            post_hdrs,
                            "{}",
                        )
                        if s_code_post in (200, 201, 400, 401, 403):
                            method = "POST"
                            hdrs = post_hdrs
                            post_body = "{}"
                            s_code = s_code_post
                            b_sample = b_sample_post
                            node_data["method"] = "POST"

                    is_param_route = bool("{" in raw_url or re.search(r"(?<=/):[a-zA-Z0-9_]+", parsed_u.path))
                    is_broken = bool((s_code in (500, 502, 503, 504, 410)) or (s_code == 404 and not is_param_route))
                    if is_broken:
                        logger.info(
                            f"[LogicAuditor ⚠️ Broken Baseline] {method} {probe_url} returned HTTP {s_code}; "
                            f"quarantining from security candidates (will not waste LLM/probe cycles on broken routes)."
                        )
                    measured_latency_ms = round(getattr(self.investigator.scalpel, "last_probe_duration", 0.0) * 1000, 2)
                    self.adapter.captured_network_calls.append({
                        "url": probe_url,
                        "method": method,
                        "status": s_code,
                        "headers": hdrs,
                        "post_data": post_body or "",
                        "response_body": b_sample[:3000] if b_sample else "",
                        "latency_ms": measured_latency_ms if measured_latency_ms > 0 else None,
                        "source": node_data.get("source", "world_model_baseline"),
                        "is_broken_baseline": is_broken,
                    })
                    node_data["executed"] = True
                    node_data["observation_count"] = node_data.get("observation_count", 0) + 1
                except Exception as pe:
                    logger.debug(f"[LogicAuditor] Baseline probe notice for {method} {raw_url}: {pe}")

        existing_env_keys = {
            ((e.request.get("method") or "GET").upper(), e.request.get("url") or "")
            for e in blueprint.context_envelopes
        }

        for tx in self.adapter.captured_network_calls:
            if tx.get("provenance") == "attack_probe" or tx.get("is_attack_probe"):
                continue
            tx_method = (tx.get("method") or "GET").upper()
            tx_url = tx.get("url") or ""
            if not tx.get("_ingested_to_wm"):
                self.world_model.ingest_observation(
                    raw_tx=tx,
                    source="browsergym",
                    provenance="observed",
                    identity_id=current_role,
                    associated_ui_route=current_url,
                )
                tx["_ingested_to_wm"] = True
            if (tx_method, tx_url) in existing_env_keys:
                continue
            env = self.triage.process_transaction(
                raw_tx=tx,
                ui_action=active_journey.steps[-1].model_dump() if (active_journey and active_journey.steps) else None,
                identity_role=current_role,
            )
            req_u = env.request.get("url", "")
            norm_op = self.normalizer.normalize_http_operation(tx_method, req_u)
            linked_routes = self.world_model.get_linked_ui_routes(norm_op.operation_id)
            if linked_routes:
                env.client_state["linked_ui_routes"] = linked_routes
                if self.normalizer.is_api_endpoint(req_u):
                    env.client_state["ui_url"] = linked_routes[0]
            env.target_classification = "backend_api" if self.normalizer.is_api_endpoint(req_u) else "frontend_route"
            blueprint.context_envelopes.append(env)
            existing_env_keys.add((tx_method, req_u))

        # Workstream C.4: Downstream Triage Integration
        # Query WorldModel.get_triage_candidates() to promote parameter-bearing routes and unexecuted ops
        existing_envelopes_set = {
            ((env.request.get("method") or "GET").upper(), env.request.get("url") or "")
            for env in blueprint.context_envelopes
        }
        existing_paths_set = {
            ((env.request.get("method") or "GET").upper(), urllib.parse.urlparse(env.request.get("url") or "").path)
            for env in blueprint.context_envelopes
        }

        wm_candidates = self.world_model.get_triage_candidates()
        for cand in wm_candidates:
            cand_url = cand.get("raw_url") or cand.get("canonical_path") or ""
            if not cand_url:
                continue
            cand_method = (cand.get("method") or "GET").upper()
            cand_path = urllib.parse.urlparse(cand_url).path

            # Deduplicate against captured network calls and already processed envelopes
            if (cand_method, cand_url) in existing_envelopes_set:
                continue
            has_query = bool(urllib.parse.urlparse(cand_url).query) or bool(cand.get("query_parameters"))
            if not has_query and (cand_method, cand_path) in existing_paths_set:
                continue

            is_api = cand.get("is_api", False) or self.normalizer.is_api_endpoint(cand_url)
            target_cls = "backend_api" if is_api else "frontend_route"

            cand_tx = {
                "url": cand_url,
                "method": cand_method,
                "status": 200,
                "headers": dict(self.auth_headers) if self.auth_headers else {},
                "post_data": "",
                "response_body": "",
                "latency_ms": 0,
                "source": cand.get("source", "world_model_candidate"),
                "target_classification": target_cls,
                "is_unexecuted_candidate": cand.get("is_unexecuted_candidate", True),
            }

            # RESTler Producer Probing (USENIX Security 2020):
            # Pre-flight execute unparameterized GET API candidates to capture live JSON response & harvest entities
            if is_api and cand_method == "GET" and cand.get("is_unexecuted_candidate", True):
                try:
                    loop = asyncio.get_running_loop()
                    probe_hdrs = dict(self.auth_headers) if self.auth_headers else {}
                    s_code, b_sample = await loop.run_in_executor(
                        None,
                        self.investigator.scalpel.send_probe,
                        cand_url,
                        "GET",
                        probe_hdrs,
                        None,
                    )
                    if s_code and s_code < 500:
                        cand_tx["status"] = s_code
                        cand_tx["response_body"] = b_sample[:3000] if b_sample else ""
                        cand_tx["is_unexecuted_candidate"] = False
                        if hasattr(self.investigator.scalpel, "last_probe_headers"):
                            cand_tx["headers"] = dict(self.investigator.scalpel.last_probe_headers)

                        # Ingest into world model and EntityStore
                        if self.world_model and b_sample:
                            self.world_model.ingest_observation(
                                raw_tx=cand_tx,
                                source="producer_probe",
                                provenance="observed",
                                identity_id=current_role,
                            )
                except Exception as probe_err:
                    logger.debug(f"[LogicAuditor 🧪 Producer Probe] Probe notice for {cand_url}: {probe_err}")

            cand_env = self.triage.process_transaction(
                raw_tx=cand_tx,
                identity_role=current_role,
            )
            cand_norm_op = self.normalizer.normalize_http_operation(cand_method, cand_url)
            cand_linked_routes = self.world_model.get_linked_ui_routes(cand_norm_op.operation_id)
            if cand_linked_routes:
                cand_env.client_state["linked_ui_routes"] = cand_linked_routes
                if is_api:
                    cand_env.client_state["ui_url"] = cand_linked_routes[0]
            cand_env.target_classification = target_cls
            if (has_query or (is_api and cand_tx["response_body"])) and cand_env.triage_classification == "boring":
                cand_env.triage_classification = "interesting"
                cand_env.triage_reasons.append("discovered_api_surface")

            blueprint.context_envelopes.append(cand_env)
            existing_envelopes_set.add((cand_method, cand_url))
            existing_paths_set.add((cand_method, cand_path))

        # Proactive API Spec Ingestion (DARPA SHERPA Pattern: Greybox & Wordlist-Driven Blackbox)
        try:
            from .api_spec_ingestor import APISpecIngestor
            api_envelopes = []

            # Modality A: Greybox (User-Supplied Spec File or URL)
            user_spec = getattr(self, "api_spec", None)
            if user_spec:
                logger.info(f"[LogicAuditor 🎯 Greybox API Ingestion] Parsing supplied API specification: {user_spec}")
                api_envelopes.extend(APISpecIngestor.ingest_from_file_or_url(user_spec, self.target_url))

            # Modality B: Dynamic Wire Discovery (No hardcoded wordlist fuzzing)
            if not api_envelopes:
                # Extract passively discovered spec pointers strictly from crawled wire responses
                discovered_urls = []
                for env in blueprint.context_envelopes:
                    body_s = env.response.get("body_sample", "")
                    headers_s = env.response.get("headers", {})
                    discovered_urls.extend(APISpecIngestor.extract_spec_pointers_from_wire(body_s, headers_s, env.request.get("url", self.target_url)))

                # Also include any spec discovered by the discovery sensor or session manager
                if getattr(self, "api_spec", None) and self.api_spec not in ("auto", "discover"):
                    discovered_urls.append(self.api_spec)
                if hasattr(self, "discovery") and getattr(self.discovery, "discovered_specs", None):
                    discovered_urls.extend(self.discovery.discovered_specs)

                spec_endpoints = list(dict.fromkeys(discovered_urls))

                for spec_url in spec_endpoints:
                    try:
                        # Test if endpoint responds to GraphQL introspection
                        if "graphql" in spec_url.lower():
                            resp = self.scalpel.send_probe(
                                spec_url,
                                method="POST",
                                headers={"Content-Type": "application/json"},
                                data=json.dumps(APISpecIngestor.GRAPHQL_INTROSPECTION_QUERY)
                            )
                            if resp[0] == 200 and resp[1] and ("__schema" in resp[1] or "queryType" in resp[1]):
                                gql_json = json.loads(resp[1])
                                logger.info(f"[LogicAuditor 🔮 GraphQL] Discovered GraphQL schema at {spec_url}")
                                api_envelopes.extend(APISpecIngestor.parse_graphql_schema(gql_json, spec_url))
                                break
                        else:
                            # Test if endpoint serves OpenAPI/Swagger (JSON, YAML, or embedded JS bundle)
                            parsed_envs = APISpecIngestor.ingest_from_file_or_url(spec_url, self.target_url)
                            if not parsed_envs:
                                # If endpoint served HTML (e.g. Swagger UI at /api-docs/), extract embedded script pointers
                                try:
                                    resp = self.scalpel.send_probe(spec_url, method="GET")
                                    if resp[0] == 200 and resp[1] and ("swagger" in resp[1].lower() or "<script" in resp[1].lower()):
                                        sub_pointers = APISpecIngestor.extract_spec_pointers_from_wire(resp[1], {}, spec_url)
                                        for sub_p in sub_pointers:
                                            sub_envs = APISpecIngestor.ingest_from_file_or_url(sub_p, self.target_url)
                                            if sub_envs:
                                                parsed_envs.extend(sub_envs)
                                except Exception:
                                    pass
                            if parsed_envs:
                                logger.info(f"[LogicAuditor 📑 API Spec] Discovered API specification at {spec_url} ({len(parsed_envs)} operations)")
                                api_envelopes.extend(parsed_envs)
                                break
                    except Exception:
                        pass

            for a_env in api_envelopes:
                blueprint.context_envelopes.append(a_env)
                req_m = a_env.request.get("method", "GET").upper()
                req_u = a_env.request.get("url", "")
                path_params = a_env.request.get("path_params") or {}

                # SOTA Producer Probing (Microsoft RESTler USENIX 2020):
                # Proactively fetch unparameterized GET collection endpoints to populate
                # the EntityStore with real live identifiers (order IDs, user IDs, etc.)
                if req_m == "GET" and not path_params and "{" not in req_u:
                    try:
                        p_status, p_body = self.scalpel.send_probe(req_u, method="GET", identity_or_ref="active_user")
                        if 200 <= p_status < 400 and p_body:
                            a_env.response["status_code"] = p_status
                            a_env.response["body_sample"] = p_body[:2000]
                            if hasattr(self, "world_model") and self.world_model:
                                self.world_model.ingest_observation({
                                    "url": req_u,
                                    "method": "GET",
                                    "status": p_status,
                                    "response_body": p_body,
                                }, source="api_spec_producer")
                    except Exception as probe_err:
                        logger.debug(f"[LogicAuditor] Producer pre-probe notice on {req_u}: {probe_err}")

                if hasattr(self, "world_model") and self.world_model:
                    try:
                        self.world_model.record_http_operation(
                            method=req_m,
                            url=req_u,
                            status_code=200,
                            query_params=a_env.request.get("query_params"),
                            body_params=a_env.request.get("body_params"),
                            source="api_spec",
                            provenance="discovered",
                            identity_id="anonymous",
                        )
                    except Exception:
                        pass
        except Exception as api_err:
            logger.debug(f"[LogicAuditor] API spec discovery notice: {api_err}")

        # Pre-Flight Baseline Health Filter: Only admit operations with working, valid baseline responses
        # Static routes returning 404/410/5xx are quarantined; parameterized REST routes returning 404 are valid negative baselines
        raw_candidates = [
            e for e in blueprint.context_envelopes
            if e.triage_classification == "security_candidate"
            and (
                e.response.get("status_code", 200) not in (500, 502, 503, 504, 404, 410)
                or (
                    e.response.get("status_code") == 404
                    and ("{" in e.request.get("url", "") or re.search(r"(?<=/):[a-zA-Z0-9_]+", urllib.parse.urlparse(e.request.get("url", "")).path) or bool(e.request.get("path_params")))
                )
            )
        ]
        
        # Deduplicate by canonical operation and identity role:
        # If an envelope has real parameters, it takes precedence over parameterless bare GETs.
        # If multiple parameterized envelopes exist with distinct parameter names, retain both.
        # Uses canonical_path and method to prevent dispatcher routes (e.g. ?page=1 vs ?page=2) from starving the queue.
        candidate_map: Dict[Tuple[str, str, Tuple[str, ...], str], ContextEnvelope] = {}
        seen_op_roles_with_params: Set[Tuple[str, str, str]] = set()

        for c in raw_candidates:
            c_method = c.request.get("method", "GET").upper()
            c_url = c.request.get("url", "")
            if not self.normalizer.is_valid_http_method(c_method) or self.normalizer.is_invalid_or_pseudo_route(c_url):
                continue
            q_params = c.request.get("query_params") or {}
            b_params = c.request.get("body_params") or {}
            p_params = c.request.get("path_params") or {}
            norm_op = self.normalizer.normalize_http_operation(c_method, c_url, q_params)
            
            param_names = tuple(sorted(list(q_params.keys()) + (list(b_params.keys()) if isinstance(b_params, dict) else []) + list(p_params.keys())))
            op_role = (norm_op.canonical_path, c_method, c.identity_role)
            
            if param_names:
                seen_op_roles_with_params.add(op_role)
            
            cand_sig = (norm_op.canonical_path, c_method, param_names, c.identity_role)
            if cand_sig not in candidate_map:
                candidate_map[cand_sig] = c

        # Filter out parameterless bare candidates if a parameterized candidate exists for that operation
        candidates = []
        for (c_path, c_m, params, role), env in candidate_map.items():
            if not params and (c_path, c_m, role) in seen_op_roles_with_params:
                # Prune parameterless bare view: the parameterized version is the true interactive candidate
                continue
            candidates.append(env)

        # Calibrate empirical benign baseline profiles and compute tiered priority scores FIRST
        from core.world_model.baseline_calibrator import BaselineCalibrator
        for c in candidates:
            try:
                b_prof = BaselineCalibrator.calibrate_from_envelope(c)
                c.baseline_profile = {
                    "operation_id": b_prof.operation_id,
                    "status_code": b_prof.status_code,
                    "content_length": b_prof.content_length,
                    "mean_latency_ms": b_prof.mean_latency_ms,
                    "latency_jitter_ms": b_prof.latency_jitter_ms,
                    "structural_hash": b_prof.structural_hash,
                    "reflected_parameters": b_prof.reflected_parameters,
                    "session_context_id": b_prof.session_context_id,
                }
                # Score and stratify via unified structural prioritization
            except Exception as b_err:
                logger.debug(f"[LogicAuditor] Baseline calibration notice for {c.request.get('url')}: {b_err}")

        max_audit_candidates = int(os.getenv("MAX_AUDIT_CANDIDATES", "40"))
        candidates = self.prioritize_and_stratify_candidates(candidates, max_candidates=max_audit_candidates)

        logger.info(
            f"[LogicAuditor] Triage complete: {len(blueprint.context_envelopes)} Context Envelopes created. "
            f"Flagged {len(candidates)} unique canonical security candidate operations (from {len(raw_candidates)} total envelopes)."
        )
        for c in candidates:
            refl_s = f" | Reflected: {c.baseline_profile.get('reflected_parameters')}" if getattr(c, "baseline_profile", None) and c.baseline_profile.get("reflected_parameters") else ""
            parsed_c_url = urllib.parse.urlparse(c.request.get("url", ""))
            disp_p = f"{parsed_c_url.path}?{parsed_c_url.query}" if parsed_c_url.query else (c.request.get("path") or parsed_c_url.path)
            logger.info(f"[TriageEngine 🎯 Candidate] {c.request.get('method')} {disp_p} (Priority: {c.priority_score:.1f}){refl_s} - {'; '.join(c.triage_reasons)}")

        # 5. Hypothesis-Driven Security Investigation (Loop 2)
        seen_finding_keys = set()

        # Passive Sensitive Asset & Exposure Analysis over crawled observations (AGENTS.md Section 8.3.1: Isolated Passive Reconnaissance)
        from core.recon.passive.passive_analyzer import PassiveExposureAnalyzer
        seen_recon_keys = set()
        for tx in self.adapter.captured_network_calls:
            p_findings = PassiveExposureAnalyzer.analyze_transaction(tx)
            for pf in p_findings:
                p_key = (pf.endpoint, pf.vulnerability_type, pf.parameter)
                if p_key not in seen_recon_keys:
                    seen_recon_keys.add(p_key)
                    blueprint.recon_exposures.append({
                        "type": "passive_exposure",
                        "title": pf.title,
                        "severity": pf.severity,
                        "endpoint": pf.endpoint,
                        "description": pf.description,
                        "proof": pf.proof_of_concept,
                    })
                    logger.info(f"[🔍 PASSIVE ASSET RECON] {pf.title} ({pf.endpoint})")

        # Passive Software Version to CVE Exposure Analysis (AGENTS.md Section 8.3.1: Isolated Passive Reconnaissance)
        try:
            from core.recon.passive.cve_detector import SoftwareVersionCVEDetector
            cve_detector = SoftwareVersionCVEDetector(offline_mode=getattr(self, "cve_offline", False))
            ext_techs = getattr(self.world_model, "observed_technologies", []) if hasattr(self, "world_model") else []
            seen_cve_keys = set()
            for tx in self.adapter.captured_network_calls:
                cve_findings = cve_detector.audit_transaction(
                    url=tx.get("url", ""),
                    response_headers=tx.get("response_headers") or tx.get("headers", {}),
                    response_body=tx.get("response_body", ""),
                    external_techs=ext_techs,
                )
                for cf in cve_findings:
                    c_key = (cf.vulnerability_type, cf.title)
                    if c_key not in seen_recon_keys and c_key not in seen_cve_keys:
                        seen_recon_keys.add(c_key)
                        seen_cve_keys.add(c_key)
                        blueprint.recon_exposures.append({
                            "type": "cve_exposure",
                            "title": cf.title,
                            "severity": cf.severity,
                            "endpoint": cf.endpoint,
                            "description": cf.description,
                            "proof": cf.proof_of_concept,
                        })
                        logger.info(f"[🔍 CVE BANNER RECON] {cf.title} on {cf.endpoint}")
        except Exception as e:
            logger.debug(f"[LogicAuditor] Software version CVE correlation notice: {e}")

        # Active Session Health Gate: sync latest session cookies and auth tokens before investigation
        if hasattr(self.adapter, "last_cookie_header") and self.adapter.last_cookie_header:
            live_c = self.adapter.last_cookie_header
            if live_c and live_c != self.auth_headers.get("Cookie"):
                self.auth_headers["Cookie"] = live_c
                self.scalpel.session_headers["Cookie"] = live_c
                self.investigator.session_headers["Cookie"] = live_c
                if hasattr(self.investigator, "scalpel") and self.investigator.scalpel:
                    self.investigator.scalpel.session_headers["Cookie"] = live_c

        if candidates:
            logger.info(f"[LogicAuditor] Formulating hypotheses on {len(candidates)} high-signal candidates via Directed State Graph...")
            use_state_graph = os.getenv("USE_STATE_GRAPH", "1").lower() in ("1", "true", "yes")
            graph_executed = False

            if use_state_graph:
                try:
                    from .graph_orchestrator import PentestStateGraph, PentestGraphState

                    def _on_graph_finding(f: LogicFinding):
                        p_ep = urllib.parse.urlparse(f.endpoint or "")
                        canon_ep = urllib.parse.urlunparse((p_ep.scheme, p_ep.netloc, p_ep.path, "", "", ""))
                        key = (canon_ep, f.vulnerability_type, f.parameter)
                        if key not in seen_finding_keys:
                            seen_finding_keys.add(key)
                            blueprint.findings.append(f)
                            self._checkpoint_finding(f)
                            logger.info(f"[🚨 LOGIC AUDITOR FINDING] {f.title} ({f.endpoint})")

                    state_graph = PentestStateGraph(
                        target_url=self.target_url,
                        investigator=self.investigator,
                        scalpel=self.scalpel,
                        world_model=self.world_model,
                        session_manager=self.session_manager,
                        reauth_callback=self.reauthenticate_session,
                        target_budget_tokens=max(len(candidates) * 25000, 500000),
                        on_finding_accepted=_on_graph_finding,
                    )
                    init_graph_state: PentestGraphState = {
                        "target_url": self.target_url,
                        "active_identity": current_role,
                        "auth_headers": dict(self.auth_headers),
                        "secondary_auth": dict(self.secondary_auth),
                        "discovered_routes": list(captured_routes),
                        "candidates": candidates,
                        "active_candidate_idx": 0,
                        "findings": [],
                        "reflexion_turn": 0,
                        "audit_complete": False,
                    }
                    final_graph_state = await state_graph.run_graph(init_graph_state)
                    graph_findings = final_graph_state.get("findings", [])
                    for f in graph_findings:
                        _on_graph_finding(f)
                    graph_executed = True
                except Exception as graph_err:
                    logger.warning(f"[LogicAuditor] State graph notice ({graph_err}); using parallel worker pool")

            if not graph_executed:
                concurrency = int(os.getenv("CANDIDATE_INVESTIGATION_CONCURRENCY", "2"))
                semaphore = asyncio.Semaphore(concurrency)

                async def _investigate_candidate(idx: int, cand_env: ContextEnvelope):
                    req_info = cand_env.request
                    m = req_info.get("method", "GET")
                    p = req_info.get("path") or req_info.get("url", "")
                    
                    # Register Characterization Frontier Item
                    char_item = self.world_model.add_frontier_item(
                        frontier_class=FrontierClass.CHARACTERIZATION,
                        target_ref=f"{m} {p}",
                        metadata={"envelope_id": cand_env.envelope_id, "role": cand_env.identity_role, "reasons": cand_env.triage_reasons},
                    )
                    self.world_model.update_frontier_status(char_item.item_id, FrontierItemStatus.IN_PROGRESS)

                    # Attach World Model security context for rich multi-observation reasoning
                    norm_op = self.normalizer.normalize_http_operation(m, cand_env.request.get("url", p), cand_env.request.get("query_params"))
                    sec_ctx = self.world_model.get_security_context(norm_op.operation_id)
                    cand_env.client_state["world_model_context"] = sec_ctx

                    logger.info(f"[LogicAuditor 🔍 Candidate {idx}/{len(candidates)}] Formulating hypotheses for {m} {p}...")
                    async with semaphore:
                        hyps, inv_findings = await self.investigator.investigate_envelope_async(cand_env)

                        # Autonomous Backtracking on Authorization Barriers (AGENTS.md Section 3.5 & Rule 22)
                        # When a probe encounters an authentication failure (401/403) or expired session,
                        # dynamically re-acquire session tokens and retry rather than discarding the operation.
                        if not inv_findings and hasattr(self, "reauthenticate_session") and any(
                            getattr(h, "verdict", None) in ("unauthorized", "unauthenticated") or "401" in str(getattr(h, "evidence", ""))
                            for h in hyps
                        ):
                            logger.info(f"[LogicAuditor 🔄 Autonomous Backtracking] Authorization barrier encountered on {m} {p}. Re-authenticating session and retrying...")
                            refreshed_auth = self.reauthenticate_session()
                            if refreshed_auth:
                                cand_env.request["headers"] = {**cand_env.request.get("headers", {}), **refreshed_auth}
                                hyps, inv_findings = await self.investigator.investigate_envelope_async(cand_env)

                        # Empirical Observation & World Model Belief Update (AGENTS.md Section 3.5)
                        # Harvest newly created entities or state mutations from probe responses into the World Model
                        for h in hyps:
                            resp_b = getattr(h, "response_body", None)
                            if resp_b and hasattr(self.world_model, "entity_store"):
                                self.world_model.entity_store.harvest_from_response(
                                    resp_b,
                                    source_op=f"{m} {p}",
                                    owner=cand_env.identity_role or "active_user",
                                    status_code=getattr(h, "response_status", 200),
                                )
                    
                    self.world_model.update_frontier_status(
                        char_item.item_id,
                        FrontierItemStatus.VERIFIED if inv_findings else FrontierItemStatus.EXHAUSTED,
                        result_summary=f"Investigated with {len(hyps)} hypotheses, {len(inv_findings)} verified findings",
                    )
                    return inv_findings

                tasks = [_investigate_candidate(idx, cand_env) for idx, cand_env in enumerate(candidates, 1)]
                results = await asyncio.gather(*tasks, return_exceptions=True)

                for res in results:
                    if isinstance(res, Exception):
                        logger.warning(f"[LogicAuditor] Candidate investigation error: {res}")
                        continue
                    for f in res:
                        p_ep = urllib.parse.urlparse(f.endpoint or "")
                        canon_ep = urllib.parse.urlunparse((p_ep.scheme, p_ep.netloc, p_ep.path, "", "", ""))
                        key = (canon_ep, f.vulnerability_type, f.parameter)
                        if key not in seen_finding_keys:
                            seen_finding_keys.add(key)
                            blueprint.findings.append(f)
                            self._checkpoint_finding(f)
                            logger.info(f"[🚨 LOGIC AUDITOR FINDING] {f.title} ({f.endpoint})")


        return len(candidates)

    def prioritize_and_stratify_candidates(
        self,
        candidates: List[ContextEnvelope],
        max_candidates: Optional[int] = None,
    ) -> List[ContextEnvelope]:
        """
        Scores and stratifies candidate ContextEnvelopes purely using structural/protocol
        signals (zero natural-language wordlists) and allocates across structural archetypes
        so tight budgets preserve coverage of parameterized, modifying, and structured endpoints.
        """
        from .investigator import is_metadata_or_static_endpoint

        limit = max_candidates if max_candidates is not None else int(os.getenv("MAX_AUDIT_CANDIDATES", "40"))
        archetype_buckets: Dict[str, List[ContextEnvelope]] = {
            "structured": [],      # JSON bodies, XML, multipart file uploads
            "modifying": [],       # POST, PUT, DELETE, PATCH state mutators
            "parameterized": [],   # Path variable / numeric entity locators
            "scalar": [],          # Flat URL query parameters / public reads
            "static_metadata": [], # Metadata / static files (lowest priority)
        }

        for c in candidates:
            req = c.request or {}
            url = str(req.get("url") or "")
            path = str(req.get("path") or urllib.parse.urlparse(url).path or "/")
            method = str(req.get("method") or "GET").upper()
            hdrs_low = {str(k).lower(): str(v).lower() for k, v in (req.get("headers") or {}).items()}
            ct_hdr = hdrs_low.get("content-type", "")

            if is_metadata_or_static_endpoint(url, path):
                c.priority_score = 10.0
                archetype_buckets["static_metadata"].append(c)
                continue

            body_p = req.get("body_params") or {}
            path_p = req.get("path_params") or {}
            query_p = req.get("query_params") or {}
            b_prof = getattr(c, "baseline_profile", None) or {}
            reflected = b_prof.get("reflected_parameters") if isinstance(b_prof, dict) else getattr(b_prof, "reflected_parameters", None)
            has_numeric_seg = bool(re.search(r"/\d+(?:/|$)", path))
            has_path_var = bool(path_p or "{" in url or ":" in path or has_numeric_seg)
            has_multipart = "multipart" in ct_hdr
            has_structured_body = bool(
                (isinstance(body_p, dict) and any(isinstance(v, (dict, list)) for v in body_p.values()))
                or "json" in ct_hdr
                or has_multipart
                or (isinstance(body_p, str) and body_p.strip().startswith(("{", "[")))
            )
            has_params = bool(query_p or body_p or has_path_var or getattr(c, "semantic_variables", None) or reflected)
            is_authenticated = bool(
                getattr(c, "identity_role", "anonymous") != "anonymous"
                or getattr(c, "api_auth_token", None)
                or "authorization" in hdrs_low
                or "cookie" in hdrs_low
            )
            has_ui_context = bool(getattr(c, "ui_action", None) or getattr(c, "client_state", None))

            if has_params:
                base_p = 60.0
            elif has_structured_body:
                base_p = 55.0
            else:
                base_p = 30.0

            if has_path_var:
                base_p += 15.0
            if has_multipart:
                base_p += 15.0
            if body_p or has_structured_body:
                base_p += 10.0
            if reflected:
                base_p += 10.0
            if is_authenticated:
                base_p += 10.0
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                base_p += 5.0
            if has_ui_context:
                base_p += 5.0

            c.priority_score = min(base_p, 100.0)

            if has_structured_body:
                archetype_buckets["structured"].append(c)
            elif method in ("POST", "PUT", "DELETE", "PATCH"):
                archetype_buckets["modifying"].append(c)
            elif has_path_var:
                archetype_buckets["parameterized"].append(c)
            else:
                archetype_buckets["scalar"].append(c)

        for b in archetype_buckets:
            archetype_buckets[b].sort(key=lambda item: getattr(item, "priority_score", 40.0), reverse=True)

        stratified: List[ContextEnvelope] = []
        active_keys = ["structured", "modifying", "parameterized", "scalar"]
        while any(archetype_buckets[k] for k in active_keys) and len(stratified) < limit:
            for k in active_keys:
                if archetype_buckets[k] and len(stratified) < limit:
                    stratified.append(archetype_buckets[k].pop(0))

        while archetype_buckets["static_metadata"] and len(stratified) < limit:
            stratified.append(archetype_buckets["static_metadata"].pop(0))

        return stratified

