"""
Goal-Directed Autonomous Browser Task Agent.
Executes human-specified goals (e.g. "Add a book to cart and checkout", "List highest rated books")
or autonomously synthesizes domain-specific business journeys when unprompted.
Integrates live Wire Traffic Interception (Capability 1) into the World Model,
in-flight CDP request tampering (Capability 18), session identity harvesting, and anti-bot stealth.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from pydantic import BaseModel, Field
from playwright.async_api import async_playwright, BrowserContext, Page

try:
    from playwright_stealth import Stealth
except ImportError:
    Stealth = None

from core.browser.accessibility_agent import AccessibilityAgent, ActionCandidate
from core.browser.action_dispatcher import ActionDispatcher, ActionItem, ActionResultItem, CommitStatus, StepExecutionResult
from core.browser.browser_engine import BrowserEngine
from core.browser.cdp_interceptor import CDPInFlightInterceptor
from core.browser.cognitive_explorer import CognitiveExplorer
from core.browser.dom_distiller import DOMDistiller, DistilledDOMState
from core.browser.goal_synthesizer import GoalSynthesizer
from core.browser.overlay_manager import OverlayManager
from core.browser.wire_interceptor import WireInterceptor
from core.domain.models import Observation, Operation, SessionIdentity
from services.llm_factory import get_llm_client, get_nav_client

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ai_asset_discovery.task_agent")


class TaskStep(BaseModel):
    step_number: int
    thought: str
    action: str
    ref: Optional[str] = None
    value: Optional[str] = None
    element_name: Optional[str] = None
    url_after: str
    triggered_operation_ids: List[str] = Field(default_factory=list)
    new_observations_count: int = 0


class TaskResult(BaseModel):
    task: str
    target_url: str
    success: bool
    summary: str
    steps_executed: List[TaskStep] = Field(default_factory=list)
    total_elapsed_seconds: float = 0.0
    discovered_operations: List[Operation] = Field(default_factory=list)
    observations: List[Observation] = Field(default_factory=list)
    session_identity: Optional[SessionIdentity] = None
    synthesized_goals: List[str] = Field(default_factory=list)


class BrowserTaskAgent:
    """
    Drives goal-directed, instruction-following or self-formulating browser automation.
    Translates high-level business goals into discrete, verifiable UI actions while
    continuously intercepting wire-level operations and response observations.
    """

    def __init__(
        self,
        headless: bool = True,
        proxy_url: Optional[str] = None,
        timeout_ms: int = 15000,
        max_steps: int = 15,
        enable_stealth: bool = True,
        enable_in_flight_tampering: bool = False,
        cdp_tamper_callback: Optional[Callable[..., Any]] = None,
        extra_allowed_hosts: Optional[Set[str]] = None,
        locale: Optional[str] = None,
        timezone_id: Optional[str] = None
    ):
        self.headless = headless
        from config import config
        self.proxy_url = proxy_url or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        if self.proxy_url:
            self.proxy_url = self.proxy_url.strip()
            if not (self.proxy_url.startswith("http://") or self.proxy_url.startswith("https://") or self.proxy_url.startswith("socks5://")):
                self.proxy_url = f"http://{self.proxy_url}"
        self.timeout_ms = timeout_ms
        self.max_steps = max_steps
        self.enable_stealth = enable_stealth
        self.enable_in_flight_tampering = enable_in_flight_tampering
        self.cdp_tamper_callback = cdp_tamper_callback
        self.extra_allowed_hosts = extra_allowed_hosts
        self.locale = locale
        self.timezone_id = timezone_id
        self.accessibility_agent = AccessibilityAgent()
        self.dom_distiller = DOMDistiller()
        self.action_dispatcher = ActionDispatcher(action_timeout_ms=self.timeout_ms)

    @staticmethod
    def detect_regional_locale(target_url: str) -> tuple[str, str, str]:
        """
        Infers optimal browser locale, timezone, and Accept-Language header
        based on target URL host and top-level domain to prevent unwanted language redirects.
        """
        host = urlparse(target_url).netloc.lower()

        # Chinese TLDs / regional domains
        if any(host.endswith(tld) for tld in (".cn", ".com.cn", ".hk", ".tw", ".mo")):
            return "zh-CN", "Asia/Shanghai", "zh-CN,zh;q=0.9,en;q=0.8"

        # Arabic Middle-East & North Africa TLDs
        if any(host.endswith(tld) for tld in (".sa", ".ae", ".eg", ".qa", ".kw", ".om", ".bh", ".jo", ".lb", ".iq", ".ly", ".dz", ".ma", ".tn", ".ye")):
            return "ar", "Asia/Riyadh", "ar,en;q=0.8"

        # Default international standard
        return "en-US", "America/New_York", "en-US,en;q=0.9"

    async def execute_task(
        self,
        target_url: str,
        task_description: Optional[str] = None,
        storage_state_path: Optional[str] = None,
        credentials: Optional[Dict[str, str]] = None,
        cdp_tamper_callback: Optional[Callable[..., Any]] = None
    ) -> TaskResult:
        """
        Executes a specific natural language task or autonomously synthesizes a business
        workflow against the target application, capturing all wire traffic into domain models.
        """
        start_time = time.time()
        steps_executed: List[TaskStep] = []
        task_summary = ""
        success = False
        synthesized_goals: List[str] = []
        session_identity: Optional[SessionIdentity] = None

        # Initialize LLM client
        llm = None
        try:
            llm = get_nav_client()
        except Exception as e:
            logger.warning(f"[Task Agent] LLM initialization notice: {e}. Falling back to standard LLM client.")
            try:
                llm = get_llm_client()
            except Exception as e2:
                logger.warning(f"[Task Agent] Could not initialize LLM client: {e2}")

        # Initialize Wire Interceptor for Capability 1 (with microservice scope support)
        wire_interceptor = WireInterceptor(
            target_base_url=target_url,
            extra_allowed_hosts=self.extra_allowed_hosts
        )

        async with async_playwright() as pw:
            launch_args = [
                "--disable-blink-features=AutomationControlled",
                "--no-sandbox",
                "--disable-infobars",
                "--disable-dev-shm-usage",
                "--ignore-certificate-errors",
                "--ignore-certificate-errors-spki-list",
                "--ignore-ssl-errors",
                "--disable-web-security",
                "--allow-running-insecure-content",
                "--allow-insecure-localhost",
            ]
            if self.proxy_url:
                launch_args.append(f"--proxy-server={self.proxy_url}")
            proxy_config = {"server": self.proxy_url} if self.proxy_url else None
            launch_kwargs = {
                "headless": self.headless,
                "args": launch_args,
            }
            if proxy_config:
                launch_kwargs["proxy"] = proxy_config

            browser = await pw.chromium.launch(**launch_kwargs)

            # Auto-configure locale and Accept-Language headers to match target language
            eff_locale, eff_timezone, eff_accept_lang = self.detect_regional_locale(target_url)
            if self.locale:
                eff_locale = self.locale
            if self.timezone_id:
                eff_timezone = self.timezone_id

            context_kwargs = {
                "viewport": {"width": 1280, "height": 800},
                "proxy": proxy_config,
                "ignore_https_errors": True,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
                "locale": eff_locale,
                "timezone_id": eff_timezone,
                "extra_http_headers": {"Accept-Language": eff_accept_lang}
            }
            if credentials and credentials.get("username") and credentials.get("password"):
                context_kwargs["http_credentials"] = {
                    "username": credentials["username"],
                    "password": credentials["password"]
                }
            if storage_state_path and os.path.isfile(storage_state_path):
                context_kwargs["storage_state"] = storage_state_path
                logger.info(f"[Task Agent] Loaded pre-authenticated storage state: {storage_state_path}")

            context = await browser.new_context(**context_kwargs)

            # Inject Universal Closed Shadow DOM Unmasking Hook & Request Signing Interception Cache
            await context.add_init_script("""
            (() => {
                // 1. Universal Closed Shadow DOM Unmasking Hook
                const origAttachShadow = Element.prototype.attachShadow;
                Element.prototype.attachShadow = function(init) {
                    if (init && init.mode === 'closed') {
                        init = Object.assign({}, init, { mode: 'open' });
                    }
                    return origAttachShadow.call(this, init);
                };

                // 2. Client-Side Request Signing & Auth Header Interception Cache
                window.__astra_last_signed_headers = window.__astra_last_signed_headers || {};
                const origFetch = window.fetch;
                window.fetch = async function(...args) {
                    try {
                        if (args[1] && args[1].headers) {
                            const h = args[1].headers;
                            if (h instanceof Headers) {
                                h.forEach((v, k) => { window.__astra_last_signed_headers[k] = v; });
                            } else if (typeof h === 'object') {
                                Object.assign(window.__astra_last_signed_headers, h);
                            }
                        }
                    } catch (_) {}
                    return origFetch.apply(this, args);
                };
            })();
            """)

            page = await context.new_page()

            # Auto-dismiss native JavaScript dialogs (alert, confirm, prompt) to prevent headless engine deadlocks
            def _handle_dialog(dialog: Any) -> None:
                logger.info(f"[Task Agent] Auto-accepting native JavaScript dialog: '{dialog.message}'")
                asyncio.create_task(dialog.accept())

            page.on("dialog", _handle_dialog)
            context.on("page", lambda p: p.on("dialog", _handle_dialog))

            # Attach Wire Interceptor to main page and any child popups
            wire_interceptor.attach_to_page(page)
            context.on("page", lambda new_page: wire_interceptor.attach_to_page(new_page))

            # Attach WebSocket Interceptor
            def _on_ws(ws: Any) -> None:
                logger.info(f"[Task Agent] Intercepted WebSocket connection: {ws.url}")
                ws_path = urlparse(ws.url).path or "/"
                ws_op_key = f"WS:{ws_path}"
                ws_op = Operation(
                    id=ws_op_key,
                    method="WS",
                    url=ws.url,
                    path_template=ws_op_key,
                    headers={"Upgrade": "websocket", "Connection": "Upgrade"}
                )
                wire_interceptor.operations[ws_op_key] = ws_op

            page.on("websocket", _on_ws)
            context.on("page", lambda p: p.on("websocket", _on_ws))

            # Apply Anti-Detection Stealth
            if self.enable_stealth and Stealth:
                try:
                    stealth_applier = Stealth()
                    await stealth_applier.apply_stealth_async(page)
                except Exception:
                    pass

            # Initialize CDP In-Flight Interceptor (Capability 18)
            cdp_interceptor: Optional[CDPInFlightInterceptor] = None
            active_tamper_cb = cdp_tamper_callback or self.cdp_tamper_callback
            if self.enable_in_flight_tampering or active_tamper_cb:
                try:
                    cdp_interceptor = CDPInFlightInterceptor()
                    await cdp_interceptor.attach_to_page(page)
                    await cdp_interceptor.enable_tampering(tamper_callback=active_tamper_cb)
                except Exception as cdp_err:
                    logger.warning(f"[Task Agent] Failed to attach CDP in-flight interceptor: {cdp_err}")

            try:
                # 1. Initial Landing
                logger.info(f"[Task Agent] Navigating to starting URL: {target_url}")
                await page.goto(target_url, timeout=self.timeout_ms)
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=self.timeout_ms)
                except Exception:
                    pass
                await OverlayManager.dismiss_overlays_if_present(page)

                # 2. Autonomous Exploration vs. Directed Goal Execution
                effective_task = task_description
                if not effective_task or effective_task.strip().lower() in {"", "autonomous", "auto", "none"}:
                    logger.info("[Task Agent] No explicit task specified. Engaging Cognitive Autonomous Exploration Engine...")
                    explorer = CognitiveExplorer(
                        llm=llm,
                        target_base_url=target_url,
                        wire_interceptor=wire_interceptor,
                        action_timeout_ms=self.timeout_ms
                    )

                    def _on_explore_step(step_idx: int, d_state: DistilledDOMState, res: StepExecutionResult) -> None:
                        for r_item in res.results:
                            elem = d_state.element_map.get(r_item.action.ref)
                            tgt_name = r_item.action.target_name or (elem.name if elem else r_item.action.ref)
                            steps_executed.append(TaskStep(
                                step_number=len(steps_executed) + 1,
                                thought=res.thought,
                                action=r_item.action.action,
                                ref=r_item.action.ref,
                                value="[redacted]" if r_item.action.action == "fill" else r_item.action.value,
                                element_name=tgt_name,
                                url_after=getattr(page, "url", ""),
                                triggered_operation_ids=[],
                                new_observations_count=0
                            ))

                    explore_res = await explorer.explore(
                        page,
                        credentials=credentials,
                        on_step_callback=_on_explore_step
                    )
                    task_summary = f"Cognitive exploration saturated: visited {len(explore_res['routes_visited'])} routes, harvested {explore_res['operations_harvested']} new operations in {explore_res['steps_completed']} steps."
                    success = explore_res.get("disposition") == "exhausted"
                    task_summary = f"Exploration {explore_res.get('disposition')}: {explore_res.get('termination_reason')}"
                    session_identity = await self._harvest_session_identity(page, context, "task_agent_context")
                    if not steps_executed:
                        steps_executed.append(TaskStep(
                            step_number=1,
                            thought="Cognitive exploration across application attack surface",
                            action="explore",
                            url_after=page.url,
                            triggered_operation_ids=list(wire_interceptor.operations.keys()),
                            new_observations_count=len(wire_interceptor.observations)
                        ))
                    total_elapsed = time.time() - start_time
                    return TaskResult(
                        task="Autonomous Exploration",
                        target_url=target_url,
                        success=success,
                        summary=task_summary,
                        steps_executed=steps_executed,
                        total_elapsed_seconds=total_elapsed,
                        discovered_operations=wire_interceptor.get_discovered_operations(),
                        observations=wire_interceptor.get_observations(),
                        session_identity=session_identity,
                        synthesized_goals=[]
                    )

                logger.info(f"[Task Agent] Executing assigned goal: '{effective_task}'")

                # 3. Main Step-by-Step Goal Execution Loop
                reauth_count = 0
                max_reauth_attempts = 3

                for step_num in range(1, self.max_steps + 1):
                    logger.info(f"\n[Task Agent] --- Step {step_num}/{self.max_steps} ---")
                    await OverlayManager.dismiss_overlays_if_present(page)

                    current_url = page.url

                    # SESSION WATCHDOG: Check if session was invalidated mid-task
                    if credentials:
                        is_kicked = BrowserEngine._is_login_page_or_redirect(current_url, target_url)
                        if is_kicked:
                            if reauth_count >= max_reauth_attempts:
                                logger.error(
                                    f"[Task Agent] [Session Watchdog] Application repeatedly invalidated session. "
                                    f"Circuit breaker tripped after {reauth_count} attempts! Terminating task."
                                )
                                task_summary = f"Task aborted: Session repeatedly invalidated by target application after {reauth_count} attempts."
                                break

                            reauth_count += 1
                            logger.warning(
                                f"[Task Agent] [Session Watchdog] Involuntary session kickout detected at {current_url}! "
                                f"Re-authenticating automatically (Attempt {reauth_count}/{max_reauth_attempts})..."
                            )
                            temp_engine = BrowserEngine(timeout_ms=self.timeout_ms)
                            reauth_ok = await temp_engine._attempt_atomic_login(page, credentials, target_url)
                            if reauth_ok:
                                logger.info("[Task Agent] [Session Watchdog] Re-authentication confirmed! Continuing task...")
                                await page.wait_for_timeout(1000)
                                await OverlayManager.dismiss_overlays_if_present(page)
                                current_url = page.url
                            else:
                                logger.error("[Task Agent] [Session Watchdog] Automatic re-authentication failed.")
                                task_summary = "Task aborted: Automatic re-authentication failed."
                                break

                    # Snapshot wire operations before executing action
                    known_ops_before = set(wire_interceptor.operations.keys())
                    obs_count_before = len(wire_interceptor.observations)

                    # Distill DOM state into token-minimal compact perception context
                    dom_state = await self.dom_distiller.distill(page)

                    # Extract action space
                    yaml_repr, candidates = await self.accessibility_agent.extract_action_candidates(page)
                    page_title = await page.title()
                    current_url = page.url

                    logger.info(f"[Task Agent] Current Page: '{page_title}' ({current_url})")
                    # Extract visible feedback alerts and validation error messages from DOM
                    visible_alerts: List[str] = list(dom_state.visible_alerts)
                    try:
                        alert_nodes = await page.evaluate("""() => {
                            const msgs = [];
                            const nodes = document.querySelectorAll('[role="alert"], [role="status"], .alert, .error, .notification, .toast, .invalid-feedback, :invalid');
                            for (const el of nodes) {
                                const t = (el.innerText || el.getAttribute('aria-label') || '').trim();
                                if (t && el.offsetWidth > 0 && el.offsetHeight > 0) {
                                    msgs.push(t.slice(0, 150));
                                }
                            }
                            return msgs.slice(0, 5);
                        }""")
                        if isinstance(alert_nodes, list):
                            for m in alert_nodes:
                                if str(m).strip() and str(m) not in visible_alerts:
                                    visible_alerts.append(str(m))
                    except Exception:
                        pass

                    if visible_alerts:
                        logger.info(f"[Task Agent] Captured visible page alerts/feedback: {visible_alerts}")

                    # Ask LLM or Target-Agnostic Affordance Engine to choose the next action
                    decision = await self._decide_next_action(
                        llm=llm,
                        task=effective_task,
                        page_title=page_title,
                        current_url=current_url,
                        action_yaml=yaml_repr,
                        candidates=candidates,
                        previous_steps=steps_executed,
                        visible_alerts=visible_alerts,
                        dom_state=dom_state
                    )

                    thought = decision.get("thought", "")
                    actions_list = decision.get("actions", [])
                    action = decision.get("action", "click")
                    ref = decision.get("ref", "")
                    val = decision.get("value", "")
                    is_final = decision.get("is_final", False)
                    summary = decision.get("result_summary", "")

                    target_name = ""
                    if ref:
                        cand = self.accessibility_agent.get_action_by_ref(ref)
                        if cand:
                            target_name = f"{cand.role} '{cand.name}'"
                    elif actions_list:
                        target_name = f"batch({len(actions_list)} actions)"

                    # Check completion
                    if is_final or action == "complete":
                        success = True
                        task_summary = summary or thought or "Task completed successfully."
                        steps_executed.append(TaskStep(
                            step_number=step_num,
                            thought=thought,
                            action="complete",
                            ref=ref,
                            value=val,
                            element_name="Final Goal",
                            url_after=page.url,
                            triggered_operation_ids=[],
                            new_observations_count=0
                        ))
                        break

                    # Execute actions (Batched Macro-Action or Single Action)
                    action_ok = False
                    if actions_list:
                        batch_items = [
                            ActionItem(action=a.get("action", "click"), ref=a.get("ref", ""), value=a.get("value", ""))
                            for a in actions_list
                        ]
                        batch_res = await self.action_dispatcher.execute_batch(
                            page=page,
                            dom_state=dom_state,
                            thought=thought,
                            actions=batch_items
                        )
                        action_ok = batch_res.all_succeeded
                        if batch_res.is_terminal:
                            success = True
                            task_summary = batch_res.terminal_summary or "Completed via batch action."
                            break
                    elif action in {"click", "fill", "check", "select", "press"} and ref:
                        action_ok = await self.accessibility_agent.execute_action(
                            page=page,
                            ref=ref,
                            action=action,
                            value=val
                        )
                    elif action == "scroll":
                        await page.evaluate("window.scrollBy(0, 500)")
                        action_ok = True
                    elif action == "navigate" and val:
                        await page.goto(val, timeout=self.timeout_ms)
                        action_ok = True

                    # Wait for all stimulated background HTTP/XHR/Fetch responses to finish settling
                    await wire_interceptor.wait_for_wire_idle(timeout=2.0)

                    # Correlate newly triggered wire operations stimulated by this discrete UI step
                    new_ops = [
                        op_id for op_id in wire_interceptor.operations.keys()
                        if op_id not in known_ops_before
                    ]
                    new_obs_count = len(wire_interceptor.observations) - obs_count_before

                    if new_ops:
                        logger.info(f"[Task Agent] UI Action stimulated {len(new_ops)} new API operations on wire: {new_ops}")

                    steps_executed.append(TaskStep(
                        step_number=step_num,
                        thought=thought,
                        action=action,
                        ref=ref,
                        value=val,
                        element_name=target_name,
                        url_after=page.url,
                        triggered_operation_ids=new_ops,
                        new_observations_count=new_obs_count
                    ))

                    if not action_ok:
                        logger.warning(f"[Task Agent] Warning: Action {action} on {ref} failed to trigger.")

                if not success and not task_summary:
                    task_summary = f"Reached maximum action limit ({self.max_steps} steps) without explicit task completion."

                # Harvest active SessionIdentity from browser context and client storage
                session_identity = await self._harvest_session_identity(page, context, "task_agent_context")

            finally:
                if cdp_interceptor:
                    try:
                        await cdp_interceptor.detach()
                    except Exception:
                        pass
                await context.close()
                await browser.close()

        total_elapsed = time.time() - start_time
        return TaskResult(
            task=effective_task,
            target_url=target_url,
            success=success,
            summary=task_summary,
            steps_executed=steps_executed,
            total_elapsed_seconds=total_elapsed,
            discovered_operations=wire_interceptor.get_discovered_operations(),
            observations=wire_interceptor.get_observations(),
            session_identity=session_identity,
            synthesized_goals=synthesized_goals
        )

    async def _harvest_session_identity(
        self,
        page: Page,
        context: BrowserContext,
        context_id: str = "task_agent"
    ) -> SessionIdentity:
        """
        Extracts session cookies, CSRF tokens, and client storage (JWT/Bearer/LocalStorage)
        from active context and DOM, binding wire actions to the authenticated identity.
        """
        cookies = await context.cookies()
        cookie_dict = {c["name"]: c["value"] for c in cookies}

        # 1. Detect CSRF token in cookies
        csrf_token = None
        for cname, cval in cookie_dict.items():
            if any(k in cname.lower() for k in ("csrf", "xsrf")):
                csrf_token = cval
                break

        # 2. Extract DOM-level CSRF token & Storage State
        storage_state: Dict[str, Any] = {}
        dom_csrf = None
        try:
            eval_result = await page.evaluate("""() => {
                let csrf = null;
                const meta = document.querySelector('meta[name*="csrf" i], meta[name*="xsrf" i], meta[name="_csrf"]');
                if (meta) {
                    csrf = meta.getAttribute('content');
                }
                if (!csrf) {
                    const inp = document.querySelector('input[name*="csrf" i], input[name*="xsrf" i], input[name="_token"], input[name="authenticity_token"]');
                    if (inp && inp.value) csrf = inp.value;
                }
                return {
                    csrf: csrf,
                    local: {...localStorage},
                    session: {...sessionStorage}
                };
            }""")
            if isinstance(eval_result, dict):
                dom_csrf = eval_result.get("csrf")
                storage_state = {
                    "local": eval_result.get("local", {}),
                    "session": eval_result.get("session", {})
                }
        except Exception:
            pass

        if not csrf_token and dom_csrf:
            csrf_token = dom_csrf

        # 3. Harvest Authorization / Bearer tokens from Client Storage
        harvested_headers: Dict[str, str] = {}
        flattened_storage: Dict[str, str] = {}

        for store in (storage_state.get("local", {}), storage_state.get("session", {})):
            for k, v in store.items():
                if isinstance(v, str):
                    flattened_storage[k] = v
                k_low = k.lower()
                if any(tok in k_low for tok in ("token", "jwt", "auth", "access", "id_token", "keycloak")):
                    if isinstance(v, str) and len(v) > 20:
                        clean_token = v.replace("Bearer ", "").strip().strip('"')
                        harvested_headers["Authorization"] = f"Bearer {clean_token}"

        if csrf_token:
            harvested_headers["X-CSRFToken"] = csrf_token
            harvested_headers["X-XSRF-TOKEN"] = csrf_token

        return SessionIdentity(
            context_id=context_id,
            headers=harvested_headers,
            cookies=cookie_dict,
            csrf_token=csrf_token,
            client_storage=flattened_storage,
            is_active=True
        )

    async def _decide_next_action(
        self,
        llm: Any,
        task: str,
        page_title: str,
        current_url: str,
        action_yaml: str,
        candidates: List[ActionCandidate],
        previous_steps: List[TaskStep],
        visible_alerts: Optional[List[str]] = None,
        dom_state: Optional[DistilledDOMState] = None
    ) -> Dict[str, Any]:
        """
        Queries the LLM planner or uses target-agnostic affordance reasoning to select the next action candidate.
        Supports both single-action and multi-action batch execution.
        """
        if llm:
            try:
                system_prompt = (
                    "You are an autonomous web browser agent. Your goal is to accomplish the user's task on the website.\n"
                    "You are provided with the current page title, URL, visible validation alerts, and interactive elements indexed as [ref]<tag />.\n"
                    "Elements marked with *[ref] appeared since your last action (e.g. popups, dropdowns).\n"
                    "You can output either a single action or a BATCH of up to 5 actions (e.g. fill multiple inputs and click submit).\n"
                    "You must respond in valid JSON format only.\n\n"
                    "JSON Schema:\n"
                    "{\n"
                    '  "thought": "brief explanation of reasoning",\n'
                    '  "actions": [\n'
                    '    {"action": "click" | "fill" | "select" | "check" | "scroll" | "complete", "ref": "eN", "value": "text or empty"}\n'
                    "  ],\n"
                    '  "is_final": true (if goal has been fully achieved) or false,\n'
                    '  "result_summary": "summary of the final outcome if is_final is true"\n'
                    "}"
                )

                step_history = ""
                if previous_steps:
                    step_history = "Previous Steps Taken:\n" + "\n".join(
                        f"- Step {s.step_number}: {s.action} on {s.element_name or s.ref} -> {s.thought}"
                        for s in previous_steps[-3:]
                    ) + "\n\n"

                alerts_block = ""
                if visible_alerts:
                    alerts_block = "Visible Page Alerts & Validation Notices:\n" + "\n".join(
                        f"- {a}" for a in visible_alerts
                    ) + "\n\n"

                # Use compact distilled text if available, otherwise truncated YAML
                elements_text = dom_state.compact_text[:3500] if dom_state else action_yaml[:3500]

                user_prompt = (
                    f"USER TASK: {task}\n\n"
                    f"Current Page: {page_title} ({current_url})\n\n"
                    f"{alerts_block}"
                    f"{step_history}"
                    f"Interactive Elements on View:\n{elements_text}\n\n"
                    "Decide the next action in JSON:"
                )

                raw_msgs = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ]
                if hasattr(llm, "get_response"):
                    try:
                        from agent_framework import Message, Content
                        norm_msgs = [
                            Message(role=m["role"], contents=[Content("text", text=m["content"])])
                            for m in raw_msgs
                        ]
                        try:
                            response = await llm.get_response(messages=norm_msgs)
                        except (TypeError, AttributeError):
                            response = await llm.get_response(messages=raw_msgs)
                    except ImportError:
                        response = await llm.get_response(messages=raw_msgs)
                elif hasattr(llm, "generate_response"):
                    response = await llm.generate_response(messages=raw_msgs)
                elif hasattr(llm, "chat"):
                    response = await llm.chat(messages=raw_msgs)
                else:
                    response = await llm.ainvoke(raw_msgs)

                resp_text = getattr(response, "text", "") or getattr(response, "content", "") or str(response)
                json_match = re.search(r"\{.*\}", resp_text, re.DOTALL)
                if json_match:
                    parsed = json.loads(json_match.group(0))
                    # Normalize single action format to actions list
                    if "action" in parsed and "actions" not in parsed:
                        parsed["actions"] = [{
                            "action": parsed.get("action", "click"),
                            "ref": parsed.get("ref", ""),
                            "value": parsed.get("value", "")
                        }]
                    return parsed
            except Exception as e:
                logger.debug(f"[Task Agent] LLM inference notice: {e}. Using target-agnostic affordance fallback.")

        # Target-Agnostic Affordance Fallback (Zero hardcoded keyword strings)
        visited_refs = {s.ref for s in previous_steps if s.ref}

        # 1. Prioritize unvisited form inputs to supply required workflow data
        for c in candidates:
            if not c.is_session_terminating and c.ref not in visited_refs:
                if c.action_type == "fill":
                    return {
                        "thought": f"Populating form field {c.role} '{c.name}'",
                        "action": "fill",
                        "ref": c.ref,
                        "value": c.value_to_fill or "test_entry",
                        "is_final": False
                    }

        # 2. Prioritize unvisited interactive action elements (buttons, links, selects)
        for c in candidates:
            if not c.is_session_terminating and c.ref not in visited_refs:
                if c.action_type in {"click", "check", "select"}:
                    return {
                        "thought": f"Advancing workflow via interactive {c.role} '{c.name}'",
                        "action": c.action_type,
                        "ref": c.ref,
                        "is_final": False
                    }

        # 3. If all candidates on current page have been exercised, complete or retry
        for c in candidates:
            if not c.is_session_terminating and c.action_type == "click":
                return {
                    "thought": f"Interacting with candidate {c.role} '{c.name}'",
                    "action": "click",
                    "ref": c.ref,
                    "is_final": False
                }

        return {
            "thought": "All available interactive elements on page explored.",
            "action": "complete",
            "is_final": True,
            "result_summary": "Explored all accessible interactive components."
        }


def parse_cli_args():
    parser = argparse.ArgumentParser(
        description="Goal-Directed Autonomous Browser Task Agent with Wire Interception & CDP Tampering"
    )
    parser.add_argument("url", help="Target base URL (e.g. http://target.local or https://example.com)")
    parser.add_argument("--task", "-t", default=None, help="Optional natural language goal/task. If omitted, agent self-synthesizes business goals autonomously.")
    parser.add_argument("--autonomous", "-a", action="store_true", help="Force autonomous self-directing goal synthesis")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--enable-cdp-tampering", action="store_true", help="Enable CDP in-flight request tampering")
    parser.add_argument("--username", "-u", default=None, help="Optional username/email for login/reauth")
    parser.add_argument("--password", "-p", default=None, help="Optional password for login/reauth")
    parser.add_argument("--storage-state", default=None, help="Path to pre-authenticated Playwright storage_state.json")
    parser.add_argument("--locale", default=None, help="Custom browser locale (e.g. ar, zh-CN, en-US). Auto-detected if omitted.")
    parser.add_argument("--timezone", default=None, help="Custom timezone (e.g. Asia/Riyadh, Asia/Shanghai, America/New_York)")
    parser.add_argument("--headed", action="store_true", help="Launch in visible desktop browser mode")
    parser.add_argument("--max-steps", type=int, default=10, help="Maximum number of steps before stopping")
    parser.add_argument("--no-stealth", action="store_true", help="Disable anti-detection stealth patches")
    return parser.parse_args()


async def run_cli():
    args = parse_cli_args()

    credentials = None
    if args.username and args.password:
        credentials = {"username": args.username, "password": args.password}

    task_desc = None if args.autonomous else args.task

    if args.proxy:
        from config import configure_global_proxy
        configure_global_proxy(args.proxy)

    agent = BrowserTaskAgent(
        headless=not args.headed,
        proxy_url=args.proxy,
        max_steps=args.max_steps,
        enable_stealth=not args.no_stealth,
        enable_in_flight_tampering=args.enable_cdp_tampering,
        locale=args.locale,
        timezone_id=args.timezone
    )

    print("\n" + "=" * 75)
    print("      N-ASTRA GOAL-DIRECTED AUTONOMOUS BROWSER TASK AGENT")
    print("=" * 75)
    print(f"[*] Target Application : {args.url}")
    print(f"[*] Goal / Task        : {task_desc or '[AUTONOMOUS SELF-DIRECTING MODE]'}")
    print(f"[*] CDP In-Flight MITM : {'ENABLED' if args.enable_cdp_tampering else 'DISABLED'}")
    print(f"[*] Max Steps Allowed  : {args.max_steps}")
    print(f"[*] Mode               : {'Headed (Visible)' if args.headed else 'Headless'}")
    if credentials:
        print(f"[*] Credentials        : User '{args.username}'")
    if args.storage_state:
        print(f"[*] Storage State      : {args.storage_state}")
    if args.proxy:
        print(f"[*] Proxy              : {args.proxy}")
    print("=" * 75 + "\n")

    result = await agent.execute_task(
        target_url=args.url,
        task_description=task_desc,
        storage_state_path=args.storage_state,
        credentials=credentials
    )

    print("\n" + "=" * 75)
    print("             TASK EXECUTION SUMMARY")
    print("=" * 75)
    print(f"[+] Task Status        : {'SUCCESS' if result.success else 'INCOMPLETE'}")
    print(f"[+] Mission Goal       : {result.task}")
    print(f"[+] Total Steps Taken  : {len(result.steps_executed)}")
    print(f"[+] Discovered Ops     : {len(result.discovered_operations)} API endpoints captured on wire")
    print(f"[+] Wire Observations  : {len(result.observations)} response objects logged")
    print(f"[+] Elapsed Time       : {result.total_elapsed_seconds:.2f}s")
    print(f"[+] Outcome Summary    : {result.summary}")
    if result.synthesized_goals:
        print(f"[+] Synthesized Goals  : {result.synthesized_goals}")
    if result.session_identity:
        print(f"[+] Active Identity    : Context '{result.session_identity.context_id}' ({len(result.session_identity.cookies)} cookies)")
    print("\n[*] Step-by-Step Action Trace:")
    for step in result.steps_executed:
        elem_info = f" ({step.element_name})" if step.element_name else ""
        ops_info = f" -> Stimulated {len(step.triggered_operation_ids)} APIs" if step.triggered_operation_ids else ""
        raw_line = f"    Step {step.step_number}: [{step.action.upper()}{elem_info}] -> {step.thought}{ops_info}"
        enc = sys.stdout.encoding or "utf-8"
        safe_line = raw_line.encode(enc, errors="replace").decode(enc)
        print(safe_line)
    print("=" * 75 + "\n")


if __name__ == "__main__":
    asyncio.run(run_cli())
