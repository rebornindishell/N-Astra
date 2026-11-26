"""
Autonomous Crawler Agent for Logic Auditor
Decoupled crawler agent operating independently from DAST scanner pipelines.
Features:
1. Dynamic Headless Crawling (Katana CLI integration with auth & cookie persistence)
2. Interactive Dropdown / <select> Permutation Scanner (extracts dynamic pages where options trigger state changes)
3. SPA DOM & Network Interception (discovers hidden REST endpoints & handles modal banners)
"""

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from core.stealth_browser import (
    async_playwright,
    get_stealth_browser_args,
    get_stealth_context_options,
    inject_stealth_scripts,
)
from .normalizer import EndpointNormalizer

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.crawler_agent")


class AutonomousCrawlerAgent:
    """
    Dedicated autonomous crawler agent for Logic Auditor.
    Extracts deep application attack surfaces, API endpoints, and form states.
    """

    def __init__(
        self,
        target_url: str,
        auth_headers: Optional[Dict[str, str]] = None,
        max_depth: int = 3,
        headless: bool = True,
        proxy_url: Optional[str] = None,
        credentials: Optional[str] = None,
    ):
        p = urllib.parse.urlparse(target_url)
        if p.path and not p.path.endswith("/") and "." not in p.path.split("/")[-1]:
            self.target_url = f"{target_url}/"
        else:
            self.target_url = target_url
        self.auth_headers = auth_headers or {}
        self.max_depth = max_depth
        self.headless = headless
        self.proxy_url = proxy_url
        self.credentials = credentials
        self.discovered_endpoints: Set[str] = set()
        self.discovered_forms: List[Dict[str, Any]] = []
        self.discovered_api_calls: List[Dict[str, Any]] = []
        self.discovered_openapi_specs: List[str] = []
        self.discovered_ast_endpoints: List[Dict[str, Any]] = []
        self._parsed_script_srcs: Set[str] = set()
        self._probed_openapi: bool = False
        self.session_cookie_header: str = ""
        self.session_auth_header: str = ""

    async def run(self) -> Dict[str, Any]:
        """
        Executes autonomous multi-engine discovery:
        1. Interactive Playwright deep exploration (handles SPA banners, dynamic <select> options, JS hydration).
        2. Fast Katana dynamic spidering (if Katana binary is available on system).
        Returns aggregated endpoints, forms, and discovered API calls.
        """
        logger.info(f"[CrawlerAgent] Starting autonomous crawl on {self.target_url}")
        self.discovered_endpoints.add(self.target_url)

        # 1. Interactive Playwright exploration (handles SPA banners, dropdowns, and network API calls)
        try:
            await self._run_interactive_browser_crawl()
        except Exception as e:
            logger.warning(f"[CrawlerAgent] Browser-based interactive crawl notice: {e}")

        # 2. Katana CLI dynamic spidering (if available)
        from config import resolve_binary
        katana_bin = resolve_binary("katana")
        if katana_bin and (Path(katana_bin).exists() or shutil.which(katana_bin)):
            try:
                await self._run_katana_spider(katana_bin)
            except Exception as ke:
                logger.warning(f"[CrawlerAgent] Katana spider notice: {ke}")

        logger.info(
            f"[CrawlerAgent] Crawl complete. Discovered {len(self.discovered_endpoints)} endpoints, "
            f"{len(self.discovered_forms)} forms, {len(self.discovered_api_calls)} background API transactions."
        )

        return {
            "endpoints": sorted(list(self.discovered_endpoints)),
            "forms": self.discovered_forms,
            "api_calls": self.discovered_api_calls,
            "openapi_specs": self.discovered_openapi_specs,
            "ast_endpoints": self.discovered_ast_endpoints,
            "cookie_header": getattr(self, "session_cookie_header", ""),
            "auth_header": getattr(self, "session_auth_header", ""),
        }

    async def _run_interactive_browser_crawl(self):
        """
        Performs autonomous browser crawl using core.browser.BrowserEngine.
        Handles SPA routes, form filling/submissions, modals, and network traffic capture.
        """
        from core.browser.browser_engine import BrowserEngine

        seed_cookies = None
        if self.auth_headers.get("Cookie"):
            seed_cookies = {}
            for item in self.auth_headers["Cookie"].split(";"):
                if "=" in item:
                    ck, cv = item.strip().split("=", 1)
                    seed_cookies[ck] = cv

        engine = BrowserEngine(
            headless=self.headless,
            proxy_url=self.proxy_url,
            timeout_ms=15000,
            max_pages_ceiling=self.max_depth * 15,
            enable_stealth=True,
        )

        res = await engine.explore(
            target_url=self.target_url,
            credentials=self.credentials,
            seed_cookies=seed_cookies,
            seed_headers=dict(self.auth_headers) if self.auth_headers else None,
        )

        self.discovered_endpoints.update(res.visited_routes)
        for op in res.discovered_operations:
            self.discovered_endpoints.add(op.url)
            self.discovered_api_calls.append({
                "method": op.method,
                "url": op.url,
                "parameters": op.parameters,
            })

        for obs in res.observations:
            if obs.body_sample:
                try:
                    self._harvest_html(obs.body_sample, obs.url)
                except Exception:
                    pass

        if res.session_identity:
            if res.session_identity.cookies:
                self.session_cookie_header = "; ".join(f"{k}={v}" for k, v in res.session_identity.cookies.items())
            if res.session_identity.headers and res.session_identity.headers.get("Authorization"):
                self.session_auth_header = res.session_identity.headers["Authorization"]
            if res.session_identity.client_storage and not self.session_auth_header:
                for store_name in ("local", "session"):
                    s_dict = res.session_identity.client_storage.get(store_name, {})
                    if isinstance(s_dict, dict):
                        for sk, sv in s_dict.items():
                            if any(tk in sk.lower() for tk in ("token", "jwt", "auth", "access", "id_token")) and isinstance(sv, str) and len(sv) > 20:
                                clean_t = sv.replace("Bearer ", "").strip().strip('"')
                                self.session_auth_header = f"Bearer {clean_t}"
                                break

    async def _dismiss_common_overlays(self, page):
        """Dismisses welcome modals, cookie dialogs, and backdrop elements."""
        dismiss_selectors = [
            "button:has-text('Dismiss')",
            "button:has-text('Accept')",
            "button:has-text('Close')",
            "[aria-label*='dismiss' i]",
            "[aria-label*='close' i]",
            "[aria-label*='cookie' i]",
            "button.close-dialog",
            ".cc-btn",
            ".modal .close",
            "button.dismiss",
        ]
        for sel in dismiss_selectors:
            try:
                btn = page.locator(sel).first
                if await btn.count() > 0 and await btn.is_visible():
                    await btn.click(timeout=1200)
                    await page.wait_for_timeout(500)
            except Exception:
                pass

    async def _probe_openapi_contracts(self, page):
        """Proactively checks standard OpenAPI/Swagger schema endpoints."""
        if self._probed_openapi:
            return
        self._probed_openapi = True

        from .discovery_sensor import DiscoverySensor
        base_p = urllib.parse.urlparse(self.target_url)
        sensor = DiscoverySensor(target_domain=base_p.netloc)

        contract_paths = [
            "/openapi.json",
            "/swagger.json",
            "/api-docs/swagger.json",
            "/v2/api-docs",
            "/v3/api-docs",
            "/api/openapi.json",
            "/api/swagger.json",
            "/docs/openapi.json",
        ]

        subpath = base_p.path.rstrip("/")
        for cp in contract_paths:
            probes = [urllib.parse.urljoin(self.target_url, cp)]
            if subpath and subpath != "/":
                probes.append(urllib.parse.urljoin(self.target_url, f"{subpath}{cp}"))

            for probe_url in probes:
                if probe_url in self.discovered_endpoints:
                    continue
                try:
                    resp = await page.request.get(probe_url, timeout=3000)
                    if resp.status == 200:
                        b_bytes = await resp.body()
                        b_text = b_bytes.decode("utf-8", errors="ignore")
                        if any(k in b_text for k in ('"paths"', '"openapi"', '"swagger"')):
                            self.discovered_endpoints.add(probe_url)
                            candidates = sensor.ingest_openapi_spec(b_text, base_url=self.target_url)
                            if candidates:
                                self.discovered_openapi_specs.append(b_text)
                                logger.info(f"[CrawlerAgent] Discovered and ingested OpenAPI contract at {probe_url} ({len(candidates)} operations)")
                                for cand in candidates:
                                    c_url = cand.get("url")
                                    if c_url:
                                        self.discovered_endpoints.add(c_url)
                                        m = cand.get("method", "GET")
                                        # If GET and has no path template parameters, probe baseline
                                        if m == "GET" and not cand.get("path_parameters"):
                                            try:
                                                g_resp = await page.request.get(c_url, timeout=2500)
                                                g_bytes = await g_resp.body()
                                                g_text = g_bytes[:2000].decode("utf-8", errors="ignore")
                                                self.discovered_api_calls.append({
                                                    "url": c_url,
                                                    "method": "GET",
                                                    "status": g_resp.status,
                                                    "post_data": "",
                                                    "response_sample": g_text,
                                                })
                                            except Exception:
                                                pass
                                break
                except Exception:
                    pass

    async def _attempt_auto_login(self, page):
        """Attempts to log in using provided credentials if on a login/auth view."""
        if not self.credentials or ":" not in self.credentials:
            return
        parts = self.credentials.split(":", 1)
        u_val, p_val = parts[0].strip(), parts[1].strip()
        try:
            pwd_input = page.locator("input[type='password']").first
            if await pwd_input.count() > 0 and await pwd_input.is_visible():
                user_input = page.locator("input[name*='user' i], input[name*='login' i], input[type='text'], input[type='email']").first
                if await user_input.count() > 0 and await user_input.is_visible():
                    await user_input.fill(u_val)
                    await pwd_input.fill(p_val)
                    submit_btn = page.locator("button[type='submit'], input[type='submit'], button:has-text('Login'), button:has-text('Sign In')").first
                    if await submit_btn.count() > 0:
                        await submit_btn.click()
                        await page.wait_for_load_state("networkidle", timeout=6000)
                        logger.info(f"[CrawlerAgent] Authenticated successfully with credentials. Current page: {page.url}")
                        await self._dismiss_common_overlays(page)
        except Exception as e:
            logger.debug(f"[CrawlerAgent] Auto-login notice: {e}")

    async def _harvest_page_elements(self, page, current_url: str):
        """Extracts hyperlinks, anchor tags, and forms from the DOM."""
        base_p = urllib.parse.urlparse(self.target_url)
        base_path = base_p.path
        base_prefix = base_path if base_path.endswith("/") else f"{base_path}/"

        # 1. Links
        try:
            links = await page.evaluate("""() => {
                return Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href'));
            }""")
            for l in links:
                if l and not l.startswith(("javascript:", "mailto:")) and (not l.startswith("#") or l.startswith("#/")):
                    full_link = urllib.parse.urljoin(current_url, l)
                    parsed_l = urllib.parse.urlparse(full_link)
                    from .normalizer import EndpointNormalizer
                    if EndpointNormalizer.is_unrendered_template_route(full_link):
                        continue
                    if parsed_l.netloc == base_p.netloc:
                        p_low = parsed_l.path.lower()
                        if EndpointNormalizer.is_session_destructive_or_reset_route(full_link):
                            continue
                        if base_path and base_path != "/":
                            if not parsed_l.path.startswith(base_prefix) and parsed_l.path != base_path.rstrip("/"):
                                continue
                        self.discovered_endpoints.add(full_link)
        except Exception:
            pass

        # 2. Client-Side Script & API Route Extraction (Modern SPAs & JS Bundles)
        script_routes = []
        try:
            scripts_meta = await page.evaluate(r"""() => {
                const inlineTexts = [];
                const scriptSrcs = [];
                const scripts = Array.from(document.querySelectorAll('script'));
                for (const s of scripts) {
                    const src = s.getAttribute('src');
                    if (src) {
                        scriptSrcs.push(src);
                    } else if (s.textContent) {
                        inlineTexts.push(s.textContent);
                    }
                }
                return { inlineTexts, scriptSrcs };
            }""")

            inline_texts = scripts_meta.get("inlineTexts") or []
            script_srcs = scripts_meta.get("scriptSrcs") or []

            # A. Process inline scripts via AST extractor and generic wire route parsing
            from core.js_ast_extractor import JSASTExtractor
            ast_ext = JSASTExtractor()

            static_exts = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css", ".woff", ".woff2", ".ttf")
            generic_route_regex = re.compile(r"""[`"'](/([a-zA-Z0-9_\-]+[a-zA-Z0-9_\-/.?=&]*))[`"']""", re.IGNORECASE)

            for itext in inline_texts:
                if not itext.strip():
                    continue
                try:
                    ast_inline = ast_ext.parse_code(itext, source_url=current_url)
                    for ep in ast_inline.endpoints:
                        if ep.path and ep.path.startswith("/"):
                            script_routes.append(ep.path)
                except Exception:
                    pass
                for match in generic_route_regex.finditer(itext):
                    cand_route = match.group(1)
                    if not any(cand_route.lower().endswith(ext) for ext in static_exts):
                        script_routes.append(cand_route)

            # B. Process external script bundles on same origin via JSASTExtractor
            for src in script_srcs:
                if not src:
                    continue
                full_src = urllib.parse.urljoin(current_url, src)
                parsed_src = urllib.parse.urlparse(full_src)
                if parsed_src.netloc == base_p.netloc and full_src not in self._parsed_script_srcs:
                    self._parsed_script_srcs.add(full_src)
                    try:
                        s_resp = await page.request.get(full_src, timeout=6000)
                        if s_resp.status == 200:
                            s_bytes = await s_resp.body()
                            s_text = s_bytes.decode("utf-8", errors="ignore")
                            # Extract via AST Engine
                            ast_res = ast_ext.parse_code(s_text, source_url=full_src)
                            for ep in ast_res.endpoints:
                                if ep.path and ep.path.startswith("/"):
                                    script_routes.append(ep.path)
                                    full_ep = urllib.parse.urljoin(self.target_url, ep.path)
                                    self.discovered_endpoints.add(full_ep)
                                    self.discovered_ast_endpoints.append({
                                        "url": full_ep,
                                        "path": ep.path,
                                        "method": ep.method if ep.method in ("GET", "POST", "PUT", "DELETE", "PATCH") else "GET",
                                        "parameters": ep.parameters,
                                        "is_bola_candidate": ep.is_bola_candidate,
                                        "source_url": full_src,
                                    })
                                    if ep.is_bola_candidate or ep.path.endswith("/") or "{" in ep.path or ":" in ep.path:
                                        probe_path = f"{ep.path.rstrip('/')}/1" if ep.path.endswith("/") else re.sub(r"\{[^}]+\}|:[a-zA-Z0-9_]+", "1", ep.path)
                                        script_routes.append(probe_path)
                    except Exception as s_err:
                        logger.debug(f"[CrawlerAgent] Script bundle extraction notice for {full_src}: {s_err}")

            # Register discovered script routes
            for sr in script_routes:
                if sr:
                    full_sr = urllib.parse.urljoin(self.target_url, sr)
                    parsed_sr = urllib.parse.urlparse(full_sr)
                    if parsed_sr.netloc == base_p.netloc:
                        self.discovered_endpoints.add(full_sr)

            # Proactively probe reachable GET API endpoints to capture baseline responses and resource states
            unique_routes_to_probe = []
            seen_routes = set()
            for sr in script_routes:
                if not sr or EndpointNormalizer.is_session_destructive_or_reset_route(sr) or EndpointNormalizer.is_unrendered_template_route(sr):
                    continue
                if sr not in seen_routes:
                    seen_routes.add(sr)
                    unique_routes_to_probe.append(sr)

            for sr in unique_routes_to_probe[:25]:
                endpoints_to_probe = []
                full_sr = urllib.parse.urljoin(self.target_url, sr)
                endpoints_to_probe.append(full_sr)
                if sr.endswith("/"):
                    endpoints_to_probe.append(urllib.parse.urljoin(self.target_url, f"{sr}1"))

                for ep_url in endpoints_to_probe:
                    if any(c.get("url") == ep_url for c in self.discovered_api_calls):
                        continue
                    try:
                        resp = await page.request.get(ep_url, timeout=3000)
                        b_text = ""
                        try:
                            b_bytes = await resp.body()
                            b_text = b_bytes[:2000].decode("utf-8", errors="ignore")
                        except Exception:
                            pass
                        self.discovered_endpoints.add(ep_url)
                        self.discovered_api_calls.append({
                            "url": ep_url,
                            "method": "GET",
                            "status": resp.status,
                            "post_data": "",
                            "response_sample": b_text,
                        })
                    except Exception:
                        pass
        except Exception as se:
            logger.debug(f"[CrawlerAgent] Script extraction notice: {se}")

        # 3. Forms & Dynamic SPA Input Controls
        try:
            forms_info = await page.evaluate("""() => {
                return Array.from(document.querySelectorAll('form')).map(f => {
                    return {
                        action: f.getAttribute('action') || '',
                        method: (f.getAttribute('method') || 'GET').toUpperCase(),
                        enctype: (f.getAttribute('enctype') || '').toLowerCase(),
                        inputs: Array.from(f.querySelectorAll('input, select, textarea, button')).map(i => ({
                            name: i.getAttribute('name') || i.getAttribute('id') || i.getAttribute('formcontrolname') || i.getAttribute('placeholder') || '',
                            type: i.getAttribute('type') || i.tagName.toLowerCase(),
                            value: i.getAttribute('value') || (i.tagName === 'BUTTON' ? (i.textContent.trim() || 'submit') : ''),
                        }))
                    };
                });
            }""")
            for f in forms_info:
                inputs = f.get("inputs") or []
                f_method = (f.get("method") or "GET").upper()
                raw_action = (f.get("action") or "").strip()

                candidate_actions = []
                if raw_action and raw_action != "#":
                    candidate_actions.append(urllib.parse.urljoin(current_url, raw_action))
                else:
                    candidate_actions.append(current_url)

                for act_url in candidate_actions:
                    parsed_a = urllib.parse.urlparse(act_url)
                    if parsed_a.netloc == base_p.netloc:
                        if EndpointNormalizer.is_session_destructive_or_reset_route(act_url) or EndpointNormalizer.is_unrendered_template_route(act_url):
                            continue
                        if base_path and base_path != "/":
                            if not parsed_a.path.startswith(base_prefix) and parsed_a.path != base_path.rstrip("/"):
                                continue
                        self.discovered_endpoints.add(act_url)
                        self.discovered_forms.append({
                            "action": act_url,
                            "method": f_method,
                            "enctype": f.get("enctype") or "",
                            "inputs": inputs,
                            "source_page": current_url,
                        })
        except Exception:
            pass

        # 4. SOTA Synthetic File Upload Interactor (BrowserGym / WebArena)
        try:
            file_inputs = page.locator("input[type='file']")
            f_count = await file_inputs.count()
            if f_count > 0:
                logger.info(f"[CrawlerAgent] Detected {f_count} file upload input(s) on {current_url}. Injecting synthetic file payload...")
                with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as tf:
                    tf.write("benchmark test benign telemetry payload")
                    tf_path = tf.name
                try:
                    for idx in range(min(f_count, 3)):
                        fi = file_inputs.nth(idx)
                        await fi.set_input_files(tf_path)
                        await page.wait_for_timeout(300)
                    upload_btns = page.locator("button:has-text('Upload'), input[type='submit'][value*='Upload' i], [aria-label*='upload' i]")
                    if await upload_btns.count() > 0:
                        await upload_btns.first.click(timeout=1500)
                        await page.wait_for_timeout(800)
                finally:
                    try:
                        os.unlink(tf_path)
                    except Exception:
                        pass
        except Exception as fe:
            logger.debug(f"[CrawlerAgent] File upload interaction notice: {fe}")

    def _harvest_html(self, html: str, current_url: str):
        """Extracts hyperlinks and forms from static or fetched HTML."""
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html, "html.parser")
            base_p = urllib.parse.urlparse(self.target_url)
            base_path = base_p.path
            base_prefix = base_path if base_path.endswith("/") else f"{base_path}/"

            # 1. Links
            for a in soup.find_all("a", href=True):
                href = a["href"].strip()
                if href and not href.startswith(("#", "javascript:", "mailto:")):
                    full_link = urllib.parse.urljoin(current_url, href)
                    parsed_l = urllib.parse.urlparse(full_link)
                    if parsed_l.netloc == base_p.netloc:
                        if EndpointNormalizer.is_session_destructive_or_reset_route(full_link) or EndpointNormalizer.is_unrendered_template_route(full_link):
                            continue
                        if base_path and base_path != "/":
                            if not parsed_l.path.startswith(base_prefix) and parsed_l.path != base_path.rstrip("/"):
                                continue
                        self.discovered_endpoints.add(full_link)

            # 2. Forms
            for f in soup.find_all("form"):
                action = f.get("action") or ""
                method = (f.get("method") or "GET").upper()
                enctype = (f.get("enctype") or "").strip().lower()
                action_url = urllib.parse.urljoin(current_url, action) if action else current_url
                parsed_a = urllib.parse.urlparse(action_url)
                if parsed_a.netloc == base_p.netloc:
                    if EndpointNormalizer.is_session_destructive_or_reset_route(action_url) or EndpointNormalizer.is_unrendered_template_route(action_url):
                        continue
                    if base_path and base_path != "/":
                        if not parsed_a.path.startswith(base_prefix) and parsed_a.path != base_path.rstrip("/"):
                            continue
                    inputs = []
                    for el in f.find_all(["input", "select", "textarea", "button"]):
                        i_name = (
                            el.get("name")
                            or el.get("id")
                            or el.get("formcontrolname")
                            or el.get("placeholder")
                            or el.get("data-testid")
                        )
                        if i_name:
                            i_type = el.get("type") or el.name
                            i_val = el.get("value") or (el.text.strip() if el.name == "button" else "")
                            inputs.append({
                                "name": i_name,
                                "type": i_type,
                                "value": i_val,
                            })
                    self.discovered_endpoints.add(action_url)
                    self.discovered_forms.append({
                        "action": action_url,
                        "method": method,
                        "enctype": enctype,
                        "inputs": inputs,
                        "source_page": current_url,
                    })
        except Exception as e:
            logger.debug(f"[CrawlerAgent] HTML harvest notice: {e}")

    async def _expand_select_dropdowns(self, page):
        """
        Permutates and extracts all options from <select> elements.
        Crucial for applications where diverse functional vectors or modules are option values.
        """
        try:
            selects = await page.evaluate("""() => {
                return Array.from(document.querySelectorAll('select')).map(s => {
                    const form = s.closest('form');
                    const companionInputs = form ? Array.from(form.querySelectorAll('input, button')).map(i => ({
                        name: i.getAttribute('name') || '',
                        type: (i.getAttribute('type') || i.tagName).toLowerCase(),
                        value: i.getAttribute('value') || (i.tagName === 'BUTTON' ? (i.textContent.trim() || 'submit') : '')
                    })).filter(i => i.name && i.name !== (s.getAttribute('name') || '')) : [];

                    return {
                        name: s.getAttribute('name') || '',
                        id: s.getAttribute('id') || '',
                        form_action: form ? (form.getAttribute('action') || '') : '',
                        form_method: form ? (form.getAttribute('method') || 'GET').toUpperCase() : 'GET',
                        companion_inputs: companionInputs,
                        options: Array.from(s.querySelectorAll('option')).map(o => ({
                            value: o.getAttribute('value') !== null ? o.getAttribute('value') : o.textContent.trim(),
                            text: o.textContent.trim()
                        }))
                    };
                });
            }""")

            base_p = urllib.parse.urlparse(self.target_url)
            base_path = base_p.path
            base_prefix = base_path if base_path.endswith("/") else f"{base_path}/"

            for sel in selects:
                name = sel["name"]
                if not name:
                    continue
                action = sel["form_action"]
                method = sel["form_method"]
                current_url = page.url or self.target_url
                base_action = urllib.parse.urljoin(current_url, action) if action else current_url

                comp_dict = {}
                for comp in sel.get("companion_inputs", []):
                    c_name = comp["name"]
                    c_val = comp["value"] or "submit"
                    comp_dict[c_name] = c_val

                valid_opts = [
                    opt for opt in sel.get("options", [])
                    if opt.get("value") and opt["value"] not in ("0", "") and not opt.get("text", "").startswith("---")
                ]

                # Permutate options dynamically via authenticated context request
                for opt in valid_opts[:80]:
                    val = opt["value"]
                    if method == "POST":
                        post_data = {name: val}
                        post_data.update(comp_dict)
                        try:
                            resp = await page.context.request.post(
                                base_action,
                                form=post_data,
                                max_redirects=0,
                                timeout=4000,
                            )
                            loc = resp.headers.get("location")
                            if loc:
                                dest_url = urllib.parse.urljoin(base_action, loc)
                                parsed_dest = urllib.parse.urlparse(dest_url)
                                if parsed_dest.netloc == base_p.netloc:
                                    if not EndpointNormalizer.is_session_destructive_or_reset_route(dest_url):
                                        if dest_url not in self.discovered_endpoints:
                                            self.discovered_endpoints.add(dest_url)
                                            try:
                                                dest_resp = await page.context.request.get(dest_url, timeout=4000)
                                                if dest_resp.ok:
                                                    dest_html = await dest_resp.text()
                                                    self._harvest_html(dest_html, dest_url)
                                            except Exception:
                                                pass
                            elif resp.ok:
                                r_html = await resp.text()
                                self._harvest_html(r_html, base_action)
                        except Exception:
                            pass
                    else:
                        get_params = {name: val}
                        get_params.update(comp_dict)
                        delim = "&" if "?" in base_action else "?"
                        synth_url = f"{base_action}{delim}{urllib.parse.urlencode(get_params)}"
                        parsed_s = urllib.parse.urlparse(synth_url)
                        if parsed_s.netloc == base_p.netloc:
                            if not EndpointNormalizer.is_session_destructive_or_reset_route(synth_url) and not EndpointNormalizer.is_unrendered_template_route(synth_url):
                                self.discovered_endpoints.add(synth_url)
                                try:
                                    g_resp = await page.context.request.get(synth_url, timeout=4000)
                                    if g_resp.ok:
                                        g_html = await g_resp.text()
                                        self._harvest_html(g_html, synth_url)
                                except Exception:
                                    pass
        except Exception as e:
            logger.debug(f"[CrawlerAgent] Dropdown expansion notice: {e}")

    async def _run_katana_spider(self, katana_bin: str):
        """Runs Katana CLI dynamic spider with headless browser and JS crawling."""
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
            tmp_out = tmp.name

        cmd = [
            katana_bin,
            "-u", self.target_url,
            "-depth", str(self.max_depth),
            "-headless",
            "-xhr",
            "-js-crawl",
            "-jsonl",
            "-o", tmp_out,
            "-silent",
        ]

        if self.proxy_url:
            cmd.extend(["-proxy", self.proxy_url])

        cookie_str = self.auth_headers.get("Cookie", "")
        if cookie_str:
            cmd.extend(["-H", f"Cookie: {cookie_str}"])

        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                await asyncio.wait_for(proc.communicate(), timeout=35.0)
            except asyncio.TimeoutError:
                if proc:
                    try:
                        proc.kill()
                        await proc.wait()
                    except Exception:
                        pass

            if os.path.exists(tmp_out):
                with open(tmp_out, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                            endpoint = data.get("endpoint") or (data.get("request", {}).get("endpoint"))
                            if endpoint:
                                from .normalizer import EndpointNormalizer
                                if EndpointNormalizer.is_in_scope(endpoint, self.target_url) and not EndpointNormalizer.is_unrendered_template_route(endpoint):
                                    self.discovered_endpoints.add(endpoint)
                        except Exception:
                            pass
        except Exception as e:
            logger.debug(f"[CrawlerAgent] Katana execution notice: {e}")
            if proc:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
        finally:
            if os.path.exists(tmp_out):
                try:
                    os.remove(tmp_out)
                except Exception:
                    pass
