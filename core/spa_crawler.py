import asyncio
import json
import logging
import os
import re
import urllib.parse
import urllib.request
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass, field

logger = logging.getLogger("ai_asset_discovery.core.spa_crawler")


@dataclass
class SPACrawlResult:
    base_url: str
    discovered_routes: List[str] = field(default_factory=list)
    api_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    sourcemap_findings: List[Dict[str, Any]] = field(default_factory=list)
    forms_detected: List[Dict[str, Any]] = field(default_factory=list)
    buttons_interacted: int = 0
    modals_dismissed: int = 0
    detected_credentials: List[Dict[str, str]] = field(default_factory=list)
    page_title: str = ""
    error: Optional[str] = None
    captured_transactions: List[Dict[str, Any]] = field(default_factory=list)


class SPACrawler:
    """
    Enterprise Headless Browser-Driven SPA & DOM Interaction Engine.
    Employs Playwright Chromium to render JavaScript-heavy SPAs (Angular, React, Vue, Svelte),
    programmatically dismisses overlays, triggers interactive buttons/forms, intercepts background
    XHR/Fetch API calls, and harvests exposed .js.map source maps to extract internal API routes.
    """

    DISMISS_SELECTORS = [
        "button[aria-label='Close Welcome Banner']",
        "button[aria-label='dismiss cookie message']",
        "button:has-text('Dismiss')",
        "button:has-text('Accept')",
        "button:has-text('Accept all')",
        "button:has-text('Close')",
        "button:has-text('Got it')",
        "button:has-text('I understand')",
        ".mat-dialog-close",
        ".close-modal",
        "button.close",
        "[data-dismiss='modal']",
        "[aria-label='Close']",
    ]

    NAV_EXPAND_SELECTORS = [
        "button[aria-label*='sidenav' i]",
        "button[aria-label*='sidebar' i]",
        "button[aria-label*='menu' i]",
        "button[aria-label*='navigation' i]",
        "button[aria-label*='drawer' i]",
        ".navbar-toggler",
        ".hamburger",
        "[data-toggle='collapse']",
        "[data-bs-toggle='collapse']",
    ]

    DANGEROUS_ACTIONS = [
        "logout", "signout", "logoff", "sign-out", "exit",
        "delete", "remove", "drop", "destroy", "clear-all", "terminate",
    ]

    STATIC_EXTS = (
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css",
        ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webp",
    )

    def __init__(
        self,
        base_url: str,
        timeout_seconds: int = 15,
        max_interactions: int = 20,
        headers: Optional[Dict[str, str]] = None,
        credentials: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_interactions = max_interactions
        self.headers = dict(headers or {})
        self.credentials = credentials or {}
        from config import config
        self.proxy = proxy or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        if self.proxy:
            self.proxy = self.proxy.strip()
            if not (self.proxy.startswith("http://") or self.proxy.startswith("https://") or self.proxy.startswith("socks5://")):
                self.proxy = f"http://{self.proxy}"

        # Auto-inject HTTP Basic Authorization header if credentials provided and header missing
        if self.credentials:
            u = self.credentials.get("username") or self.credentials.get("user")
            p = self.credentials.get("password") or self.credentials.get("pass")
            if u and p and "Authorization" not in self.headers and "authorization" not in self.headers:
                import base64
                up = f"{u}:{p}".encode("utf-8")
                self.headers["Authorization"] = f"Basic {base64.b64encode(up).decode('utf-8')}"

        parsed = urllib.parse.urlparse(self.base_url)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"

    @classmethod
    def export_transactions_to_katana_jsonl(
        cls,
        transactions: List[Dict[str, Any]],
        katana_jsonl_path: Any,
    ) -> int:
        """
        Appends dynamic SPA captured transactions directly into katana.jsonl.
        Converts browser-level XHR/Fetch/POST mutations into Katana's native schema
        for seamless consumption by nuclei-dast-templates and parameter fuzzers.
        """
        from pathlib import Path
        p = Path(katana_jsonl_path)
        p.parent.mkdir(parents=True, exist_ok=True)

        existing_lines = set()
        if p.exists() and p.stat().st_size > 0:
            try:
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip():
                        existing_lines.add(line.strip())
            except Exception:
                pass

        new_count = 0
        with open(p, "a", encoding="utf-8") as f:
            for tx in transactions:
                try:
                    serialized = json.dumps(tx, separators=(",", ":"))
                    if serialized not in existing_lines:
                        f.write(serialized + "\n")
                        existing_lines.add(serialized)
                        new_count += 1
                except Exception:
                    continue

        logger.info(f"[SPACrawler] Exported {new_count} dynamic transactions to {p}")
        return new_count

    async def crawl_spa(self) -> SPACrawlResult:
        """Alias for crawl_async for seamless caller compatibility."""
        return await self.crawl_async()

    async def crawl_async(
        self,
        existing_page: Optional[Any] = None,
        existing_context: Optional[Any] = None,
    ) -> SPACrawlResult:
        """
        Execute deep headless browser DOM interaction, multi-frame traversal,
        network interception, and sourcemap extraction.
        Supports reusing an existing persistent Playwright Page and BrowserContext
        to preserve authentication state, cookies, and tokens.
        """
        import time
        result = SPACrawlResult(base_url=self.base_url)
        seen_routes: Set[str] = set()
        seen_api_urls: Set[str] = set()
        pending_tx: Dict[str, Dict[str, Any]] = {}

        # 1. If an active persistent context/page is provided, reuse it directly
        if existing_page and existing_context:
            try:
                await self._crawl_page_impl(
                    page=existing_page,
                    context=existing_context,
                    result=result,
                    seen_routes=seen_routes,
                    seen_api_urls=seen_api_urls,
                    pending_tx=pending_tx,
                )
                result.discovered_routes = sorted(list(seen_routes))
                return result
            except Exception as p_err:
                logger.warning(f"[SPACrawler] Persistent context crawl error: {p_err}")
                result.error = str(p_err)
                result.discovered_routes = sorted(list(seen_routes))
                return result

        # 2. Standalone execution: Check if Stealth Browser / Playwright is usable
        try:
            from core.stealth_browser import (
                async_playwright,
                get_stealth_browser_args,
                get_stealth_context_options,
                inject_stealth_scripts,
            )
            if async_playwright is None:
                raise ImportError("No browser driver available")
        except ImportError:
            logger.warning("[SPACrawler] Playwright/Patchright not installed in environment, invoking HTTP fallback.")
            return await self._fallback_http_crawl(result)

        try:
            async with async_playwright() as p:
                launch_args = get_stealth_browser_args(proxy_url=self.proxy)
                launch_kwargs = {
                    "headless": True,
                    "args": launch_args,
                }
                if self.proxy:
                    launch_kwargs["proxy"] = {"server": self.proxy}
                browser = await p.chromium.launch(**launch_kwargs)

                http_creds = None
                if self.credentials:
                    u = self.credentials.get("username") or self.credentials.get("user")
                    p_pwd = self.credentials.get("password") or self.credentials.get("pass")
                    if u and p_pwd:
                        http_creds = {"username": u, "password": p_pwd}

                ctx_options = get_stealth_context_options(
                    proxy_url=self.proxy,
                    extra_options={
                        "http_credentials": http_creds,
                        "extra_http_headers": self.headers,
                    }
                )
                context = await browser.new_context(**ctx_options)
                page = await context.new_page()
                await inject_stealth_scripts(page)

                await self._crawl_page_impl(
                    page=page,
                    context=context,
                    result=result,
                    seen_routes=seen_routes,
                    seen_api_urls=seen_api_urls,
                    pending_tx=pending_tx,
                )

                await browser.close()

        except Exception as crawl_err:
            logger.warning(f"[SPACrawler] Playwright crawl error for {self.base_url}: {crawl_err}")
            result.error = str(crawl_err)
            return await self._fallback_http_crawl(result)

        result.discovered_routes = sorted(list(seen_routes))
        return result

    async def _crawl_page_impl(
        self,
        page: Any,
        context: Any,
        result: SPACrawlResult,
        seen_routes: Set[str],
        seen_api_urls: Set[str],
        pending_tx: Dict[str, Dict[str, Any]],
    ) -> None:
        """Internal worker executing DOM exploration, interaction, and network capture on a page."""
        import time

        # CDP-Level Request Guard (inspired by AKCA's request_guard.go)
        # Blocks out-of-scope network traffic at the browser route level before wire transmission
        target_host = urllib.parse.urlparse(self.origin).netloc.lower()

        async def route_guard(route):
            req_u = route.request.url
            if req_u.startswith("data:") or req_u.startswith("blob:"):
                await route.continue_()
                return
            req_host = urllib.parse.urlparse(req_u).netloc.lower()
            if req_host and req_host != target_host:
                await route.abort("blockedbyclient")
                return
            await route.continue_()

        await page.route("**/*", route_guard)

        # 1. Full HTTP Transaction Interception for Katana JSONL DAST stream
        async def on_request(request):
            req_url = request.url
            # Skip static images, fonts, stylesheets
            u_path = urllib.parse.urlparse(req_url).path.lower()
            if any(u_path.endswith(ext) for ext in self.STATIC_EXTS):
                return

            # Record transaction structure
            req_data = {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "request": {
                    "method": request.method,
                    "endpoint": req_url,
                    "headers": dict(request.headers),
                    "body": request.post_data or "",
                },
                "response": {
                    "status_code": 200,
                },
            }
            pending_tx[req_url] = req_data

            # Filter for REST / API endpoints or in-scope subpaths
            is_static_script = any(u_path.endswith(ext) for ext in (".js", ".css", ".map", ".html", ".htm"))
            is_xhr_or_fetch = request.resource_type in ("xhr", "fetch")
            is_api_path = any(
                ind in req_url.lower() for ind in (
                    "/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/graphql", "/users/", "/auth/",
                    "/identity/", "/workshop/", "/community/", "/chatbot/", "/scanner/", "json", "xml"
                )
            )
            if (is_xhr_or_fetch or is_api_path or request.method in ("POST", "PUT", "DELETE", "PATCH")) and not is_static_script:
                if req_url not in seen_api_urls:
                    seen_api_urls.add(req_url)
                    result.api_endpoints.append({
                        "url": req_url,
                        "method": request.method,
                        "resource_type": request.resource_type,
                        "source": "network_intercept",
                    })
                    if req_url.startswith(self.origin):
                        seen_routes.add(req_url)
            elif req_url.startswith(self.origin):
                seen_routes.add(req_url)

        async def on_response(response):
            r_url = response.url
            if r_url in pending_tx:
                tx = pending_tx.pop(r_url)
                tx["response"]["status_code"] = response.status
                result.captured_transactions.append(tx)

        page.on("request", on_request)
        page.on("response", on_response)

        page.on("dialog", lambda dialog: asyncio.create_task(dialog.dismiss()))

        # Track SPA hash/route navigation
        def on_frame_navigated(frame):
            if frame == page.main_frame:
                f_url = frame.url
                if f_url and f_url.startswith(self.origin):
                    seen_routes.add(f_url)

        page.on("framenavigated", on_frame_navigated)

        # 2. Direct Navigation to Base URL
        try:
            await page.goto(self.base_url, timeout=self.timeout_seconds * 1000, wait_until="domcontentloaded")
        except Exception as nav_err:
            logger.debug(f"[SPACrawler] Navigation to {self.base_url} hit: {nav_err}")

        # Wait for initial SPA scripts / frames to settle
        await page.wait_for_timeout(2000)

        # Check if session cookies were established on initial visit (e.g. JSESSIONID, PHPSESSID)
        # If fresh cookies were created and page has sparse links or a splash/start form,
        # reload once so the server renders the full established session state.
        initial_cookies = await context.cookies()
        if initial_cookies:
            link_count = await page.eval_on_selector_all("a[href]", "els => els.length")
            has_start_form = await page.query_selector("input[value*='Start' i], input[name*='start' i], form[action*='attack']")
            if link_count < 10 or has_start_form:
                try:
                    await page.goto(self.base_url, timeout=self.timeout_seconds * 1000, wait_until="domcontentloaded")
                    await page.wait_for_timeout(1500)
                except Exception:
                    pass

        result.page_title = await page.title()
        if page.url and page.url.startswith(self.origin):
            seen_routes.add(page.url)

        # 3. Dismiss Popups, Banners, and Overlays
        for selector in self.DISMISS_SELECTORS:
            try:
                dismiss_btn = await page.query_selector(selector)
                if dismiss_btn and await dismiss_btn.is_visible():
                    await dismiss_btn.click(timeout=1500)
                    result.modals_dismissed += 1
                    await page.wait_for_timeout(500)
            except Exception:
                pass

        # 3b. Expand Navigation Drawers & Menus to reveal hidden router links
        for nav_sel in self.NAV_EXPAND_SELECTORS:
            try:
                nav_btn = await page.query_selector(nav_sel)
                if nav_btn and await nav_btn.is_visible():
                    await nav_btn.click(timeout=1500)
                    await page.wait_for_timeout(500)
            except Exception:
                pass

        # 4. Multi-Frame Inspection: Extract links, forms, and inline scripts across all frames/iframes
        all_script_srcs: List[str] = []
        await self._extract_frame_artifacts(page, seen_routes, seen_api_urls, result, all_script_srcs)

        # 5. Synthetic Form Fill for search / query inputs to trigger dynamic requests
        try:
            search_inputs = await page.query_selector_all(
                "input[type='search'], input[name*='search'], input[placeholder*='Search' i], input[aria-label*='Search' i]"
            )
            for s_input in search_inputs[:2]:
                if await s_input.is_visible():
                    await s_input.fill("test")
                    await s_input.press("Enter")
                    await page.wait_for_timeout(1000)
        except Exception as search_err:
            logger.debug(f"[SPACrawler] Search input interaction notice: {search_err}")

        # 6. Deep DOM Button & Submit Interaction (Trigger client-side routes, splash screens & modals)
        interactive_buttons = await page.query_selector_all(
            "button:not([disabled]), [role='button']:not([disabled]), mat-button, a[mat-list-item], [role='menuitem'], input[type='submit']:not([disabled]), input[type='button']:not([disabled])"
        )

        interactions_done = 0
        for btn in interactive_buttons:
            if interactions_done >= self.max_interactions:
                break
            try:
                if not await btn.is_visible():
                    continue

                btn_text = (await btn.inner_text() if hasattr(btn, "inner_text") else "").strip().lower()
                btn_val = (await btn.get_attribute("value") or "").strip().lower()
                btn_aria = (await btn.get_attribute("aria-label") or "").strip().lower()

                combined_desc = f"{btn_text} {btn_val} {btn_aria}"

                # Skip dangerous destructive buttons
                if any(danger in combined_desc for danger in self.DANGEROUS_ACTIONS):
                    continue

                try:
                    await btn.click(force=True, timeout=2000)
                except Exception:
                    await btn.evaluate("el => el.click()")

                interactions_done += 1
                result.buttons_interacted += 1

                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=3000)
                except Exception:
                    await page.wait_for_timeout(1000)

                curr_url = page.url
                if curr_url and curr_url.startswith(self.origin):
                    seen_routes.add(curr_url)
            except Exception:
                continue

        # If buttons or inputs were clicked, re-extract artifacts from newly rendered DOM/frames
        if interactions_done > 0:
            await self._extract_frame_artifacts(page, seen_routes, seen_api_urls, result, all_script_srcs)

        # 7. JavaScript Source Map (.map) & Route Mining
        await self._mine_scripts_and_sourcemaps(all_script_srcs, result, seen_routes, seen_api_urls)

    async def _extract_frame_artifacts(
        self,
        page,
        seen_routes: Set[str],
        seen_api_urls: Set[str],
        result: SPACrawlResult,
        all_script_srcs: List[str],
    ) -> None:
        """Extract links, forms, inline scripts, and external scripts across all active frames."""
        frames = list(page.frames)
        for frame in frames:
            f_url = frame.url
            if f_url and f_url.startswith(self.origin) and not f_url.startswith("about:"):
                seen_routes.add(f_url)

            # Extract anchor links, SPA routing attributes, and subframes
            try:
                dom_links = await frame.eval_on_selector_all(
                    "a[href], a[routerlink], a[to], [ng-reflect-router-link], [data-route], [data-to], [data-navigate], [data-href], [data-url], frame[src], iframe[src]",
                    """elements => elements.map(el => {
                        return el.href || el.src || el.getAttribute('routerlink') || el.getAttribute('to') || el.getAttribute('ng-reflect-router-link') || el.getAttribute('data-route') || el.getAttribute('data-to') || el.getAttribute('data-navigate') || el.getAttribute('data-href') || el.getAttribute('data-url') || '';
                    }).filter(Boolean)"""
                )
                for l in dom_links:
                    norm = self._normalize_route(l, context_url=f_url or page.url)
                    if norm:
                        seen_routes.add(norm)
            except Exception as frame_link_err:
                logger.debug(f"[SPACrawler] Frame link extraction notice: {frame_link_err}")

            # Extract forms and inputs
            try:
                forms = await frame.eval_on_selector_all(
                    "form",
                    """forms => forms.map(f => ({
                        action: f.action || '',
                        method: (f.method || 'GET').toUpperCase(),
                        inputs: Array.from(f.querySelectorAll('input, select, textarea')).map(i => ({
                            name: i.name || i.id || '',
                            type: i.type || 'text',
                            placeholder: i.placeholder || '',
                            value: i.value || ''
                        }))
                    }))"""
                )
                for f in forms:
                    context_origin = f_url or page.url
                    f["source_url"] = context_origin
                    if f.get("action"):
                        norm_act = self._normalize_route(f["action"], context_url=context_origin)
                        if norm_act:
                            f["action"] = norm_act
                            seen_routes.add(norm_act)
                    else:
                        f["action"] = context_origin
                result.forms_detected.extend(forms)
            except Exception as frame_form_err:
                logger.debug(f"[SPACrawler] Frame form extraction notice: {frame_form_err}")

            # Extract inline scripts for dynamic route/menu declarations
            try:
                inline_scripts = await frame.eval_on_selector_all(
                    "script:not([src])",
                    "scripts => scripts.map(s => s.innerText || s.textContent || '').filter(Boolean)"
                )
                for sc in inline_scripts:
                    self._extract_routes_from_text(sc, seen_routes, seen_api_urls, result, context_url=f_url or page.url)
            except Exception:
                pass

            # Collect external script tags
            try:
                f_scripts = await frame.eval_on_selector_all(
                    "script[src]",
                    "scripts => scripts.map(s => s.src).filter(Boolean)"
                )
                for s in f_scripts:
                    norm_s = self._normalize_route(s, context_url=f_url or page.url)
                    if norm_s and norm_s not in all_script_srcs:
                        all_script_srcs.append(norm_s)
            except Exception:
                pass

    def _extract_routes_from_text(
        self,
        text: str,
        seen_routes: Set[str],
        seen_api_urls: Set[str],
        result: SPACrawlResult,
        context_url: Optional[str] = None,
        script_source: Optional[str] = None,
    ) -> None:
        """
        Extract dynamic endpoints, routes, and query targets from inline scripts,
        DOM tree builders, or JavaScript code blocks.
        """
        if not text:
            return

        # 1. Standard API and modern SPA hash route regex
        api_matches = re.findall(
            r"['\"]((?:/api/|/rest/|/v[0-9]+/|/#/|#/)[^'\"<>\s]+)['\"]",
            text,
        )
        for r in api_matches:
            norm = self._normalize_route(r, context_url)
            if norm:
                seen_routes.add(norm)
                if "#/" not in norm and norm not in seen_api_urls:
                    seen_api_urls.add(norm)
                    result.api_endpoints.append({
                        "url": norm,
                        "method": "UNKNOWN",
                        "source": "js_bundle_regex",
                        "script": script_source or context_url or self.base_url,
                    })

        # 1b. Modern Angular / React / Vue router paths: path: '...' or routerLink="..."
        route_matches = re.findall(
            r"(?:\bpath\s*:\s*|routerLink\s*=\s*)['\"]([a-zA-Z0-9_\-/:*]+)['\"]",
            text,
        )
        for r in route_matches:
            r_clean = r.strip()
            if not r_clean or r_clean in {"**", "*", "/"} or r_clean.lower() in ("default", "none", "auto", "null", "true", "false"):
                continue
            norm_hash = self._normalize_route(f"/#/{r_clean.lstrip('/')}", context_url)
            if norm_hash:
                seen_routes.add(norm_hash)
            norm_direct = self._normalize_route(f"/{r_clean.lstrip('/')}", context_url)
            if norm_direct:
                seen_routes.add(norm_direct)

        # 2. Dynamic query navigation routes (e.g. attack?Screen=... or page.php?id=...)
        query_routes = re.findall(
            r"['\"]([a-zA-Z0-9_\-\./]+\?(?:Screen|menu|page|id|action|view|tab|cat|item)=[^'\"<>\s]+)['\"]",
            text,
        )
        for r in query_routes:
            norm = self._normalize_route(r, context_url)
            if norm:
                seen_routes.add(norm)

        # 3. Dynamic function navigation calls (e.g. d.add(..., 'attack?Screen=...'), window.location = '...', fetch('...'))
        nav_calls = re.findall(
            r"\b(?:location\.href|window\.open|d\.add|addNode|navigate|get|post|fetch|doGetAjaxCall|doPostAjaxCall|axios(?:\.[a-z]+)?|\$\.(?:ajax|get|post))\s*\([^)]*?['\"]([^'\"<>\s]+)['\"]",
            text,
        )
        for r in nav_calls:
            norm = self._normalize_route(r, context_url)
            if norm:
                seen_routes.add(norm)

    async def _mine_scripts_and_sourcemaps(
        self,
        script_urls: List[str],
        result: SPACrawlResult,
        seen_routes: Set[str],
        seen_api_urls: Set[str],
    ) -> None:
        """
        Inspect frontend JavaScript bundles for source maps (.map) and extract
        hidden component paths, admin routes, and backend API contracts.
        """
        for s_url in script_urls:
            # Only inspect in-scope scripts
            if not s_url.startswith(self.origin):
                continue

            # Candidate source map URLs
            map_candidates = [f"{s_url}.map"]
            try:
                js_content = await asyncio.to_thread(self._http_get_text, s_url)
                if not js_content:
                    continue

                # 1. Regex search for inline sourceMappingURL
                map_match = re.search(r"//#\s*sourceMappingURL=([^\s]+)", js_content)
                if map_match:
                    map_file = map_match.group(1).strip()
                    if not map_file.startswith("http"):
                        map_url = urllib.parse.urljoin(s_url, map_file)
                    else:
                        map_url = map_file
                    if map_url not in map_candidates:
                        map_candidates.insert(0, map_url)

                # 2. Extract API endpoints directly from JS bundle text
                self._extract_routes_from_text(js_content, seen_routes, seen_api_urls, result, context_url=s_url, script_source=s_url)

                # 3. Test for exposed Source Map (.js.map)
                for map_url in map_candidates:
                    map_json_str = await asyncio.to_thread(self._http_get_text, map_url, timeout=6)
                    if not map_json_str or "sources" not in map_json_str:
                        continue

                    try:
                        map_data = json.loads(map_json_str)
                        sources = map_data.get("sources", [])
                        sources_content = map_data.get("sourcesContent", [])
                        if sources:
                            uncovered_sources = []
                            uncovered_admin_routes = []
                            uncovered_secrets = []
                            from tools.sourcemap_analyzer import SourcemapAnalyzer

                            for idx, src_path in enumerate(sources):
                                uncovered_sources.append(src_path)
                                src_code = sources_content[idx] if idx < len(sources_content) else None
                                if src_code:
                                    # Deep secret and credential extraction with false positive suppression
                                    sec_hits = SourcemapAnalyzer.scan_source_text(src_code, source_filename=src_path)
                                    if sec_hits:
                                        uncovered_secrets.extend(sec_hits[:10])

                                    # If source is a routing module/definition, parse its code for all defined routes
                                    if any(r_ind in src_path.lower() for r_ind in ("routing", "routes", "router")):
                                        self._extract_routes_from_text(src_code, seen_routes, seen_api_urls, result, context_url=s_url)

                                # Detect hidden admin/internal component routes
                                if any(term in src_path.lower() for term in ("admin", "internal", "metric", "debug", "dashboard", "manage", "report", "config", "score", "board", "user", "setting", "panel")) or (
                                    src_path.endswith((".component.ts", ".vue", ".jsx", ".tsx")) and "node_modules" not in src_path and "/test" not in src_path
                                ):
                                    clean_name = src_path.split("/")[-1].replace(".component.ts", "").replace(".vue", "").replace(".jsx", "").replace(".tsx", "")
                                    candidate_route = f"{self.origin}/#/{clean_name}"
                                    seen_routes.add(candidate_route)
                                    uncovered_admin_routes.append(candidate_route)

                            finding = {
                                "map_url": map_url,
                                "script_url": s_url,
                                "sources_count": len(sources),
                                "sample_sources": sources[:15],
                                "uncovered_routes": uncovered_admin_routes,
                                "secrets_extracted": uncovered_secrets[:25],
                            }
                            result.sourcemap_findings.append(finding)
                            logger.info(f"[+] [SourceMap Hunter] Found exposed sourcemap at {map_url} with {len(sources)} source files!")
                            break  # Found working map for this script
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f"[SPACrawler] Script analysis error on {s_url}: {e}")

    def _http_get_text(self, url: str, timeout: int = 5) -> str:
        """Synchronous HTTP GET with headers and SSL verification bypass for lab targets."""
        try:
            import ssl
            ctx = ssl._create_unverified_context()
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0", **self.headers}
            )
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                if resp.status == 200:
                    return resp.read().decode("utf-8", errors="ignore")
        except Exception:
            pass
        return ""

    def _normalize_route(self, raw_path: str, context_url: Optional[str] = None) -> Optional[str]:
        """Convert relative path, dynamic link, or SPA hash to a fully qualified in-scope URL."""
        if not raw_path:
            return None
        raw_path = raw_path.strip()

        # Reject common non-navigational pseudo protocols and empty hashes
        low = raw_path.lower()
        if low in ("#", "javascript:;", "javascript:void(0);", "javascript:void(0)"):
            return None
        if low.startswith(("mailto:", "tel:", "data:", "sms:", "callto:", "android-app:", "ios-app:")):
            return None

        # Extract embedded paths from javascript: pseudo-URLs (e.g. javascript:makeParam('attack?Screen=...'))
        if low.startswith("javascript:"):
            js_route = re.search(r"['\"]([^'\"]+(?:\?[^'\"]+|/[^'\"]+))['\"]", raw_path)
            if js_route:
                raw_path = js_route.group(1).strip()
            else:
                return None

        # Determine reference base URL for urljoin
        if context_url:
            base_ref = context_url
        else:
            base_ref = self.base_url + ("/" if not self.base_url.endswith("/") else "")

        try:
            resolved = urllib.parse.urljoin(base_ref, raw_path)
        except Exception:
            return None

        # Handle SPA hash route edge cases: e.g. base_url + "#/route"
        if raw_path.startswith("#/"):
            resolved = f"{self.origin}/{raw_path.lstrip('/')}"
        elif "#/" in resolved:
            # If resolved URL has a hash fragment but path has a transient subroute (e.g. /about#/login or /chatbot#/contact)
            # resolve back to canonical application base path
            p_res = urllib.parse.urlparse(resolved)
            if p_res.fragment.startswith("/"):
                base_p = urllib.parse.urlparse(self.base_url).path.rstrip("/")
                resolved = f"{p_res.scheme}://{p_res.netloc}{base_p}/#{p_res.fragment}"

        # Scope verification: strictly ensure resolved URL belongs to the target origin
        if resolved.startswith(self.origin):
            return resolved
        return None

    async def _fallback_http_crawl(self, result: SPACrawlResult) -> SPACrawlResult:
        """
        Graceful fallback when headless browser is unavailable:
        Fetches HTML via standard HTTP and mines scripts, links, frames, and forms.
        """
        html = await asyncio.to_thread(self._http_get_text, self.base_url)
        if not html:
            return result

        # Extract title
        title_match = re.search(r"<title>(.*?)</title>", html, re.I)
        if title_match:
            result.page_title = title_match.group(1).strip()

        seen_routes = set([self.base_url])
        seen_api_urls = set()

        # Extract links (a href)
        links = re.findall(r"href=['\"]([^'\"]+)['\"]", html, re.I)
        # Extract frames & iframes
        frame_srcs = re.findall(r"<(?:frame|iframe)[^>]+src=['\"]([^'\"]+)['\"]", html, re.I)
        links.extend(frame_srcs)

        for l in links:
            norm = self._normalize_route(l, context_url=self.base_url)
            if norm:
                seen_routes.add(norm)

        # Extract form actions
        form_actions = re.findall(r"<form[^>]+action=['\"]([^'\"]*)['\"]", html, re.I)
        for act in form_actions:
            if act:
                norm = self._normalize_route(act, context_url=self.base_url)
                if norm:
                    seen_routes.add(norm)

        # Extract external scripts
        scripts = re.findall(r"<script[^>]+src=['\"]([^'\"]+)['\"]", html, re.I)
        script_urls = [self._normalize_route(s, context_url=self.base_url) for s in scripts if self._normalize_route(s, context_url=self.base_url)]

        # Extract inline scripts
        inline_scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.I | re.S)
        for sc in inline_scripts:
            self._extract_routes_from_text(sc, seen_routes, seen_api_urls, result, context_url=self.base_url)

        # Mine external scripts and sourcemaps
        await self._mine_scripts_and_sourcemaps(script_urls, result, seen_routes, seen_api_urls)
        result.discovered_routes = sorted(list(seen_routes))
        return result


def crawl_spa(base_url: str, timeout_seconds: int = 15, max_interactions: int = 20) -> SPACrawlResult:
    """
    Synchronous helper to run the SPACrawler.
    """
    crawler = SPACrawler(base_url=base_url, timeout_seconds=timeout_seconds, max_interactions=max_interactions)
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, crawler.crawl_async()).result()
        return loop.run_until_complete(crawler.crawl_async())
    except Exception:
        return asyncio.run(crawler.crawl_async())
