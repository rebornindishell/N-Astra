import asyncio
import logging
import os
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.browsergym")


class FormExecutionDict(dict):
    """
    Backwards-compatible dictionary representing form execution outcome.
    Evaluates to True in boolean expressions if execution succeeded without unhandled exception.
    """
    def __bool__(self):
        return bool(self.get("success", False))


class BrowserGymAdapter:
    """
    Standardized Perception & Execution Sandbox Adapter.
    Extracts structured Accessibility Trees (AXTree) and numbered interactive elements (Set-of-Marks),
    intercepts background API transactions, and provides clean action primitives.
    """

    def __init__(
        self,
        base_url: str,
        headless: bool = True,
        headers: Optional[Dict[str, str]] = None,
        timeout_ms: int = 15000,
        cdp_url: Optional[str] = None,
        proxy_url: Optional[str] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.headless = headless
        self.headers = dict(headers or {})
        self.timeout_ms = timeout_ms
        self.cdp_url = cdp_url
        from config import config
        self.proxy_url = proxy_url or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        if self.proxy_url:
            self.proxy_url = self.proxy_url.strip()
            if not (self.proxy_url.startswith("http://") or self.proxy_url.startswith("https://") or self.proxy_url.startswith("socks5://")):
                self.proxy_url = f"http://{self.proxy_url}"
        self.playwright = None
        self.browser = None
        self.context = None
        self.page = None
        self.captured_network_calls: List[Dict[str, Any]] = []
        self.human_actions: List[Dict[str, Any]] = []
        self.blocked_capabilities: List[Dict[str, Any]] = []
        self._handover_event = asyncio.Event()
        self.last_cookie_header: str = ""
        self._probe_file_path: Optional[str] = None

    def _get_or_create_probe_file(self) -> str:
        """Returns the absolute path to a persistent probe file for browser file inputs."""
        if not self._probe_file_path or not os.path.exists(self._probe_file_path):
            import tempfile
            tf = tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt")
            tf.write("nastra_test_audit_probe\n")
            tf.flush()
            tf.close()
            self._probe_file_path = tf.name
        return self._probe_file_path

    def record_browser_capability_block(self, capability: str, reason: str = "UNSUPPORTED_BROWSER_CAPABILITY"):
        """Records an unsupported or blocked browser capability for formal frontier tracking."""
        import time
        self.blocked_capabilities.append({
            "capability": capability,
            "reason": reason,
            "timestamp": time.time(),
        })
        logger.info(f"[BrowserGymAdapter] Recorded capability block: {capability} -> {reason}")

    async def initialize(self):
        """Initializes Chromium browser (or connects over CDP) and attaches traffic interceptor."""
        from core.stealth_browser import (
            async_playwright,
            get_stealth_browser_args,
            get_stealth_context_options,
            inject_stealth_scripts,
        )
        self.playwright = await async_playwright().start()

        if self.cdp_url:
            logger.info(f"[BrowserGymAdapter] Attaching over CDP to existing browser instance: {self.cdp_url}")
            self.browser = await self.playwright.chromium.connect_over_cdp(self.cdp_url)
            contexts = self.browser.contexts
            if contexts:
                self.context = contexts[0]
                pages = self.context.pages
                self.page = pages[0] if pages else await self.context.new_page()
            else:
                self.context = await self.browser.new_context()
                self.page = await self.context.new_page()
        else:
            launch_args = get_stealth_browser_args(proxy_url=self.proxy_url)
            launch_kwargs = {
                "headless": self.headless,
                "args": launch_args,
            }
            if self.proxy_url:
                launch_kwargs["proxy"] = {"server": self.proxy_url}
                logger.info(f"[BrowserGymAdapter] Routing browser through proxy: {self.proxy_url}")

            self.browser = await self.playwright.chromium.launch(**launch_kwargs)
            context_kwargs = get_stealth_context_options(proxy_url=self.proxy_url)
            if self.headers:
                headers_no_cookie = {k: v for k, v in self.headers.items() if k.lower() != "cookie"}
                if headers_no_cookie:
                    context_kwargs["extra_http_headers"] = headers_no_cookie

            self.context = await self.browser.new_context(**context_kwargs)

            # Inject direct session cookies into Playwright cookie storage
            if self.headers and "Cookie" in self.headers:
                cookie_str = self.headers["Cookie"]
                cookies_to_add = []
                for item in cookie_str.split(";"):
                    if "=" in item:
                        ck, cv = item.split("=", 1)
                        cookies_to_add.append({
                            "name": ck.strip(),
                            "value": cv.strip(),
                            "url": self.base_url,
                        })
                if cookies_to_add:
                    try:
                        await self.context.add_cookies(cookies_to_add)
                        logger.info(f"[BrowserGymAdapter] Injected initial session cookies: {[c['name'] for c in cookies_to_add]}")
                    except Exception as ce:
                        logger.warning(f"[BrowserGymAdapter] Cookie injection notice: {ce}")

            self.page = await self.context.new_page()
            await inject_stealth_scripts(self.page)
            self.page.on("dialog", lambda dialog: asyncio.create_task(dialog.accept()))

        # Stream background XHR / Fetch API interactions for Scalpel analysis
        async def handle_response(response):
            try:
                req = response.request
                res_type = req.resource_type
                if req.method in ("POST", "PUT", "PATCH", "DELETE") or res_type in ("xhr", "fetch", "document") or any(api_k in req.url.lower() for api_k in ("/api/", "/rest/", "/graphql", "/ajax")):
                    body_sample = ""
                    try:
                        b_bytes = await response.body()
                        body_sample = b_bytes[:4000].decode("utf-8", errors="ignore")
                    except Exception:
                        pass
                    
                    tx = {
                        "url": req.url,
                        "method": req.method,
                        "post_data": req.post_data or "",
                        "headers": req.headers,
                        "response_headers": getattr(response, "headers", {}) or {},
                        "status": response.status,
                        "response_body": body_sample,
                    }
                    self.captured_network_calls.append(tx)
            except Exception as e:
                logger.debug(f"[BrowserGymAdapter] Interception notice: {e}")

        # Attach traffic interception across all pages and tabs in this context
        self.context.on("response", handle_response)
        self.context.on("page", lambda p: setattr(self, "page", p))
        logger.info(f"[BrowserGymAdapter] Initialized browser sandbox for {self.base_url}")

    async def navigate(self, url: str) -> bool:
        """Navigates to URL and waits for network idle or DOM stabilization."""
        # Defensive guard: reject navigation to API/HTTP operations, unrendered templates, or out-of-scope targets
        try:
            from .normalizer import EndpointNormalizer
            if EndpointNormalizer.is_api_endpoint(url):
                logger.warning(f"[BrowserGymAdapter 🛡️] Blocked illegal browser navigation to API endpoint: {url}")
                return False
            if EndpointNormalizer.is_unrendered_template_route(url):
                logger.warning(f"[BrowserGymAdapter 🛡️] Blocked navigation to unrendered template route: {url}")
                return False
            if self.base_url and not EndpointNormalizer.is_in_scope(url, self.base_url):
                logger.warning(f"[BrowserGymAdapter 🛡️] Blocked out-of-scope browser navigation to external host: {url}")
                return False
        except Exception as ge:
            logger.debug(f"[BrowserGymAdapter] Navigation guard check notice: {ge}")

        if not self.page:
            await self.initialize()
        try:
            await self.page.goto(url, timeout=self.timeout_ms, wait_until="domcontentloaded")
            try:
                await self.page.wait_for_load_state("networkidle", timeout=3000)
            except Exception:
                pass

            # If redirected out-of-scope (e.g. open redirect to third party), recover immediately
            if self.page and self.page.url and self.base_url and not EndpointNormalizer.is_in_scope(self.page.url, self.base_url):
                logger.warning(f"[BrowserGymAdapter 🛡️] Redirected out-of-scope to {self.page.url}, restoring to base URL: {self.base_url}")
                await self.page.goto(self.base_url, timeout=self.timeout_ms, wait_until="domcontentloaded")
                return False

            # Automatically dismiss overlays (e.g. SPAs, cookie banners, welcome dialogs)
            await self.dismiss_modal()
            return True
        except Exception as e:
            logger.warning(f"[BrowserGymAdapter] Navigation warning for {url}: {e}")
            if self.page and self.page.url and self.page.url not in ("about:blank", ""):
                return True
            return False

    async def ensure_page_active(self, url_to_restore: Optional[str] = None) -> bool:
        """
        Ensures that self.page is alive and active.
        If the page or browser was closed by the user at handover, re-initializes
        the browser, restores authenticated cookies, and navigates back to url_to_restore.
        """
        try:
            if self.page and not self.page.is_closed():
                return True
        except Exception:
            pass

        logger.info("[BrowserGymAdapter] Re-activating browser sandbox for autonomous exploration...")
        saved_cookies = []
        try:
            if self.context:
                saved_cookies = await self.context.cookies()
        except Exception:
            pass

        try:
            await self.initialize()
            if saved_cookies and self.context:
                try:
                    await self.context.add_cookies(saved_cookies)
                except Exception:
                    pass
            target = url_to_restore or self.base_url
            if target:
                await self.navigate(target)
            return True
        except Exception as e:
            logger.warning(f"[BrowserGymAdapter] Re-activation failed: {e}")
            return False

    async def get_cookie_header(self) -> str:
        """
        Returns active browser session cookies formatted as a 'Cookie' header string.
        Strictly scopes cookies to the target application's origin to prevent third-party
        tracking cookie leakage (e.g. GitHub, analytics, CDNs) into target audit requests.
        """
        if not self.context:
            return self.last_cookie_header
        try:
            parsed_base = urllib.parse.urlparse(self.base_url)
            base_host = (parsed_base.hostname or "").lower()
            try:
                cookies = await self.context.cookies([self.base_url])
            except Exception:
                cookies = await self.context.cookies()

            scoped_cookies = []
            for c in cookies:
                c_name = c.get("name")
                c_val = c.get("value")
                if not c_name or c_val is None:
                    continue
                c_domain = (c.get("domain") or "").lstrip(".").lower()
                # If cookie has no domain or domain matches base_host
                if not base_host or not c_domain or c_domain == base_host or base_host.endswith(f".{c_domain}"):
                    scoped_cookies.append(f"{c_name}={c_val}")

            hdr = "; ".join(scoped_cookies)
            if hdr:
                self.last_cookie_header = hdr
            return hdr or self.last_cookie_header
        except Exception:
            return self.last_cookie_header

    async def activate_canvas_semantics(self) -> bool:
        """
        Activates accessibility semantics tree for Flutter Web, CanvasKit, and WebAssembly UIs.
        In Flutter Web, clicking the hidden semantics placeholder triggers Flutter engine
        to mount the DOM semantics tree (<flt-semantics-host>), making interactive canvas controls
        accessible to BrowserGym and Set-of-Marks perception.
        """
        if not self.page or self.page.is_closed():
            return False
        try:
            from core.browser.accessibility_agent import AccessibilityAgent
            return await AccessibilityAgent.activate_canvas_semantics(self.page)
        except Exception as e:
            logger.debug(f"[BrowserGymAdapter] Canvas semantics activation notice: {e}")
            return False

    async def get_interactive_axtree(self) -> List[Dict[str, Any]]:
        """
        Extracts clean, numbered interactive elements (Accessibility Tree / Set-of-Marks)
        without dumping 100k raw HTML tokens.
        """
        if not self.page or self.page.is_closed():
            active = await self.ensure_page_active()
            if not active:
                return []

        if self.page and self.page.url and ("chrome-error://" in self.page.url or not self.page.url.startswith(("http://", "https://"))):
            logger.warning(f"[BrowserGymAdapter] Current page URL is invalid ({self.page.url}), recovering to base URL: {self.base_url}")
            await self.navigate(self.base_url)

        # Activate Canvas / Flutter Web accessibility semantics tree if present
        await self.activate_canvas_semantics()

        # JavaScript evaluation returning numbered interactive controls
        js_script = """
        () => {
            const elements = [];
            let markId = 1;
            const selectors = [
                'button', 'a[href]', 'input', 'select', 'textarea',
                '[role="button"]', '[role="link"]', '[role="tab"]',
                '[role="menuitem"]', '[tabindex="0"]', '[role="treeitem"]',
                '[role="option"]', '[role="switch"]', '[role="checkbox"]',
                '[data-testid]', '.ant-btn', '.btn', '[onclick]', '[aria-expanded]',
                '[role="text-field"]', 'flt-semantics[role]', 'flt-semantics[aria-label]'
            ];

            // Collect nodes from light DOM and open shadow roots (e.g. Flutter Web <flutter-view> / <flt-glass-pane>)
            function collectCandidateNodes(root) {
                let collected = Array.from(root.querySelectorAll(selectors.join(',')));
                const allNodes = root.querySelectorAll('*');
                for (const el of allNodes) {
                    if (el.shadowRoot) {
                        collected = collected.concat(collectCandidateNodes(el.shadowRoot));
                    }
                }
                return collected;
            }

            const candidateNodes = collectCandidateNodes(document);
            
            // Also find clickable styled divs/spans
            const allElements = document.querySelectorAll('div, span, li, tr');
            for (let i = 0; i < Math.min(allElements.length, 300); i++) {
                const el = allElements[i];
                if (el.onclick || window.getComputedStyle(el).cursor === 'pointer') {
                    if (!candidateNodes.includes(el)) {
                        candidateNodes.push(el);
                    }
                }
            }

            for (const node of candidateNodes) {
                // Ignore invisible elements
                const rect = node.getBoundingClientRect();
                const style = window.getComputedStyle(node);
                if (rect.width === 0 || rect.height === 0 || style.display === 'none' || style.visibility === 'hidden') {
                    continue;
                }
                
                const tag = node.tagName.toLowerCase();
                let text = (node.innerText || node.value || node.placeholder || node.getAttribute('aria-label') || node.getAttribute('title') || '').trim();
                if (!text && tag === 'flt-semantics') {
                    const childInp = node.querySelector('input, textarea');
                    if (childInp) {
                        text = (childInp.getAttribute('aria-label') || childInp.placeholder || childInp.value || childInp.name || '').trim();
                    }
                }

                let role = node.getAttribute('role') || tag;
                if (role === 'text-field') role = 'input';
                if (tag === 'flt-semantics' && !node.getAttribute('role')) {
                    role = node.querySelector('input, textarea') ? 'input' : 'button';
                }

                const type = node.getAttribute('type') || '';
                const name = node.getAttribute('name') || node.id || '';
                const href = node.getAttribute('href') || '';
                
                // Tag enclosing form or modal container
                const formAncestor = node.closest('form, [role="dialog"], .modal, .ant-modal, .chakra-modal');
                let formId = '';
                let isInModal = false;
                if (formAncestor) {
                    if (!formAncestor.getAttribute('data-form-box-id')) {
                        formAncestor.setAttribute('data-form-box-id', 'container_' + markId);
                    }
                    formId = formAncestor.getAttribute('data-form-box-id');
                    isInModal = formAncestor.matches('[role="dialog"], .modal, .ant-modal, .chakra-modal, [aria-modal="true"]');
                }

                // Assign temporary visual marker for grounding
                node.setAttribute('data-som-id', String(markId));
                
                let optionsList = [];
                if (tag === 'select') {
                    optionsList = Array.from(node.querySelectorAll('option')).map(o => o.value || o.textContent.trim()).filter(Boolean).slice(0, 50);
                }

                elements.push({
                    som_id: markId,
                    tag: tag,
                    role: role,
                    type: type,
                    name: name,
                    text: text.slice(0, 100),
                    href: href,
                    form_id: formId,
                    in_modal: isInModal,
                    disabled: node.disabled || false,
                    options: optionsList
                });
                markId++;
                if (markId > 250) break; // Extended capacity for complex enterprise dashboards
            }
            return elements;
        }
        """
        try:
            return await self.page.evaluate(js_script)
        except Exception as e:
            logger.warning(f"[BrowserGymAdapter] Error extracting AXTree: {e}")
            return []

    async def go_back(self) -> bool:
        """Navigates back to the previous page in history."""
        if not self.page:
            return False
        try:
            await self.page.go_back(timeout=self.timeout_ms)
            await self.page.wait_for_timeout(1000)
            return True
        except Exception:
            return False

    async def dismiss_modal(self) -> bool:
        """Dismisses dialogs, overlays, cookie banners, and welcome popups using OverlayManager."""
        if not self.page:
            return False
        dismissed = False
        try:
            from core.browser.overlay_manager import OverlayManager
            if await OverlayManager.dismiss_overlays_if_present(self.page):
                dismissed = True
        except Exception:
            pass

        dismiss_selectors = [
            "button:has-text('Dismiss')",
            "[aria-label*='dismiss' i]",
            "[aria-label*='close' i]",
            "[aria-label*='cookie' i]",
            "a.cc-btn",
            "button.close-dialog",
            "[aria-label='Close']",
            ".modal .close",
            ".ant-modal-close",
            "button:has-text('Accept')",
            "button:has-text('Got it')",
            "button:has-text('Cancel')",
            "button:has-text('Close')",
        ]
        for sel in dismiss_selectors:
            try:
                btn = self.page.locator(sel).first
                if await btn.count() > 0 and await btn.is_visible():
                    await btn.click(timeout=800)
                    await self.page.wait_for_timeout(300)
                    dismissed = True
            except Exception:
                pass

        try:
            await self.page.keyboard.press("Escape")
        except Exception:
            pass

        return dismissed

    async def is_modal_open(self) -> bool:
        """Checks if a modal dialog, drawer, or backdrop overlay is currently mounted and visible."""
        if not self.page:
            return False
        try:
            return await self.page.evaluate("""() => {
                const modals = document.querySelectorAll('[role="dialog"], .modal, .ant-modal, .chakra-modal, [aria-modal="true"], .cdk-overlay-container .mat-dialog-container');
                for (const m of modals) {
                    const style = window.getComputedStyle(m);
                    const rect = m.getBoundingClientRect();
                    if (style.display !== 'none' && style.visibility !== 'hidden' && style.opacity !== '0' && rect.width > 0 && rect.height > 0) {
                        return true;
                    }
                }
                return false;
            }""")
        except Exception:
            return False

    async def setup_hybrid_interaction_hud(self):
        """
        Injects the in-browser floating control widget and human event watcher.
        Enables live observation of user clicks, form entries, and handover signaling.
        """
        if not self.page:
            return

        self.is_demonstration_active = True

        async def on_user_action(source, act):
            if not getattr(self, "is_demonstration_active", True):
                return
            self.human_actions.append(act)
            logger.info(f"[HybridWatcher] Human Action: {act.get('type')} on {act.get('description', '')}")

        async def on_user_handover(source=None):
            self.is_demonstration_active = False
            logger.info("[HybridWatcher] Human triggered handover to AI via floating HUD.")
            self._handover_event.set()
            if self.page and not self.page.is_closed():
                try:
                    await self.page.evaluate("""
                    () => {
                        const hud = document.getElementById('nastra-hybrid-hud');
                        if (hud) {
                            hud.innerHTML = '<div style=\"font-size:12px; font-weight:700; color:#00ff99; margin-bottom:4px;\">🤖 AI AUDIT IN PROGRESS</div><div style=\"font-size:11px; opacity:0.8;\">Exploring routes & auditing candidates...</div>';
                        }
                    }
                    """)
                except Exception:
                    pass

        # Expose bindings on context or page
        for target in [self.context, self.page]:
            if target:
                try:
                    await target.expose_binding("__nastra_record_action", on_user_action)
                except Exception:
                    pass
                try:
                    await target.expose_binding("__nastra_handover", on_user_handover)
                except Exception:
                    pass

        hud_js = """
        (() => {
            // Persistent event listener setup (only once per window)
            if (!window.__nastraListenersAttached) {
                window.__nastraListenersAttached = true;
                window.__nastraActionCount = 0;

                document.addEventListener('click', (e) => {
                    const el = e.target.closest('button, a, input[type="submit"], [role="button"]') || e.target;
                    if (el.closest && el.closest('#nastra-hybrid-hud')) return;
                    const desc = (el.innerText || el.value || el.name || el.tagName || '').trim().slice(0, 50);
                    window.__nastraActionCount = (window.__nastraActionCount || 0) + 1;
                    updateHudActionCount();
                    const data = {
                        type: 'click',
                        tag: (el.tagName || '').toLowerCase(),
                        description: desc || 'Click element',
                        url: window.location.href,
                        timestamp: Date.now()
                    };
                    if (window.__nastra_record_action) {
                        try { window.__nastra_record_action(data); } catch(err){}
                    }
                }, true);

                document.addEventListener('change', (e) => {
                    const el = e.target;
                    if (el.closest && el.closest('#nastra-hybrid-hud')) return;
                    const name = el.name || el.id || el.placeholder || 'field';
                    const val = el.type === 'password' ? '********' : String(el.value || '').slice(0, 50);
                    window.__nastraActionCount = (window.__nastraActionCount || 0) + 1;
                    updateHudActionCount();
                    const data = {
                        type: 'input',
                        tag: (el.tagName || '').toLowerCase(),
                        description: `Input '${name}' = '${val}'`,
                        field_name: name,
                        url: window.location.href,
                        timestamp: Date.now()
                    };
                    if (window.__nastra_record_action) {
                        try { window.__nastra_record_action(data); } catch(err){}
                    }
                }, true);
            }

            function updateHudActionCount() {
                const countSpan = document.getElementById('nastra-hud-action-count');
                if (countSpan) {
                    countSpan.innerText = `${window.__nastraActionCount || 0} actions recorded`;
                }
            }

            function ensureHud() {
                // If HUD already exists and is connected to document, update count and return
                const existing = document.getElementById('nastra-hybrid-hud');
                if (existing && existing.isConnected) {
                    updateHudActionCount();
                    return;
                }

                const target = document.body || document.documentElement;
                if (!target) return;

                const hud = document.createElement('div');
                hud.id = 'nastra-hybrid-hud';
                hud.setAttribute('style', `
                    position: fixed !important;
                    bottom: 24px !important;
                    right: 24px !important;
                    z-index: 2147483647 !important;
                    background: rgba(10, 15, 30, 0.95) !important;
                    backdrop-filter: blur(14px) !important;
                    -webkit-backdrop-filter: blur(14px) !important;
                    border: 1.5px solid #00f0ff !important;
                    border-radius: 14px !important;
                    padding: 12px 20px !important;
                    box-shadow: 0 10px 40px rgba(0, 0, 0, 0.8), 0 0 20px rgba(0, 240, 255, 0.25) !important;
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif !important;
                    color: #f8fafc !important;
                    font-size: 13px !important;
                    display: flex !important;
                    align-items: center !important;
                    gap: 16px !important;
                    pointer-events: auto !important;
                    opacity: 1 !important;
                    visibility: visible !important;
                    user-select: none !important;
                `);

                hud.innerHTML = `
                    <div style="display: flex; align-items: center; gap: 10px;">
                        <span style="display: inline-block; width: 12px; height: 12px; border-radius: 50%;
                                     background: #00f0ff; box-shadow: 0 0 12px #00f0ff;"></span>
                        <div>
                            <div style="font-weight: 700; color: #ffffff; letter-spacing: 0.5px;">N-ASTRA HYBRID MODE</div>
                            <div id="nastra-hud-action-count" style="color: #94a3b8; font-size: 11px;">
                                ${window.__nastraActionCount || 0} actions recorded
                            </div>
                        </div>
                    </div>
                    <button id="nastra-handover-btn" style="
                        background: linear-gradient(135deg, #00f0ff 0%, #0070f3 100%) !important;
                        border: none !important;
                        border-radius: 8px !important;
                        color: #050b14 !important;
                        font-weight: 800 !important;
                        padding: 10px 18px !important;
                        font-size: 13px !important;
                        cursor: pointer !important;
                        display: flex !important;
                        align-items: center !important;
                        gap: 8px !important;
                        box-shadow: 0 4px 15px rgba(0,240,255,0.4) !important;
                        transition: transform 0.15s ease, box-shadow 0.15s ease !important;
                    ">
                        🤖 Handover to AI & Audit
                    </button>
                `;

                target.appendChild(hud);

                const btn = hud.querySelector('#nastra-handover-btn');
                if (btn) {
                    btn.onmouseover = () => { btn.style.transform = 'translateY(-2px)'; };
                    btn.onmouseout = () => { btn.style.transform = 'translateY(0)'; };
                    btn.onclick = (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        btn.innerText = '⏳ AI Taking Over...';
                        btn.style.opacity = '0.7';
                        btn.style.pointerEvents = 'none';
                        window.__NASTRA_HANDOVER_REQUESTED = true;
                        if (window.__nastra_handover) {
                            try { window.__nastra_handover(); } catch(err){}
                        }
                    };
                }
            }

            ensureHud();

            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', ensureHud);
            }
            window.addEventListener('load', ensureHud);
            window.addEventListener('pageshow', ensureHud);

            if (!window.__nastraHudInterval) {
                window.__nastraHudInterval = setInterval(ensureHud, 400);
            }
        })();
        """

        try:
            await self.context.add_init_script(hud_js)
            await self.page.evaluate(hud_js)
        except Exception as e:
            logger.debug(f"[BrowserGymAdapter] Hybrid HUD notice: {e}")

        # Auto re-inject on page navigations
        if not getattr(self, "_hud_nav_listener_attached", False):
            self._hud_nav_listener_attached = True

            async def _reinject(frame_or_page=None):
                try:
                    if self.page:
                        await self.page.evaluate(hud_js)
                except Exception:
                    pass

            self.page.on("framenavigated", lambda f: asyncio.create_task(_reinject(f)))
            self.page.on("load", lambda: asyncio.create_task(_reinject()))

    async def remove_hybrid_interaction_hud(self):
        """Cleans up the floating HUD once AI takeover begins so it does not interfere with DOM observations."""
        if not self.page:
            return
        try:
            await self.page.evaluate("""() => {
                if (window.__nastraHudInterval) {
                    clearInterval(window.__nastraHudInterval);
                    window.__nastraHudInterval = null;
                }
                const el = document.getElementById('nastra-hybrid-hud');
                if (el) el.remove();
            }""")
        except Exception:
            pass

    async def wait_for_human_handover(self, timeout_sec: int = 600) -> bool:
        """
        Waits for the human operator to complete demonstration and signal handover.
        Can be signaled via:
        1. In-browser floating HUD button ('Handover to AI & Audit')
        2. Terminal Enter key
        3. Closing the browser window/tabs
        """
        self._handover_event.clear()

        # Task 1: Non-blocking terminal input watcher
        async def wait_for_cli_enter():
            try:
                import sys
                if not sys.stdin.isatty():
                    return
            except Exception:
                return

            try:
                import sys
                if sys.platform == "win32":
                    import msvcrt
                    try:
                        while msvcrt.kbhit():
                            msvcrt.getch()
                    except Exception:
                        pass
                    while not self._handover_event.is_set():
                        try:
                            if msvcrt.kbhit():
                                ch = msvcrt.getch()
                                if ch in (b"\r", b"\n"):
                                    logger.info("[HybridWatcher] Handover triggered via terminal [ENTER].")
                                    self._handover_event.set()
                                    break
                        except Exception:
                            pass
                        await asyncio.sleep(0.3)
                else:
                    import select
                    while not self._handover_event.is_set():
                        r, _, _ = select.select([sys.stdin], [], [], 0.3)
                        if r:
                            sys.stdin.readline()
                            logger.info("[HybridWatcher] Handover triggered via terminal [ENTER].")
                            self._handover_event.set()
                            break
                        await asyncio.sleep(0.3)
            except Exception as e:
                logger.debug(f"[HybridWatcher] Terminal input notice: {e}")

        # Task 2: Browser lifecycle and HUD button poller
        async def poll_browser_handover():
            await asyncio.sleep(1.0)
            while not self._handover_event.is_set():
                await asyncio.sleep(0.5)
                if not self.browser or not self.browser.is_connected() or not self.context:
                    logger.info("[HybridWatcher] Browser closed by operator. Handover signaled.")
                    self._handover_event.set()
                    break

                try:
                    open_pages = [p for p in self.context.pages if not p.is_closed()]
                    if not open_pages:
                        logger.info("[HybridWatcher] All browser tabs closed by operator. Handover signaled.")
                        self._handover_event.set()
                        break

                    for p in open_pages:
                        is_requested = await p.evaluate("() => Boolean(window.__NASTRA_HANDOVER_REQUESTED)")
                        if is_requested:
                            logger.info("[HybridWatcher] Handover button clicked in browser HUD.")
                            self._handover_event.set()
                            return
                except Exception:
                    pass

        cli_task = asyncio.create_task(wait_for_cli_enter())
        poll_task = asyncio.create_task(poll_browser_handover())

        try:
            await asyncio.wait_for(self._handover_event.wait(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            logger.warning(f"[HybridWatcher] Demonstration timeout reached ({timeout_sec}s). Proceeding to audit.")
            self._handover_event.set()
        finally:
            cli_task.cancel()
            poll_task.cancel()

        # Clean up HUD so it doesn't obstruct AI automation
        await self.remove_hybrid_interaction_hud()

        return self._handover_event.is_set()

    async def execute_action(self, som_id: int, action_type: str, value: Optional[str] = None) -> bool:
        """
        Fara action primitive: Grounded execution on element by its Set-of-Marks ID.
        """
        if not self.page:
            return False

        selector = f"[data-som-id='{som_id}']"
        try:
            loc = self.page.locator(selector)
            if await loc.count() == 0:
                logger.warning(f"[BrowserGymAdapter] Element mark {som_id} not found on page.")
                return False

            try:
                await loc.first.scroll_into_view_if_needed(timeout=2000)
            except Exception:
                pass

            if not self.headless:
                try:
                    await loc.first.evaluate("el => { el.style.outline = '3px solid #ff0055'; el.style.boxShadow = '0 0 10px #ff0055'; }")
                    await self.page.wait_for_timeout(800)
                except Exception:
                    pass

            if action_type == "click":
                try:
                    await loc.first.click(timeout=3000)
                except Exception:
                    # Fallback to dispatch_event with 3s timeout to prevent hanging on stale locators
                    try:
                        await loc.first.dispatch_event("click", timeout=3000)
                    except Exception:
                        return False
            elif action_type == "fill":
                try:
                    tag = await loc.first.evaluate("el => el.tagName.toLowerCase()")
                    itype = await loc.first.evaluate("el => (el.type || '').toLowerCase()")
                except Exception:
                    tag = "input"
                    itype = "text"
                if tag == "select":
                    try:
                        if value and str(value) not in ("", "test_audit"):
                            try:
                                await loc.first.select_option(str(value), timeout=3000)
                            except Exception:
                                await loc.first.select_option(label=str(value), timeout=3000)
                        else:
                            await loc.first.select_option(index=0, timeout=3000)
                    except Exception:
                        pass
                elif itype == "file":
                    # Generic benign text file upload (keep probe file alive on disk for subsequent form submissions)
                    try:
                        probe_path = self._get_or_create_probe_file()
                        await loc.first.set_input_files(probe_path, timeout=5000)
                    except Exception as e:
                        logger.warning(f"[BrowserGymAdapter] File upload failed: {e}")
                        self.record_browser_capability_block("input_file", "UNSUPPORTED_BROWSER_CAPABILITY")
                elif itype in ("submit", "button", "reset", "image") or tag == "button":
                    try:
                        await loc.first.click(timeout=5000)
                    except Exception:
                        pass
                else:
                    target_inp = loc.first
                    try:
                        child_inp = loc.first.locator("input, textarea, [contenteditable='true']").first
                        if await child_inp.count() > 0 and await child_inp.is_visible():
                            target_inp = child_inp
                    except Exception:
                        pass
                    try:
                        await target_inp.fill(value or "test_audit", timeout=5000)
                    except Exception:
                        try:
                            await target_inp.focus()
                            await self.page.keyboard.type(value or "test_audit")
                        except Exception:
                            pass
            elif action_type == "select":
                try:
                    await loc.first.select_option(str(value or ""), timeout=5000)
                except Exception:
                    try:
                        await loc.first.select_option(label=str(value or ""), timeout=3000)
                    except Exception:
                        await loc.first.select_option(index=0, timeout=3000)
            elif action_type == "upload":
                try:
                    probe_path = self._get_or_create_probe_file()
                    await loc.first.set_input_files(probe_path, timeout=5000)
                except Exception as e:
                    logger.warning(f"[BrowserGymAdapter] File upload failed: {e}")
                    self.record_browser_capability_block("upload", "UNSUPPORTED_BROWSER_CAPABILITY")
            elif action_type == "press":
                await loc.first.press(value or "Enter", timeout=5000)

            # Wait for dynamic React/Vue hydration and network settlement
            wait_time = 1500 if not self.headless else 800
            try:
                await self.page.wait_for_timeout(wait_time)
            except Exception:
                pass
            return True
        except Exception as e:
            logger.warning(f"[BrowserGymAdapter] Action '{action_type}' failed on mark {som_id}: {e}")
            return False

    async def execute_compound_form(
        self,
        fields: List[Dict[str, Any]],
        submit_som_id: Optional[int] = None,
    ) -> Any:
        """
        Fills multiple related form inputs atomically, then triggers the submit button.
        Verifies transitions independently:
        - Field population across technical types.
        - Submission activation (button click, Enter key, or requestSubmit).
        - Request generation verification (network calls delta).
        - Client-side validation check (:invalid).
        """
        if not self.page:
            return FormExecutionDict({"success": False, "status": "NO_PAGE", "request_generated": False})

        pre_call_count = len(self.captured_network_calls)
        filled_count = 0

        try:
            # 1. Fill all input fields in the bundle
            for field in fields:
                s_id = field.get("som_id")
                val = field.get("value", "test_audit")
                selector = f"[data-som-id='{s_id}']"
                loc = self.page.locator(selector)
                if await loc.count() > 0 and await loc.first.is_visible():
                    try:
                        await loc.first.scroll_into_view_if_needed(timeout=1500)
                    except Exception:
                        pass
                    if not self.headless:
                        try:
                            await loc.first.evaluate("el => { el.style.outline = '2px solid #00f0ff'; el.style.boxShadow = '0 0 8px #00f0ff'; }")
                            await self.page.wait_for_timeout(300)
                        except Exception:
                            pass
                    try:
                        tag = await loc.first.evaluate("el => el.tagName.toLowerCase()")
                        itype = await loc.first.evaluate("el => (el.type || '').toLowerCase()")
                    except Exception:
                        tag = (field.get("tag") or "").lower()
                        itype = (field.get("type") or "").lower()

                    if tag == "select":
                        try:
                            if val and str(val) not in ("", "test_audit"):
                                try:
                                    await loc.first.select_option(str(val), timeout=3000)
                                except Exception:
                                    await loc.first.select_option(label=str(val), timeout=3000)
                            else:
                                await loc.first.select_option(index=0, timeout=3000)
                            filled_count += 1
                        except Exception:
                            pass
                    elif itype == "file":
                        try:
                            probe_path = self._get_or_create_probe_file()
                            await loc.first.set_input_files(probe_path, timeout=5000)
                            filled_count += 1
                        except Exception as e:
                            logger.warning(f"[BrowserGymAdapter] File input upload failed: {e}")
                            self.record_browser_capability_block("input_file", "UNSUPPORTED_BROWSER_CAPABILITY")
                    elif itype in ("checkbox", "radio"):
                        try:
                            await loc.first.check(timeout=3000)
                            filled_count += 1
                        except Exception:
                            pass
                    elif itype in ("reset", "submit", "button", "image"):
                        continue
                    else:
                        try:
                            await loc.first.fill(str(val), timeout=3000)
                            filled_count += 1
                        except Exception:
                            pass

            # 2. Trigger the submit mechanism
            submit_triggered = False
            submit_method = "none"

            if submit_som_id:
                sub_selector = f"[data-som-id='{submit_som_id}']"
                sub_loc = self.page.locator(sub_selector)
                if await sub_loc.count() > 0:
                    is_disabled = await sub_loc.first.is_disabled()
                    if is_disabled:
                        submit_method = "disabled_button"
                    else:
                        if not self.headless:
                            try:
                                await sub_loc.first.evaluate("el => { el.style.outline = '3px solid #ff0055'; el.style.boxShadow = '0 0 10px #ff0055'; }")
                                await self.page.wait_for_timeout(400)
                            except Exception:
                                pass
                        try:
                            await sub_loc.first.click(timeout=4000)
                            submit_triggered = True
                            submit_method = "button_click"
                        except Exception:
                            try:
                                await sub_loc.first.dispatch_event("click")
                                submit_triggered = True
                                submit_method = "button_dispatch_event"
                            except Exception:
                                pass

            # Fallback 1: Press Enter on the last filled text input if button click did not trigger or missing
            if not submit_triggered and fields:
                last_s_id = fields[-1].get("som_id")
                if last_s_id:
                    last_loc = self.page.locator(f"[data-som-id='{last_s_id}']")
                    if await last_loc.count() > 0:
                        try:
                            await last_loc.first.press("Enter", timeout=2500)
                            submit_triggered = True
                            submit_method = "enter_press"
                        except Exception:
                            pass

            # Fallback 2: JavaScript requestSubmit on parent form
            if not submit_triggered and fields:
                first_s_id = fields[0].get("som_id")
                if first_s_id:
                    first_loc = self.page.locator(f"[data-som-id='{first_s_id}']")
                    if await first_loc.count() > 0:
                        try:
                            await first_loc.first.evaluate("el => { const f = el.closest('form'); if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); } }")
                            submit_triggered = True
                            submit_method = "request_submit"
                        except Exception:
                            pass

            wait_time = 2000 if not self.headless else 1000
            try:
                await self.page.wait_for_timeout(wait_time)
            except Exception:
                pass

            # 3. Verify Request Generation Transition
            post_calls = len(self.captured_network_calls)
            new_requests = post_calls - pre_call_count
            request_generated = new_requests > 0

            # 4. Check for client-side validation errors
            val_error = None
            try:
                inv_count = await self.page.locator(":invalid").count()
                if inv_count > 0:
                    val_error = f"HTML5 validation failed on {inv_count} element(s)"
            except Exception:
                pass

            status_val = "SUBMITTED" if request_generated else ("VALIDATION_ERROR" if val_error else ("DISABLED_BUTTON" if submit_method == "disabled_button" else "NO_REQUEST"))

            return FormExecutionDict({
                "success": True,
                "fields_filled": filled_count,
                "submit_triggered": submit_triggered,
                "submit_method_used": submit_method,
                "request_generated": request_generated,
                "new_requests_count": new_requests,
                "validation_error": val_error,
                "status": status_val,
            })
        except Exception as e:
            logger.warning(f"[BrowserGymAdapter] Compound form execution error: {e}")
            return FormExecutionDict({"success": False, "status": "ERROR", "request_generated": False, "error": str(e)})

    async def get_current_state(self) -> Dict[str, Any]:
        """Returns the current state snapshot: URL, Title, Meta Description, H1, and Cookies."""
        if not self.page or self.page.is_closed():
            await self.ensure_page_active()
        if not self.page:
            return {"url": self.base_url, "title": "", "meta_description": "", "h1": "", "text_sample": "", "cookies": []}
        try:
            curr_url = self.page.url or ""
            if "chrome-error://" in curr_url or (curr_url and not curr_url.startswith(("http://", "https://")) and curr_url != "about:blank"):
                logger.warning(f"[BrowserGymAdapter] Detected invalid/browser error page ({curr_url}), attempting recovery to base URL: {self.base_url}")
                await self.navigate(self.base_url)
                curr_url = self.page.url or self.base_url

            meta_desc = await self.page.evaluate("() => document.querySelector('meta[name=\"description\"]')?.content || ''")
            h1_text = await self.page.evaluate("() => document.querySelector('h1')?.innerText || ''")
            text_sample = await self.page.evaluate("() => (document.body?.innerText || '').slice(0, 1500)")
            return {
                "url": curr_url,
                "title": await self.page.title(),
                "meta_description": meta_desc.strip(),
                "h1": h1_text.strip(),
                "text_sample": text_sample.strip(),
                "cookies": await self.context.cookies() if self.context else [],
            }
        except Exception:
            return {"url": self.base_url, "title": "", "meta_description": "", "h1": "", "text_sample": "", "cookies": []}

    async def get_cookie_header(self) -> str:
        """Extracts all active cookies formatted as a Cookie header string (name=value; ...)."""
        if not getattr(self, "context", None):
            return ""
        try:
            cookies = await self.context.cookies()
            return "; ".join([f"{c['name']}={c['value']}" for c in cookies if "name" in c and "value" in c])
        except Exception:
            return ""

    async def close(self):
        """Clean teardown of browser resources and temporary files."""
        probe_path = getattr(self, "_probe_file_path", None)
        if probe_path:
            try:
                if os.path.exists(probe_path):
                    os.remove(probe_path)
            except Exception:
                pass
            self._probe_file_path = None

        if not getattr(self, "browser", None) and not getattr(self, "context", None) and not getattr(self, "playwright", None):
            return
        try:
            if getattr(self, "context", None):
                await self.context.close()
                self.context = None
            if getattr(self, "browser", None):
                await self.browser.close()
                self.browser = None
            if getattr(self, "playwright", None):
                await self.playwright.stop()
                self.playwright = None
            self.page = None
        except Exception:
            pass
        logger.info("[BrowserGymAdapter] Browser sandbox closed.")
