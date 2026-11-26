"""
Autonomous Browser AI Exploration Engine.
Features:
- Strict Out-of-Scope Enforcement (Playwright Route Guard preventing domain drifting).
- SPA Hash Routing Preservation (supports Angular, React, Vue, Next.js).
- Single-Pass Atomic Form Population & Submission.
- Anti-Logout Session Protection.
- Frontier-Driven Finite Traversal (No infinite browsing loops).
Target-agnostic, proxy-compatible, and runnable via CLI.
"""

import argparse
import hashlib
import inspect
import weakref
import asyncio
import logging
import os
import tempfile
from pathlib import Path
import json
import random
import re
import sys
import time
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
import uuid
import urllib.parse
from urllib.parse import urljoin, urlparse
from pydantic import BaseModel, ConfigDict, Field
from playwright.async_api import async_playwright, BrowserContext, Error as PlaywrightError, Page, Route

try:
    from playwright_stealth import Stealth
except ImportError:
    Stealth = None

from core.browser.accessibility_agent import AccessibilityAgent, ActionCandidate
from core.browser.overlay_manager import OverlayManager
from core.browser.wire_interceptor import WireInterceptor
from core.domain.models import Observation, Operation, SessionIdentity

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ai_asset_discovery.browser_engine")


class NativeDialogResponse(BaseModel):
    """Explicit permission to respond once to an expected native dialog."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    url: str
    kind: Literal["confirm", "prompt"]
    message: str = Field(min_length=1)
    prompt_text: Optional[str] = None


class BrowserExplorationResult(BaseModel):
    """Structured report returned upon completing autonomous browser exploration."""
    model_config = {"arbitrary_types_allowed": True}
    target_url: str
    discovered_operations: List[Operation] = Field(default_factory=list)
    observations: List[Observation] = Field(default_factory=list)
    session_identity: Optional[SessionIdentity] = None
    visited_routes: List[str] = Field(default_factory=list)
    interaction_count: int = 0
    total_elapsed_seconds: float = 0.0
    authenticated_successfully: bool = False
    goal_verified: bool = False
    world_model: Optional[Any] = None
    coverage: Dict[str, Any] = Field(default_factory=dict)
    failed_routes: Dict[str, str] = Field(default_factory=dict)
    blocked_routes: Dict[str, str] = Field(default_factory=dict)
    policy_events: List[Dict[str, Any]] = Field(default_factory=list)
    disposition: str = "completed"
    termination_reason: str = ""
    failure_type: Optional[str] = None


class BrowserEngine:
    """
    Drives autonomous web application exploration, login handling, and API discovery.
    Uses one local-model observation/action loop and evidence-backed execution results.
    """

    # Endpoints to never navigate to (session destruction guard & database reset prevention)
    _LOGOUT_ROUTES = {"logout", "logoff", "signout", "sign_out", "log_out", "exit", "destroy", "deauthenticate", "setup", "reset", "install", "reinstall", "db_reset"}
    _DESTRUCTIVE_ACTIONS = {"delete", "remove", "logout", "logoff", "signout", "sign_out", "cancel", "drop", "wipe", "deactivate", "revoke", "destroy", "deregister", "setup", "reset", "install", "reinstall", "db_reset", "factory reset"}

    def __init__(
        self,
        headless: bool = True,
        proxy_url: Optional[str] = None,
        timeout_ms: int = 15000,
        viewport_width: int = 1280,
        viewport_height: int = 800,
        max_pages_ceiling: int = 0,
        enable_stealth: bool = False,
        allow_destructive: bool = False,
        max_exploration_seconds: Optional[float] = None,
        use_chrome_profile: bool = False,
        chrome_profile_dir: Optional[str] = None,
        world_model: Optional[Any] = None,
        controller: Optional[Any] = None,
        model_role: str = "primary",
        model_name: Optional[str] = None,
        model_options: Optional[Dict[str, Any]] = None,
        browser_only: Optional[bool] = None,
        **kwargs: Any,
    ):
        if model_role not in {"primary", "navigation"}:
            raise ValueError("Browser model_role must be primary or navigation")
        if browser_only is not None and not isinstance(browser_only, bool):
            raise ValueError("browser_only must be a boolean when supplied")
        self.model_role = model_role
        if model_name is not None and (not isinstance(model_name, str) or not model_name.strip()):
            raise ValueError("model_name must be a non-empty installed model identifier")
        self.model_name = model_name
        from core.browser.cognitive_explorer import CognitiveExplorer
        self.model_options = CognitiveExplorer.validate_model_options(model_options)
        self.model_output_tokens = kwargs.get("model_output_tokens")
        if self.model_output_tokens is not None and (
            not isinstance(self.model_output_tokens, int) or self.model_output_tokens <= 0
        ):
            raise ValueError("model_output_tokens must be a positive integer")
        self.headless = headless
        from config import config
        self.proxy_url = proxy_url or getattr(config, "proxy", None) or os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
        if self.proxy_url:
            self.proxy_url = self.proxy_url.strip()
            if not (self.proxy_url.startswith("http://") or self.proxy_url.startswith("https://") or self.proxy_url.startswith("socks5://")):
                self.proxy_url = f"http://{self.proxy_url}"
        self.timeout_ms = timeout_ms
        self.viewport = {"width": viewport_width, "height": viewport_height}
        self.max_pages_ceiling = max_pages_ceiling
        self.enable_stealth = enable_stealth
        self.allow_destructive = allow_destructive
        self.max_exploration_seconds = max_exploration_seconds
        self.use_chrome_profile = use_chrome_profile
        self.chrome_profile_dir = chrome_profile_dir
        self._profile_identities: Dict[Path, Tuple[str, str, str]] = {}
        self.world_model = world_model or kwargs.get("world_model") or (controller.world_model if controller else None)
        self.controller = controller or kwargs.get("controller")
        self.browser_only = browser_only
        self._injected_world_model = self.world_model is not None
        self.browser: Any = None
        self.context: Any = None
        self.page: Any = None
        self._playwright_cm: Any = None
        self._playwright: Any = None
        self._is_runtime_persistent: bool = False
        self.interceptor: Optional[Any] = None
        self.accessibility_agent = AccessibilityAgent()
        self.allow_form_submission = False
        self.authorized_origins = list(kwargs.get("authorized_origins") or [])
        self.output_dir = Path(kwargs["output_dir"]) if kwargs.get("output_dir") else None
        self.failed_routes = {}
        self.blocked_routes = {}
        self.policy_events = []
        self._native_dialog_page = None
        self._native_dialog_responses: Dict[Tuple[str, str, str], NativeDialogResponse] = {}
        self._native_dialog_blocker = ""
        self._stop_scope_forwarding = None
        self._interrupted_api_requests = set()
        self._observed_popups = None
        self._scope_origins = set()
        self._ordered_visited_routes = []
        self._last_explorer = None
        self._partial_browser_coverage = {}
        self._navigation_bindings = {}
        self._pending_redirects = {}
        self._pending_document_redirects = {}
        self._pending_frame_redirects = weakref.WeakKeyDictionary()
        self._frame_keys = weakref.WeakKeyDictionary()
        self._runtime_binding = None
        self._runtime_context_id = None
        self._runtime_credentials = {}
        self._runtime_authenticated = False
        self._attached_runtime_pages = weakref.WeakSet()
        self._managed_runtime_scope = False
        self._session_checkpoint = None
        self._session_recovery_blocked = False
        self._session_recovery_lock = asyncio.Lock()


    @staticmethod
    def _origin(url: str) -> str:
        try:
            parsed = urlparse(url)
            scheme = {"ws": "http", "wss": "https"}.get(parsed.scheme.lower(), parsed.scheme.lower())
            if scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
                return ""
            port = parsed.port
            if port is None:
                port = 443 if scheme == "https" else 80
            hostname = parsed.hostname.lower()
            if ":" in hostname:
                hostname = f"[{hostname}]"
            return f"{scheme}://{hostname}:{port}"
        except ValueError:
            return ""

    async def _navigate(self, page, url: str, *, redirect_source=None, **options):
        """Follow observed same-origin GET redirects on the given page or frame."""
        owner = getattr(page, "page", page)
        context_id = id(owner.context)
        generation = uuid.uuid4().hex
        current = url
        visited = {urllib.parse.urldefrag(redirect_source).url} if redirect_source else set()
        followed_redirects = []
        deadline = time.monotonic() + float(options.get("timeout", self.timeout_ms)) / 1000
        self._navigation_bindings[id(page)] = {
            "generation": generation, "context": context_id, "url": current,
        }
        try:
            for hop in range(9):
                request_url = urllib.parse.urldefrag(current).url
                if request_url in visited:
                    self.blocked_routes[current] = "redirect_cycle"
                    raise RuntimeError("Observed redirect cycle")
                visited.add(request_url)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("Navigation deadline reached")
                binding = self._navigation_bindings.get(id(page))
                if not binding or binding["generation"] != generation:
                    raise RuntimeError("Navigation superseded")
                binding["url"] = current
                self._pending_redirects.pop(id(page), None)
                try:
                    call_options = dict(options)
                    call_options["timeout"] = max(1, min(self.timeout_ms, remaining * 1000))
                    response = None
                    for attempt in range(3):
                        try:
                            response = await page.goto(current, **call_options)
                            break
                        except Exception as goto_err:
                            err_msg = str(goto_err).lower()
                            if ("chromewebdata" in err_msg or "interrupted" in err_msg) and attempt < 2:
                                await asyncio.sleep(0.4 * (attempt + 1))
                                continue
                            raise
                    observed = self._observed_navigation_destination(page, response) if followed_redirects else None
                    if observed:
                        for record in followed_redirects:
                            record["observed_destination"] = observed
                    return response
                except asyncio.CancelledError:
                    raise
                except Exception:
                    record = self._pending_redirects.pop(id(page), None)
                    if not record or record.get("generation") != generation or record.get("context") != context_id:
                        raise
                    if hop >= 8:
                        self.blocked_routes[current] = "redirect_hop_budget"
                        raise RuntimeError("Observed redirect hop budget reached")
                    destination = urljoin(record["source_url"], record["location"])
                    if "#" not in record["location"]:
                        parts = urlparse(destination)
                        destination = urllib.parse.urlunparse(parts._replace(fragment=urlparse(current).fragment))
                    if not self._request_allowed(destination) or self._origin(destination) != self._origin(current):
                        self.blocked_routes[current] = "redirect_not_authorized_for_recovery"
                        raise RuntimeError("Redirect recovery not authorized")
                    record["recovery"] = ("followed_observed_main_get_location" if owner is page
                                          else "followed_observed_frame_get_location")
                    followed_redirects.append(record)
                    self.blocked_routes.pop(record["url"], None)
                    current = destination
                    await asyncio.sleep(0.35)
            raise RuntimeError("Navigation did not reach an observed document")
        finally:
            binding = self._navigation_bindings.get(id(page))
            if binding and binding["generation"] == generation:
                self._navigation_bindings.pop(id(page), None)
                self._pending_redirects.pop(id(page), None)
                self._pending_document_redirects.pop(id(page), None)

    def _resolve_scope_origins(self, origin: str, explicit_origins=None) -> Set[str]:
        origins = {origin}
        scheme = urlparse(origin).scheme
        for value in [*self.authorized_origins, *(explicit_origins or [])]:
            approved = self._origin(value if "://" in value else f"{scheme}://{value}")
            if not approved:
                raise ValueError("Explicit authorization must identify a network origin")
            origins.add(approved)
        return origins

    def _request_allowed(self, url: str) -> bool:
        origin = self._origin(url)
        return bool(origin and origin in self._scope_origins)

    async def _install_context_scope(self, context) -> None:
        forwarding = set()
        closing = False

        async def abort_forwarding(route, *, started=True):
            try:
                await route.abort("aborted")
            except PlaywrightError:
                return
            self.policy_events.append({
                "event": "browser_request_interrupted", "url": route.request.url,
                "method": route.request.method, "reason": "runtime_shutdown",
                "outcome": "unknown" if started else "not_forwarded",
            })

        async def stop_forwarding():
            nonlocal closing
            closing = True
            if forwarding:
                await asyncio.gather(*(abort_forwarding(route) for route in tuple(forwarding)))

        async def guard(route):
            request = route.request
            if closing:
                await abort_forwarding(route, started=False)
                return
            if not self._request_allowed(request.url):
                self.blocked_routes[request.url] = "unauthorized_origin"
                if self.browser_only:
                    self.policy_events.append({
                        "event": "browser_request_scope_blocked", "url": request.url,
                        "method": request.method, "resource_type": request.resource_type,
                        "navigation": request.is_navigation_request(), "reason": "unauthorized_origin",
                    })
                await route.abort("blockedbyclient")
                return
            response = None
            forwarding.add(route)
            try:
                passive_asset = (self.browser_only and request.resource_type in {"image", "font"}
                                 and request.method in {"GET", "HEAD"} and not request.is_navigation_request())
                deadline = time.monotonic() + self.timeout_ms / 1000
                current = request.url
                visited = {current}
                while not closing:
                    # Scope is checked before each new hop. Keep Playwright's
                    # automatic redirect following disabled at the transport.
                    remaining_ms = (deadline - time.monotonic()) * 1000
                    if remaining_ms <= 0:
                        raise asyncio.TimeoutError("Browser request deadline reached")
                    response = await route.fetch(url=current, max_redirects=0, timeout=remaining_ms)
                    if closing:
                        return
                    location = response.headers.get("location")
                    if response.status not in (301, 302, 303, 307, 308) or location is None:
                        await route.fulfill(response=response)
                        return
                    destination = urljoin(response.url, location)
                    destination_parts = urlparse(destination)
                    destination = destination_parts._replace(fragment="").geturl()
                    try:
                        frame = request.frame
                        page = frame.page
                        is_main = request.is_navigation_request() and frame == page.main_frame
                    except Exception:
                        frame = None
                        is_main = False
                    action_token = getattr(self.interceptor, "_action_context_token", None)
                    startup_parent = None
                    inline_link = None
                    if (self.browser_only and frame and not is_main and request.is_navigation_request()
                            and request.method == "GET" and action_token is None and frame.url in {"", "about:blank"}
                            and frame.parent_frame and self._origin(frame.parent_frame.url) == self._origin(request.url)):
                        startup_parent = frame.parent_frame.url
                    is_frame_redirect = False
                    if (self.browser_only and frame and not is_main and request.is_navigation_request()
                            and request.method == "GET"):
                        if action_token and page is self.page and frame.url in {"about:blank", "about:srcdoc"}:
                            observed = (self.interceptor.active_action_context or {}).get("inline_link")
                            if (observed and observed["frame"] == self._frame_key(frame)
                                    and urllib.parse.urldefrag(observed["url"]).url == request.url):
                                inline_link = observed
                        is_frame_redirect = bool(
                            startup_parent or id(frame) in self._navigation_bindings or inline_link
                            or (action_token and self._origin(frame.url) == self._origin(request.url))
                        )
                    if not location.strip():
                        reason = "empty_redirect_location"
                    elif (destination_parts.username is not None or destination_parts.password is not None
                          or not self._request_allowed(destination)):
                        reason = "unauthorized_redirect"
                    elif self._origin(destination) != self._origin(request.url):
                        reason = "unsupported_cross_origin_redirect"
                    elif is_main or is_frame_redirect:
                        # In-scope, same-origin document or frame navigation redirect.
                        # Fulfill the redirect response so Chromium follows in-scope routes cleanly.
                        record = {
                            "url": request.url, "source_url": response.url, "method": request.method,
                            "status": response.status, "location": location, "decision": "scoped_redirect_allowed",
                            "timestamp": time.time(), "created_monotonic": time.monotonic(), "context": id(context),
                        }
                        self.policy_events.append(record)
                        await route.fulfill(response=response)
                        return
                    elif passive_asset:
                        if destination in visited:
                            reason = "asset_redirect_cycle"
                        elif len(visited) >= 9:
                            reason = "asset_redirect_hop_budget"
                        else:
                            reason = "scoped_asset_redirect"
                    else:
                        reason = "unsupported_resource_redirect"
                    record = {
                        "url": request.url, "source_url": response.url, "method": request.method,
                        "status": response.status, "location": location, "decision": reason,
                        "timestamp": time.time(), "created_monotonic": time.monotonic(), "context": id(context),
                    }
                    self.policy_events.append(record)
                    if reason == "scoped_asset_redirect":
                        await response.dispose()
                        response = None
                        current = destination
                        visited.add(current)
                        continue
                    self.blocked_routes[request.url] = reason
                    if reason in {"document_redirect_pending", "frame_redirect_pending"}:
                        navigator = page if is_main else frame
                        binding = self._navigation_bindings.get(id(navigator))
                        record["action_token"] = action_token
                        if is_main:
                            self._pending_document_redirects[id(page)] = record
                        else:
                            record["frame"] = self._frame_key(frame)
                            if inline_link:
                                record["inline_link_document"] = inline_link["document_id"]
                            if startup_parent:
                                record["startup_parent"] = startup_parent
                            if not binding:
                                self._pending_frame_redirects[frame] = record
                        if binding and binding["context"] == id(context) and request.method == "GET":
                            source, expected = urlparse(request.url), urlparse(binding["url"])
                            source_path = source.path.rstrip("/")
                            expected_path = expected.path.rstrip("/")
                            if (source_path, source.query or "") == (expected_path, expected.query or ""):
                                record["generation"] = binding["generation"]
                                self._pending_redirects[id(navigator)] = record
                    await route.abort("blockedbyclient")
                    return
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if not closing:
                    self.failed_routes[request.url] = type(error).__name__
                    try:
                        await route.abort("failed")
                    except PlaywrightError:
                        logger.debug("Could not abort failed browser route")
            finally:
                forwarding.discard(route)
                if response is not None:
                    try:
                        await response.dispose()
                    except Exception:
                        logger.debug("Browser route response cleanup failed")
        await context.route("**/*", guard)
        self._stop_scope_forwarding = stop_forwarding

    async def _settle_action(self, page) -> bool:
        record = self._pending_document_redirects.pop(id(page), None)
        navigator = page
        if not record and self.browser_only:
            candidates = [frame for frame, pending in self._pending_frame_redirects.items()
                          if frame.page == page and not pending.get("startup_parent")]
            if len(candidates) > 1:
                for frame in candidates:
                    pending = self._pending_frame_redirects.pop(frame)
                    self.blocked_routes[pending["url"]] = "ambiguous_frame_redirect"
                return False
            if candidates:
                navigator = candidates[0]
                record = self._pending_frame_redirects.pop(navigator)
                if navigator.is_detached():
                    self.blocked_routes[record["url"]] = "detached_frame_redirect"
                    return False
        if not record:
            return False
        return await self._recover_observed_redirect(page, navigator, record, timeout=self.timeout_ms)

    async def _settle_startup_frame_redirects(self, page):
        deadline = time.monotonic() + self.timeout_ms / 1000
        while not page.is_closed():
            candidates = [(frame, record) for frame, record in self._pending_frame_redirects.items()
                          if frame.page == page and record.get("startup_parent")]
            if not candidates:
                return
            for frame, record in candidates:
                if self._pending_frame_redirects.get(frame) is not record:
                    continue
                self._pending_frame_redirects.pop(frame, None)
                source = record["url"]
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.blocked_routes[source] = "frame_startup_redirect_deadline"
                    continue
                parent = frame.parent_frame
                if (frame.is_detached() or parent is None or parent.url != record["startup_parent"]
                        or frame.url not in {"", "about:blank", "chrome-error://chromewebdata/"}):
                    self.blocked_routes[source] = "superseded_frame_startup_redirect"
                    continue
                try:
                    owner = await asyncio.wait_for(frame.frame_element(), timeout=remaining)
                    try:
                        src = await asyncio.wait_for(owner.evaluate("""element =>
                            element.hasAttribute('srcdoc') || element.hasAttribute('sandbox') ? null : element.src
                        """), timeout=max(.001, deadline - time.monotonic()))
                    finally:
                        await owner.dispose()
                    if src is None:
                        self.blocked_routes[source] = "unsupported_frame_startup_owner"
                        continue
                    if (not src or urllib.parse.urldefrag(src).url != source or frame.is_detached()
                            or parent.url != record["startup_parent"]
                            or frame.url not in {"", "about:blank", "chrome-error://chromewebdata/"}):
                        self.blocked_routes[source] = "superseded_frame_startup_redirect"
                        continue
                    remaining_ms = (deadline - time.monotonic()) * 1000
                    if remaining_ms <= 0:
                        self.blocked_routes[source] = "frame_startup_redirect_deadline"
                        continue
                    recovered = await self._recover_observed_redirect(page, frame, record, timeout=remaining_ms)
                    if recovered:
                        # The recovered document can start its own embedded requests
                        # before the next observation of the parent frame tree.
                        load_budget = min(1000, (deadline - time.monotonic()) * 1000)
                        if load_budget > 0:
                            try:
                                await frame.wait_for_load_state("load", timeout=load_budget)
                            except PlaywrightError:
                                logger.debug("Recovered frame did not settle within its observation window")
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    if self.blocked_routes.get(source) == "frame_redirect_pending":
                        self.blocked_routes[source] = "frame_startup_redirect_failed"
                    logger.debug("Startup frame redirect failed (%s)", type(error).__name__)

    async def _recover_observed_redirect(self, page, navigator, record, *, timeout):
        if record["context"] != id(page.context) or time.monotonic() - record["created_monotonic"] > self.timeout_ms / 1000:
            self.blocked_routes[record["url"]] = "stale_document_redirect"
            return False
        active = getattr(self.interceptor, "_action_context_token", None)
        if record.get("action_token") != active:
            self.blocked_routes[record["url"]] = "superseded_document_redirect"
            return False
        if (inline_document := record.get("inline_link_document")) and navigator.url != "chrome-error://chromewebdata/":
            if (navigator.url not in {"about:blank", "about:srcdoc"}
                    or await navigator.locator("html").get_attribute("data-astra-document", timeout=timeout) != inline_document):
                self.blocked_routes[record["url"]] = "superseded_inline_frame_redirect"
                return False
        # A GET is a new navigation. POST 302/303 may transition to GET; never replay POST 307/308.
        if record["method"] != "GET" and not (record["method"] == "POST" and record["status"] in (302, 303)):
            self.blocked_routes[record["url"]] = "method_preserving_redirect_requires_explicit_workflow"
            return False
        destination = urljoin(record["source_url"], record["location"])
        if not self._request_allowed(destination) or self._origin(destination) != self._origin(record["source_url"]):
            self.blocked_routes[record["url"]] = "unauthorized_redirect"
            return False
        if "#" not in record["location"]:
            destination = urllib.parse.urlunparse(urlparse(destination)._replace(fragment=urlparse(record["source_url"]).fragment))
        try:
            response = await self._navigate(navigator, destination,
                                            redirect_source=record["source_url"] if record["method"] == "GET" else None,
                                            wait_until="domcontentloaded", timeout=timeout)
        except asyncio.CancelledError:
            raise
        except Exception:
            if navigator is not page and self.blocked_routes.get(record["url"]) == "frame_redirect_pending":
                self.blocked_routes[record["url"]] = "frame_redirect_followup_failed"
            raise
        if response and response.status >= 400:
            self.failed_routes[response.url] = f"HTTP {response.status}"
            if navigator is not page:
                self.blocked_routes[record["url"]] = "frame_redirect_destination_failed"
            return False
        record["recovery"] = "followed_observed_location_as_new_get"
        if record["method"] == "GET":
            observed = self._observed_navigation_destination(navigator, response)
            if observed:
                record["observed_destination"] = observed
        if navigator is page or self.blocked_routes.get(record["url"]) == "frame_redirect_pending":
            self.blocked_routes.pop(record["url"], None)
        return True

    def _frame_key(self, frame):
        if frame not in self._frame_keys:
            self._frame_keys[frame] = uuid.uuid4().hex
        return self._frame_keys[frame]

    def _observed_frame_redirects(self, context_id):
        routes = {}
        for event in self.policy_events:
            if event.get("context") != context_id or event.get("decision") != "frame_redirect_pending":
                continue
            key = (event["frame"], event["url"])
            destination = event.get("observed_destination")
            if destination:
                routes[key] = destination
            else:
                routes.pop(key, None)
        return routes

    @staticmethod
    def _observed_navigation_destination(page, response):
        if response and response.ok:
            current = page.url
            if urllib.parse.urldefrag(current).url == urllib.parse.urldefrag(response.url).url:
                return current
        return None

    def _observed_document_redirects(self, context_id):
        routes = {}
        for event in self.policy_events:
            if (event.get("context") != context_id or event.get("method") != "GET"
                    or event.get("decision") != "document_redirect_pending"):
                continue
            destination = event.get("observed_destination")
            if destination:
                routes[event["url"]] = destination
            else:
                routes.pop(event["url"], None)
        return routes

    @classmethod
    def normalize_url(cls, raw_url: str) -> str:
        """Preserve observed router mount, fragment and query values."""
        parsed = urlparse(raw_url)
        query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)))
        return urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", query, parsed.fragment))

    @classmethod
    def get_structural_pattern(cls, raw_url: str) -> str:
        """
        Collapses dynamic values in URLs into structural route templates to prevent pagination/catalog spirals.
        e.g. /category/travel_2/index.html -> /category/travel_{id}/index.html
             /item?id=50141076 -> /item?id={int}
             /user?id=Audiophilip -> /user?id={str}
        """
        try:
            parsed = urlparse(raw_url)
            segments = []
            for seg in parsed.path.split("/"):
                if not seg:
                    continue
                if seg.isdigit():
                    segments.append("{int}")
                elif re.match(r'^[0-9a-fA-F\-]{32,36}$', seg):
                    segments.append("{uuid}")
                elif re.search(r'_\d+', seg):
                    segments.append(re.sub(r'[a-zA-Z0-9\-]+_\d+', '{slug}_{id}', seg))
                else:
                    segments.append(seg)
            norm_path = "/" + "/".join(segments)

            query_sig = ""
            if parsed.query:
                import urllib.parse
                q_keys = sorted([k for k, _ in urllib.parse.parse_qsl(parsed.query)])
                query_sig = "?" + "&".join(q_keys)

            fragment_sig = ""
            if parsed.fragment and (parsed.fragment.startswith("/") or "/" in parsed.fragment):
                frag_segments = []
                for fseg in parsed.fragment.split("/"):
                    if not fseg:
                        continue
                    if fseg.isdigit():
                        frag_segments.append("{int}")
                    else:
                        frag_segments.append(fseg)
                fragment_sig = "#" + "/".join(frag_segments)

            return f"{parsed.netloc}{norm_path}{query_sig}{fragment_sig}"
        except Exception:
            return raw_url

    async def explore(
        self,
        target_url: str,
        credentials: Optional[Dict[str, str]] = None,
        seed_cookies: Optional[Dict[str, str]] = None,
        seed_headers: Optional[Dict[str, str]] = None,
        context_id: str = "default_context",
        storage_state_path: Optional[str] = None,
        save_storage_state_path: Optional[str] = None,
        sso_domains: Optional[List[str]] = None,
        max_actions: Optional[int] = None,
        **kwargs: Any,
    ) -> BrowserExplorationResult:
        """
        Executes finite, scoped exploration across the target application.
        Supports enterprise SSO identity providers, pre-authenticated storage states, and anti-bot stealth.
        """
        run_started = time.monotonic()
        self.failed_routes.clear()
        self.blocked_routes.clear()
        self.policy_events.clear()
        self._ordered_visited_routes = []
        self._last_explorer = None
        self._partial_browser_coverage = {}
        try:
            result = await self._explore_impl(
                target_url=target_url,
                credentials=credentials,
                seed_cookies=seed_cookies,
                seed_headers=seed_headers,
                context_id=context_id,
                storage_state_path=storage_state_path,
                save_storage_state_path=save_storage_state_path,
                sso_domains=sso_domains,
                max_actions=max_actions,
                **kwargs,
            )
        except asyncio.CancelledError:
            if self._last_explorer:
                self._partial_browser_coverage = self._last_explorer.partial_coverage()
            raise
        except Exception as error:
            blocked_target = self.blocked_routes.get(target_url)
            failure_type = type(error).__name__
            coverage = self._last_explorer.partial_coverage() if self._last_explorer else {}
            result = BrowserExplorationResult(
                target_url=target_url,
                disposition="blocked" if blocked_target else "failed",
                termination_reason=blocked_target or self.failed_routes.get(target_url) or failure_type,
                failure_type=failure_type,
                visited_routes=list(self._ordered_visited_routes),
                discovered_operations=self.interceptor.get_discovered_operations() if self.interceptor else [],
                observations=self.interceptor.get_observations() if self.interceptor else [],
                interaction_count=coverage.get("executed_actions", 0),
                coverage=coverage,
            )
        finally:
            self._last_explorer = None
        result.total_elapsed_seconds = max(result.total_elapsed_seconds, time.monotonic() - run_started)
        result.failed_routes = dict(self.failed_routes)
        result.blocked_routes = dict(self.blocked_routes)
        result.policy_events = list(self.policy_events)
        blocked_work = set(self.blocked_routes)
        if self.browser_only and result.disposition == "completed" and result.goal_verified:
            passive_resources = set()
            other_requests = set()
            for event in self.policy_events:
                if event.get("event") != "browser_request_scope_blocked":
                    continue
                if (event["method"] == "GET" and event["resource_type"] in {"image", "font"}
                        and not event["navigation"] and self.blocked_routes.get(event["url"]) == "unauthorized_origin"):
                    passive_resources.add(event["url"])
                else:
                    other_requests.add(event["url"])
            blocked_work -= passive_resources - other_requests
        if result.disposition in {"completed", "frontier_exhausted"} and (self.failed_routes or blocked_work):
            result.disposition = "incomplete"
            explanation = (f"Overall exploration has {len(self.failed_routes)} failed "
                           f"and {len(blocked_work)} blocked routes.")
            result.termination_reason = " ".join(filter(None, (result.termination_reason, explanation)))
        logger.info("[Browser AI] Exploration disposition=%s; objective verified=%s; "
                    "actions executed=%s; observed effects=%s",
                    result.disposition, result.goal_verified, result.interaction_count,
                    result.coverage.get("verified_effects", 0))
        return result

    explore_target = explore

    async def get_or_create_runtime(
        self,
        target_url: str,
        credentials: Optional[Dict[str, str]] = None,
        seed_cookies: Optional[Dict[str, str]] = None,
        seed_headers: Optional[Dict[str, str]] = None,
        storage_state_path: Optional[str] = None,
        context_id: Optional[str] = None,
        authorized_origins: Optional[List[str]] = None,
    ) -> Tuple[Any, Any]:
        """Own one isolated context; reuse only the same origin and supplied identity."""
        origin = self._origin(target_url)
        if not origin:
            raise ValueError("Runtime requires an absolute HTTP(S) origin")
        principal = context_id or self._runtime_context_id or "default_context"
        profile_path = None
        if self.use_chrome_profile:
            if not self.chrome_profile_dir:
                raise ValueError("A managed profile directory must be supplied explicitly")
            profile_path = Path(self.chrome_profile_dir).resolve()
        if isinstance(credentials, str):
            if ":" not in credentials:
                raise ValueError("Credentials must contain a username and password")
            username, password = credentials.split(":", 1)
            credentials = {"username": username, "password": password}
        same_identity = self._runtime_binding and self._runtime_binding[:2] == (origin, principal)
        supplied = dict(credentials) if credentials is not None else dict(self._runtime_credentials) if same_identity else {}
        credential_key = hashlib.sha256(json.dumps(supplied, sort_keys=True).encode()).hexdigest()
        profile_identity = (origin, principal, credential_key)
        if profile_path in self._profile_identities and self._profile_identities[profile_path] != profile_identity:
            raise ValueError("Managed browser profile is already bound to a different runtime identity")
        material = {}
        if seed_cookies is not None:
            material["cookies"] = seed_cookies
        if seed_headers is not None:
            material["headers"] = seed_headers
        storage_state = None
        if storage_state_path is not None:
            state_path = Path(storage_state_path).resolve(strict=True)
            state_bytes = state_path.read_bytes()
            try:
                storage_state = json.loads(state_bytes.decode("utf-8-sig"))
            except (UnicodeError, ValueError):
                raise ValueError("Browser storage snapshot is not valid UTF-8 JSON") from None
            if not isinstance(storage_state, dict) or any(
                not isinstance(storage_state.get(key, []), list)
                or not all(isinstance(entry, dict) for entry in storage_state.get(key, []))
                for key in ("cookies", "origins")
            ):
                raise ValueError("Browser storage snapshot must contain cookie and origin records")
            material["storage"] = [str(state_path), hashlib.sha256(state_bytes).hexdigest()]
        material_key = ""
        if material:
            material_key = hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()
        elif same_identity and self._runtime_binding[-1] == profile_path:
            material_key = self._runtime_binding[3]
        scope_origins = self._resolve_scope_origins(origin, authorized_origins)
        has_authentication_material = bool(supplied or material_key or profile_path)
        if has_authentication_material and len(scope_origins) > 1:
            raise ValueError("Supplied authentication requires an origin-bound browser context")
        origins_key = tuple(sorted(scope_origins))
        binding = (origin, principal, credential_key, material_key, origins_key, profile_path)
        if self.context and self.page and self._runtime_binding == binding:
            if not self.page.is_closed() and self.browser and self.browser.is_connected():
                return self.page, self.context
        if self.context or self.browser or self._playwright:
            await self.close_runtime()
        self._scope_origins = scope_origins
        self._runtime_binding = binding
        self._runtime_context_id = principal
        self._runtime_evidence_id = uuid.uuid4().hex
        self._runtime_credentials = supplied
        self._runtime_authenticated = False
        self.target_host = urlparse(target_url).netloc.lower()
        self.interceptor = WireInterceptor(target_base_url=target_url, allow_sister_subdomains=False)
        if self.world_model is None:
            from core.logic_auditor.world_model import ApplicationWorldModel
            self.world_model = ApplicationWorldModel(target_url=target_url)
        self.interceptor.on_observation_callback = self._ingest_runtime_observation
        self._playwright_cm = async_playwright()
        try:
            self._playwright = await self._playwright_cm.start()
            launch_args = [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--ignore-certificate-errors",
                "--ignore-certificate-errors-spki-list",
                "--ignore-ssl-errors",
                "--allow-insecure-localhost",
            ]
            if self.proxy_url:
                launch_args.append(f"--proxy-server={self.proxy_url}")
            launch = {"headless": self.headless, "args": launch_args}
            if self.proxy_url:
                launch["proxy"] = {"server": self.proxy_url}
            options = {
                "viewport": self.viewport,
                "ignore_https_errors": True,
                "service_workers": "block",
            }
            if self.proxy_url:
                options["proxy"] = {"server": self.proxy_url}
            if supplied.get("username") and supplied.get("password"):
                options["http_credentials"] = {"username": supplied["username"], "password": supplied["password"]}
            if seed_headers:
                options["extra_http_headers"] = dict(seed_headers)
            if storage_state is not None:
                options["storage_state"] = storage_state
            if profile_path is not None:
                self._profile_identities[profile_path] = profile_identity
                self.context = await self._playwright.chromium.launch_persistent_context(
                    user_data_dir=str(profile_path), **launch, **options)
                self.browser = self.context.browser
            else:
                self.browser = await self._playwright.chromium.launch(**launch)
                self.context = await self.browser.new_context(**options)
            await self._install_context_scope(self.context)
            if seed_cookies:
                await self.context.add_cookies([
                    {"name": name, "value": value, "url": origin}
                    for name, value in seed_cookies.items()
                ])
            self.context.on("page", self._attach_runtime_page)
            self.page = self.context.pages[0] if self.context.pages else await self.context.new_page()
            self._primary_page = self.page
            self._attach_runtime_page(self.page)
            self._is_runtime_persistent = True
            return self.page, self.context
        except BaseException:
            await self.close_runtime()
            raise

    def _ingest_runtime_observation(self, payload: Dict[str, Any]) -> None:
        """Publish browser and API traffic from runtime creation onward."""
        action = payload.get("action_context")
        self.world_model.ingest_observation(
            raw_tx=payload, source="wire_interceptor",
            identity_id=payload.get("identity_id") or self._runtime_context_id,
            ui_action=action,
            associated_ui_route=(action or {}).get("associated_ui_route")
            or (self.page.url if self.page else self.interceptor.target_base_url),
        )

    async def configure_session_recovery(
        self, probe_operation_id: str, *, authenticated_when,
        expired_when, login_document_url: str,
    ) -> None:
        """Bind independent health/expiry evidence to this runtime's identity.

        Predicates are supplied application contracts, like completion_check;
        neither HTTP 401 alone nor cookie/token presence establishes expiry.
        The checkpoint is a derived runtime view, not a second session store.
        """
        if not self.interceptor or not self._runtime_credentials:
            raise ValueError("Session recovery requires a runtime with supplied credentials")
        probe = self.interceptor.operations.get(probe_operation_id)
        if not probe or probe.method not in {"GET", "HEAD"} or probe.is_mutation():
            raise ValueError("Session probe requires an observed safe read operation")
        observed_documents = {op.url for op in self.interceptor.operations.values()
                              if op.method == "GET"}
        if (self._origin(login_document_url) != self._runtime_binding[0]
                or login_document_url not in observed_documents):
            raise ValueError("Login document must be observed within the current origin")
        baseline = await self.execute_api_operation(probe_operation_id)
        if not await self._session_predicate(authenticated_when, baseline):
            raise ValueError("Session checkpoint did not independently verify authentication")
        if await self._session_predicate(expired_when, baseline):
            raise ValueError("Session health and expiry contracts contradict each other")
        self._session_checkpoint = {
            "probe": probe_operation_id, "authenticated_when": authenticated_when,
            "expired_when": expired_when, "login_url": login_document_url,
            "resume_url": self.page.url,
        }
        self._session_recovery_blocked = False
        self._runtime_authenticated = True

    @staticmethod
    async def _session_predicate(predicate, observation: Observation) -> bool:
        result = predicate(observation)
        if inspect.isawaitable(result):
            result = await result
        return result is True

    @staticmethod
    def _mfa_required():
        return {"state": "blocked", "reason": "Multi-factor authentication requires user interaction",
                "challenge": "mfa", "user_interaction_required": True}

    def _login_requires_mfa(self, since):
        return any(event.get("event") == "login_challenge_required" and event.get("challenge") == "mfa"
                   for event in self.policy_events[since:])

    async def ensure_session(self, *, resume_after_interaction: bool = False) -> Dict[str, Any]:
        """Verify the independent probe, or reauthenticate once and restore a read view.

        A failed/ambiguous recovery blocks further automatic attempts in this
        runtime. An explicit resumption request can recheck an MFA-blocked
        checkpoint after the user completes the challenge in the same context.
        No interrupted mutation is replayed by session recovery.
        """
        async with self._session_recovery_lock:
            checkpoint = self._session_checkpoint
            if not checkpoint:
                return {"state": "unconfigured"}
            waiting_for_mfa = checkpoint.get("blocked_challenge") == "mfa"
            manual_resume = resume_after_interaction and waiting_for_mfa
            if self._session_recovery_blocked and not manual_resume:
                if waiting_for_mfa:
                    return self._mfa_required()
                return {"state": "blocked", "reason": "Previous session recovery needs intervention"}
            bound_context, bound_page = self.context, self.page
            bound_credentials = dict(self._runtime_credentials)
            def current_runtime():
                return (self.context is bound_context and self.page is bound_page
                        and self._session_checkpoint is checkpoint)

            async def probe_session():
                observation = await self.execute_api_operation(checkpoint["probe"])
                return (
                    await self._session_predicate(checkpoint["authenticated_when"], observation),
                    await self._session_predicate(checkpoint["expired_when"], observation),
                )

            try:
                if manual_resume:
                    pending = self._pending_document_redirects.get(id(bound_page))
                    if (pending and pending["created_monotonic"] >= checkpoint["challenge_since"]
                            and pending["method"] == "POST" and pending["status"] in (302, 303)):
                        self._pending_document_redirects.pop(id(bound_page), None)
                        await self._recover_observed_redirect(bound_page, bound_page, pending,
                                                              timeout=self.timeout_ms)
                    visible_challenge = await self._visible_mfa_input(bound_page)
                    if not current_runtime():
                        return {"state": "blocked", "reason": "Runtime identity changed during challenge resumption"}
                    if visible_challenge is not None:
                        return self._mfa_required()
                healthy, expired = await probe_session()
                if not current_runtime():
                    return {"state": "blocked", "reason": "Runtime identity changed during session verification"}
                if manual_resume:
                    if not healthy or expired:
                        return {**self._mfa_required(),
                                "reason": "The completed challenge did not satisfy the session identity contract"}
                elif healthy and not expired:
                    self._runtime_authenticated = True
                    if (self._origin(self.page.url) == self._runtime_binding[0]
                            and self.page.url != checkpoint["login_url"]):
                        checkpoint["resume_url"] = self.page.url
                    return {"state": "healthy"}
                elif healthy or not expired:
                    self._session_recovery_blocked = True
                    self._runtime_authenticated = False
                    return {"state": "blocked", "reason": "Session probe is inconclusive; no relogin attempted"}
                else:
                    self._runtime_authenticated = False
                    # Set before any await: interruption must not trigger a blind repeat.
                    self._session_recovery_blocked = True
                    await self._navigate(bound_page, checkpoint["login_url"],
                                         wait_until="domcontentloaded", timeout=self.timeout_ms)
                    login_event_start = len(self.policy_events)
                    await self._attempt_atomic_login(
                        bound_page, bound_credentials, checkpoint["login_url"])
                    if not current_runtime():
                        return {"state": "blocked", "reason": "Runtime identity changed during relogin"}
                    if self._login_requires_mfa(login_event_start):
                        checkpoint["blocked_challenge"] = "mfa"
                        checkpoint["challenge_since"] = time.monotonic()
                        return self._mfa_required()
                    healthy, expired = await probe_session()
                    if not current_runtime():
                        return {"state": "blocked", "reason": "Runtime identity changed during session verification"}
                    if not healthy or expired:
                        return {"state": "blocked", "reason": "Relogin did not satisfy the session identity contract"}
                resume_url = checkpoint["resume_url"]
                resumed = await self._navigate(bound_page, resume_url,
                                               wait_until="domcontentloaded", timeout=self.timeout_ms)
                if not current_runtime():
                    return {"state": "blocked", "reason": "Runtime identity changed during context restoration"}
                if resumed is not None and resumed.status >= 400:
                    return {"state": "blocked", "reason": f"Restoring the prior page returned HTTP {resumed.status}"}
                if bound_page.url != resume_url:
                    return {"state": "blocked", "reason": "Session recovery did not restore the prior page"}
                # Loading the saved URL can rotate or invalidate the session.
                healthy, expired = await probe_session()
                if not current_runtime():
                    return {"state": "blocked", "reason": "Runtime identity changed after context restoration"}
                if not healthy or expired:
                    return {"state": "blocked", "reason": "The restored page did not retain the expected session identity"}
                if bound_page.url != resume_url:
                    return {"state": "blocked", "reason": "The restored page changed during session verification"}
                self._runtime_authenticated = True
                self._session_recovery_blocked = False
                checkpoint.pop("blocked_challenge", None)
                checkpoint.pop("challenge_since", None)
                self.policy_events.append({"event": "session_recovered", "probe": checkpoint["probe"],
                                           "identity_id": self._runtime_context_id, "mutation_replayed": False,
                                           "recovery_method": "user_interaction" if manual_resume else "relogin"})
                return {"state": "recovered", "mutation_replayed": False}
            except asyncio.CancelledError:
                if current_runtime():
                    self._session_recovery_blocked = True
                    self._runtime_authenticated = False
                raise
            except Exception as exc:
                if current_runtime():
                    self._session_recovery_blocked = True
                    self._runtime_authenticated = False
                return {"state": "blocked", "reason": "Session verification or recovery failed",
                        "error_type": type(exc).__name__}

    def import_api_spec(self, spec: Dict[str, Any], *, source_url: str,
                        server_url: Optional[str] = None) -> List[Operation]:
        """Register documented requirements without claiming observed execution."""
        from core.api_spec_ingestor import APISpecIngestor
        if not self.interceptor or not self._runtime_binding:
            raise RuntimeError("Create the scoped browser runtime before importing a contract")
        if self._origin(source_url) != self._runtime_binding[0]:
            raise ValueError("API document belongs to a different runtime origin")
        # Freeze a JSON copy so caller mutation cannot change registered requirements.
        document = json.loads(json.dumps(spec, allow_nan=False))
        if server_url is not None and self._origin(server_url) != self._runtime_binding[0]:
            raise ValueError("Explicit API server override leaves the runtime origin")
        operations = APISpecIngestor.documented_operations(document, source_url, source_url, server_url)
        if any(self._origin(op.url) != self._runtime_binding[0] for op in operations):
            raise ValueError("Documented servers leave the runtime origin; document not imported")
        digest = APISpecIngestor.document_hash(document)
        self.interceptor.contract_documents[digest] = {"document": document, "source_url": source_url}
        self.interceptor.operations.update({op.id:op for op in operations})
        return operations

    async def _fetch_contract_document(self, url: str) -> Observation:
        if not self.interceptor or not self._runtime_binding or self._origin(url) != self._runtime_binding[0]:
            raise ValueError("API document requires the matching scoped runtime")
        operation = Operation(id="document:"+hashlib.sha256(url.encode()).hexdigest()[:20],
                              method="GET", url=url,
                              request_contract={"kind":"provided_document", "source_url":url})
        self.interceptor.operations[operation.id] = operation
        return await self.execute_api_operation(operation.id, expected_identity_id=self._runtime_context_id)

    async def fetch_api_document(self, url: str, *, server_url: Optional[str] = None) -> List[Operation]:
        """Fetch an explicitly supplied/observed document URL through the same transport."""
        observation = await self._fetch_contract_document(url)
        if observation.status_code != 200:
            raise ValueError("API document fetch did not return HTTP 200")
        if observation.body_json is not None:
            document = observation.body_json
        else:
            import yaml
            document = yaml.safe_load(observation.body_text)
        if not isinstance(document, dict):
            raise ValueError("API document is not a JSON/YAML mapping")
        operations = self.import_api_spec(document, source_url=url, server_url=server_url)
        from core.api_spec_ingestor import APISpecIngestor
        self.interceptor.contract_documents[APISpecIngestor.document_hash(document)]["source_observation_body_sha256"] = observation.body_sha256
        return operations

    async def _advertised_api_contract(self, response, target_url, remaining, *, explicit_read=False):
        from core.browser.documented_links import advertised_service_descriptions

        content_type = (await response.header_value("content-type") or "").split(";", 1)[0].strip().lower()
        if not (explicit_read or content_type in {"application/json", "text/plain"}
                or content_type.endswith("+json")):
            return None
        targets = advertised_service_descriptions(", ".join(await response.header_values("link")), response.url)
        if not targets:
            return None
        accepted = []
        for url in targets:
            try:
                parsed = urlparse(url)
                if (parsed.scheme in {"http", "https"} and parsed.netloc and not parsed.fragment
                        and parsed.username is None and parsed.password is None
                        and self._origin(url) == self._origin(target_url)):
                    accepted.append(url)
            except ValueError:
                continue
        if len(accepted) != 1:
            return {"status": "ambiguous" if accepted else "out_of_scope",
                    "advertised_count": len(targets), "eligible_count": len(accepted), "operations": []}
        source = accepted[0]
        try:
            operations = await asyncio.wait_for(self.fetch_api_document(source), timeout=remaining)
        except Exception as error:
            return {"status": "unavailable", "source_url": source,
                    "error_type": type(error).__name__, "operations": []}
        return {"status": "imported", "source_url": source, "operations": [
            {"operation_id": operation.id, "method": operation.method,
             "url": operation.url, "disposition": "not_exercised"} for operation in operations
        ]}

    async def execute_api_operation(
        self, operation_id: str, *, body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        path_params: Optional[Dict[str, Any]] = None,
        query_params: Optional[Dict[str, Any]] = None, media_type: Optional[str] = None,
        expected_identity_id: Optional[str] = None,
    ) -> Observation:
        """Execute an observed or registered documented operation in the scoped context.

        This bounded primitive does not discover guessed routes, replay captured
        credentials, follow redirects, retry mutations, or infer login success.
        Callers supply current token headers and required values explicitly.
        Unsupported contract serialization is rejected before transmission.
        """
        if not self.context or not self._runtime_binding or not self.interceptor:
            raise RuntimeError("Create a browser runtime before executing an API operation")
        if expected_identity_id is not None and expected_identity_id != self._runtime_context_id:
            raise ValueError("API runtime identity differs from the caller's expected identity")
        context, interceptor = self.context, self.interceptor
        binding, identity_id = self._runtime_binding, self._runtime_context_id
        operation = interceptor.operations.get(operation_id)
        if operation is None:
            raise ValueError("Unknown API operation")
        contract = operation.request_contract or {}
        documented = contract.get("kind") == "openapi"
        document_fetch = contract.get("kind") == "provided_document"
        graphql_query = contract.get("kind") == "provided_graphql_query"
        soap_call = contract.get("kind") == "provided_soap_call"
        if (graphql_query or soap_call) and (operation.method != "POST" or body != operation.body or headers):
            raise ValueError("Protocol transport requires the exact documented request body.")
        if not documented and not document_fetch and not graphql_query and not soap_call and not any(
            obs.operation_id == operation_id for obs in interceptor.observations
        ):
            raise ValueError("API operation requires an observed request and response")
        if self._origin(operation.url) != binding[0]:
            raise ValueError("API operation belongs to a different runtime origin")
        parsed = urlparse(operation.url)
        if parsed.username or parsed.password or (not documented and ("{" in operation.url or "}" in operation.url)):
            raise ValueError("API operation has unresolved parameters or URL credentials")

        request_url = operation.url
        if documented:
            from core.api_spec_ingestor import APISpecIngestor
            registered = interceptor.contract_documents.get(contract["document_sha256"])
            if registered is None:
                raise ValueError("Documented operation has no registered source document")
            request_url, documented_headers = APISpecIngestor.prepare_documented_request(
                operation, registered["document"], body=body, headers=headers,
                path_params=path_params, query_params=query_params, media_type=media_type)
            if self._origin(request_url) != binding[0]:
                raise ValueError("Expanded API URL leaves runtime origin")
        elif path_params or query_params or media_type:
            raise ValueError("Parameter expansion requires a documented operation")
        if document_fetch and (operation.method != "GET" or operation.url != contract.get("source_url") or body is not None or headers):
            raise ValueError("Document retrieval permits only its fixed GET request")

        # A captured Authorization/Cookie/CSRF header is historical evidence,
        # never the current identity's session. Cookies come from the live jar.
        known_headers = {k.lower() for k in operation.headers}
        request_headers = {k.lower(): v for k, v in operation.headers.items()
                           if k.lower() in {"accept", "content-type"} or (soap_call and k.lower() == "soapaction")}
        if documented:
            request_headers = documented_headers
        else:
            for key, value in (headers or {}).items():
                name = key.lower()
                if name not in known_headers or name in {
                    "cookie", "host", "content-length", "connection", "transfer-encoding"
                } or name.startswith(":"):
                    raise ValueError("API header was not observed or is transport-managed")
                if not isinstance(value, str) or "\r" in value or "\n" in value:
                    raise ValueError("API header requires a single string value")
                request_headers[name] = value

        def same_shape(supplied, observed):
            if isinstance(observed, dict):
                return (isinstance(supplied, dict) and supplied.keys() == observed.keys()
                        and all(same_shape(supplied[k], observed[k]) for k in observed))
            if isinstance(observed, list):
                return (isinstance(supplied, list) and len(supplied) == len(observed)
                        and all(same_shape(a, b) for a, b in zip(supplied, observed)))
            return type(supplied) is type(observed)

        if not documented and operation.is_mutation() and body is None:
            raise ValueError("Mutation requires an explicitly supplied request body")
        if not documented and body is not None and not same_shape(body, operation.body):
            raise ValueError("API body shape differs from the observed request")
        raw_body = None
        content_type = request_headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if body is not None:
            if soap_call and isinstance(body, str) and content_type in {"text/xml", "application/soap+xml"}:
                raw_body = body.encode("utf-8")
            elif content_type == "application/json" or content_type.endswith("+json"):
                raw_body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            elif content_type == "application/x-www-form-urlencoded" and isinstance(body, dict):
                form_body = {key:(str(value).lower() if isinstance(value, bool) else value)
                             for key,value in body.items()} if documented else body
                raw_body = urllib.parse.urlencode(form_body, doseq=True).encode("utf-8")
            else:
                raise ValueError("API body encoding is unsupported; no request was sent")
        elif not documented and operation.body is not None:
            raise ValueError("Observed body must be supplied explicitly")

        # Include the pre-request cookie snapshot for honest evidence attribution;
        # Playwright chooses and updates the actual cookies in the same context.
        evidence_headers = dict(request_headers)
        cookies = await context.cookies([request_url])
        if self._runtime_binding != binding or self.context is not context:
            raise RuntimeError("Runtime identity changed before API execution")
        if cookies:
            evidence_headers["cookie"] = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
        started_at, started_clock = time.time(), time.monotonic()
        request_task = asyncio.create_task(self._fetch_api_response(
            context, request_url, operation.method, request_headers, raw_body,
        ))
        try:
            status, response_headers, header_items, response_body = await asyncio.shield(request_task)
            return interceptor.record_api_exchange(
                operation_id=operation_id, method=operation.method, url=request_url,
                request_headers=evidence_headers, request_body=raw_body,
                status=status, response_headers=response_headers, response_body=response_body,
                started_at=started_at, elapsed=time.monotonic() - started_clock,
                identity_id=identity_id, response_header_items=header_items,
            )
        except asyncio.CancelledError:
            self._interrupted_api_requests.add(request_task)
            request_task.add_done_callback(self._settle_interrupted_api_request)
            self.policy_events.append({
                "event": "api_execution_interrupted", "operation_id": operation_id,
                "identity_id": identity_id, "timestamp": started_at,
                "outcome": "unknown" if operation.is_mutation() else "interrupted",
                "automatic_retry": False,
            })
            raise
        except Exception as exc:
            self.policy_events.append({
                "event": "api_execution_failed", "operation_id": operation_id,
                "identity_id": identity_id, "timestamp": started_at,
                "error_type": type(exc).__name__,
                "outcome": "unknown" if operation.is_mutation() else "failed",
                "automatic_retry": False,
            })
            raise RuntimeError("API execution failed; outcome requires verification before retry") from None

    async def _fetch_api_response(self, context, url, method, headers, body):
        response = await context.request.fetch(
            url, method=method, headers=headers, data=body, timeout=self.timeout_ms,
            max_redirects=0, fail_on_status_code=False,
        )
        try:
            return response.status, response.headers, response.headers_array, await response.body()
        finally:
            try:
                await response.dispose()
            except PlaywrightError:
                logger.debug("API response cleanup failed; captured evidence is retained")

    def _settle_interrupted_api_request(self, task):
        self._interrupted_api_requests.discard(task)
        if not task.cancelled():
            task.exception()

    async def _run_graphql_query(self, endpoint: str, body: Dict[str, Any]) -> BrowserExplorationResult:
        from core.browser.graphql_query import classify_graphql_response

        digest = hashlib.sha256(json.dumps([endpoint, body], sort_keys=True).encode()).hexdigest()
        operation = Operation(
            id=f"graphql:{digest[:20]}", method="POST", url=endpoint, body=body,
            headers={"content-type": "application/json", "accept": "application/graphql-response+json, application/json"},
            request_contract={"kind": "provided_graphql_query"},
        )
        return await self._run_supplied_api(operation, classify_graphql_response, "graphql",
                                            {"data_returned", "partial_data"})

    async def _run_soap_call(self, endpoint, call, operation_name, *, wsdl_url=None, envelope=None):
        from core.browser.cognitive_explorer import CognitiveExplorer
        from core.browser.soap_contract import classify_soap_response, prepare_soap_call

        contract_ref = None
        if wsdl_url is not None:
            source = await self._fetch_contract_document(wsdl_url)
            contract_ref = CognitiveExplorer.read_evidence_ref(source)
            try:
                if source.status_code != 200:
                    raise ValueError(f"WSDL retrieval returned HTTP {source.status_code}.")
                media = source.headers.get("content-type", "").split(";", 1)[0].lower().strip()
                if media not in {"application/xml", "text/xml", "application/wsdl+xml"}:
                    raise ValueError("WSDL did not return a supported XML media type.")
                call = prepare_soap_call(source.body_text, envelope, endpoint, operation_name)
            except ValueError as error:
                return BrowserExplorationResult(
                    target_url=endpoint, disposition="blocked", termination_reason=str(error),
                    discovered_operations=self.interceptor.get_discovered_operations(),
                    observations=self.interceptor.get_observations(),
                    coverage={"execution_mode": "browser_only", "soap": {"contract_evidence_ref": contract_ref}},
                )

        digest = hashlib.sha256(json.dumps([endpoint, operation_name, call.body, call.headers], sort_keys=True).encode()).hexdigest()
        operation = Operation(
            id=f"soap:{digest[:20]}", method="POST", url=endpoint, body=call.body, headers=call.headers,
            request_contract={"kind": "provided_soap_call", "operation": operation_name},
        )
        result = await self._run_supplied_api(operation, lambda observation: classify_soap_response(observation, call),
                                               "soap", {"response_returned"})
        if contract_ref:
            result.coverage["soap"]["contract_evidence_ref"] = contract_ref
        return result

    async def _run_supplied_api(self, operation, classify, protocol, observed_outcomes):
        self.interceptor.operations[operation.id] = operation
        observation = await self.execute_api_operation(operation.id, body=operation.body,
                                                       expected_identity_id=self._runtime_context_id)
        from core.browser.cognitive_explorer import CognitiveExplorer

        outcome, reason = classify(observation)
        return BrowserExplorationResult(
            target_url=operation.url,
            disposition="frontier_deferred" if outcome in observed_outcomes else "blocked",
            termination_reason=reason,
            discovered_operations=self.interceptor.get_discovered_operations(),
            observations=self.interceptor.get_observations(),
            coverage={"execution_mode": "browser_only", protocol: {
                "operation_id": operation.id, "outcome": outcome,
                "status_code": observation.status_code, "evidence_ref": CognitiveExplorer.read_evidence_ref(observation),
            }},
        )

    async def verify_dom_canary_async(
        self,
        url: str,
        canary: str,
        *,
        wait_ms: int = 800,
    ) -> Dict[str, Any]:
        """
        Navigates the active Playwright runtime to `url`, waits for SPA hydration/rendering,
        and observes whether `canary` renders unescaped in the live DOM or triggers a native JS dialog.
        """
        page, _context = await self.get_or_create_runtime(url)
        dialog_messages: List[str] = []

        def _observe_dialog(dialog) -> None:
            try:
                dialog_messages.append(str(getattr(dialog, "message", "") or ""))
            except Exception:
                pass

        page.on("dialog", _observe_dialog)
        try:
            try:
                await self._navigate(page, url, wait_until="networkidle")
            except Exception:
                await self._navigate(page, url)
            await self._settle_action(page)
            # If SPA cold-boot redirected away from the hash/query target, re-navigate once hydrated
            if "#" in url and str(page.url).rstrip("/") != str(url).rstrip("/"):
                try:
                    await self._navigate(page, url, wait_until="networkidle")
                except Exception:
                    await self._navigate(page, url)
                await self._settle_action(page)
            if wait_ms > 0:
                await asyncio.sleep(wait_ms / 1000.0)
            rendered_html = await page.content()
            final_url = str(page.url)
        finally:
            try:
                page.remove_listener("dialog", _observe_dialog)
            except Exception:
                pass

        canary_present = bool(canary and canary in rendered_html)
        return {
            "url": final_url,
            "rendered_html": rendered_html,
            "dialog_fired": len(dialog_messages) > 0,
            "dialog_messages": dialog_messages,
            "canary_present_in_dom": canary_present,
        }

    def _attach_runtime_page(self, page) -> None:
        if page in self._attached_runtime_pages:
            return
        self._attached_runtime_pages.add(page)
        async def handle_dialog(dialog):
            await self._handle_native_dialog(page, dialog)

        def observe_popup(tab):
            if self._observed_popups is not None and page is self.page:
                action = self.interceptor.active_action_context if self.interceptor else None
                attributed = bool(action and action.get("associated_ui_route") == page.url)
                self._observed_popups.setdefault(page, []).append((tab, attributed))

        page.on("dialog", handle_dialog)
        page.on("popup", observe_popup)
        self.interceptor.attach_to_page(page)

    async def _handle_native_dialog(self, page, dialog) -> None:
        if self._native_dialog_page is None or page.context is not self.context:
            await dialog.dismiss()
            return
        kind = dialog.type
        key = (page.url, kind, dialog.message)
        step = self.interceptor.active_action_context if self.interceptor else None
        response = None
        if (not self._native_dialog_blocker and page is self._native_dialog_page and step
                and step.get("associated_ui_route") == page.url and dialog.page is page
                and len(page.frames) == 1 and self._request_allowed(page.url)):
            response = self._native_dialog_responses.pop(key, None)
        event = {"event": "native_dialog", "kind": kind, "decision": "dismissed",
                 "action_id": step.get("action_id") if step else None}
        try:
            if kind == "alert":
                await dialog.accept()
                event["decision"] = "acknowledged"
            elif response is not None:
                await dialog.accept(prompt_text=response.prompt_text)
                event["decision"] = "authorized_response"
            else:
                if not self._native_dialog_blocker:
                    self._native_dialog_blocker = (
                        "The beforeunload dialog requires explicit browser interaction." if kind == "beforeunload"
                        else f"Native {kind} dialog requires an authorized response."
                    )
                await dialog.dismiss()
        except Exception as error:
            event.update(decision="failed", error_type=type(error).__name__)
            self._native_dialog_blocker = f"Native {kind} dialog handling failed."
            try:
                await dialog.dismiss()
            except Exception:
                logger.debug("Could not dismiss native dialog after its response failed")
        self.policy_events.append(event)

    async def __aenter__(self):
        if self._managed_runtime_scope:
            raise RuntimeError("BrowserEngine context manager is already active")
        self._managed_runtime_scope = True
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        try:
            await self.close_runtime()
        finally:
            self._managed_runtime_scope = False

    async def close_runtime(self) -> None:
        """Preserve configured evidence and close the owned runtime cleanly."""
        stop_forwarding = self._stop_scope_forwarding
        self._stop_scope_forwarding = None
        if stop_forwarding:
            try:
                await asyncio.wait_for(stop_forwarding(), timeout=1)
            except Exception as error:
                self._record_cleanup_failure("pending_routes", error)
        if self.interceptor and self.output_dir and getattr(self, "_runtime_evidence_id", None):
            # Identity rotation must not overwrite the previous runtime's evidence.
            self._export_runtime_har(self.output_dir / f"runtime_{self._runtime_evidence_id}.har")
            self._export_runtime_har(self.output_dir / "session_traffic.har")
            self._runtime_evidence_id = None
        if self.context:
            try:
                await self.context.close()
            except Exception as error:
                self._record_cleanup_failure("context", error)
            self.context = None
        if self._interrupted_api_requests:
            await asyncio.wait(tuple(self._interrupted_api_requests), timeout=1)
        if self.browser:
            try:
                await self.browser.close()
            except Exception as error:
                self._record_cleanup_failure("browser", error)
            self.browser = None
        if self._playwright:
            try:
                await self._playwright.stop()
            except Exception as error:
                self._record_cleanup_failure("playwright", error)
            self._playwright = None
        self.page = None
        self._primary_page = None
        self._is_runtime_persistent = False
        self._runtime_binding = None
        self._runtime_context_id = None
        self._runtime_credentials = {}
        self._runtime_authenticated = False
        self._attached_runtime_pages.clear()
        self._session_checkpoint = None
        self._session_recovery_blocked = False
        self._navigation_bindings.clear()
        self._pending_redirects.clear()
        self._pending_document_redirects.clear()
        self._pending_frame_redirects.clear()
        self._frame_keys.clear()

    def _record_cleanup_failure(self, resource: str, error: Exception) -> None:
        self.policy_events.append({
            "event": "runtime_cleanup_failed", "resource": resource, "error_type": type(error).__name__,
        })

    def _export_runtime_har(self, path: Path) -> None:
        try:
            exported = self.interceptor.export_har(str(path))
        except Exception as error:
            failure = type(error).__name__
        else:
            if exported:
                return
            failure = "write_failed"
        self.policy_events.append({"event": "har_export_failed", "error_type": failure})

    async def _save_browser_storage(self, context: BrowserContext, destination: Path) -> None:
        temporary_path = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
                temporary_path = Path(temporary.name)
            await context.storage_state(path=str(temporary_path))
            os.replace(temporary_path, destination)
            temporary_path = None
        except Exception as error:
            self.policy_events.append({
                "event": "storage_state_export_failed", "error_type": type(error).__name__,
            })
            logger.warning("Browser storage state export failed (%s)", type(error).__name__)
        else:
            self.policy_events.append({"event": "storage_state_exported"})
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Browser storage state temporary file cleanup failed")

    async def _explore_impl(
        self,
        target_url: str,
        credentials: Optional[Dict[str, str]] = None,
        seed_cookies: Optional[Dict[str, str]] = None,
        seed_headers: Optional[Dict[str, str]] = None,
        context_id: str = "default_context",
        storage_state_path: Optional[str] = None,
        save_storage_state_path: Optional[str] = None,
        sso_domains: Optional[List[str]] = None,
        max_actions: Optional[int] = None,
        **kwargs: Any,
    ) -> BrowserExplorationResult:
        start_time = time.time()
        ctrl = kwargs.get("controller") or self.controller
        requested_world_model = kwargs.get("world_model")
        integration_requested = bool(
            ctrl is not None or requested_world_model is not None or self._injected_world_model
            or kwargs.get("verification_sources")
        )
        browser_only = self.browser_only
        if browser_only is None:
            browser_only = not integration_requested
        if browser_only and integration_requested:
            raise ValueError("Browser-only execution cannot attach assessment integration inputs")
        configured_dialogs = kwargs.get("native_dialog_responses", ())
        if not isinstance(configured_dialogs, (list, tuple)) or (configured_dialogs and not browser_only):
            raise ValueError("Native dialog responses require a browser-only workflow.")
        dialog_responses = {}
        for item in configured_dialogs:
            response = NativeDialogResponse.model_validate(item)
            key = (response.url, response.kind, response.message)
            parsed = urlparse(response.url)
            if (key in dialog_responses or parsed.username or parsed.password
                    or self._origin(response.url) != self._origin(target_url)
                    or (response.kind == "prompt") != (response.prompt_text is not None)):
                raise ValueError("Each native dialog response needs one unique scoped rule with the correct input.")
            dialog_responses[key] = response
        api_read_operation_ids = kwargs.get("api_read_operation_ids", ())
        if not isinstance(api_read_operation_ids, (list, tuple)) or not all(
            isinstance(operation_id, str) and operation_id for operation_id in api_read_operation_ids
        ):
            raise ValueError("api_read_operation_ids must list explicitly authorized operation IDs")
        api_document_url = kwargs.get("api_document_url")
        api_server_url = kwargs.get("api_server_url")
        api_read_path = kwargs.get("api_read_path")
        api_follow_read_path = kwargs.get("api_follow_read_path")
        api_read_parameters = kwargs.get("api_read_parameters")
        graphql_query = kwargs.get("graphql_query")
        graphql_variables = kwargs.get("graphql_variables")
        soap_wsdl = kwargs.get("soap_wsdl")
        soap_wsdl_url = kwargs.get("soap_wsdl_url")
        soap_envelope = kwargs.get("soap_envelope")
        soap_operation = kwargs.get("soap_operation")
        soap_call = None
        graphql_body = None
        soap_requested = any(value is not None for value in (soap_wsdl, soap_wsdl_url, soap_envelope, soap_operation))
        graphql_requested = graphql_query is not None or graphql_variables is not None
        if soap_requested or graphql_requested:
            try:
                endpoint = urlparse(target_url)
                if (not browser_only or credentials or api_read_operation_ids or api_document_url is not None
                        or api_read_path is not None
                        or api_read_path is not None or api_follow_read_path is not None or api_server_url is not None
                        or api_read_parameters is not None
                        or not self._origin(target_url) or endpoint.username or endpoint.password
                        or endpoint.fragment or (graphql_requested and endpoint.query) or (soap_requested and graphql_requested)):
                    raise ValueError("Supply one SOAP or GraphQL workflow at an explicit browser-only endpoint.")
                if soap_requested:
                    from core.browser.soap_contract import prepare_soap_call

                    if ((soap_wsdl is None) == (soap_wsdl_url is None)
                            or not isinstance(soap_envelope, str) or not soap_envelope.strip()
                            or not isinstance(soap_operation, str) or not soap_operation.strip()):
                        raise ValueError("SOAP requires one WSDL source, an envelope, and an explicit operation name.")
                    if soap_wsdl_url is not None:
                        if not isinstance(soap_wsdl_url, str):
                            raise ValueError("WSDL URL must identify an explicit same-origin document.")
                        document_url = urlparse(soap_wsdl_url)
                        if (self._origin(soap_wsdl_url) != self._origin(target_url) or document_url.username
                                or document_url.password or document_url.fragment):
                            raise ValueError("WSDL URL must identify an explicit same-origin document.")
                    else:
                        soap_call = prepare_soap_call(soap_wsdl, soap_envelope, target_url, soap_operation)
                else:
                    from core.browser.graphql_query import prepare_graphql_query

                    graphql_body = prepare_graphql_query(graphql_query, graphql_variables)
            except ValueError as error:
                return BrowserExplorationResult(target_url=target_url, disposition="blocked",
                                                termination_reason=str(error))
        api_follow_read_id = None
        explicit_read_options = (api_document_url, api_read_path, api_follow_read_path, api_server_url, api_read_parameters)
        if (api_read_operation_ids or any(value is not None for value in
                                         explicit_read_options)) and not browser_only:
            raise ValueError("Documented read selection is available only in browser-only execution")
        if any(value is not None for value in explicit_read_options):
            paths = (api_read_path,) if api_follow_read_path is None else (api_read_path, api_follow_read_path)
            document = urlparse(api_document_url) if isinstance(api_document_url, str) else None
            if (
                api_read_operation_ids or (api_document_url is not None and (
                    document is None or document.username or document.password or document.fragment
                    or self._origin(api_document_url) != self._origin(target_url)
                ))
                or any(not isinstance(path, str) or not path.startswith("/") or path.startswith("//")
                       or urlparse(path).path != path for path in paths)
                or (api_server_url is not None and api_document_url is None)
            ):
                self.blocked_routes[target_url] = "Documented reads require a same-origin contract URL and exact paths."
                raise ValueError(self.blocked_routes[target_url])
            if api_read_parameters is not None and (
                not isinstance(api_read_parameters, dict)
                or set(api_read_parameters) - {"path_params", "query_params"}
                or not all(isinstance(group, dict) and all(isinstance(key, str) for key in group)
                           for group in api_read_parameters.values())
            ):
                self.blocked_routes[target_url] = "API parameters must contain only named path_params and query_params objects."
                raise ValueError(self.blocked_routes[target_url])
            if api_read_parameters is not None:
                try:
                    api_read_parameters = json.loads(json.dumps(api_read_parameters, allow_nan=False))
                except (TypeError, ValueError, RecursionError):
                    self.blocked_routes[target_url] = "API parameters must contain finite JSON values."
                    raise ValueError(self.blocked_routes[target_url]) from None
            if api_server_url is not None:
                server = urlparse(api_server_url) if isinstance(api_server_url, str) else None
                if (server is None or self._origin(api_server_url) != self._origin(target_url)
                        or server.username or server.password or server.query or server.fragment):
                    self.blocked_routes[target_url] = "API server override must be an explicit same-origin base URL."
                    raise ValueError(self.blocked_routes[target_url])
        if isinstance(credentials, str) and ":" in credentials:
            u, p = credentials.split(":", 1)
            credentials = {"username": u.strip(), "password": p.strip()}
        parsed_target = urlparse(target_url)
        target_host = parsed_target.netloc.lower()
        self.target_host = target_host

        initial_normalized = self.normalize_url(target_url)
        route_frontier: List[str] = [initial_normalized]
        visited_routes: Set[str] = set()
        self._active_route_frontier = route_frontier
        self._active_visited_routes = visited_routes
        self._clicked_spa_elements = set()
        ordered_visited_routes: List[str] = []
        self._ordered_visited_routes = ordered_visited_routes
        authenticated_successfully = False
        session_identity: Optional[SessionIdentity] = None

        def record_visited_route(url: str) -> None:
            if self._request_allowed(url) and url not in ordered_visited_routes:
                ordered_visited_routes.append(url)

        created_runtime = not (self.context and self.page and not self.page.is_closed())
        keep_runtime = kwargs.get("keep_runtime", self._managed_runtime_scope or not created_runtime)
        page, context = await self.get_or_create_runtime(
            target_url, credentials=credentials, seed_cookies=seed_cookies,
            seed_headers=seed_headers, storage_state_path=storage_state_path,
            context_id=context_id, authorized_origins=sso_domains,
        )
        interceptor = self.interceptor
        context_id = self._runtime_context_id
        if browser_only:
            self._native_dialog_page = page
            self._native_dialog_responses = dialog_responses
            self._native_dialog_blocker = ""
        try:
            if self._session_checkpoint:
                health = await asyncio.wait_for(
                    self.ensure_session(),
                    timeout=max(.001, float(self.max_exploration_seconds or 120) - (time.time() - start_time)),
                )
                if health["state"] == "blocked":
                    self.blocked_routes[target_url] = health["reason"]
                    raise RuntimeError("Session recovery blocked")
            if graphql_body is not None or soap_requested:
                protocol_name = "SOAP" if soap_requested else "GraphQL"
                remaining = float(self.max_exploration_seconds or 120) - (time.time() - start_time)
                if remaining <= 0:
                    return BrowserExplorationResult(target_url=target_url, disposition="deadline",
                                                    termination_reason=f"{protocol_name} deadline reached before transmission.")
                try:
                    execution = (self._run_soap_call(target_url, soap_call, soap_operation,
                                                     wsdl_url=soap_wsdl_url, envelope=soap_envelope) if soap_requested
                                 else self._run_graphql_query(target_url, graphql_body))
                    result = await asyncio.wait_for(execution, timeout=remaining)
                except asyncio.TimeoutError:
                    return BrowserExplorationResult(
                        target_url=target_url, disposition="deadline", termination_reason=f"{protocol_name} deadline reached.",
                        discovered_operations=interceptor.get_discovered_operations(),
                        observations=interceptor.get_observations(),
                    )
                if save_storage_state_path:
                    await self._save_browser_storage(context, Path(save_storage_state_path))
                return result
            # Initial Navigation
            logger.info(f"[Browser AI] Navigating to target landing: {target_url}")
            landing_response = await self._navigate(page, target_url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            if landing_response and landing_response.status >= 400:
                self.failed_routes[target_url] = f"HTTP {landing_response.status}"
                raise RuntimeError(f"Landing HTTP {landing_response.status}")
            record_visited_route(page.url)
            await self._wait_for_settlement(page)
            if self._native_dialog_blocker:
                self.blocked_routes[page.url] = self._native_dialog_blocker
                self.blocked_routes[target_url] = self._native_dialog_blocker
                raise RuntimeError(self._native_dialog_blocker)
            await OverlayManager.dismiss_overlays_if_present(page)

            # Early Session Token & CSRF Harvesting on initial landing view
            session_identity = await self._harvest_session_identity(page, context, context_id)

            # Authentication Phase (if credentials provided or provisioned)
            authenticated_successfully = self._runtime_authenticated
            if credentials and not authenticated_successfully:
                logger.info("[Browser AI] Checking for authentication form...")
                login_event_start = len(self.policy_events)
                authenticated_successfully = await self._attempt_atomic_login(page, credentials, target_url)
                self._runtime_authenticated = authenticated_successfully
                if not authenticated_successfully and self._login_requires_mfa(login_event_start):
                    self.blocked_routes[target_url] = self._mfa_required()["reason"]
                    raise RuntimeError("Login requires user interaction")
                if not authenticated_successfully and any(
                    event.get("event") == "login_rejected" for event in self.policy_events[login_event_start:]
                ):
                    self.blocked_routes[target_url] = "Login rejected by target application"
                    raise RuntimeError("Login rejected by target application")
                if authenticated_successfully:
                    logger.info(f"[Browser AI] [+] Login confirmed! Landed on: {page.url}")
                    await self._wait_for_settlement(page)
                    await OverlayManager.dismiss_overlays_if_present(page)
                    # Immediate early session token harvesting while on authenticated view
                    session_identity = await self._harvest_session_identity(page, context, context_id)
                    # Immediately enqueue authenticated landing route
                    auth_landing = self.normalize_url(page.url)
                    if auth_landing not in visited_routes and auth_landing not in route_frontier:
                        route_frontier.append(auth_landing)
                    # Extract and queue all links immediately from authenticated landing view
                    auth_links = await self._extract_in_scope_links(page, target_host)
                    for al in auth_links:
                        if al not in visited_routes and al not in route_frontier:
                            route_frontier.append(al)
                    if save_storage_state_path:
                        await self._save_browser_storage(context, Path(save_storage_state_path))


            inventory = None
            advertised_selection = False

            async def advertised_result(reason, disposition="blocked"):
                if save_storage_state_path:
                    await self._save_browser_storage(context, Path(save_storage_state_path))
                return BrowserExplorationResult(
                    target_url=target_url, disposition=disposition, termination_reason=reason,
                    discovered_operations=interceptor.get_discovered_operations(),
                    observations=interceptor.get_observations(),
                    session_identity=session_identity,
                    authenticated_successfully=authenticated_successfully,
                    visited_routes=ordered_visited_routes,
                    coverage={"execution_mode": "browser_only", "advertised_api_contract": inventory},
                )

            if api_document_url is None and browser_only and not api_read_operation_ids:
                remaining = max(.001, float(self.max_exploration_seconds or 120) - (time.time() - start_time))
                if landing_response and page.url == landing_response.url:
                    inventory = await self._advertised_api_contract(
                        landing_response, target_url, remaining, explicit_read=api_read_path is not None,
                    )
                if inventory and inventory["status"] == "imported" and api_read_path is not None:
                    api_document_url = inventory["source_url"]
                    documented = [interceptor.operations[item["operation_id"]] for item in inventory["operations"]]
                elif (inventory and inventory["status"] == "imported"
                      and isinstance(kwargs.get("objective"), str) and kwargs["objective"].strip()
                      and any(item["method"] == "GET" for item in inventory["operations"])):
                    api_read_operation_ids = [item["operation_id"] for item in inventory["operations"] if item["method"] == "GET"]
                    advertised_selection = True
                elif inventory is not None or api_read_path is not None:
                    inventory = inventory or {"status": "missing", "operations": []}
                    imported = inventory["status"] == "imported"
                    return await advertised_result(
                        "Imported the advertised API contract. Documented operations remain unexercised."
                        if imported else "A single eligible advertised API contract is required.",
                        "frontier_deferred" if imported else "blocked",
                    )

            if api_document_url is not None and inventory is None:
                try:
                    remaining = max(0.001, float(self.max_exploration_seconds or 120) - (time.time() - start_time))
                    documented = await asyncio.wait_for(
                        self.fetch_api_document(api_document_url, server_url=api_server_url), timeout=remaining)
                except Exception as error:
                    self.blocked_routes[target_url] = f"Supplied API contract could not be loaded ({type(error).__name__})."
                    raise
            if api_document_url is not None:
                api_read_operation_ids = [op.id for op in documented
                                          if op.method == "GET" and urlparse(op.url).path == api_read_path]
                if len(api_read_operation_ids) != 1:
                    if inventory is not None:
                        return await advertised_result("Requested path does not match exactly one advertised GET operation.")
                    self.blocked_routes[target_url] = "Supplied path must match exactly one documented GET operation."
                    raise ValueError(self.blocked_routes[target_url])
                if api_follow_read_path is not None:
                    follow_ids = [op.id for op in documented
                                  if op.method == "GET" and urlparse(op.url).path == api_follow_read_path]
                    if len(follow_ids) != 1:
                        if inventory is not None:
                            return await advertised_result("Follow-up path does not match exactly one advertised GET operation.")
                        self.blocked_routes[target_url] = "Follow-up path must match exactly one documented GET operation."
                        raise ValueError(self.blocked_routes[target_url])
                    api_follow_read_id = follow_ids[0]

            # -----------------------------------------------------------------
            # CLOSED-LOOP COGNITIVE APPLICATION EXPLORATION PIPELINE
            # (OBSERVE -> PLAN -> ACT -> VERIFY -> LEARN -> REPEAT)
            # -----------------------------------------------------------------
            wm = (
                requested_world_model
                or (ctrl.world_model if ctrl else None)
                or self.world_model
            )
            if not browser_only:
                if ctrl is None:
                    from core.logic_auditor.exploration_controller import ExplorationController
                    effective_ceiling = max_actions if (max_actions is not None and max_actions > 0) else self.max_pages_ceiling
                    ctrl = ExplorationController(
                        world_model=wm,
                        exploration_hard_limit=effective_ceiling if effective_ceiling > 0 else 50,
                    )
                else:
                    ctrl.world_model = wm
            self.world_model = wm
            self.controller = ctrl

            effective_budget = kwargs.get("max_exploration_seconds") or self.max_exploration_seconds or 600

            # -----------------------------------------------------------------
            # TIER 1: HIGH-THROUGHPUT SYSTEMATIC ROUTE & FORM EXPLORATION
            # -----------------------------------------------------------------
            tier1_deadline = start_time + (effective_budget * 0.5 if kwargs.get("llm") else effective_budget * 0.85)
            max_tier1_pages = self.max_pages_ceiling if self.max_pages_ceiling > 0 else 30
            forms_submitted_total = 0

            if not browser_only and route_frontier:
                logger.info(f"[Browser AI 🚀] Commencing Tier 1 Systematic Route & Form Exploration (Frontier: {len(route_frontier)} routes, Cap: {max_tier1_pages})...")
                while route_frontier and len(ordered_visited_routes) < max_tier1_pages and time.time() < tier1_deadline:
                    next_url = route_frontier.pop(0)
                    norm_url = self.normalize_url(next_url)
                    if norm_url in visited_routes:
                        continue
                    p_path = urlparse(norm_url).path.lower()
                    if any(d in p_path for d in self._DESTRUCTIVE_ACTIONS):
                        visited_routes.add(norm_url)
                        continue
                    try:
                        logger.info(f"[Browser AI 🌐] Navigating to frontier route [{len(ordered_visited_routes)+1}/{max_tier1_pages}]: {next_url}")
                        await self._navigate(page, next_url, timeout=self.timeout_ms)
                        await self._wait_for_settlement(page)
                        await OverlayManager.dismiss_overlays_if_present(page)
                        visited_routes.add(norm_url)
                        if norm_url not in ordered_visited_routes:
                            ordered_visited_routes.append(norm_url)

                        # Extract new links
                        page_links = await self._extract_in_scope_links(page, target_host)
                        for pl in page_links:
                            if pl not in visited_routes and pl not in route_frontier:
                                route_frontier.append(pl)

                        # Expand tabs/accordions
                        await self._expand_dynamic_tabs_and_accordions(page)

                        # Fill and submit all forms
                        f_count = await self._fill_and_submit_all_forms(page, credentials=credentials)
                        if f_count > 0:
                            forms_submitted_total += f_count
                            logger.info(f"[Browser AI 📝] Populated and submitted {f_count} form(s) on {norm_url}")
                            await self._wait_for_settlement(page)
                            post_sub_links = await self._extract_in_scope_links(page, target_host)
                            for psl in post_sub_links:
                                if psl not in visited_routes and psl not in route_frontier:
                                    route_frontier.append(psl)
                    except Exception as t1_exc:
                        logger.debug(f"[Browser AI] Tier 1 exploration encounter on {next_url}: {t1_exc}")
                        visited_routes.add(norm_url)

                logger.info(f"[Browser AI 🎯] Tier 1 complete: {len(ordered_visited_routes)} routes visited, {forms_submitted_total} forms submitted.")

            from core.browser.cognitive_explorer import CognitiveExplorer
            navigation_model = kwargs.get("llm")
            if navigation_model is None and api_document_url is None:
                from services.llm_factory import get_llm_client, get_nav_client
                navigation_model = (get_llm_client(model=self.model_name) if self.model_name else
                                    get_llm_client() if self.model_role == "primary" else get_nav_client())
            remaining = max(0.1, float(effective_budget) - (time.time() - start_time))
            explorer = CognitiveExplorer(
                llm=navigation_model, target_base_url=target_url,
                wire_interceptor=interceptor, world_model=wm, navigate=self._navigate, settle=self._settle_action,
                action_timeout_ms=self.timeout_ms,
                initial_routes=route_frontier,
                max_steps=max_actions if (max_actions is not None and max_actions > 0) else (max(8, self.max_pages_ceiling * 4) if self.max_pages_ceiling > 0 else 0),
                max_pages=self.max_pages_ceiling,
                deadline_seconds=remaining,
                session_guard=self.ensure_session if self._session_checkpoint else None,
                model_output_tokens=self.model_output_tokens,
                model_options=self.model_options,
                expected_model=self.model_name,
                enable_skills=not browser_only,
                compact_observation=browser_only,
                frame_key=self._frame_key if browser_only else None,
                identity_id=self._runtime_context_id,
                execute_read=self.execute_api_operation,
            )
            self._last_explorer = explorer

            def on_browser_step(index, state, step):
                for current in (state.page_url, page.url):
                    record_visited_route(current)

            def on_page_switched(tab):
                nonlocal page
                page = self.page = self._native_dialog_page = tab
                self._attach_runtime_page(tab)

            def popups_for(tab, *, take=False):
                if self._observed_popups is None:
                    return ()
                if take:
                    return self._observed_popups.pop(tab, ())
                return self._observed_popups.get(tab, ())

            if browser_only:
                self._observed_popups = {}
            exploration = await explorer.explore(
                page, credentials=credentials, on_step_callback=on_browser_step,
                completion_check=kwargs.get("completion_check"),
                input_values=kwargs.get("input_values"),
                strict_input_values=kwargs.get("strict_input_values",False),
                action_outcome_check=kwargs.get("action_outcome_check"),
                independent_action_check=kwargs.get("independent_action_check"),
                verification_sources=kwargs.get("verification_sources"),
                observe_static_coverage=browser_only and kwargs.get("objective") is None,
                api_read_operation_ids=tuple(api_read_operation_ids),
                api_follow_read_id=api_follow_read_id,
                explicit_documented_read=api_document_url is not None,
                advertised_documented_read=advertised_selection,
                api_read_parameters=api_read_parameters,
                observed_document_redirects=(lambda: self._observed_document_redirects(id(context))) if browser_only else None,
                observed_frame_redirects=(lambda: self._observed_frame_redirects(id(context))) if browser_only else None,
                native_dialog_blocker=(lambda: self._native_dialog_blocker) if browser_only else None,
                on_page_switched=on_page_switched if browser_only else None,
                popups_for=popups_for if browser_only else None,
                objective=kwargs.get("objective") or "Discover and exercise ordinary application functionality using observed inputs and controls.",
            )
            exploration["model_role"] = ("not_required" if api_document_url is not None else
                                         "provided" if kwargs.get("llm") is not None else
                                         "explicit" if self.model_name else self.model_role)
            exploration["execution_mode"] = "browser_only" if browser_only else "integrated"
            if inventory is not None:
                reads = {event["operation_id"]: event["status"] for event in exploration["recovery_events"]
                         if event["kind"] == "documented_api_read"}
                for operation in inventory["operations"]:
                    if operation["operation_id"] in reads:
                        operation.update(disposition="observed_response", status=reads[operation["operation_id"]])
                exploration["advertised_api_contract"] = inventory
            exploration["model_options_requested"] = dict(self.model_options)
            for current in exploration["routes_visited"]:
                if current not in ordered_visited_routes:
                    ordered_visited_routes.append(current)
            self._ordered_visited_routes = list(ordered_visited_routes)
            for failed in exploration["failed_routes"]:
                self.failed_routes[failed] = "cognitive_navigation_failed"

            # The current browser state is authoritative. Merging the initial
            # snapshot resurrected cookies/tokens removed during expiry/logout.
            if self._session_checkpoint:
                authenticated_successfully = self._runtime_authenticated
            session_identity = await self._harvest_session_identity(page, context, context_id)
            session_identity.is_active = authenticated_successfully
            # Export storage state if requested
            if save_storage_state_path:
                await self._save_browser_storage(context, Path(save_storage_state_path))

        finally:
            self._observed_popups = None
            if self._native_dialog_page is page:
                self._native_dialog_page = None
                self._native_dialog_responses.clear()
                self._native_dialog_blocker = ""
            # A failed or cancelled observation can leave the last action bound.
            # A retained runtime must not attribute later traffic to that action.
            interceptor.clear_action_context()
            # Export standard HAR trace of intercepted browser traffic (Vercel derive-client pattern)
            try:
                host_clean = parsed_target.netloc.replace(":", "_")
                har_file = (self.output_dir or (Path("output") / host_clean)) / "session_traffic.har"
                self._export_runtime_har(har_file)
            except Exception:
                pass

            if not keep_runtime:
                await self.close_runtime()

        total_elapsed = time.time() - start_time
        return BrowserExplorationResult(
            target_url=target_url,
            discovered_operations=interceptor.get_discovered_operations(),
            observations=interceptor.get_observations(),
            session_identity=session_identity,
            visited_routes=ordered_visited_routes,
            interaction_count=exploration["executed_actions"],
            total_elapsed_seconds=total_elapsed,
            authenticated_successfully=authenticated_successfully,
            world_model=wm,
            disposition='frontier_exhausted' if exploration['disposition'] == 'exhausted' else exploration['disposition'],
            termination_reason=exploration['termination_reason'],
            coverage=exploration,
            goal_verified=exploration.get("disposition") == "completed",

        )

    async def _harvest_session_identity(self, page: Page, context: BrowserContext, context_id: str) -> SessionIdentity:
        """Derive a compatibility view from current scoped state and observed headers.

        BrowserContext remains authoritative for cookie scope. A storage string's
        name or shape cannot establish its authentication scheme or header name.
        """
        cookies = await context.cookies([page.url])
        storage_state = {}
        try:
            storage_state = await page.evaluate("""() => ({
                local: Object.fromEntries(Object.entries(localStorage)),
                session: Object.fromEntries(Object.entries(sessionStorage))
            })""")
        except Exception:
            pass
        flattened_storage = {}
        current_values = set()

        def collect(value, depth=0):
            if depth > 8:
                return
            if isinstance(value, str):
                if value:
                    current_values.add(value)
                if value.startswith(("{", "[", '"')):
                    try:
                        decoded = json.loads(value)
                    except (ValueError, RecursionError):
                        return
                    if decoded != value:
                        collect(decoded, depth + 1)
            elif isinstance(value, dict):
                for item in value.values():
                    collect(item, depth + 1)
            elif isinstance(value, list):
                for item in value:
                    collect(item, depth + 1)

        for store in (storage_state.get("local", {}), storage_state.get("session", {})):
            for key, value in store.items():
                if isinstance(value, str):
                    flattened_storage[key] = value
                collect(value)
        current_values.update(c["value"] for c in cookies if c["value"])
        harvested_headers = {}
        if self.interceptor:
            for operation in self.interceptor.operations.values():
                if self._origin(operation.url) != self._origin(page.url):
                    continue
                for name, value in operation.headers.items():
                    if name.lower() in {"cookie", "host", "content-length"}:
                        continue
                    # Preserve the observed name and serialization. Never invent
                    # Authorization or CSRF headers from a token-looking value.
                    if value in current_values or (
                        value.startswith("Bearer ") and value[7:] in current_values
                    ):
                        harvested_headers[name] = value
        return SessionIdentity(
            context_id=context_id, headers=harvested_headers,
            cookies={c["name"]: c["value"] for c in cookies},
            client_storage=flattened_storage, is_active=self._runtime_authenticated,
        )

    async def get_accessibility_tree(self, page: Page) -> Tuple[str, List[ActionCandidate]]:
        """
        Captures token-minimal W3C accessibility tree snapshot with @eN element indexing (<1,000 tokens).
        """
        return await self.accessibility_agent.get_accessibility_tree(page)

    async def click_indexed(self, page: Page, ref: str) -> bool:
        """Executes atomic click on indexed element @eN."""
        return await self.accessibility_agent.click_indexed(page, ref)

    async def fill_indexed(self, page: Page, ref: str, value: Optional[str] = None) -> bool:
        """Executes atomic fill on indexed element @eN with type-aligned input."""
        return await self.accessibility_agent.fill_indexed(page, ref, value)

    async def select_indexed(self, page: Page, ref: str, value: Optional[str] = None) -> bool:
        """Executes atomic option selection on indexed element @eN."""
        return await self.accessibility_agent.select_indexed(page, ref, value)

    async def _extract_in_scope_links(self, page: Page, target_host: str) -> List[str]:
        """
        Extracts all in-scope internal links and navigation targets from the current page DOM.
        Universal SOTA: Captures standard anchors, data attributes, router links, and interactive elements.
        Filters out logout and session-destroying endpoints.
        """
        extracted = []
        try:
            raw_links = await page.evaluate(r"""() => {
                const links = new Set();
                // 1. Standard anchors and area elements
                document.querySelectorAll('a[href], area[href]').forEach(el => {
                    const h = el.getAttribute('href');
                    if (h && !h.startsWith('javascript:') && !h.startsWith('mailto:') && !h.startsWith('tel:')) {
                        links.add(el.href);
                    }
                });
                // 2. Elements with data-href, data-url, to, or action
                document.querySelectorAll('[data-href], [data-url], [to], [action]').forEach(el => {
                    const h = el.getAttribute('data-href') || el.getAttribute('data-url') || el.getAttribute('to') || el.getAttribute('action');
                    if (h && !h.startsWith('javascript:') && !h.startsWith('mailto:')) {
                        try {
                            links.add(new URL(h, window.location.href).href);
                        } catch (e) {}
                    }
                });
                // 3. Client-side SPA router links (Angular, React Router, Vue Router)
                document.querySelectorAll('[routerlink], [ng-reflect-router-link]').forEach(el => {
                    const h = el.getAttribute('routerlink') || el.getAttribute('ng-reflect-router-link');
                    if (h && typeof h === 'string') {
                        try {
                            links.add(new URL(h.startsWith('/') ? h : '/' + h, window.location.origin).href);
                        } catch (e) {}
                    }
                });
                // 4. Universal SOTA: Elements with data-agent-interactive or onclick extracting destination targets
                document.querySelectorAll('[data-agent-interactive], [onclick]').forEach(el => {
                    const oc = el.getAttribute('onclick') || '';
                    if (oc) {
                        const m = oc.match(/(?:window\.)?location(?:\.href|\.assign)?\s*=\s*['"]([^'"]+)['"]/i) ||
                                  oc.match(/(?:window\.)?location\.assign\(['"]([^'"]+)['"]\)/i) ||
                                  oc.match(/(?:window\.)?location\s*=\s*['"]([^'"]+)['"]/i) ||
                                  oc.match(/['"](\/[a-zA-Z0-9_\-\.\/]{1,100})['"]/);
                        if (m && m[1] && !m[1].startsWith('javascript:') && !m[1].startsWith('mailto:')) {
                            try {
                                links.add(new URL(m[1], window.location.href).href);
                            } catch (e) {}
                        }
                    }
                });
                return Array.from(links);
            }""")

            base_p = page.url if page else ""
            for raw in raw_links:
                full_raw = urllib.parse.urljoin(base_p, raw) if base_p else raw
                norm = self.normalize_url(full_raw)
                try:
                    parsed = urlparse(norm)
                    req_host = parsed.netloc.lower()
                    target_root = WireInterceptor.extract_root_domain(target_host)
                    req_host_no_port = req_host.split(":")[0]
                    root_no_port = target_root.split(":")[0]
                    target_host_no_port = target_host.split(":")[0]
                    is_ip = target_host_no_port.replace(".", "").isdigit()

                    if is_ip or ":" in target_host:
                        is_valid_host = (req_host == target_host)
                    else:
                        is_valid_host = (
                            req_host == target_host or
                            (root_no_port and (req_host_no_port.endswith(f".{root_no_port}") or req_host_no_port == root_no_port) and
                             not any(t in req_host_no_port for t in ("google-analytics", "doubleclick", "sentry.io", "segment.io", "datadoghq", "github.com", "twitter.com")))
                        )
                    if is_valid_host:
                        path_lower = parsed.path.lower()
                        # Exclude static bundles, stylesheets, fonts, and streaming protocols
                        STATIC_NON_PAGE_EXTS = (
                            ".js", ".css", ".map", ".json", ".xml", ".txt", ".ico", ".svg",
                            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2", ".ttf", ".eot"
                        )
                        if any(path_lower.endswith(ext) for ext in STATIC_NON_PAGE_EXTS):
                            continue
                        if any(sp in path_lower for sp in ("/socket.io", "/sockjs", "/webpack-hmr", "/__webpack")):
                            continue

                        # Exclude client-side SPA template placeholders (e.g. {{href}}, ${val})
                        if re.search(r"(\{\{.*?\}\}|\$\{.*?\}|\[\[.*?\]\]|<%.*?%>|<#.*?#>|__.*?__)", norm):
                            continue

                        # Exclude recursive path loops (e.g. /Less-15/Less-15/...)
                        segments = [s for s in path_lower.split("/") if s]
                        if segments and any(segments.count(s) > 2 for s in set(segments)):
                            continue

                        path_query_hash = (parsed.path + parsed.query + parsed.fragment).lower()
                        if not any(k in path_query_hash for k in self._LOGOUT_ROUTES):
                            extracted.append(norm)
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"Link extraction encounter: {e}")

        return extracted

    def _is_in_scope_url(self, url_str: str, target_host: str) -> bool:
        return self._request_allowed(url_str)

    async def _expand_dynamic_tabs_and_accordions(self, page: Page) -> None:
        """Expands safe unselected tabs and accordion headers to unlock hidden views."""
        try:
            tab_elements = page.locator("[role='tab']:not([aria-selected='true']), button[data-bs-toggle='tab'], button[aria-expanded='false']")
            t_count = min(await tab_elements.count(), 4)
            for t_idx in range(t_count):
                tab = tab_elements.nth(t_idx)
                if await tab.is_visible():
                    tab_text = (await tab.inner_text() or "").lower()
                    if not any(d in tab_text for d in self._DESTRUCTIVE_ACTIONS):
                        try:
                            await tab.click(timeout=1500)
                            await page.wait_for_timeout(300)
                        except Exception:
                            pass
        except Exception:
            pass

    async def _fill_and_submit_all_forms(self, page: Page, credentials: Optional[Dict[str, str]] = None) -> int:
        """
        Finds all HTML forms or interactive fieldsets on the page,
        fills visible input fields with valid type-aligned test values,
        handles file uploads, textareas, and submits forms to stimulate backend endpoints.
        """
        submitted = 0
        try:
            forms = page.locator("form")
            form_count = await forms.count()

            seen_form_signatures: Dict[str, int] = {}
            for f_idx in range(form_count):
                form = forms.nth(f_idx)
                if not await form.is_visible():
                    continue

                form_action = (await form.get_attribute("action") or "").lower()
                if any(k in form_action for k in self._LOGOUT_ROUTES):
                    continue

                form_sig = form_action or "local_action"
                if seen_form_signatures.get(form_sig, 0) >= 2:
                    continue
                seen_form_signatures[form_sig] = seen_form_signatures.get(form_sig, 0) + 1

                pw_inputs = form.locator("input[type='password']")
                pw_count = await pw_inputs.count()
                has_old_pw = await form.locator("input[name*='old' i], input[name*='current' i]").count() > 0
                is_delete_action = any(k in form_action for k in ("delete", "destroy", "close-account", "terminate", "cancel-subscription"))
                if (pw_count >= 2 and has_old_pw) or is_delete_action:
                    logger.warning("[Browser AI] Guarding sensitive account state mutation form. Skipping automated submit.")
                    continue

                inputs = form.locator("input:not([type='hidden']):not([type='submit']):not([type='button']):not([type='file']), textarea")
                inp_count = await inputs.count()
                for i_idx in range(inp_count):
                    inp = inputs.nth(i_idx)
                    if not await inp.is_visible():
                        continue

                    itype = (await inp.get_attribute("type") or "text").lower()
                    name = (await inp.get_attribute("name") or await inp.get_attribute("placeholder") or "").lower()

                    if itype == "email" or "email" in name:
                        val = "audit_user@example.local"
                    elif itype == "password" or "pass" in name:
                        val = (credentials.get("password") if credentials else None) or "P@ssw0rd12345!"
                    elif itype == "number" or any(k in name for k in ("qty", "quantity", "amount", "price", "count")):
                        val = "10"
                    elif "ip" in name or "host" in name:
                        val = "127.0.0.1"
                    elif "id" in name:
                        val = "1"
                    elif itype == "tel" or "phone" in name:
                        val = "5550199283"
                    elif itype == "date":
                        val = "2026-10-17"
                    elif itype in {"checkbox", "radio"}:
                        try:
                            await inp.check(timeout=800)
                        except Exception:
                            pass
                        continue
                    else:
                        val = (credentials.get("username") if credentials and "user" in name else None) or (f"test_{name}" if name else "audit_entry")

                    try:
                        await inp.fill(val, timeout=1200)
                    except Exception:
                        pass

                file_inputs = form.locator("input[type='file']")
                file_count = await file_inputs.count()
                for fl_idx in range(file_count):
                    finp = file_inputs.nth(fl_idx)
                    if await finp.is_visible():
                        try:
                            await finp.set_input_files({
                                "name": "audit_test.txt",
                                "mimeType": "text/plain",
                                "buffer": b"N-Astra autonomous security audit test content\n"
                            })
                        except Exception:
                            pass

                selects = form.locator("select")
                sel_count = await selects.count()
                for s_idx in range(sel_count):
                    sel = selects.nth(s_idx)
                    if await sel.is_visible():
                        try:
                            options = await sel.locator("option").all_inner_texts()
                            if len(options) > 1:
                                await sel.select_option(index=1, timeout=1000)
                        except Exception:
                            pass

                submit_btn = form.locator(
                    "button[type='submit'], input[type='submit'], button:not([type='button']):not([type='reset']), "
                    "input[value*='Submit' i], input[value*='Save' i], input[value*='Send' i], input[value*='Sign' i], "
                    "input[value*='Create' i], input[value*='Upload' i], input[value*='Post' i], input[value*='Go' i], "
                    "input[value*='Hack' i], input[value*='Login' i], input[value*='Register' i], input[value*='Search' i], "
                    "button:has-text('Submit'), button:has-text('Save'), button:has-text('Send'), button:has-text('Sign'), "
                    "button:has-text('Create'), button:has-text('Upload'), button:has-text('Post'), button:has-text('Go'), "
                    "button:has-text('Hack'), button:has-text('Register'), button:has-text('Search'), button:has-text('Login')"
                )
                if await submit_btn.count() > 0 and await submit_btn.first.is_visible():
                    btn_text = (await submit_btn.first.inner_text() or await submit_btn.first.get_attribute("value") or "").lower()
                    if not any(d in btn_text for d in self._DESTRUCTIVE_ACTIONS):
                        try:
                            await asyncio.sleep(random.uniform(0.15, 0.35))
                            await submit_btn.first.click(timeout=3000)
                            await self._wait_for_settlement(page)
                            submitted += 1
                        except Exception as submit_err:
                            logger.debug(f"Form submission notice: {submit_err}")
                else:
                    if inp_count > 0:
                        try:
                            await inputs.first.press("Enter")
                            await self._wait_for_settlement(page)
                            submitted += 1
                        except Exception:
                            pass

            standalone_inputs = page.locator("input[type='search'], input[name='search'], input[placeholder*='search' i], input#search")
            if await standalone_inputs.count() > 0:
                for s_idx in range(await standalone_inputs.count()):
                    sinp = standalone_inputs.nth(s_idx)
                    if await sinp.is_visible():
                        try:
                            await sinp.fill("test_query", timeout=1000)
                            await sinp.press("Enter")
                            await self._wait_for_settlement(page)
                            submitted += 1
                        except Exception:
                            pass
        except Exception as e:
            logger.debug(f"[BrowserEngine] _fill_and_submit_all_forms notice: {e}")
        return submitted

    @staticmethod
    async def _visible_mfa_input(page):
        candidates = page.locator(
            "input[autocomplete~='one-time-code' i], input[name='otp' i], input[name='totp' i], "
            "input[name='otp_code' i], input[name='2fa_code' i], input[name='mfa_code' i], input[name='one_time_code' i]"
        )
        for index in range(await candidates.count()):
            candidate = candidates.nth(index)
            if await candidate.is_visible():
                return candidate
        return None

    def _record_mfa_required(self):
        self.policy_events.append({"event": "login_challenge_required", "challenge": "mfa",
                                   "user_interaction_required": True})
        logger.info("[Browser AI] Multi-factor authentication requires user interaction")

    async def _attempt_atomic_login(self, page: Page, credentials: Dict[str, str], base_url: str) -> bool:
        """
        Detects login form inputs and performs an atomic fill + submit sequence.
        Interacts purely with elements discovered on the active DOM without blind URL guessing.
        Verifies login success before returning True.
        """
        username = credentials.get("username", "")
        password = credentials.get("password", "")
        if not (username and password):
            return False

        async def rejected_document_since(time_origin):
            navigation = await page.evaluate("""() => ({
                timeOrigin: performance.timeOrigin,
                status: performance.getEntriesByType('navigation')[0]?.responseStatus ?? 0,
            })""")
            if navigation["timeOrigin"] == time_origin or navigation["status"] < 400:
                return False
            status = navigation["status"]
            event = "login_rejected" if status == 401 else "login_document_error"
            self.policy_events.append({"event": event, "status": status})
            logger.warning("[Browser AI] Login submission returned an HTTP %s document", status)
            return True

        try:
            # 1. Dismiss overlays first so navigation and form elements are clickable
            await OverlayManager.dismiss_overlays_if_present(page)

            # 2. Check if current view already has a visible password field
            pwd_input = page.locator("input[type='password'], input[autocomplete='current-password']")
            has_password_form = False
            for i in range(await pwd_input.count()):
                if await pwd_input.nth(i).is_visible():
                    has_password_form = True
                    break

            # 3. If no login form on current view, navigate to the login view
            if not has_password_form:
                if await self._visible_mfa_input(page) is not None:
                    self._record_mfa_required()
                    return False
                # A. Check for Account / User dropdown button (W3C ARIA menu affordance or semantic label)
                account_btn = page.locator(
                    "button[aria-label*='account' i], a[aria-label*='account' i], "
                    "button[aria-haspopup='menu'], [aria-expanded='false'][role='button'], "
                    "button:has-text('Account'), a:has-text('Account'), [aria-label*='user' i], [aria-label*='profile' i]"
                )
                for i in range(await account_btn.count()):
                    btn = account_btn.nth(i)
                    if await btn.is_visible():
                        logger.info("[Browser AI] Opening Account navigation menu...")
                        try:
                            await btn.click(timeout=2000)
                            await page.wait_for_timeout(350)
                        except Exception:
                            pass
                        break

                # B. Look for visible Login / Sign In link or button (on page, opened dropdown, or CDK overlay menu)
                login_candidates = page.locator(
                    "button:has-text('Login'), button:has-text('Log in'), "
                    "button:has-text('Sign In'), button:has-text('Sign in'), "
                    "mat-menu-panel button, [role='menu'] button, [role='menu'] a, [role='menuitem'], "
                    "a[href*='login' i], a[href*='signin' i], a[href*='sign-in' i], a[href*='auth' i], "
                    "a:has-text('Login'), a:has-text('Log in'), a:has-text('Sign In'), a:has-text('Sign in'), "
                    "[routerlink*='login' i], [routerlink*='signin' i]"
                )
                navigated_to_login = False
                for i in range(await login_candidates.count()):
                    c = login_candidates.nth(i)
                    if await c.is_visible():
                        logger.info(f"[Browser AI] Navigating via visible Login element #{i}...")
                        try:
                            await c.click(timeout=3000)
                            await self._wait_for_settlement(page)
                            await OverlayManager.dismiss_overlays_if_present(page)
                            navigated_to_login = True
                            break
                        except Exception:
                            pass

            # 4. Check for Two-Step / Identifier-First Authentication Check (e.g., Clerk, Google, Okta)
            pwd_input = page.locator("input[type='password'], input[autocomplete='current-password']")
            user_input = page.locator(
                "input[type='email'], input[autocomplete='username'], "
                "input[name='identifier'], input[name*='user' i], input[name*='login' i], input[name*='email' i]"
            )

            # Check if identifier-first (only if on an auth view without password)
            is_auth_route = any(k in page.url.lower() for k in ("login", "signin", "auth", "sign-in"))
            if await pwd_input.count() == 0 and is_auth_route and await user_input.count() > 0:
                for i in range(await user_input.count()):
                    u_cand = user_input.nth(i)
                    if await u_cand.is_visible():
                        logger.info("[Browser AI] Filled identifier on the identifier-first login form")
                        await u_cand.fill(username)
                        next_btn = page.locator(
                            "button:has-text('Next'), button:has-text('Continue'), button:has-text('Proceed'), "
                            "input[value*='Next' i], input[value*='Continue' i], button[type='submit'], input[type='submit']"
                        )
                        for j in range(await next_btn.count()):
                            nb = next_btn.nth(j)
                            if await nb.is_visible():
                                logger.info("[Browser AI] Submitting identifier step...")
                                await nb.click()
                                await self._wait_for_settlement(page)
                                await OverlayManager.dismiss_overlays_if_present(page)
                                break
                        break

            # 5. Standard Form Fill (Email / Username + Password)
            pwd_input = page.locator("input[type='password'], input[autocomplete='current-password']")

            login_submitted = False
            filled_identifier = str(username)
            for p_idx in range(await pwd_input.count()):
                p_elem = pwd_input.nth(p_idx)
                if await p_elem.is_visible():
                    # Scope lookup to enclosing form/card/dialog container to avoid matching navbar search bar
                    container = p_elem.locator(
                        "xpath=ancestor::form | ancestor::mat-card | ancestor::div[contains(@class, 'card')] | "
                        "ancestor::div[contains(@class, 'login')] | ancestor::div[contains(@class, 'auth')] | "
                        "ancestor::div[contains(@class, 'container')]"
                    ).first
                    has_container = await container.count() > 0
                    search_scope = container if has_container else page

                    user_input = search_scope.locator(
                        "input[type='email'], input[autocomplete='username'], "
                        "input[name='identifier'], input[name*='user' i], input[name*='login' i], input[name*='email' i], "
                        "input[name*='uname' i], input[name*='uid' i], input[type='text']"
                    )

                    for u_idx in range(await user_input.count()):
                        u_elem = user_input.nth(u_idx)
                        if await u_elem.is_visible() and u_elem != p_elem:
                            u_type = (await u_elem.get_attribute("type") or "").lower()
                            u_name = (await u_elem.get_attribute("name") or "").lower()
                            u_ph = (await u_elem.get_attribute("placeholder") or "").lower()
                            u_id = (await u_elem.get_attribute("id") or "").lower()
                            # Semantic distinction between explicit username fields vs email fields
                            is_explicit_username = any(k in (u_ph + " " + u_name) for k in ("username", "user name", "uname", "login", "user id", "userid"))
                            is_email_field = (u_type == "email") or (
                                any("email" in s for s in (u_name, u_ph, u_id))
                                and not is_explicit_username
                            )
                            val_to_fill = credentials.get("email") if (is_email_field and credentials.get("email")) else username
                            if is_email_field and "@" not in str(val_to_fill) and credentials.get("email"):
                                val_to_fill = credentials["email"]
                            await u_elem.fill(str(val_to_fill))
                            filled_identifier = str(val_to_fill)
                            logger.info("[Browser AI] Filled username/email")
                            break

                    await p_elem.fill(password)
                    logger.info("[Browser AI] Filled password.")

                    # Look for submit button inside the same container
                    # Strict priority tiers: Explicit submit buttons inside form container first, excluding navigation bar elements
                    submit_btn = search_scope.locator(
                        "button[type='submit'], input[type='submit'], "
                        "form button:not([type]), [role='form'] button:not([type])"
                    )
                    if await submit_btn.count() == 0:
                        submit_btn = search_scope.locator(
                            "form button:has-text('Login'), form button:has-text('Log in'), form button:has-text('Sign in'), form button:has-text('Sign In'), "
                            "button:has-text('Login'), button:has-text('Log in'), "
                            "button:has-text('Sign In'), button:has-text('Continue'), input[type='submit']"
                        )
                    if await submit_btn.count() == 0:
                        submit_btn = page.locator("button[type='submit'], input[type='submit']")

                    for s_idx in range(await submit_btn.count()):
                        s_elem = submit_btn.nth(s_idx)
                        if await s_elem.is_visible():
                            logger.info("[Browser AI] Submitting login form...")
                            try:
                                submitted_from = await page.evaluate("() => performance.timeOrigin")
                                await s_elem.click(timeout=5000)
                                login_submitted = True
                                await page.wait_for_timeout(1500)
                                await self._wait_for_settlement(page)
                                break
                            except Exception as click_err:
                                logger.debug(f"Submit click encounter: {click_err}")
                    if login_submitted:
                        break

            if not login_submitted:
                logger.warning("[Browser AI] No visible login submission button or credentials form found on active page.")
                return False
            # 6. Check for Multi-Factor Authentication (MFA / 2FA / OTP) Screen
            otp_input = await self._visible_mfa_input(page)
            if otp_input is None and await rejected_document_since(submitted_from):
                return False
            if otp_input is not None:
                logger.info("[Browser AI] Detected Multi-Factor Authentication (MFA / OTP) prompt.")
                totp_secret = credentials.get("totp_secret") or os.environ.get("TARGET_TOTP_SECRET")
                otp_submitted = False
                if totp_secret:
                    clean_secret = totp_secret.strip()
                    try:
                        if clean_secret.isdigit() and len(clean_secret) in (6, 8):
                            otp_code = clean_secret
                        else:
                            import pyotp
                            totp = pyotp.TOTP(clean_secret.replace(" ", "").upper())
                            otp_code = totp.now()

                        await otp_input.fill(otp_code)
                        otp_submit = page.locator("button:has-text('Verify'), button:has-text('Submit'), button:has-text('Continue'), button[type='submit']")
                        for oi in range(await otp_submit.count()):
                            osub = otp_submit.nth(oi)
                            if await osub.is_visible():
                                otp_document = await page.evaluate("() => performance.timeOrigin")
                                await osub.click()
                                await self._wait_for_settlement(page)
                                otp_submitted = True
                                break
                    except Exception as totp_err:
                        logger.debug("TOTP execution failed (%s)", type(totp_err).__name__)
                if not otp_submitted or await self._visible_mfa_input(page) is not None:
                    self._record_mfa_required()
                    return False
                if await rejected_document_since(otp_document):
                    return False

            # 7. VERIFICATION GATE: Check if authentication succeeded
            await OverlayManager.dismiss_overlays_if_present(page)

            # A. Check for error banner/alert
            error_elem = page.locator(
                "[role='alert'], [aria-live='assertive'], .error, .alert, .message, .notification, "
                ".flash-error, .login-error, [class*='error' i], [aria-invalid='true']"
            )
            for e_idx in range(await error_elem.count()):
                err = error_elem.nth(e_idx)
                if await err.is_visible():
                    err_txt = (await err.inner_text()).lower()
                    if any(term in err_txt for term in ("invalid", "incorrect", "failed", "error", "bad credentials", "unauthorized")):
                        logger.error("[Browser AI] Login rejected by target application")
                        self.policy_events.append({"event": "login_rejected"})
                        return False

            # B. Check for session tokens in localStorage or cookies
            storage_keys = await page.evaluate("() => Object.keys(localStorage)")
            has_token = any(k.lower() in ("token", "jwt", "authorization", "auth", "session", "id_token") for k in storage_keys)
            if not has_token:
                # Target-agnostic inspection of localStorage values for JWTs, bearer tokens, or serialized session data
                has_token = await page.evaluate("""() => {
                    try {
                        for (let i = 0; i < localStorage.length; i++) {
                            const val = localStorage.getItem(localStorage.key(i)) || '';
                            if (val.includes('eyJ') || val.toLowerCase().includes('bearer') || val.toLowerCase().includes('token')) {
                                return true;
                            }
                        }
                    } catch (e) {}
                    return false;
                }""")

            cookies = await page.context.cookies()
            has_auth_cookie = any(
                any(t in c["name"].lower() for t in ("session", "token", "auth", "sid", "logged_in"))
                for c in cookies
            )

            # C. Check if password field is no longer visible
            pwd_still_visible = False
            for p_idx in range(await pwd_input.count()):
                if await pwd_input.nth(p_idx).is_visible():
                    pwd_still_visible = True
                    break

            # D. Check if Logout button or authenticated user menu appeared
            logout_btn = page.locator(
                "button:has-text('Logout'), button:has-text('Log out'), "
                "button:has-text('Sign out'), a:has-text('Logout'), a:has-text('Log out'), a[href*='logout' i]"
            )
            has_logout = False
            for l_idx in range(await logout_btn.count()):
                if await logout_btn.nth(l_idx).is_visible():
                    has_logout = True
                    break

            # If the page is still explicitly on a login URL and a password input is still visible, login did not succeed
            is_still_login_view = self._is_login_page_or_redirect(page.url, "") or any(k in page.url.lower() for k in ("login", "signin", "auth"))
            if is_still_login_view and pwd_still_visible and not has_logout:
                alt_identifier = username if filled_identifier != str(username) else credentials.get("email")
                if alt_identifier and str(alt_identifier) != filled_identifier:
                    logger.info(f"[Browser AI] Primary credential format ({filled_identifier}) did not clear auth boundary. Retrying with alternate format: {alt_identifier}")
                    try:
                        for u_idx in range(await user_input.count()):
                            u_elem = user_input.nth(u_idx)
                            if await u_elem.is_visible():
                                await u_elem.fill(str(alt_identifier))
                                break
                        for p_idx in range(await pwd_input.count()):
                            p_elem = pwd_input.nth(p_idx)
                            if await p_elem.is_visible():
                                await p_elem.fill(password)
                                break
                        for s_idx in range(await submit_btn.count()):
                            s_elem = submit_btn.nth(s_idx)
                            if await s_elem.is_visible():
                                submitted_from = await page.evaluate("() => performance.timeOrigin")
                                await s_elem.click(timeout=5000)
                                await page.wait_for_timeout(1500)
                                await self._wait_for_settlement(page)
                                if await rejected_document_since(submitted_from):
                                    return False
                                break

                        # Re-evaluate verification signals after fallback attempt
                        token_keys = ("token", "jwt", "auth", "session", "access_token", "id_token")
                        has_token = any(
                            any(tk in k.lower() for tk in token_keys)
                            for k in list(self.adapter.storage_tokens.keys())
                        )
                        pwd_still_visible = False
                        for p_idx in range(await pwd_input.count()):
                            if await pwd_input.nth(p_idx).is_visible():
                                pwd_still_visible = True
                                break
                        for l_idx in range(await logout_btn.count()):
                            if await logout_btn.nth(l_idx).is_visible():
                                has_logout = True
                                break
                        is_still_login_view = self._is_login_page_or_redirect(page.url, "") or any(k in page.url.lower() for k in ("login", "signin", "auth"))
                    except Exception as retry_err:
                        logger.debug(f"[Browser AI] Credential fallback retry notice: {retry_err}")

                if is_still_login_view and pwd_still_visible and not has_logout:
                    logger.warning(f"[Browser AI] Login form submitted but active view remained on login interface ({page.url}).")
                    return False

            if has_logout or not pwd_still_visible or has_token or (has_auth_cookie and not is_still_login_view):
                logger.info(f"[Browser AI] [+] Login confirmed and verified on {page.url}!")
                return True
            else:
                logger.warning(f"[Browser AI] Login form submitted but session was not verified on {page.url}.")
                return False

        except Exception as e:
            logger.debug("Atomic login failed (%s)", type(e).__name__)

        return False

    @classmethod
    def _is_login_page_or_redirect(cls, actual_page_url: str, attempted_target_url: str) -> bool:
        """
        Determines whether the browser landed on a login page as a result of session expiration/invalidation,
        rather than intentional navigation.
        """
        actual_path = urlparse(actual_page_url).path.lower()
        attempted_path = urlparse(attempted_target_url).path.lower()

        # If user explicitly intended to visit login, it's not an involuntary kickout
        if any(term in attempted_path for term in ("login", "signin", "sign-in", "authenticate", "auth")):
            return False

        auth_path_markers = (
            "/login", "/signin", "/sign-in", "/log-in", "/authenticate",
            "/auth", "/account/login", "/users/sign_in", "login.php"
        )
        return any(ind in actual_path for ind in auth_path_markers)

    async def _has_involuntary_login_form(self, page: Page, attempted_target_url: str) -> bool:
        """
        Checks if page URL redirected to login or DOM contains an unexpected login form
        indicating an involuntary session invalidation kickout.
        Guarantees that in-app password forms (e.g. security challenges, password change tabs,
        transfer verifications) on authenticated views are not misclassified as session kickouts.
        """
        if self._is_login_page_or_redirect(page.url, attempted_target_url):
            return True

        # If the page still has authenticated indicators (e.g. visible logout button or user menu),
        # the session is intact and active.
        try:
            logout_count = await page.locator(
                "a[href*='logout' i], button:has-text('Logout'), button:has-text('Log out'), "
                "button:has-text('Sign out'), a:has-text('Logout'), a:has-text('Log out'), "
                "[aria-label*='logout' i], [aria-label*='sign out' i]"
            ).count()
            if logout_count > 0:
                return False
        except Exception:
            pass

        attempted_path = urlparse(attempted_target_url).path.lower()
        if not any(term in attempted_path for term in ("login", "signin", "sign-in", "authenticate", "auth")):
            try:
                # If a password input is visible on an otherwise protected route without authenticated shell
                pwds = page.locator("input[type='password']")
                if await pwds.count() > 0 and await pwds.first.is_visible():
                    # Check if the enclosing form is explicitly an authentication/session form
                    parent_form = pwds.first.locator("xpath=ancestor::form")
                    if await parent_form.count() > 0:
                        form_action = (await parent_form.first.get_attribute("action") or "").lower()
                        # If action points to an in-app feature/challenge, do not misclassify as login kickout
                        if form_action and not any(term in form_action for term in ("login", "signin", "auth", "session")):
                            return False
                    return True
            except Exception:
                pass
        return False

    async def _wait_for_settlement(self, page: Page) -> None:
        """Waits for network quietness, client-side DOM hydration, and activates canvas accessibility if present."""
        await self._settle_action(page)
        try:
            await page.wait_for_load_state("networkidle", timeout=2500)
        except Exception:
            await page.wait_for_timeout(400)
        if self.browser_only and not page.is_closed():
            await self._settle_startup_frame_redirects(page)

        # Activate Flutter Web / Canvas accessibility semantics tree if present
        try:
            await AccessibilityAgent.activate_canvas_semantics(page)
        except Exception:
            pass

# =====================================================================
# CLI Standalone Runner Entrypoint
# =====================================================================

def parse_cli_args():
    parser = argparse.ArgumentParser(
        description="Autonomous Browser AI Subsystem - Real-World Web & API Exploration"
    )
    parser.add_argument("url", help="Target base URL (e.g. http://127.0.0.1:3000 or http://target.local)")
    parser.add_argument("--model-role", choices=("primary", "navigation"), default="primary", help="Configured local model role for core planning; primary prioritizes reasoning quality")
    parser.add_argument("--model", dest="model_name", default=None, help="Explicit installed model for this browser run; does not change saved configuration")
    parser.add_argument("--disable-thinking", dest="model_think", action="store_const", const=False, default=None, help="Request non-thinking mode for this browser run")
    parser.add_argument("--model-context", type=int, default=None, help="Optional local model context allowance")
    parser.add_argument("--repeat-penalty", type=float, default=None, help="Optional local repetition penalty for this browser run")
    parser.add_argument("--model-output-tokens", type=int, default=None, help="Optional per-run model output allowance; preserves client default when omitted")
    parser.add_argument("--timeout", type=float, default=120.0, help="End-to-end browser deadline in seconds")
    parser.add_argument("--output-dir", default=None, help="Isolated run evidence directory")
    parser.add_argument("--username", "-u", default=None, help="Optional username/email for login")
    parser.add_argument("--password", "-p", default=None, help="Optional password for login")
    parser.add_argument("--proxy", default=None, help="Upstream HTTP/SOCKS proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--headed", "--visible", dest="headed", action="store_true", help="Launch in visible/headed browser mode")
    parser.add_argument("--totp", "--totp-secret", dest="totp_secret", nargs="?", const="AUTO", default=None, help="Compatibility option; requires explicit user MFA interaction, no secret automation")
    parser.add_argument("--storage-state", default=None, help="Path to pre-authenticated Playwright storage_state.json")
    parser.add_argument("--save-storage-state", default=None, help="Save harvested storage state to JSON file")
    parser.add_argument("--sso-domain", action="append", default=[], help="Additional SSO domain to whitelist during authentication")
    parser.add_argument("--no-stealth", action="store_true", help="Disable anti-detection stealth patches")
    parser.add_argument("--max-pages", "-m", type=int, default=0, help="Stop exploration after observing this many distinct page URLs following login setup (0 = no page limit)")
    parser.add_argument("--openapi-url", help="Same-origin OpenAPI contract URL for an explicit documented read")
    parser.add_argument("--api-server-url", help="Explicit same-origin base URL for the supplied OpenAPI contract")
    parser.add_argument("--api-read-path", help="Exact GET path template from the supplied or advertised OpenAPI contract")
    parser.add_argument("--api-parameters-file", type=Path, help="JSON file containing path_params and query_params for the first GET")
    parser.add_argument("--api-follow-read-path", help="Exact GET template for one OpenAPI-linked read, including the same operation with new inputs")
    parser.add_argument("--graphql-query-file", type=Path, help="File containing one read-only GraphQL query at the supplied endpoint")
    parser.add_argument("--graphql-variables-file", type=Path, help="JSON object containing values for declared query variables")
    parser.add_argument("--wsdl-file", type=Path, help="Local WSDL 1.1 document declaring the supplied SOAP endpoint")
    parser.add_argument("--wsdl-url", help="Explicit same-origin URL of the WSDL 1.1 document")
    parser.add_argument("--soap-envelope-file", type=Path, help="XML envelope containing the exact SOAP request")
    parser.add_argument("--soap-operation", help="Exact SOAP operation name declared by the WSDL")
    args = parser.parse_args()
    args.graphql_query = args.graphql_variables = None
    args.soap_wsdl = args.soap_envelope = None
    if args.wsdl_file or args.wsdl_url is not None or args.soap_envelope_file or args.soap_operation is not None:
        if bool(args.wsdl_file) == bool(args.wsdl_url) or not (args.soap_envelope_file and args.soap_operation):
            parser.error("SOAP requires one WSDL source, --soap-envelope-file, and --soap-operation")
        try:
            if args.wsdl_file:
                args.soap_wsdl = args.wsdl_file.read_text(encoding="utf-8-sig")
            args.soap_envelope = args.soap_envelope_file.read_text(encoding="utf-8-sig")
        except (OSError, ValueError):
            parser.error("Cannot read the supplied WSDL or SOAP envelope file.")
    if args.graphql_variables_file and not args.graphql_query_file:
        parser.error("--graphql-variables-file requires --graphql-query-file")
    if args.graphql_query_file:
        try:
            args.graphql_query = args.graphql_query_file.read_text(encoding="utf-8-sig")
            if args.graphql_variables_file:
                args.graphql_variables = json.loads(args.graphql_variables_file.read_text(encoding="utf-8-sig"))
                if not isinstance(args.graphql_variables, dict):
                    raise ValueError("Expected a variables object")
        except (OSError, ValueError):
            parser.error("Cannot read the supplied GraphQL query or variables file.")
    if args.openapi_url is not None and args.api_read_path is None:
        parser.error("--openapi-url requires --api-read-path")
    if args.api_follow_read_path is not None and args.api_read_path is None:
        parser.error("--api-follow-read-path requires --api-read-path")
    if args.api_server_url is not None and (args.api_read_path is None or args.openapi_url is None):
        parser.error("--api-server-url requires --openapi-url and --api-read-path")
    args.api_read_parameters = None
    if args.api_parameters_file is not None:
        if args.api_read_path is None:
            parser.error("--api-parameters-file requires --api-read-path")
        def unique_object(pairs):
            result = dict(pairs)
            if len(result) != len(pairs):
                raise ValueError("Duplicate fields in API parameters")
            return result

        try:
            with args.api_parameters_file.open("rb") as parameter_file:
                encoded = parameter_file.read(65537)
            if len(encoded) > 65536:
                raise ValueError("API parameters file exceeds 64 KiB")
            args.api_read_parameters = json.loads(encoded.decode("utf-8-sig"), object_pairs_hook=unique_object)
            if not isinstance(args.api_read_parameters, dict):
                raise ValueError("API parameters require a JSON object")
            json.dumps(args.api_read_parameters, allow_nan=False)
        except (OSError, ValueError, RecursionError):
            parser.error("Cannot read a bounded JSON object from the API parameters file.")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.max_pages < 0:
        parser.error("--max-pages must be non-negative")
    if args.model_name is not None and not args.model_name.strip():
        parser.error("--model must identify an installed model")
    if args.model_output_tokens is not None and args.model_output_tokens <= 0:
        parser.error("--model-output-tokens must be positive")
    from core.browser.cognitive_explorer import CognitiveExplorer
    try:
        CognitiveExplorer.validate_model_options({"think":args.model_think, "num_ctx":args.model_context,
                                                  "repeat_penalty":args.repeat_penalty})
    except ValueError as exc:
        parser.error(str(exc))
    return args


async def run_cli():
    args = parse_cli_args()
    credentials = {"username": args.username, "password": args.password} if args.username and args.password else None
    model_options = {k:v for k,v in {"think":args.model_think, "num_ctx":args.model_context,
                                     "repeat_penalty":args.repeat_penalty}.items() if v is not None}
    engine = BrowserEngine(headless=not args.headed, proxy_url=args.proxy,
                           max_pages_ceiling=args.max_pages, enable_stealth=False,
                           max_exploration_seconds=args.timeout, output_dir=args.output_dir, model_role=args.model_role,
                           model_output_tokens=args.model_output_tokens,
                           model_name=args.model_name, model_options=model_options, browser_only=True)
    started = time.monotonic()
    try:
        if args.totp_secret:
            result = BrowserExplorationResult(
                target_url=args.url, disposition="blocked",
                termination_reason="MFA requires an explicit user interaction; secret automation is unsupported",
            )
        else:
            result = await asyncio.wait_for(engine.explore(
                target_url=args.url, credentials=credentials,
                storage_state_path=args.storage_state,
                save_storage_state_path=args.save_storage_state,
                sso_domains=args.sso_domain,
                api_document_url=args.openapi_url,
                api_server_url=args.api_server_url,
                api_read_path=args.api_read_path,
                api_read_parameters=args.api_read_parameters,
                api_follow_read_path=args.api_follow_read_path,
                graphql_query=args.graphql_query,
                graphql_variables=args.graphql_variables,
                soap_wsdl=args.soap_wsdl,
                soap_wsdl_url=args.wsdl_url,
                soap_envelope=args.soap_envelope,
                soap_operation=args.soap_operation,
            ), timeout=args.timeout)
    except asyncio.TimeoutError:
        result = BrowserExplorationResult(
            target_url=args.url, disposition="deadline",
            termination_reason="Browser deadline reached",
            visited_routes=list(engine._ordered_visited_routes),
            discovered_operations=engine.interceptor.get_discovered_operations() if engine.interceptor else [],
            observations=engine.interceptor.get_observations() if engine.interceptor else [],
            failed_routes=dict(engine.failed_routes), blocked_routes=dict(engine.blocked_routes),
            policy_events=list(engine.policy_events),
            interaction_count=engine._partial_browser_coverage.get("executed_actions", 0),
            coverage=engine._partial_browser_coverage,
        )
    result.total_elapsed_seconds = max(result.total_elapsed_seconds, time.monotonic() - started)
    if args.output_dir:
        directory = Path(args.output_dir)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "result.json").write_text(
            result.model_dump_json(indent=2, exclude={
                "world_model": True,
                "session_identity": {"headers", "cookies", "client_storage", "refresh_token", "csrf_token"},
            }),
            encoding="utf-8",
        )
    print(f"Disposition: {result.disposition}; authenticated: {result.authenticated_successfully}; routes: {len(result.visited_routes)}; observations: {len(result.observations)}")
    if result.termination_reason:
        print(f"Reason: {result.termination_reason}")


if __name__ == "__main__":
    asyncio.run(run_cli())
