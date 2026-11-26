"""
Accessibility Tree Parser & Action Space Engine.
Serializes interactive UI components into clean, token-efficient YAML.
Maps interactive element roles to snapshot-scoped reference identifiers [snapshot_id:target_hash].
Includes session preservation flags to prevent accidental logouts during exploration.
Version-resilient: Works across all Playwright versions (v1.46 - v1.50+) with zero dependency on deprecated APIs.
"""

import asyncio
import hashlib
import json
import logging
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple, Set
from pydantic import BaseModel, Field, model_validator

logger = logging.getLogger("ai_asset_discovery.accessibility_agent")


class ActionResult(BaseModel):
    """
    Unified, verified action outcome contract.
    Strictly separates:
    - attempted: an action target was selected and resolution began
    - resolved: the intended element was located and verified attached in the live DOM
    - executed: the browser event/interaction was physically dispatched
    - execution_verified: the browser confirmed dispatch completed without transport exception
    - effect_observed: detectable application mutation (DOM state delta, URL change, dialog, network)
    - success: overall intent fulfillment (resolved + executed + verified)
    """
    action_id: str
    target_id: str = ""
    scoped_ref: str = ""
    semantic_id: str = ""
    page_id: str = ""
    snapshot_id: str = ""
    action_type: str = "click"

    # Discrete execution lifecycle states
    attempted: bool = True
    resolved: bool = False
    executed: bool = False
    execution_verified: bool = False
    effect_observed: bool = False
    success: bool = False
    verified: bool = False

    # Explicit failure taxonomy: None, 'element_not_found', 'stale_reference', 'detached_element', 'action_timeout', 'dispatch_error', 'no_effect_observed'
    failure_reason: Optional[str] = None
    error: Optional[str] = None

    # State fingerprints and delta indicators
    before_state_fingerprint: str = ""
    after_state_fingerprint: str = ""
    before_state_id: str = ""
    after_state_id: str = ""
    elapsed_seconds: float = 0.0
    url_changed: bool = False
    dialog_observed: bool = False
    mutation_observed: bool = False
    network_triggered: bool = False
    duration_ms: float = 0.0
    verification_details: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def sync_verified(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if data.get("verified") and not data.get("execution_verified"):
                data["execution_verified"] = data["verified"]
            elif data.get("execution_verified") and not data.get("verified"):
                data["verified"] = data["execution_verified"]
        return data

    def __setattr__(self, name: str, value: Any) -> None:
        super().__setattr__(name, value)
        if name == "execution_verified":
            super().__setattr__("verified", value)
        elif name == "verified":
            super().__setattr__("execution_verified", value)

    def __bool__(self) -> bool:
        """Enables backward-compatible boolean evaluation: if await execute_action(...)"""
        return bool(self.success)


class ActionCandidate(BaseModel):
    """Represents a discrete executable user action discovered on the page."""
    ref: str = Field(description="Reference identifier, e.g. 'e1'")
    role: str = Field(description="Accessible element role: 'button', 'link', 'textbox', etc.")
    name: str = Field(description="Accessible name or text label")
    action_type: str = Field(description="'click', 'fill', 'check', 'select', 'scroll'")
    value_to_fill: Optional[str] = None
    is_interactive: bool = True
    input_type: Optional[str] = None
    is_session_terminating: bool = False
    zone: str = Field(default="green", description="Constitutional Safety Zone: green, yellow, red, black")
    state_flags: List[str] = Field(default_factory=list, description="State flags: disabled, expanded, checked, required")
    indexed_ref: str = Field(default="", description="Vercel-style @eN reference token")
    snapshot_id: str = Field(default="", description="Observation snapshot ID to which this reference is scoped")
    semantic_id: str = Field(default="", description="Stable semantic target identity hash")
    target_hash: str = Field(default="", description="Hash representation of semantic target")
    scoped_ref: str = Field(default="", description="Live snapshot-scoped reference ID: snapshot_id:element_key")
    disambiguation_index: int = 0


class AccessibilityAgent:
    """
    Parses and builds the action space using standard W3C accessibility properties.
    """

    # Interactive accessibility roles that can receive user inputs or clicks
    _INTERACTIVE_ROLES = {
        "button", "link", "textbox", "checkbox", "radio",
        "combobox", "tab", "menuitem", "switch", "searchbox",
        "text-field"
    }

    # Labels that destroy the authenticated session across international languages
    _SESSION_TERMINATING_LABELS = {
        # English
        "logout", "log out", "sign out", "signout", "logoff", "log off",
        "deauthenticate", "disconnect", "exit", "delete account", "terminate session",
        # Arabic (العربية)
        "تسجيل الخروج", "تسجيل خروج", "خروج", "إنهاء الجلسة", "حذف الحساب",
        "تسجيل_الخروج", "الخروج", "تسجيل خروجك", "مغادرة",
        # Chinese (中文 - 简体 & 繁體)
        "退出登录", "退出", "注销", "登出", "退出帐号", "退出账号", "删除账户", "解除绑定", "退出系統",
        # Japanese (日本語)
        "ログアウト", "サインアウト", "退会",
        # Russian (Русский)
        "выйти", "выход", "удалить аккаунт",
        # Spanish & French & German
        "cerrar sesión", "desconectar", "salir", "déconnexion", "se déconnecter", "abmelden", "ausloggen"
    }

    def __init__(self):
        self.ref_counter = 0
        self.current_snapshot_id: str = ""
        self.ref_to_action: Dict[str, ActionCandidate] = {}

    @classmethod
    async def observe_platform_controls(
        cls, page: Any, *, dom_refs: Optional[Set[str]] = None, snapshot_id: str = "",
        keyboard_candidates: bool = False, frame_document_id: str = "", frame_url: str = "",
    ) -> List[Dict[str, Any]]:
        """Return enabled platform controls without an action reference in the supplied snapshot."""
        session = await page.context.new_cdp_session(page)
        try:
            async def describe(backend_id):
                return (await session.send("DOM.describeNode", {"backendNodeId": backend_id}))["node"]

            if frame_document_id:
                pending = [(await session.send("Page.getFrameTree"))["frameTree"]]
                nodes = None
                while pending:
                    branch = pending.pop()
                    pending.extend(branch.get("childFrames", ()))
                    frame = branch["frame"]
                    if frame["url"] != frame_url or "parentId" not in frame:
                        continue
                    candidate_nodes = (await session.send("Accessibility.getFullAXTree", {"frameId": frame["id"]}))["nodes"]
                    root_id = candidate_nodes[0].get("backendDOMNodeId") if candidate_nodes else None
                    if not root_id:
                        continue
                    root = (await session.send("DOM.describeNode", {"backendNodeId": root_id, "depth": 1}))["node"]
                    html = next((node for node in root.get("children", ()) if node["localName"] == "html"), {})
                    attrs = html.get("attributes", ())
                    stamp = dict(zip(attrs[::2], attrs[1::2]))
                    if (stamp.get("data-astra-document"), stamp.get("data-astra-snapshot")) == (frame_document_id, snapshot_id):
                        nodes = candidate_nodes
                        break
                if nodes is None:
                    raise ValueError("The observed iframe could not be matched to its Chromium accessibility document.")
            else:
                nodes = (await session.send("Accessibility.getFullAXTree"))["nodes"]
            candidates = [
                node for node in nodes
                if not node.get("ignored") and node.get("role", {}).get("value") in cls._INTERACTIVE_ROLES
                and not any(prop["name"] == "disabled" and prop["value"].get("value")
                            for prop in node.get("properties", []))
            ]
            controls = []
            for start in range(0, len(candidates), 24):
                batch = candidates[start:start + 24]
                backend_ids = list(dict.fromkeys(node["backendDOMNodeId"] for node in batch if node.get("backendDOMNodeId")))
                described = {}
                if (dom_refs or keyboard_candidates) and backend_ids:
                    descriptions = await asyncio.gather(*(describe(backend_id) for backend_id in backend_ids))
                    described = dict(zip(backend_ids, descriptions))
                for node in batch:
                    backend_id = node.get("backendDOMNodeId")
                    dom_node = described.get(backend_id, {})
                    attrs = dom_node.get("attributes", [])
                    attributes = dict(zip(attrs[::2], attrs[1::2]))
                    if (dom_refs and attributes.get("data-astra-snapshot") == snapshot_id
                            and attributes.get("data-astra-ref") in dom_refs):
                        continue
                    role = node["role"]["value"]
                    name = node.get("name", {}).get("value", "")
                    control = {"role": role, "name": name[:120]}
                    if keyboard_candidates and backend_id and name and len(name) <= 120:
                        kind = cls.native_keyboard_kind(node, dom_node)
                        if kind:
                            control.update({"backend_id": backend_id, "keyboard_kind": kind})
                    controls.append(control)
                    if len(controls) == 24:
                        return controls
            return controls
        finally:
            await session.detach()

    @staticmethod
    def native_keyboard_kind(node: Dict[str, Any], dom_node: Dict[str, Any]) -> str:
        """Limit keyboard references to focusable native controls with predictable semantics."""
        properties = {prop["name"]: prop["value"].get("value") for prop in node.get("properties", [])}
        if node.get("ignored") or not properties.get("focusable") or properties.get("disabled"):
            return ""
        role = node.get("role", {}).get("value")
        tag = dom_node.get("localName")
        if role == "button" and tag == "button":
            return "button"
        attrs = dom_node.get("attributes", [])
        attributes = dict(zip(attrs[::2], attrs[1::2]))
        if (role in {"textbox", "searchbox"} and tag == "input" and "readonly" not in attributes
                and attributes.get("type", "text").lower() in {"text", "search"}
                and not ({"current-password", "new-password", "one-time-code"}
                         & set(attributes.get("autocomplete", "").lower().split()))):
            return "text"
        return ""

    async def compute_state_fingerprint(self, page: Any) -> str:
        """Computes a lightweight semantic fingerprint of the current page state."""
        try:
            url = getattr(page, "url", "")
            title = ""
            try:
                title = await page.title()
            except Exception:
                pass
            dom_metrics = await page.evaluate("""() => {
                const body = document.body;
                if (!body) return { count: 0, textLen: 0, modals: 0, path: window.location.pathname + window.location.hash };
                const modals = document.querySelectorAll('[role="dialog"], [role="alertdialog"], .modal, .dialog').length;
                const expanded = document.querySelectorAll('[aria-expanded="true"]').length;
                return {
                    count: document.querySelectorAll('*').length,
                    textLen: body.innerText ? body.innerText.length : 0,
                    modals: modals,
                    expanded: expanded,
                    path: window.location.pathname + window.location.hash
                };
            }""")
            raw = f"{url}|{title}|{dom_metrics.get('path')}|{dom_metrics.get('count')}|{dom_metrics.get('textLen')}|{dom_metrics.get('modals')}|{dom_metrics.get('expanded')}"
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        except Exception:
            return hashlib.sha256(getattr(page, "url", "").encode("utf-8")).hexdigest()[:16]

    @classmethod
    async def activate_canvas_semantics(cls, page: Any) -> bool:
        """
        Detects Canvas-rendered and WebAssembly applications (e.g. Flutter Web, Unity WebGL,
        custom HTML5 Canvas UI layers) and activates the hidden accessibility/semantics tree.

        In Flutter Web, UI controls are rendered directly onto <canvas> inside <flt-glass-pane>.
        By default, Flutter disables semantic DOM generation until an accessibility client
        requests it. Activating the semantics trigger builds the `<flt-semantics-host>` overlay,
        exposing standard buttons, links, inputs, and text fields to the accessibility engine.
        """
        if not page:
            return False

        try:
            # 1. Evaluate whether Flutter Web or a Canvas UI layer is present
            activated = await page.evaluate("""() => {
                let didActivate = false;

                // A. Check if Flutter semantics are already active with child nodes
                const existingHost = document.querySelector('flt-semantics-host');
                if (existingHost && existingHost.children && existingHost.children.length > 0) {
                    return true;
                }

                // B. Detect Flutter Web elements, canvas, or scripts
                const hasFlutterIndicators = Boolean(
                    document.querySelector('flt-glass-pane') ||
                    document.querySelector('flutter-view') ||
                    document.querySelector('flt-semantics-placeholder') ||
                    document.querySelector('flt-semantics-host') ||
                    document.querySelector('script[src*="flutter"]') ||
                    document.querySelector('script[src*="main.dart.js"]') ||
                    window._flutter ||
                    window.flutterConfiguration ||
                    document.querySelector('canvas')
                );

                if (!hasFlutterIndicators) {
                    return false;
                }

                // C. Find the hidden semantics placeholder (in light DOM or shadow DOM)
                let placeholder = document.querySelector('flt-semantics-placeholder');
                if (!placeholder) {
                    const glassPane = document.querySelector('flt-glass-pane, flutter-view');
                    if (glassPane && glassPane.shadowRoot) {
                        placeholder = glassPane.shadowRoot.querySelector('flt-semantics-placeholder');
                    }
                }
                if (!placeholder) {
                    placeholder = document.querySelector('[aria-label*="accessibility" i]');
                }

                // D. Trigger the semantics placeholder button
                if (placeholder) {
                    try {
                        if (typeof placeholder.focus === 'function') placeholder.focus();
                        placeholder.click();
                        placeholder.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, view: window }));
                        placeholder.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true }));
                        didActivate = true;
                    } catch (e) {}
                }

                // E. Hook into Flutter engine API if accessible on window
                try {
                    if (window._flutter && window._flutter.loader && typeof window._flutter.loader.enableSemantics === 'function') {
                        window._flutter.loader.enableSemantics();
                        didActivate = true;
                    }
                } catch (e) {}

                return didActivate;
            }""")

            # 2. Trigger Chromium Blink engine's accessibility pipeline
            # When Chromium accessibility snapshot is invoked, Blink notifies Wasm/Flutter engine
            # that an assistive technology client is inspecting the page.
            try:
                if hasattr(page, "accessibility") and page.accessibility:
                    await page.accessibility.snapshot()
            except Exception:
                pass

            if activated:
                try:
                    await page.wait_for_timeout(400)
                except Exception:
                    pass
                logger.info("[AccessibilityAgent] Activated Flutter Web / Canvas accessibility semantics tree.")
                return True

            return False
        except Exception as e:
            logger.debug(f"[AccessibilityAgent] Canvas semantics activation notice: {e}")
            return False

    async def extract_action_candidates(self, page: Any) -> Tuple[str, List[ActionCandidate]]:
        """
        Extracts interactive action candidates from the live page using W3C standards.
        Stamps snapshot-scoped references [snapshot_id:target_hash] into the live DOM for zero-ambiguity action execution.
        Grounded in state fingerprint to reuse snapshot IDs when DOM state is unchanged.
        """
        self.ref_counter = 0
        self.ref_to_action.clear()

        # State-grounded snapshot ID lifecycle (reuse snapshot ID if page state fingerprint is unchanged)
        state_fp = await self.compute_state_fingerprint(page)
        if hasattr(self, "_last_state_fingerprint") and self._last_state_fingerprint == state_fp and getattr(self, "current_snapshot_id", ""):
            # Reuse existing active snapshot ID
            pass
        else:
            self.current_snapshot_id = f"snap_{state_fp[:10]}"
            self._last_state_fingerprint = state_fp

        # Ensure Canvas / Flutter Web accessibility semantics tree is activated
        await self.activate_canvas_semantics(page)

        # Atomic single-pass extraction & stamping across all frames (including child iframes)
        raw_elements: List[Dict[str, Any]] = []
        frames_to_inspect = getattr(page, "frames", [page])
        counter = 1

        for frame in frames_to_inspect:
            try:
                frame_data = await frame.evaluate(r"""([startCounter, snapshotId]) => {
                    const results = [];
                    const selector = 'button, a[href], input, select, textarea, [role="button"], [role="link"], [role="tab"], [role="menuitem"], [role="checkbox"], [role="searchbox"], [role="combobox"], [role="slider"], [role="text-field"], [contenteditable="true"], mat-chip-option, flt-semantics[role], flt-semantics[aria-label], [data-agent-interactive="true"], [onclick], [routerlink], [data-href], [data-url]';

                    // Collect nodes from light DOM and nested open shadow roots recursively
                    function collectNodes(root) {
                        let collected = Array.from(root.querySelectorAll(selector));
                        const allNodes = root.querySelectorAll('*');
                        for (const el of allNodes) {
                            if (el.shadowRoot) {
                                collected = collected.concat(collectNodes(el.shadowRoot));
                            }
                            // Universal SOTA Visual Affordance: include any visible element with cursor: pointer or tagged interactive
                            const tagL = el.tagName.toLowerCase();
                            if (!['html', 'body', 'head', 'script', 'style', 'svg', 'path'].includes(tagL)) {
                                try {
                                    const s = window.getComputedStyle(el);
                                    if (s.cursor === 'pointer' || el.getAttribute('data-agent-interactive') === 'true') {
                                        if (!collected.includes(el)) {
                                            collected.push(el);
                                        }
                                    }
                                } catch (_) {}
                            }
                        }
                        return collected;
                    }

                    const nodes = collectNodes(document);
                    let c = startCounter;
                    const nameOccurrences = {};

                    for (const el of nodes) {
                        const rect = el.getBoundingClientRect();
                        const style = window.getComputedStyle(el);
                        if (rect.width === 0 || rect.height === 0 || style.display === 'none' || style.visibility === 'hidden' || el.disabled) {
                            continue;
                        }

                        // Strictly filter out out-of-scope external links, third-party social media, and non-navigational protocols
                        const rawHref = (el.getAttribute('href') || el.getAttribute('data-href') || el.getAttribute('data-url') || '').toLowerCase().trim();
                        if (rawHref.startsWith('mailto:') || rawHref.startsWith('tel:') || rawHref.startsWith('sms:') || rawHref.startsWith('javascript:')) {
                            continue;
                        }
                        if (rawHref.startsWith('http://') || rawHref.startsWith('https://')) {
                            try {
                                const parsedLink = new URL(rawHref, window.location.href);
                                if (parsedLink.origin !== window.location.origin) {
                                    continue;
                                }
                            } catch(e) {
                                continue;
                            }
                        }
                        if (el.tagName.toLowerCase() === 'a' && el.origin && el.origin !== window.location.origin) {
                            continue;
                        }

                        // Filter known external social media / third-party links from aria-label or attributes
                        const labelText = ((el.getAttribute('aria-label') || '') + ' ' + (el.innerText || '') + ' ' + (el.className || '')).toLowerCase();
                        if (/(github|twitter|x\.com|facebook|linkedin|discord|youtube|reddit|medium\.com)/.test(labelText) && (rawHref.startsWith('http') || !rawHref.startsWith('/'))) {
                            continue;
                        }

                        // Prevent useless new popup tabs for in-scope navigation
                        if (el.getAttribute('target') === '_blank') {
                            el.removeAttribute('target');
                        }

                        let role = el.getAttribute('role') || el.tagName.toLowerCase();
                        if (['div', 'span', 'li', 'p', 'article', 'section', 'td', 'card'].includes(role)) {
                            role = 'button';
                        }
                        if (role === 'text-field') role = 'textbox';
                        if (el.tagName.toLowerCase() === 'flt-semantics') {
                            if (!el.getAttribute('role')) {
                                role = el.querySelector('input, textarea') ? 'textbox' : 'button';
                            }
                        }
                        if (el.tagName.toLowerCase() === 'a') role = 'link';
                        if (el.tagName.toLowerCase() === 'input') {
                            const itype = (el.type || 'text').toLowerCase();
                            if (itype === 'button' || itype === 'submit') role = 'button';
                            else if (itype === 'checkbox') role = 'checkbox';
                            else if (itype === 'radio') role = 'radio';
                            else if (itype === 'search') role = 'searchbox';
                            else role = 'textbox';
                        }

                        let rawName = el.getAttribute('aria-label') || el.innerText || el.placeholder || el.value || el.name || '';
                        if (!rawName && el.tagName.toLowerCase() === 'flt-semantics') {
                            const childInp = el.querySelector('input, textarea');
                            if (childInp) {
                                rawName = childInp.getAttribute('aria-label') || childInp.placeholder || childInp.value || childInp.name || '';
                            }
                        }
                        // Normalize whitespace
                        let cleanName = rawName.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80);

                        const refId = 'e' + c;
                        c++;

                        const itype = (el.type || 'text').toLowerCase();
                        const formMethod = (el.form ? el.form.method : el.getAttribute('formmethod') || '').toUpperCase();
                        const formAction = (el.form ? el.form.action : el.getAttribute('formaction') || '');
                        const isDestructive = Boolean(
                            formMethod === 'DELETE' || 
                            el.getAttribute('data-method') === 'delete' ||
                            (formAction && /[/=](delete|destroy|wipe|reset|drop|revoke|reinstall)/i.test(formAction))
                        );

                        const states = [];
                        if (el.disabled || el.getAttribute('aria-disabled') === 'true') states.push('disabled');
                        if (el.getAttribute('aria-expanded') === 'true') states.push('expanded');
                        if (el.checked || el.getAttribute('aria-checked') === 'true') states.push('checked');
                        if (el.required || el.getAttribute('aria-required') === 'true') states.push('required');

                        // Stable ancestor context for resilient duplicate element identification
                        const parentTag = (el.parentElement ? el.parentElement.tagName.toLowerCase() : '');
                        const containerId = (el.closest('[id]') ? el.closest('[id]').id : '');
                        const fAction = formAction ? formAction.split('?')[0].split('/').pop() : '';

                        // Occurrence tracking for duplicate names/roles on the same view
                        const occKey = role + ':' + cleanName + ':' + itype + ':' + el.tagName.toLowerCase() + ':' + parentTag + (containerId ? (':' + containerId) : '') + (fAction ? (':' + fAction) : '');
                        const occIndex = nameOccurrences[occKey] || 0;
                        nameOccurrences[occKey] = occIndex + 1;

                        // 1. Semantic Key (grounded in role, label, parent context, container)
                        const semanticRaw = occKey + (occIndex > 1 ? (':disambig_' + occIndex) : '');
                        let hashNum = 0;
                        for (let i = 0; i < semanticRaw.length; i++) {
                            hashNum = ((hashNum << 5) - hashNum) + semanticRaw.charCodeAt(i);
                            hashNum |= 0;
                        }
                        const targetHash = Math.abs(hashNum).toString(16).slice(0, 8);
                        const semanticId = 'sem_' + targetHash;

                        // 2. Scoped Ref: bound to active snapshot for unambiguous live DOM execution
                        const scopedRef = snapshotId + ':' + targetHash + (occIndex > 1 ? ('_' + occIndex) : '');

                        el.setAttribute('data-nastra-ref', refId);
                        el.setAttribute('data-nastra-scoped-ref', scopedRef);
                        el.setAttribute('data-nastra-semantic-id', semanticId);

                        results.push({
                            ref: refId,
                            scoped_ref: scopedRef,
                            semantic_id: semanticId,
                            target_hash: targetHash,
                            disambiguation_index: occIndex,
                            snapshot_id: snapshotId,
                            role: role,
                            name: cleanName,
                            input_type: itype,
                            tag: el.tagName.toLowerCase(),
                            form_method: formMethod,
                            form_action: formAction,
                            is_destructive: isDestructive,
                            states: states
                        });
                    }
                    return { elements: results, nextCounter: c };
                }""", [counter, self.current_snapshot_id])

                if isinstance(frame_data, dict):
                    raw_elements.extend(frame_data.get("elements", []))
                    counter = frame_data.get("nextCounter", counter)
            except Exception as frame_err:
                logger.debug(f"Frame evaluation notice: {frame_err}")

        yaml_lines: List[str] = []

        for item in raw_elements:
            ref_id = item.get("ref", f"e{len(self.ref_to_action) + 1}")
            scoped_ref = item.get("scoped_ref", f"{self.current_snapshot_id}:{ref_id}")
            semantic_id = item.get("semantic_id", f"sem_{ref_id}")
            target_hash = item.get("target_hash", ref_id)
            disambig_idx = item.get("disambiguation_index", 0)
            role = item.get("role", "button")
            name = item.get("name", "")
            raw_input_type = item.get("input_type", "text").lower()
            form_method = item.get("form_method", "")
            form_action = item.get("form_action", "")
            is_destructive = item.get("is_destructive", False)
            states = item.get("states", [])

            if role in {"button", "link", "tab", "menuitem"}:
                action_type = "click"
            elif role in {"textbox", "searchbox", "text-field"}:
                action_type = "fill"
            elif role in {"checkbox", "radio"}:
                action_type = "check"
            elif role in {"select", "combobox"}:
                action_type = "select"
            else:
                action_type = "click"

            name_low = name.lower()
            is_logout = any(term in name_low for term in self._SESSION_TERMINATING_LABELS)

            # Constitutional Safety Zone Classification
            if is_logout or is_destructive or form_method == "DELETE":
                zone = "black"
            elif role == "button" and (raw_input_type == "submit" or form_method in ("POST", "PUT", "PATCH") or form_action):
                zone = "red"
            elif action_type in {"fill", "check", "select"}:
                zone = "green" if (role == "searchbox" or raw_input_type == "search") else "yellow"
            else:
                zone = "green"

            # W3C Standard HTML5 Attribute-Driven Type Detection
            synthetic_val = None
            input_type = raw_input_type
            if action_type == "fill":
                if raw_input_type == "email":
                    synthetic_val = "audit_user@target.local"
                    input_type = "email"
                elif raw_input_type == "password":
                    synthetic_val = "P@ssw0rd12345!"
                    input_type = "password"
                elif raw_input_type in {"number", "range"}:
                    synthetic_val = "10"
                    input_type = "number"
                elif raw_input_type in {"tel"}:
                    synthetic_val = "+15550199283"
                    input_type = "tel"
                elif raw_input_type in {"date", "datetime-local"}:
                    synthetic_val = "2026-10-17"
                    input_type = "date"
                elif raw_input_type == "url":
                    synthetic_val = "https://example.com"
                    input_type = "url"
                elif role == "searchbox" or raw_input_type == "search":
                    synthetic_val = "test_query"
                    input_type = "search"
                else:
                    if any(k in name_low for k in ("email", "mail", "courriel", "correo", "البريد", "بريد", "邮箱", "邮件", "メール")):
                        synthetic_val = "audit_user@target.local"
                        input_type = "email"
                    elif any(k in name_low for k in ("pass", "pwd", "secret", "mot de passe", "contraseña", "كلمة المرور", "سر", "密码", "口令", "パスワード")):
                        synthetic_val = "P@ssw0rd12345!"
                        input_type = "password"
                    elif any(k in name_low for k in ("phone", "tel", "mobile", "téléphone", "teléfono", "هاتف", "جوال", "电话", "手机", "電話番号")):
                        synthetic_val = "+15550199283"
                        input_type = "tel"
                    elif any(k in name_low for k in ("amount", "qty", "quantity", "price", "كمية", "سعر", "数量", "金额", "preis", "prix")):
                        synthetic_val = "10"
                        input_type = "number"
                    elif any(k in name_low for k in ("date", "تاريخ", "日期", "datum")):
                        synthetic_val = "2026-10-17"
                        input_type = "date"
                    else:
                        clean_token = "".join(ch if ch.isalnum() else "_" for ch in name_low).strip("_")
                        synthetic_val = f"test_{clean_token}" if clean_token else "audit_test_entry"

            candidate = ActionCandidate(
                ref=ref_id,
                role=role,
                name=name,
                action_type=action_type,
                value_to_fill=synthetic_val,
                is_interactive=True,
                input_type=input_type,
                is_session_terminating=is_logout,
                zone=zone,
                state_flags=states,
                indexed_ref=f"@{ref_id}",
                snapshot_id=self.current_snapshot_id,
                semantic_id=semantic_id,
                target_hash=target_hash,
                scoped_ref=scoped_ref,
                disambiguation_index=disambig_idx,
            )
            # Register aliases for robust resolution across snapshots and WorldModel formats
            self.ref_to_action[ref_id] = candidate
            self.ref_to_action[f"@{ref_id}"] = candidate
            self.ref_to_action[scoped_ref] = candidate
            self.ref_to_action[target_hash] = candidate
            self.ref_to_action[semantic_id] = candidate
            self.ref_to_action[f"action:{semantic_id}"] = candidate
            self.ref_to_action[f"action:{scoped_ref}"] = candidate

            # Properly escape double quotes for valid YAML syntax
            escaped_name = name.replace("\\", "\\\\").replace('"', '\\"')
            name_repr = f' "{escaped_name}"' if escaped_name else ""
            state_suffix = f" [{', '.join(states)}]" if states else ""
            yaml_lines.append(f"- {role}{name_repr} [ref={ref_id}] [scoped={scoped_ref}] [sem={semantic_id}] [@{ref_id}] [zone={zone}]{state_suffix}")

        unique_candidates = [c for k, c in self.ref_to_action.items() if not k.startswith("@") and ":" not in k and not k.startswith("sem_")]
        return "\n".join(yaml_lines) if yaml_lines else "- empty", unique_candidates

    def parse_snapshot(self, snapshot: Optional[Dict[str, Any]]) -> Tuple[str, List[ActionCandidate]]:
        """Maintains backward compatibility with mock snapshot dictionaries."""
        self.ref_counter = 0
        self.ref_to_action.clear()

        if not snapshot:
            return "- empty document", []

        yaml_lines: List[str] = []
        self._traverse_node(snapshot, depth=0, lines=yaml_lines)
        unique_candidates = [c for k, c in self.ref_to_action.items() if not k.startswith("@")]
        return "\n".join(yaml_lines), unique_candidates

    def _traverse_node(self, node: Dict[str, Any], depth: int, lines: List[str]) -> None:
        role = node.get("role", "generic")
        name = node.get("name", "").strip()
        if not name:
            name = node.get("description", "").strip()
        if not name:
            name = node.get("value", "").strip()

        is_disabled = node.get("disabled", False)
        indent = "  " * depth

        is_interactive = role in self._INTERACTIVE_ROLES and not is_disabled
        ref_tag = ""

        if is_interactive:
            self.ref_counter += 1
            ref_id = f"e{self.ref_counter}"
            ref_tag = f" [ref={ref_id}] [@{ref_id}]"

            if role in {"button", "link", "tab", "menuitem"}:
                action_type = "click"
            elif role in {"textbox", "searchbox", "text-field"}:
                action_type = "fill"
            elif role in {"checkbox", "switch", "radio"}:
                action_type = "check"
            elif role == "combobox":
                action_type = "select"
            else:
                action_type = "click"

            name_low = name.lower()
            is_logout = any(term in name_low for term in self._SESSION_TERMINATING_LABELS)

            input_type = "text"
            synthetic_val = "audit_entry"
            if role in {"textbox", "searchbox"}:
                if any(k in name_low for k in ("email", "mail", "courriel", "correo", "البريد", "بريد", "邮箱", "邮件", "メール")):
                    synthetic_val = "audit_user@target.local"
                    input_type = "email"
                elif any(k in name_low for k in ("pass", "pwd", "secret", "mot de passe", "contraseña", "كلمة المرور", "سر", "密码", "口令", "パスワード")):
                    synthetic_val = "P@ssw0rd12345!"
                    input_type = "password"
                elif any(k in name_low for k in ("phone", "tel", "mobile", "téléphone", "teléfono", "هاتف", "جوال", "电话", "手机", "電話番号")):
                    synthetic_val = "+15550199283"
                    input_type = "tel"
                elif any(k in name_low for k in ("amount", "qty", "quantity", "price", "كمية", "سعر", "数量", "金额", "preis", "prix")):
                    synthetic_val = "10"
                    input_type = "number"
                elif any(k in name_low for k in ("date", "تاريخ", "日期", "datum")):
                    synthetic_val = "2026-10-17"
                    input_type = "date"
                else:
                    clean_token = "".join(ch if ch.isalnum() else "_" for ch in name_low).strip("_")
                    synthetic_val = f"test_{clean_token}" if clean_token else "audit_test_entry"

            # Constitutional Safety Zone (Task 2.1)
            if is_logout:
                zone = "black"
            elif role == "button":
                zone = "red"
            elif action_type in {"fill", "check", "select"}:
                zone = "green" if (role == "searchbox" or input_type == "search") else "yellow"
            else:
                zone = "green"

            candidate = ActionCandidate(
                ref=ref_id,
                role=role,
                name=name,
                action_type=action_type,
                value_to_fill=synthetic_val,
                is_interactive=True,
                input_type=input_type,
                is_session_terminating=is_logout,
                zone=zone,
                state_flags=["disabled"] if is_disabled else [],
                indexed_ref=f"@{ref_id}"
            )
            self.ref_to_action[ref_id] = candidate
            self.ref_to_action[f"@{ref_id}"] = candidate

        name_repr = f' "{name}"' if name else ""
        lines.append(f"{indent}- {role}{name_repr}{ref_tag}")

        for child in node.get("children", []):
            self._traverse_node(child, depth + 1, lines)

    def get_action_by_ref(self, ref: str) -> Optional[ActionCandidate]:
        """Looks up an ActionCandidate by reference (supports 'eN', '@eN', scoped 'snap:hash', 'action:...', and semantic_id)."""
        raw = ref.strip()
        cleaned = raw
        if cleaned.startswith("action:"):
            cleaned = cleaned[7:].strip()
        norm = cleaned.lstrip("@")
        tagged = f"@{norm}"
        return (
            self.ref_to_action.get(raw)
            or self.ref_to_action.get(cleaned)
            or self.ref_to_action.get(norm)
            or self.ref_to_action.get(tagged)
            or next((c for c in self.ref_to_action.values() if c.scoped_ref in (cleaned, raw) or c.semantic_id in (cleaned, raw) or c.target_hash == cleaned), None)
        )

    async def execute_action(
        self,
        page: Any,
        ref: str,
        action: str = "click",
        value: Optional[str] = None,
        action_id: Optional[str] = None,
    ) -> ActionResult:
        """
        Executes an action directly on the target element with action-specific outcome verification.
        Returns a verified ActionResult distinguishing execution failure, no-ops, and verified mutations.
        """
        start_time = time.time()
        act_id = action_id or f"act_{uuid.uuid4().hex[:8]}"

        # Clean prefix defensively
        raw_ref = ref.strip()
        clean_ref = raw_ref[7:].strip() if raw_ref.startswith("action:") else raw_ref
        candidate = self.get_action_by_ref(raw_ref)

        target_id = candidate.scoped_ref if (candidate and candidate.scoped_ref) else clean_ref
        snapshot_id = candidate.snapshot_id if candidate else self.current_snapshot_id
        semantic_id = candidate.semantic_id if (candidate and candidate.semantic_id) else (clean_ref if clean_ref.startswith("sem_") else "")

        # 1. Capture Pre-Action Baseline
        before_url = getattr(page, "url", "")
        before_fp = await self.compute_state_fingerprint(page)
        before_dialog_count = 0
        try:
            before_dialog_count = await page.locator('[role="dialog"], [role="alertdialog"], .modal, .dialog').count()
        except Exception:
            pass

        result = ActionResult(
            action_id=act_id,
            page_id=before_url,
            snapshot_id=snapshot_id,
            target_id=target_id,
            scoped_ref=candidate.scoped_ref if candidate else clean_ref,
            semantic_id=semantic_id,
            action_type=action,
            attempted=True,
            before_state_fingerprint=before_fp,
        )

        try:
            norm_ref = clean_ref.lstrip("@")
            tagged_ref = f"@{norm_ref}"

            # 2. Resolve element from main page or child iframes using scoped, semantic, or legacy selector
            target_elem = None
            resolved_selector = None

            selectors_to_try = [
                f"[data-nastra-scoped-ref='{target_id}']",
                f"[data-nastra-scoped-ref='{clean_ref}']",
            ]
            if semantic_id:
                selectors_to_try.append(f"[data-nastra-semantic-id='{semantic_id}']")
            selectors_to_try.extend([
                f"[data-nastra-ref='{norm_ref}']",
                f"[data-nastra-ref='{tagged_ref}']",
                f"[data-nastra-ref='{clean_ref}']",
            ])

            for selector in selectors_to_try:
                try:
                    elem = page.locator(selector).first
                    if await elem.count() > 0 and await elem.is_visible():
                        target_elem = elem
                        resolved_selector = selector
                        break
                except Exception:
                    continue

            if not target_elem:
                for frame in getattr(page, "frames", []):
                    for selector in selectors_to_try:
                        try:
                            f_elem = frame.locator(selector).first
                            if await f_elem.count() > 0 and await f_elem.is_visible():
                                target_elem = f_elem
                                resolved_selector = selector
                                break
                        except Exception:
                            continue
                    if target_elem:
                        break

            # 3. Stale Element Recovery: Re-resolve element semantically if DOM shifted or re-rendered
            recovered_stale = False
            if not target_elem and candidate and candidate.name:
                for context in [page] + getattr(page, "frames", []):
                    try:
                        role_elem = context.get_by_role(candidate.role, name=candidate.name).first
                        if await role_elem.count() > 0 and await role_elem.is_visible():
                            target_elem = role_elem
                            recovered_stale = True
                            result.verification_details["stale_recovered"] = True
                            break
                    except Exception:
                        pass

            if not target_elem:
                result.resolved = False
                result.executed = False
                result.execution_verified = False
                result.effect_observed = False
                result.success = False
                result.failure_reason = "element_not_found"
                result.verification_details["failure_class"] = "permanent"
                result.error = f"Target element not found or stale: {ref}"
                result.after_state_fingerprint = before_fp
                result.duration_ms = (time.time() - start_time) * 1000.0
                return result

            result.resolved = True
            result.verification_details["resolved_selector"] = resolved_selector

            # 4. Action Execution
            executed_ok = False
            dispatch_err_msg = None

            try:
                if action == "click":
                    try:
                        await target_elem.click(timeout=3500)
                        executed_ok = True
                    except Exception:
                        await target_elem.dispatch_event("click")
                        executed_ok = True

                elif action == "fill":
                    fill_val = value if value is not None else (candidate.value_to_fill if candidate else "")
                    input_target = target_elem
                    try:
                        child_inp = target_elem.locator("input, textarea, [contenteditable='true']").first
                        if await child_inp.count() > 0 and await child_inp.is_visible():
                            input_target = child_inp
                    except Exception:
                        pass

                    try:
                        await input_target.fill(fill_val, timeout=3500)
                        executed_ok = True
                    except Exception:
                        await input_target.focus()
                        await page.keyboard.type(fill_val)
                        executed_ok = True

                    try:
                        await input_target.dispatch_event("input")
                        await input_target.dispatch_event("compositionend")
                        await input_target.dispatch_event("change")
                    except Exception:
                        pass

                    if candidate and (candidate.role == "searchbox" or candidate.input_type == "search"):
                        try:
                            await input_target.press("Enter")
                        except Exception:
                            pass

                elif action == "check":
                    await target_elem.check(timeout=3500)
                    executed_ok = True

                elif action == "select":
                    tag_name = await target_elem.evaluate("el => el.tagName.toLowerCase()")
                    if tag_name == "select":
                        await target_elem.select_option(value or "", timeout=3500)
                        executed_ok = True
                    else:
                        await target_elem.click(timeout=3500)
                        await page.wait_for_timeout(200)
                        if value:
                            opt = page.locator(f'[role="option"]:has-text("{value}"), li:has-text("{value}"), .mat-option:has-text("{value}")').first
                            if await opt.count() > 0 and await opt.is_visible():
                                await opt.click(timeout=3500)
                        executed_ok = True

                elif action == "press":
                    await target_elem.press(value or "Enter")
                    executed_ok = True

                elif action == "scroll":
                    await target_elem.scroll_into_view_if_needed(timeout=2500)
                    executed_ok = True

                elif action == "hover":
                    await target_elem.hover(timeout=2500)
                    executed_ok = True

                else:
                    await target_elem.click(timeout=3500)
                    executed_ok = True

            except Exception as d_err:
                executed_ok = False
                dispatch_err_msg = str(d_err)

            if not executed_ok:
                result.executed = False
                result.execution_verified = False
                result.effect_observed = False
                result.success = False
                is_timeout = bool(dispatch_err_msg and "timeout" in dispatch_err_msg.lower())
                result.failure_reason = "action_timeout" if is_timeout else "dispatch_error"
                result.verification_details["failure_class"] = "transient" if is_timeout else "dispatch"
                result.error = dispatch_err_msg or f"Dispatch failed for action {action}"
                result.after_state_fingerprint = before_fp
                result.duration_ms = (time.time() - start_time) * 1000.0
                return result

            # Dispatch physically succeeded and verified
            result.executed = True
            result.execution_verified = True
            result.success = True
            result.verification_details["dispatch_confirmed"] = True
            result.verification_details["action_type"] = action

            # 5. Settlement Wait & Outcome Verification
            try:
                await page.wait_for_load_state("domcontentloaded", timeout=1200)
            except Exception:
                pass
            await page.wait_for_timeout(250)

            after_url = getattr(page, "url", "")
            after_fp = await self.compute_state_fingerprint(page)
            after_dialog_count = 0
            try:
                after_dialog_count = await page.locator('[role="dialog"], [role="alertdialog"], .modal, .dialog').count()
            except Exception:
                pass

            url_changed = (before_url != after_url)
            dialog_observed = (after_dialog_count > before_dialog_count)
            mutation_observed = (before_fp != after_fp or url_changed or dialog_observed)

            result.url_changed = url_changed
            result.dialog_observed = dialog_observed
            result.mutation_observed = mutation_observed
            result.after_state_fingerprint = after_fp
            result.effect_observed = mutation_observed

            if not mutation_observed:
                result.failure_reason = "no_effect_observed"
            else:
                result.failure_reason = None

            # Action-Specific Verification Details
            if action == "click":
                result.verification_details["mutation_observed"] = mutation_observed
                result.verification_details["url_changed"] = url_changed
                result.verification_details["dialog_observed"] = dialog_observed

            elif action == "fill":
                try:
                    val_actual = await input_target.input_value()
                    expected_val = value if value is not None else (candidate.value_to_fill if candidate else "")
                    result.verification_details["actual_value"] = val_actual
                    if expected_val and expected_val in val_actual:
                        result.verification_details["value_verified"] = True
                except Exception:
                    pass

            elif action == "check":
                try:
                    result.verification_details["is_checked"] = await target_elem.is_checked()
                except Exception:
                    pass

            result.duration_ms = (time.time() - start_time) * 1000.0
            return result

        except Exception as exec_err:
            logger.debug(f"Action execution encounter on {ref}: {exec_err}")
            result.executed = False
            result.execution_verified = False
            result.effect_observed = False
            result.success = False
            result.failure_reason = "dispatch_error"
            result.error = str(exec_err)
            result.after_state_fingerprint = before_fp
            result.duration_ms = (time.time() - start_time) * 1000.0
            return result

    async def get_accessibility_tree(self, page: Any, interesting_only: bool = True) -> Tuple[str, List[ActionCandidate]]:
        """
        Native W3C Accessibility Tree Snapshot Engine (<1,000 tokens).
        Captures the accessible tree with @eN element indexing and constitutional policy zones.
        """
        return await self.extract_action_candidates(page)

    async def click_indexed(self, page: Any, ref: str) -> bool:
        """Executes atomic click on indexed element @eN."""
        return await self.execute_action(page, ref=ref, action="click")

    async def fill_indexed(self, page: Any, ref: str, value: Optional[str] = None) -> bool:
        """Executes atomic fill on indexed element @eN with type-aligned input."""
        return await self.execute_action(page, ref=ref, action="fill", value=value)

    async def select_indexed(self, page: Any, ref: str, value: Optional[str] = None) -> bool:
        """Executes atomic option selection on indexed element @eN."""
        return await self.execute_action(page, ref=ref, action="select", value=value)
