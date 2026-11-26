"""
Action Dispatcher & Field Commit Engine for Autonomous Cognitive Browsing.

Adopts proven design patterns from skyvern and browser-use:
- Multi-action batch execution (executing up to 5 actions per turn without roundtrip latency).
- Field commit verification: Reads back element values post-fill to ensure client-side
  frameworks (React/Vue/Angular) registered the input before submitting.
- Native action failures remain failures and require fresh observation.
- Input values must be provided explicitly by the current decision.
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin
from playwright.async_api import Error as PlaywrightError, TimeoutError as PlaywrightTimeoutError
from core.browser.accessibility_agent import AccessibilityAgent

from core.browser.dom_distiller import DistilledDOMState, DistilledElement

logger = logging.getLogger("ai_asset_discovery.action_dispatcher")


class CommitStatus(str, Enum):
    OK = "ok"
    DID_NOT_COMMIT = "did_not_commit"
    UNVERIFIED = "unverified"


@dataclass
class ActionItem:
    """A single atomic action within a step."""
    action: str  # "click", "fill", "select", "check", "press", "scroll", "navigate", "complete"
    ref: str = ""
    value: str = ""
    target_name: str = ""


@dataclass
class ActionResultItem:
    """Outcome of an individual action."""
    action: ActionItem
    success: bool
    commit_status: CommitStatus = CommitStatus.OK
    error: Optional[str] = None
    navigated: bool = False
    failure_code: Optional[str] = None
    outcome_status: str = "executed"
    native_error_type: Optional[str] = None


class ActionResolutionError(ValueError):
    """Value-free technical reference failure safe to return to the model."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class StepExecutionResult:
    """Aggregate result of a step's action batch."""
    thought: str
    results: List[ActionResultItem]
    is_terminal: bool = False
    terminal_summary: str = ""
    all_succeeded: bool = True


class ActionDispatcher:
    """Execute observed controls through Playwright; report failures without synthetic success."""

    def __init__(self, action_timeout_ms: int = 5000, navigate=None, settle=None):
        self.action_timeout_ms = action_timeout_ms
        self.navigate = navigate
        self.settle = settle

    @staticmethod
    def validate_key(value: str) -> None:
        if not isinstance(value, str) or not value or not value.isprintable():
            raise ValueError("Press requires a printable Playwright key name or key combination.")

    @staticmethod
    def scroll_delta(value):
        axis = "x" if value.startswith("x:") else "y"
        delta = float(value[2:] if axis == "x" else value or 500)
        if not math.isfinite(delta) or not delta:
            raise ActionResolutionError("invalid_scroll_delta", "Scroll needs a finite nonzero distance.")
        return axis, max(-2000, min(2000, delta))

    @staticmethod
    def supported_actions(element: DistilledElement) -> Tuple[str, ...]:
        """Native operations supported by the observed HTML control contract."""
        if element.disabled:
            return ()
        if element.accessibility_backend_id:
            return {"button": ("click",), "text": ("fill",)}.get(element.accessibility_keyboard_kind, ())
        if element.role == "document":
            return ("navigate", "press", "scroll")
        if element.role == "scroll-region":
            return ("scroll",)
        actions = {"press", "hover"}
        if element.keyboard_focusable is False:
            actions.discard("press")
        if element.scroll_position is not None or element.horizontal_scroll is not None:
            actions.add("scroll")
        if (element.tag in {"a", "area", "button", "input", "textarea", "select", "summary"}
                or element.role in {"button", "link", "checkbox", "radio", "switch", "tab", "menuitem",
                                    "menuitemcheckbox", "menuitemradio", "option", "combobox", "treeitem",
                                    "slider", "spinbutton", "scrollbar", "gridcell"}
                or element.contenteditable or element.has_click_handler):
            actions.add("click")
        if element.role == "link" and element.current_value:
            actions.add("navigate")
        if element.tag == "select" or element.keyboard_choices:
            actions.add("select")
        if element.tag == "input" and element.element_type in {"checkbox", "radio"}:
            actions.add("check")
            if element.element_type == "checkbox":
                actions.add("uncheck")
        if element.tag == "input" and element.element_type == "file":
            actions.add("upload")
        text_input = element.tag == "input" and element.element_type not in {
            "button", "submit", "reset", "checkbox", "radio", "range", "file", "hidden", "color"
        }
        if not element.read_only and (text_input or element.tag == "textarea" or element.contenteditable):
            actions.add("fill")
        if element.is_covered:
            actions.intersection_update({"press", "select"})
        return tuple(sorted(actions))

    async def execute_batch(self, page, dom_state, thought, actions):
        results = []
        initial_url = getattr(page, "url", "")
        for act in actions[:5]:
            kind = act.action.lower().strip()
            if kind == "complete":
                return StepExecutionResult(thought, results, True,
                                           act.value or "Completion requested; postcondition verification required.",
                                           False)
            ref = (act.ref or "").strip("[]* @")
            elem = dom_state.element_map.get(ref) or dom_state.element_map.get("e" + ref)
            if kind in {"click", "hover", "fill", "select", "check", "uncheck", "press", "upload"} and elem is None:
                results.append(ActionResultItem(act, False, error="Unknown observation reference; observe again.",
                                               commit_status=CommitStatus.UNVERIFIED,
                                               failure_code="unknown_reference", outcome_status="not_executed"))
                break
            if elem:
                act.target_name = f"{elem.role} {elem.name or elem.placeholder}"
                if kind not in self.supported_actions(elem):
                    results.append(ActionResultItem(
                        act, False, CommitStatus.UNVERIFIED,
                        f"Action {kind} is unsupported for observed {elem.role}; "
                        f"supported actions: {', '.join(self.supported_actions(elem)) or 'none'}.",
                        failure_code="unsupported_action", outcome_status="not_executed",
                    ))
                    break
                if page.url != dom_state.page_url:
                    results.append(ActionResultItem(act, False, error="Page changed since observation.",
                                                   commit_status=CommitStatus.UNVERIFIED,
                                                   failure_code="stale_page", outcome_status="not_executed"))
                    break
            item = await self._execute_single_action(page, act, elem)
            results.append(item)
            item.navigated = getattr(page, "url", "") != initial_url
            # Only field fills can share a snapshot. Every other action requires fresh perception.
            if not item.success or item.navigated or kind != "fill" or (elem and elem.accessibility_backend_id):
                break
        return StepExecutionResult(thought, results, all_succeeded=bool(results) and all(r.success for r in results))

    async def _resolve(self, page, elem):
        frames = list(getattr(page, "frames", [])) or [page]
        matches = []
        for frame in frames:
            try:
                if elem.document_id:
                    document_id = await frame.locator("html").get_attribute("data-astra-document")
                    if document_id != elem.document_id:
                        continue
                    snapshot_id = await frame.locator("html").get_attribute("data-astra-snapshot")
                    if snapshot_id != elem.snapshot_id:
                        raise ActionResolutionError("stale_snapshot", "Stale snapshot; observe again.")
                elif getattr(frame, "url", "") != elem.frame_url:
                    continue
                matches.append(frame)
            except ValueError:
                raise
            except Exception:
                continue
        if len(matches) != 1:
            raise ActionResolutionError("unresolved_document", "Observed document is detached or ambiguous; observe again.")
        loc = matches[0].locator(elem.selector)
        if await loc.count() != 1:
            raise ActionResolutionError("unresolved_control", "Observed element is detached or ambiguous; observe again.")
        return loc

    @staticmethod
    async def _verify_link_destination(target, expected, *, timeout_ms):
        if expected is None:
            return
        async with asyncio.timeout(timeout_ms / 1000):
            unchanged = await target.evaluate("""(link, expected) => {
                if (!link.isConnected) return false;
                const href = link.getAttribute('href');
                if (href === null) return expected === '';
                try { return new URL(href, link.baseURI).href === expected; }
                catch (_) { return false; }
            }""", expected)
        if not unchanged:
            raise ActionResolutionError("stale_control", "The observed link destination changed. Observe again.")

    @staticmethod
    def observed_native_choice(element, requested):
        field = "value" if requested in element.option_values else "label"
        matches = [choice for choice in element.select_choices if choice[field] == requested]
        if (len(matches) != 1 or matches[0]["disabled"]
                or element.option_values.count(matches[0]["value"]) != 1):
            raise ActionResolutionError("unavailable_option", "Select a unique, enabled observed option.")
        return {"value": matches[0]["value"], "label": matches[0]["label"]}

    async def read_native_selection(self, loc):
        return await loc.evaluate(
            "select => Array.from(select.selectedOptions, option => ({value: option.value, label: option.label.trim()}))",
            timeout=self.action_timeout_ms,
        )

    async def _highlight_observed_choice(self, loc, elem, choice_ref, deadline):
        options = {ref: choice_id for ref, choice_id, _ in elem.keyboard_choices}
        if choice_ref not in options:
            raise ActionResolutionError("unavailable_option", "Use a choice reference from the observed listbox.")
        ids = list(options.values())
        target_id = options[choice_ref]

        def remaining():
            duration = (deadline - time.monotonic()) * 1000
            if duration <= 0:
                raise asyncio.TimeoutError("Keyboard selection used the allotted time")
            return duration

        async def position():
            active = await loc.evaluate("""(owner, {controls, targetId, ref, snapshot}) => {
                const root = owner.getRootNode();
                if (root.activeElement !== owner || owner.getAttribute('aria-expanded') !== 'true'
                    || owner.getAttribute('aria-controls') !== controls
                    || owner.closest(':disabled, [aria-disabled="true"], [aria-hidden="true"], [inert]')) return null;
                const target = root.getElementById(targetId), list = root.getElementById(controls);
                if (!list?.matches('[role="listbox"]') || !target?.matches('[role="option"]')
                    || list.getAttribute('aria-multiselectable') === 'true'
                    || !list.contains(target) || !target.getClientRects().length
                    || getComputedStyle(target).visibility !== 'visible'
                    || target.getAttribute('data-astra-ref') !== ref
                    || target.getAttribute('data-astra-snapshot') !== snapshot
                    || target.closest(':disabled, [aria-disabled="true"], [aria-hidden="true"], [inert]')) return null;
                return owner.getAttribute('aria-activedescendant');
            }""", {"controls": elem.controls, "targetId": target_id, "ref": choice_ref,
                    "snapshot": elem.snapshot_id}, timeout=remaining())
            if active not in ids:
                raise ActionResolutionError("stale_choice", "The active list or observed choice changed. Observe again.")
            return ids.index(active)

        current = await position()
        if ids[current] != elem.active_descendant[0]:
            raise ActionResolutionError("stale_choice", "The keyboard highlight changed since observation. Observe again.")
        target = ids.index(target_id)
        while current != target:
            key = "ArrowDown" if current < target else "ArrowUp"
            await loc.press(key, timeout=remaining())
            moved = await position()
            if not (current < moved <= target or target <= moved < current):
                raise ActionResolutionError("choice_did_not_progress", "Keyboard navigation did not move toward the chosen option.")
            current = moved
        return remaining()

    async def _focus_platform_control(self, page, session, elem, *, max_tabs=12):
        """Move via native Tab and recheck the exact observed accessibility node."""
        backend_id = elem.accessibility_backend_id
        for step in range(max_tabs + 1):
            frames = page.frames
            frame = frames[elem.frame_index] if elem.frame_index < len(frames) else None
            if not frame or frame.url != elem.frame_url or frame.is_detached():
                raise ActionResolutionError("stale_snapshot", "The keyboard frame changed. Observe again.")
            html = frame.locator("html")
            if (await html.get_attribute("data-astra-document") != elem.document_id
                    or await html.get_attribute("data-astra-snapshot") != elem.snapshot_id):
                raise ActionResolutionError("stale_snapshot", "The keyboard observation changed. Observe again.")
            nodes = (await session.send("Accessibility.getPartialAXTree", {
                "backendNodeId": backend_id, "fetchRelatives": False,
            }))["nodes"]
            node = next((node for node in nodes if node.get("backendDOMNodeId") == backend_id), {})
            described = (await session.send("DOM.describeNode", {"backendNodeId": backend_id}))["node"]
            if (node.get("role", {}).get("value") != elem.role or node.get("name", {}).get("value") != elem.name
                    or AccessibilityAgent.native_keyboard_kind(node, described) != elem.accessibility_keyboard_kind):
                raise ActionResolutionError("stale_control", "The observed keyboard control is unavailable. Observe again.")
            if any(prop["name"] == "focused" and prop["value"].get("value") for prop in node.get("properties", [])):
                return
            if step < max_tabs:
                await page.keyboard.press("Tab")
        raise ActionResolutionError("keyboard_focus_unreachable", "Native Tab did not reach the observed control.")

    async def _execute_single_action(self, page, act, elem):
        kind = act.action.lower().strip()
        dispatched = False
        recovered_error_type = None
        try:
            if kind == "navigate":
                target = urljoin(page.url, act.value)
                from urllib.parse import urlsplit
                old, new = urlsplit(page.url), urlsplit(target)
                if new.scheme not in {"http", "https"} or (new.scheme, new.netloc) != (old.scheme, old.netloc):
                    raise ValueError("Navigation requires an authorized same-origin HTTP URL.")
                dispatched = True
                response = await (self.navigate(page, target, timeout=self.action_timeout_ms,
                                                wait_until="domcontentloaded") if self.navigate else
                                  page.goto(target, timeout=self.action_timeout_ms, wait_until="domcontentloaded"))
                if response and response.status >= 400:
                    raise ValueError(f"Navigation returned HTTP {response.status}.")
                return ActionResultItem(act, True, navigated=True)
            if kind == "scroll":
                axis, delta = self.scroll_delta(act.value)
                if elem and elem.role != "document":
                    position = elem.horizontal_scroll if axis == "x" else elem.scroll_position
                    if position is None:
                        raise ActionResolutionError("unsupported_scroll_axis", "The pane was not observed scrolling on that axis.")
                    loc = await self._resolve(page, elem)
                    if not await loc.is_visible():
                        raise ActionResolutionError("hidden_scroll_region", "The scroll region is no longer visible.")
                    dispatched = True
                    motion = await loc.evaluate("""(node, {axis, delta}) => {
                        const rect = node.getBoundingClientRect();
                        const left = Math.max(0, rect.left), top = Math.max(0, rect.top);
                        const right = Math.min(innerWidth, rect.right), bottom = Math.min(innerHeight, rect.bottom);
                        if (left >= right || top >= bottom || node.closest('[inert], [aria-hidden="true"]')
                            || !['auto', 'scroll'].includes(axis === 'x' ? getComputedStyle(node).overflowX
                                                                      : getComputedStyle(node).overflowY)) return 'unavailable';
                        const x = (left + right) / 2, y = (top + bottom) / 2;
                        let hit = document.elementFromPoint(x, y);
                        while (hit?.shadowRoot) {
                            const child = hit.shadowRoot.elementFromPoint(x, y);
                            if (!child || child === hit) break;
                            hit = child;
                        }
                        let current = hit;
                        while (current && current !== node) current = current.parentElement || current.getRootNode()?.host;
                        if (current !== node) return 'unavailable';
                        const property = axis === 'x' ? 'scrollLeft' : 'scrollTop';
                        const before = node[property];
                        node.scrollBy({[axis === 'x' ? 'left' : 'top']: delta, behavior: 'instant'});
                        return node[property] !== before ? 'moved' : 'unchanged';
                    }""", {"axis": axis, "delta": delta}, timeout=self.action_timeout_ms)
                    if motion == "unavailable":
                        dispatched = False
                        raise ActionResolutionError("unavailable_scroll_region", "The observed scroll region is covered or unavailable.")
                    if motion == "unchanged":
                        return ActionResultItem(act, False, CommitStatus.DID_NOT_COMMIT,
                                                "The scroll region did not move in the requested direction.",
                                                failure_code="scroll_did_not_move", outcome_status="unverified")
                    return ActionResultItem(act, True)
                dispatched = True
                await page.mouse.wheel(delta if axis == "x" else 0, delta if axis == "y" else 0)
                return ActionResultItem(act, True)
            if not elem:
                raise ValueError("Action requires an observed control.")
            if elem.accessibility_backend_id:
                async with asyncio.timeout(self.action_timeout_ms / 1000):
                    session = await page.context.new_cdp_session(page)
                    try:
                        await self._focus_platform_control(page, session, elem)
                        if kind == "click":
                            dispatched = True
                            await page.keyboard.press("Enter")
                        else:
                            if not act.value or any(character in act.value for character in "\r\n\t"):
                                raise ActionResolutionError("invalid_argument", "Keyboard text requires a supplied single-line value.")
                            dispatched = True
                            await page.keyboard.press("ControlOrMeta+a")
                            await self._focus_platform_control(page, session, elem, max_tabs=0)
                            await page.keyboard.insert_text(act.value)
                            nodes = (await session.send("Accessibility.getPartialAXTree", {
                                "backendNodeId": elem.accessibility_backend_id, "fetchRelatives": False,
                            }))["nodes"]
                            retained = any(node.get("backendDOMNodeId") == elem.accessibility_backend_id
                                           and node.get("value", {}).get("value") == act.value for node in nodes)
                            if not retained:
                                return ActionResultItem(act, False, CommitStatus.DID_NOT_COMMIT,
                                                        "The keyboard field did not retain the supplied value.",
                                                        failure_code="value_not_retained", outcome_status="unverified")
                        return ActionResultItem(act, True, outcome_status=(
                            "keyboard_value_verified" if kind == "fill" else "executed"
                        ))
                    finally:
                        await session.detach()
            loc = await self._resolve(page, elem)
            if kind == "fill":
                if elem.element_type == "file":
                    raise ValueError("Use upload with an explicitly supplied file.")
                dispatched = True
                await loc.fill(act.value, timeout=self.action_timeout_ms)
                actual = await (loc.inner_text(timeout=self.action_timeout_ms) if elem.contenteditable
                                else loc.input_value(timeout=self.action_timeout_ms))
                if actual != act.value:
                    return ActionResultItem(act, False, CommitStatus.DID_NOT_COMMIT,
                                            "Input did not retain the requested value.",
                                            failure_code="value_not_retained", outcome_status="unverified")
            elif kind == "click":
                deadline = time.monotonic() + self.action_timeout_ms / 1000
                # Trial clicks can scroll, and virtual panes may replace the observed row
                # as soon as that scroll occurs. A locator would wait for the old stamp.
                observed = await loc.element_handle(timeout=min(1000, self.action_timeout_ms)) if elem.scroll_region_ref else None
                target = observed if observed is not None else loc
                try:
                    trial_ms = (deadline - time.monotonic()) * 1000
                    if trial_ms <= 0:
                        raise asyncio.TimeoutError("Click actionability used the allotted time")
                    try:
                        await target.click(trial=True, timeout=trial_ms)
                    except PlaywrightError:
                        if observed is not None and not page.is_closed() and not await loc.count():
                            raise ActionResolutionError("stale_control", "The pane replaced the control during actionability checks. Observe again.")
                        raise
                    if observed is not None:
                        # Let the browser deliver scroll and render callbacks queued by
                        # the trial before dispatching to the exact observed node.
                        connected = await observed.evaluate("""element => new Promise(resolve => {
                            const report = () => resolve(element.isConnected);
                            const timer = setTimeout(report, 120);
                            requestAnimationFrame(() => requestAnimationFrame(() => {
                                clearTimeout(timer);
                                report();
                            }));
                        })""")
                        if not connected:
                            raise ActionResolutionError("stale_control", "The pane replaced the control during actionability checks. Observe again.")
                    remaining_ms = (deadline - time.monotonic()) * 1000
                    if remaining_ms <= 0:
                        raise asyncio.TimeoutError("Click actionability used the allotted time")
                    if elem.link_destination is not None:
                        await self._verify_link_destination(target, elem.link_destination, timeout_ms=remaining_ms)
                        remaining_ms = (deadline - time.monotonic()) * 1000
                        if remaining_ms <= 0:
                            raise asyncio.TimeoutError("Link verification used the allotted click time")
                    try:
                        dispatched = True
                        await target.click(timeout=remaining_ms)
                    except asyncio.CancelledError:
                        raise
                    except Exception as native_error:
                        if not self.settle or not await self.settle(page):
                            raise
                        recovered_error_type = type(native_error).__name__
                finally:
                    if observed is not None:
                        await observed.dispose()
                if self.settle:
                    await self.settle(page)
            elif kind == "hover":
                dispatched = True
                await loc.hover(timeout=self.action_timeout_ms)
            elif kind == "select":
                if elem.keyboard_choices:
                    remaining_ms = await self._highlight_observed_choice(
                        loc, elem, act.value, time.monotonic() + self.action_timeout_ms / 1000)
                    dispatched = True
                    await loc.press("Enter", timeout=remaining_ms)
                    return ActionResultItem(act, True, CommitStatus.UNVERIFIED, outcome_status="selection_dispatched")
                if elem.tag != "select":
                    raise ValueError("Open the custom control and observe its options before choosing one.")
                choice = self.observed_native_choice(elem, act.value)
                live_label = await loc.evaluate(
                    """(select, {choice, byValue}) => {
                        if (select.matches(':disabled')) return null;
                        const options = Array.from(select.options);
                        const matches = options.filter(option =>
                            byValue ? option.value === choice.value : option.label.trim() === choice.label);
                        if (matches.length !== 1 || matches[0].matches(':disabled')) return null;
                        const match = matches[0];
                        if (match.value !== choice.value || match.label.trim() !== choice.label
                            || options.filter(option => option.value === choice.value).length !== 1) return null;
                        return match.label;
                    }""",
                    {"choice": choice, "byValue": act.value in elem.option_values},
                    timeout=self.action_timeout_ms,
                )
                if live_label is None:
                    raise ActionResolutionError(
                        "unavailable_option", "Observed option changed or became unavailable. Observe again.",
                    )
                dispatched = True
                chosen = await loc.select_option(value=choice["value"], label=live_label, timeout=self.action_timeout_ms)
                if chosen != [choice["value"]] or await self.read_native_selection(loc) != [choice]:
                    raise ValueError("Selection did not commit.")
            elif kind in {"check", "uncheck"}:
                checked = kind == "check"
                dispatched = True
                await loc.set_checked(checked, timeout=self.action_timeout_ms)
                if await loc.is_checked(timeout=self.action_timeout_ms) != checked:
                    raise ValueError("Checked state did not commit.")
            elif kind == "press":
                self.validate_key(act.value)
                if not await loc.is_enabled(timeout=self.action_timeout_ms):
                    raise ActionResolutionError("disabled_control", "Observed control is now disabled.")
                if act.value.rsplit("+", 1)[-1] in {"Enter", "NumpadEnter"}:
                    await self._verify_link_destination(loc, elem.link_destination, timeout_ms=self.action_timeout_ms)
                dispatched = True
                await loc.press(act.value, timeout=self.action_timeout_ms)
            elif kind == "upload":
                if elem.element_type != "file" or not act.value or not os.path.isfile(act.value):
                    raise ValueError("Upload requires an observed file input and a supplied existing file.")
                dispatched = True
                await loc.set_input_files(act.value, timeout=self.action_timeout_ms)
                count = await loc.evaluate("(e) => e.files.length")
                if count != 1:
                    raise ValueError("File selection did not commit.")
            else:
                raise ValueError(f"Unsupported action: {kind}")
            return ActionResultItem(act, True,
                                    outcome_status="observed_redirect_recovered" if recovered_error_type else "executed",
                                    native_error_type=recovered_error_type)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            code = (error.code if isinstance(error, ActionResolutionError) else
                    "action_timeout" if isinstance(error, (PlaywrightTimeoutError, asyncio.TimeoutError)) else
                    "invalid_argument" if isinstance(error, ValueError) else "native_action_error")
            message = str(error) if isinstance(error, ActionResolutionError) else "Action failed; observe current state before retrying."
            return ActionResultItem(act, False, CommitStatus.UNVERIFIED,
                                    message, failure_code=code,
                                    outcome_status="uncertain" if dispatched else "not_executed",
                                    native_error_type=type(error).__name__)
