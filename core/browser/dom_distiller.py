"""
DOM Distiller Engine for Autonomous Cognitive Browsing.

Adopts proven design patterns from browser-use and skyvern:
- Extracts visible interactive elements via in-browser JS evaluation (traversing light DOM,
  open shadow roots, and child frames).
- Prunes scripts, styles, hidden/covered elements, and out-of-scope third-party links.
- Assigns sequential integer references [ref=1, 2, 3...] stamped into data-astra-ref.
- Emits delta markers (*[ref]) for newly spawned elements (e.g. dropdowns, dialogs, validation alerts).
- Produces token-minimal, compact XML/text representations (<800 tokens per observation).
- Computes state perception digests to detect circular navigation loops.
"""

from __future__ import annotations

import hashlib
import uuid
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Set, Tuple
from weakref import WeakKeyDictionary

logger = logging.getLogger("ai_asset_discovery.dom_distiller")


class DOMObservationError(RuntimeError):
    """The browser did not obtain a usable main-document observation."""


@dataclass
class DistilledElement:
    """Represents a clean, actionable interactive DOM control."""
    ref: str
    tag: str
    role: str
    name: str = ""
    element_type: str = ""
    placeholder: str = ""
    current_value: str = ""
    options: List[str] = field(default_factory=list)
    is_new: bool = False
    is_covered: bool = False
    is_in_modal: bool = False
    is_dismiss_button: bool = False
    frame_url: str = ""
    frame_index: int = 0
    selector: str = ""
    checked: bool | Literal["mixed"] | None = None
    disabled: bool = False
    bounding_box: Dict[str, int] = field(default_factory=dict)

    document_id: str = ""
    snapshot_id: str = ""
    option_values: List[str] = field(default_factory=list)
    form_id: str = ""
    form_name: str = ""
    dialog_id: str = ""
    dialog_name: str = ""
    context_text: str = ""
    description: str = ""
    graphic_metadata: str = ""
    has_click_handler: bool = False
    scroll_required: bool = False
    scroll_position: Optional[Tuple[int, int]] = None
    scroll_viewport: int = 0
    horizontal_scroll: Optional[Tuple[int, int, int]] = None
    horizontal_viewport: int = 0
    scroll_region_ref: str = ""
    scroll_region_id: int = 0
    scroll_sample_visible: bool = False
    scroll_item_position: Optional[Tuple[int, int]] = None
    required: bool = False
    autocomplete: str = ""
    pattern: str = ""
    min_length: int = -1
    max_length: int = -1
    validation_message: str = ""
    contenteditable: bool = False
    read_only: bool = False
    minimum: str = ""
    maximum: str = ""
    step: str = ""
    expanded: Optional[bool] = None
    selected: Optional[bool] = None
    controls: str = ""
    active_descendant: Optional[Tuple[str, str]] = None
    keyboard_focusable: Optional[bool] = None
    keyboard_choices: List[Tuple[str, str, str]] = field(default_factory=list)
    busy: Optional[bool] = None
    details_open: Optional[bool] = None
    region_id: str = ""
    region_kind: str = "document"
    region_name: str = ""
    region_active: bool = False
    focused: bool = False
    select_choices: List[Dict[str, Any]] = field(default_factory=list)
    frame_key: str = ""
    document_status: Optional[int] = None
    sort_order: str = ""
    accessibility_backend_id: int = 0
    accessibility_keyboard_kind: str = ""
    opens_new_tab: bool = False
    item_label: str = ""
    pressed: bool | Literal["mixed"] | None = None
    link_destination: Optional[str] = None
    inline_frame_in_scope: bool = False

    def to_compact_line(self, *, show_select_choices: bool = False) -> str:
        """Formats the element into an ultra-dense, token-minimal representation."""
        prefix = f"*[{self.ref}]" if self.is_new else f"[{self.ref}]"
        tag_str = f"<{self.tag}"

        attrs = []
        if self.accessibility_backend_id:
            attrs.append('via="keyboard"')
        if self.frame_index:
            attrs.append(f'frame={self.frame_index}')
        if self.element_type and self.element_type != "text":
            attrs.append(f'type="{self.element_type}"')
        if self.role and self.role != self.tag and self.role != "generic":
            attrs.append(f'role="{self.role}"')
        if self.placeholder:
            attrs.append(f'placeholder="{self.placeholder[:40]}"')
        if self.tag == "a" and self.current_value:
            attrs.append(f'href="{self.current_value[:60]}"')
            if self.opens_new_tab:
                attrs.append('target="_blank"')
        elif self.current_value or self.tag in {"input", "textarea", "select"} or self.contenteditable:
            displayed_value = "[redacted]" if self.element_type == "password" else self.current_value[:40]
            attrs.append("value=" + json.dumps(displayed_value, ensure_ascii=False))
        if self.checked is not None:
            attrs.append(f'checked={str(self.checked).lower()}')
        for key, value in (("pressed", self.pressed), ("expanded", self.expanded), ("selected", self.selected),
                           ("busy", self.busy), ("details_open", self.details_open)):
            if value is not None:
                attrs.append(f'{key}={str(value).lower()}')
        if self.controls:
            attrs.append('controls=' + json.dumps(self.controls[:120]))
        if self.sort_order:
            attrs.append(f'aria-sort="{self.sort_order}"')
        if self.active_descendant:
            attrs.append("keyboard_highlight=" + json.dumps(self.active_descendant[1], ensure_ascii=False))
            if self.focused:
                attrs.append("focused")
        if self.keyboard_choices:
            attrs.append("keyboard_choices=" + json.dumps(
                [[ref, label] for ref, _, label in self.keyboard_choices], ensure_ascii=False))
        if show_select_choices and self.select_choices:
            shown = []
            remaining = 1800
            for choice in self.select_choices:
                encoded = json.dumps(choice, ensure_ascii=False, separators=(",", ":"))
                if len(encoded) + 1 <= remaining:
                    shown.append(encoded)
                    remaining -= len(encoded) + 1
            attrs.append("choices=[" + ",".join(shown) + "]")
            if len(shown) < len(self.select_choices):
                attrs.append(f"omitted_choices={len(self.select_choices) - len(shown)}")
        elif self.options:
            opts_preview = ", ".join(self.options[:4])
            if len(self.options) > 4:
                opts_preview += f" (+{len(self.options)-4} more)"
            attrs.append(f'options=[{opts_preview}]')

        if self.required:
            attrs.append("required")
        if self.disabled:
            attrs.append("disabled")
        if self.read_only:
            attrs.append("readonly")
        if self.is_covered:
            attrs.append("pointer-covered")
        if self.scroll_required:
            attrs.append("scroll-into-view")
        if self.scroll_position is not None:
            offset, limit = self.scroll_position
            attrs.append(f"scroll-y={offset}/{limit}")
            attrs.append(f"scroll-viewport={self.scroll_viewport}px")
        if self.horizontal_scroll is not None:
            offset, lower, upper = self.horizontal_scroll
            attrs.append(f"scroll-x={offset}[{lower}..{upper}]")
            attrs.append(f"scroll-width={self.horizontal_viewport}px")
        if self.form_id:
            attrs.append(f'form="{self.form_id}"')
        for key, value in (("form_name", self.form_name), ("dialog", self.dialog_id),
                           ("dialog_name", self.dialog_name), ("context", self.context_text),
                           ("description", self.description), ("graphic", self.graphic_metadata)):
            if value:
                attrs.append(key + "=" + json.dumps(value[:120], ensure_ascii=False))
        if self.autocomplete:
            attrs.append(f'autocomplete="{self.autocomplete}"')
        for key, value in (("min", self.minimum), ("max", self.maximum), ("step", self.step)):
            if value:
                attrs.append(f'{key}="{value}"')
        if self.min_length >= 0:
            attrs.append(f"minlength={self.min_length}")
        if self.max_length >= 0:
            attrs.append(f"maxlength={self.max_length}")
        if self.pattern:
            attrs.append(f'pattern="{self.pattern}"')
        if self.validation_message:
            attrs.append(f'validation="{self.validation_message[:100]}"')
        if attrs:
            tag_str += " " + " ".join(attrs)
        tag_str += " />"

        if self.name and self.name != self.placeholder and self.name != self.current_value:
            return f"{prefix}{tag_str} {self.name}"
        return f"{prefix}{tag_str}"


@dataclass
class DistilledDOMState:
    """Complete perception snapshot for the LLM agent."""
    page_url: str
    page_title: str
    interactive_elements: List[DistilledElement]
    element_map: Dict[str, DistilledElement]
    compact_text: str
    perception_digest: str
    has_active_modal: bool = False
    is_api_endpoint: bool = False
    api_endpoints: List[str] = field(default_factory=list)
    client_errors: List[str] = field(default_factory=list)
    visible_alerts: List[str] = field(default_factory=list)
    raw_content: str = ""
    unobserved_frame_count: int = 0
    static_links: Optional[List[str]] = None
    static_frame_tree: bool = False
    static_frame_links: Dict[str, List[str]] = field(default_factory=dict)
    unobserved_canvas_frames: Dict[str, int] = field(default_factory=dict)
    has_opaque_component: bool = False
    opaque_component_documents: Set[str] = field(default_factory=set)
    history_entry_id: str = ""
    document_links: Dict[str, List[str]] = field(default_factory=dict)


# JavaScript evaluated inside Chromium context to extract, occlude-check, and stamp controls
_DISTILL_JS = r"""([startCounter, previousRefs, targetOrigin, snapshotId, documentSeed, observeScrollRegions, observeKeyboardChoices, observeLiveCheckpoints]) => {
    const scopeOrigin = targetOrigin ? new URL(targetOrigin).origin : '';
    const inlineFrame = window.parent !== window && ['about:blank', 'about:srcdoc'].includes(location.href);
    let inlineFrameInScope = false;
    if (inlineFrame && scopeOrigin && scopeOrigin !== 'null') {
        try {
            inlineFrameInScope = window.top.location.origin === scopeOrigin;
        } catch (_) {
            // An opaque or cross-origin frame cannot read the top document location.
        }
        if (!inlineFrameInScope) return null;
    }

    const root = document.documentElement;
    if (!root.dataset.astraDocument) root.dataset.astraDocument = documentSeed;
    root.dataset.astraSnapshot = snapshotId;
    const documentId = root.dataset.astraDocument;
    const results = [];
    let unobservedCanvasCount = 0;
    const observed = new Map();
    const regionRoots = new Map();
    const alerts = [];
    const prevSet = new Set(previousRefs || []);

    function composedContains(parent, child) {
        for (let node = child; node; node = node.parentElement || node.getRootNode()?.host) {
            if (node === parent) return true;
        }
        return false;
    }
    function clippedByScrollableAncestor(el, rect) {
        const centerX = (rect.left + rect.right) / 2;
        const centerY = (rect.top + rect.bottom) / 2;
        for (let parent = el.parentElement || el.getRootNode()?.host; parent;
             parent = parent.parentElement || parent.getRootNode()?.host) {
            const style = getComputedStyle(parent);
            const bounds = parent.getBoundingClientRect();
            const left = bounds.left + parent.clientLeft, top = bounds.top + parent.clientTop;
            if (['auto', 'scroll'].includes(style.overflowX) && parent.scrollWidth > parent.clientWidth &&
                (centerX < left || centerX > left + parent.clientWidth)) return true;
            if (['auto', 'scroll'].includes(style.overflowY) && parent.scrollHeight > parent.clientHeight &&
                (centerY < top || centerY > top + parent.clientHeight)) return true;
        }
        return false;
    }
    function scrollSampleVisible(el, rect) {
        const left = rect.left + el.clientLeft, top = rect.top + el.clientTop;
        const right = left + el.clientWidth, bottom = top + el.clientHeight;
        if (left < 0 || top < 0 || right > innerWidth || bottom > innerHeight) return false;
        for (let parent = el.parentElement || el.getRootNode()?.host; parent;
             parent = parent.parentElement || parent.getRootNode()?.host) {
            const style = getComputedStyle(parent), box = parent.getBoundingClientRect();
            const px = box.left + parent.clientLeft, py = box.top + parent.clientTop;
            if (style.overflowX !== 'visible' && (left < px || right > px + parent.clientWidth)) return false;
            if (style.overflowY !== 'visible' && (top < py || bottom > py + parent.clientHeight)) return false;
        }
        return true;
    }

    // 2. Collect visible validation alerts / banners
    const alertSelectors = [
        '[role="alert"]',
        '.alert',
        '.error-message',
        '.mat-error',
        '.toast',
        '.notification',
        '.has-error span',
        '.has-error .help-block',
        '.invalid-feedback',
        '.form-error',
        '.text-danger'
    ];

    // 3. Find all candidate interactive elements (including nested open shadow roots)
    const interactiveQuery = 'button, a, area[href], input, select, textarea, summary, canvas, [role="button"], [role="link"], [role="tab"], [role="menuitem"], [role="checkbox"], [role="searchbox"], [role="combobox"], [role="slider"], [role="option"], [role="radio"], [role="switch"], [role="treeitem"], [role="spinbutton"], [role="listbox"], [contenteditable="true"], [tabindex]:not([tabindex="-1"]), [onclick]';
    const scrollRegions = new Map();
    const scopedScrolling = observeScrollRegions && scopeOrigin && (location.origin === scopeOrigin || inlineFrameInScope);
    const scrollIdentityKey = Symbol.for('astra.scrollRegionIdentity');
    const scrollIdentity = scopedScrolling
        ? (document[scrollIdentityKey] ??= {nodes: new WeakMap(), next: 1}) : null;
    const observedRoots = [];
    let hasOpaqueComponent = false;

    function collectNodes(root) {
        observedRoots.push(root);
        let collected = Array.from(root.querySelectorAll(interactiveQuery));
        const allNodes = root.querySelectorAll('*');
        for (const el of allNodes) {
            if (!hasOpaqueComponent && el.localName.includes('-') && !el.shadowRoot &&
                !el.childElementCount && !el.closest('[inert], [aria-hidden="true"]')) {
                const bounds = el.getBoundingClientRect();
                hasOpaqueComponent = bounds.width > 0 && bounds.height > 0;
            }
            if (scopedScrolling && el !== document.body && el !== document.documentElement) {
                const vertical = el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 1;
                const horizontal = el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1;
                if (vertical || horizontal) {
                    const style = getComputedStyle(el);
                    const scrollY = vertical && ['auto', 'scroll'].includes(style.overflowY);
                    const scrollX = horizontal && ['auto', 'scroll'].includes(style.overflowX);
                    if (scrollY || scrollX) {
                        scrollRegions.set(el, {scrollX, scrollY, rtl: style.direction === 'rtl'});
                        if (!el.matches(interactiveQuery)) collected.push(el);
                    }
                }
            }
            if (el.shadowRoot) {
                collected = collected.concat(collectNodes(el.shadowRoot));
            }
        }
        return collected;
    }

    const rawNodes = collectNodes(document);
    // Explicit modal semantics exclude controls outside the active dialog.
    const activeModals = [];
    for (const root of observedRoots) {
        for (const dialog of root.querySelectorAll('[aria-modal="true"], dialog[open]')) {
            if (dialog.tagName.toLowerCase() === 'dialog' &&
                dialog.getAttribute('aria-modal') !== 'true' && !dialog.matches(':modal')) continue;
            const style = getComputedStyle(dialog);
            const rect = dialog.getBoundingClientRect();
            if (style.visibility !== 'hidden' && style.opacity !== '0' && rect.width > 0 && rect.height > 0) {
                activeModals.push(dialog);
            }
        }
    }
    for (const selector of alertSelectors) {
        for (const root of observedRoots) {
            for (const element of root.querySelectorAll(selector)) {
                const style = getComputedStyle(element);
                if (!element.getClientRects().length || style.visibility === 'hidden' || style.opacity === '0') continue;
                const text = (element.innerText || '').trim();
                if (text && text.length < 200 && !alerts.includes(text)) alerts.push(text);
            }
        }
    }
    // Keep masking a control when a password reveal toggle changes its type.
    // The weak set belongs to this document and holds no field values.
    const sensitiveFieldKey = Symbol.for('astra.sensitiveFormFields');
    const sensitiveFields = document[sensitiveFieldKey] ??= new WeakSet();
    function labelledName(node) {
        if (!node) return '';
        const direct = node.getAttribute('aria-label');
        if (direct) return direct;
        const scope = node.getRootNode();
        return (node.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean)
            .map(id => scope.getElementById?.(id)?.textContent || '').join(' ').trim();
    }
    function describedText(node) {
        const scope = node.getRootNode();
        return (node.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean)
            .map(id => scope.getElementById?.(id)?.textContent || '').join(' ').trim();
    }
    function composedClosest(node, selector) {
        for (let parent = node; parent; parent = parent.parentElement || parent.getRootNode()?.host) {
            if (parent.matches?.(selector)) return parent;
        }
        return null;
    }
    let activeControl = document.activeElement;
    while (activeControl?.shadowRoot?.activeElement) {
        activeControl = activeControl.shadowRoot.activeElement;
    }
    const activeAncestors = new Set();
    for (let node = activeControl; node; node = node.assignedSlot || node.parentElement || node.getRootNode()?.host) {
        activeAncestors.add(node);
    }
    function compactText(text, limit = 120) {
        return (text || '').replace(/\s+/g, ' ').trim().slice(0, limit);
    }
    function activeDescendant(owner) {
        const root = owner.getRootNode();
        const id = owner.getAttribute('aria-activedescendant');
        if (!id) return null;
        const target = root.getElementById?.(id);
        if (!target || target === owner || composedClosest(target, '[inert], [aria-hidden="true"]')
            || !target.getClientRects().length || getComputedStyle(target).visibility !== 'visible') return null;
        const ownsTarget = ['aria-controls', 'aria-owns'].some(attribute =>
            (owner.getAttribute(attribute) || '').split(/\s+/).filter(Boolean)
                .some(ref => composedContains(root.getElementById?.(ref), target)));
        if (!ownsTarget && !composedContains(owner, target)) return null;
        // Report a collection item label, never the value of an arbitrary input.
        if (!target.matches('[role="option"], [role="treeitem"], [role="gridcell"], [role="row"], '
                            + '[role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"]')) return null;
        return [id.slice(0, 160), compactText(labelledName(target) || target.innerText || '')];
    }
    let counter = startCounter;

    for (const el of rawNodes) {
        const tag = el.tagName.toLowerCase();
        const autocomplete = el.autocomplete || '';
        if (tag === 'input' || tag === 'textarea') {
            const autocompleteTokens = autocomplete.toLowerCase().split(/\s+/);
            if (el.type === 'password' || autocompleteTokens.some(token =>
                ['current-password', 'new-password', 'one-time-code'].includes(token))) {
                sensitiveFields.add(el);
            }
        }
        const isArea = tag === 'area';

        // Basic visibility check (area tags have 0x0 bounding boxes inside image maps;
        // file inputs in modern SPAs are commonly styled with display:none and triggered programmatically)
        const rect = el.getBoundingClientRect();
        const style = window.getComputedStyle(el);
        const scrollRegion = scrollRegions.get(el);
        const isScrollRegion = !!scrollRegion;
        const isFile = tag === 'input' && (el.type || '').toLowerCase() === 'file';
        if (composedClosest(el, '[inert], [aria-hidden="true"]')) continue;
        if (!isArea && !isFile && (rect.width === 0 || rect.height === 0 || style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0')) {
            continue;
        }

        // Overlay occlusion filter:
        // If a full-screen blocking backdrop is present, only elements inside one of the active modals are interactive
        const isInsideAnyModal = activeModals.length > 0 ? activeModals.some(m => composedContains(m, el)) : false;
        if (activeModals.length > 0 && !isInsideAnyModal) {
            continue;
        }
        // For controls on screen, use the browser's actual hit-test result.
        // Off-screen candidates remain discoverable for native scroll-into-view.
        const x = (Math.max(0, rect.left) + Math.min(window.innerWidth, rect.right)) / 2;
        const y = (Math.max(0, rect.top) + Math.min(window.innerHeight, rect.bottom)) / 2;
        const scrollRequired = clippedByScrollableAncestor(el, rect) || rect.bottom <= 0 || rect.right <= 0 ||
            rect.top >= window.innerHeight || rect.left >= window.innerWidth;
        const activeChoice = activeDescendant(el);
        let pointerCovered = false;
        if (!isArea && !isFile && x >= 0 && y >= 0 && x < window.innerWidth && y < window.innerHeight && rect.bottom > 0 && rect.right > 0) {
            let hit = document.elementFromPoint(x, y);
            while (hit?.shadowRoot) {
                const nested = hit.shadowRoot.elementFromPoint(x, y);
                if (!nested || nested === hit) break;
                hit = nested;
            }
            pointerCovered = !!hit && !composedContains(el, hit) && !composedContains(hit, el) && !scrollRequired;
            if (pointerCovered && !(observeKeyboardChoices && activeChoice && el.getAttribute('role') === 'combobox'
                && el.getAttribute('aria-expanded') === 'true' && el.getRootNode().activeElement === el)) continue;
        }

        const nativeLink = tag === 'a' || tag === 'area';
        const anchorHref = nativeLink ? el.getAttribute('href') : null;
        let linkDestination = nativeLink ? '' : null;
        let nativeHref = null;
        if (anchorHref !== null) {
            const destination = scopedHttpLink(anchorHref, el.baseURI);
            if (!destination) continue;
            linkDestination = destination.href;
            // Preserve the compact authored href when it has the same meaning
            // without a document base. Otherwise expose the browser destination.
            const pageRelative = scopedHttpLink(anchorHref, location.href);
            nativeHref = anchorHref.trim() && pageRelative?.href === destination.href
                ? anchorHref.trim() : destination.href;
        }
        // Some custom controls advertise a destination outside a native href.
        const rawHref = (el.getAttribute('href') || el.getAttribute('data-href') || '').trim();
        if (nativeHref === null && rawHref) {
            const hrefLow = rawHref.toLowerCase();
            if (hrefLow.startsWith('mailto:') || hrefLow.startsWith('tel:') || hrefLow.startsWith('sms:') || hrefLow.startsWith('javascript:')) {
                continue;
            }
            if (hrefLow.startsWith('http://') || hrefLow.startsWith('https://') || hrefLow.startsWith('//')) {
                try {
                    const parsed = new URL(rawHref, window.location.href);
                    if (targetOrigin && parsed.origin !== targetOrigin) {
                        continue; // Strictly outside target scope
                    }
                } catch (e) {
                    continue;
                }
            }
        }

        // Clean element properties
        let role = el.getAttribute('role') || tag;
        if (isScrollRegion && !el.matches(interactiveQuery)) role = 'scroll-region';
        let elType = (el.type || '').toLowerCase();

        if (tag === 'a' || tag === 'area') role = 'link';
        if (tag === 'button' && !['checkbox', 'radio', 'switch', 'menuitemcheckbox', 'menuitemradio'].includes(role)) {
            role = 'button';
        }
        if (tag === 'canvas') {
            if (['img', 'none', 'presentation'].includes(role)) continue;
            if (!['button', 'link', 'checkbox', 'radio', 'switch', 'slider', 'spinbutton',
                  'scrollbar', 'tab', 'menuitem', 'option', 'treeitem', 'gridcell'].includes(role)) {
                if (style.pointerEvents !== 'none') unobservedCanvasCount++;
                continue;
            }
        }
        if (tag === 'input') {
            if (['button', 'submit', 'reset'].includes(elType)) role = 'button';
            else if (elType === 'checkbox') role = 'checkbox';
            else if (elType === 'radio') role = 'radio';
            else if (elType === 'search') role = 'searchbox';
            else if (elType === 'file') role = 'file_upload';
            else role = 'textbox';
        }

        // Extract options for selects
        let options = [];
        let selectChoices = [];
        if (tag === 'select') {
            selectChoices = Array.from(el.options, o => ({
                label: o.label.trim(), value: o.value,
                selected: o.selected, disabled: o.matches(':disabled')
            }));
            options = selectChoices.map(o => o.label || o.value.trim()).filter(Boolean);
        }

        // Extract associated label text if available
        let labelText = '';
        if (el.labels && el.labels.length > 0) {
            labelText = Array.from(el.labels).map(label => {
                if (tag !== 'select' || !label.contains(el)) return label.innerText || '';
                // A wrapping label includes native option text in innerText.
                // Options are already represented separately in the snapshot.
                const copy = label.cloneNode(true);
                copy.querySelectorAll('select').forEach(control => control.remove());
                return copy.textContent || '';
            }).join(' ').trim();
        } else if (el.id) {
            try {
                const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
                if (lbl) labelText = (lbl.innerText || '').trim();
            } catch (_) {}
        }

        // Extract readable name
        let name = labelledName(el) || labelText || el.getAttribute('mattooltip') || el.getAttribute('name') || el.getAttribute('title') || el.innerText || el.placeholder || (tag === 'input' && ['submit', 'button', 'reset'].includes(elType) ? el.value : '') || '';
        name = name.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60);

        let href = '';
        if (tag === 'a' || tag === 'area') {
            href = nativeHref ?? (el.getAttribute('routerlink') || el.getAttribute('ng-reflect-router-link') || '');
            if (href.startsWith('javascript:')) href = '';
        }
        const currentVal = sensitiveFields.has(el) ? (el.value ? '[redacted]' : '') :
            (tag === 'a' || tag === 'area') ? href :
            (typeof el.value === 'string' ? el.value : el.isContentEditable ? (el.innerText || el.textContent || '') :
                observeKeyboardChoices && role === 'combobox' && el.getAttribute('aria-expanded') === 'false'
                    ? compactText(el.innerText, 80) : '');
        const placeholder = el.placeholder || el.getAttribute('placeholder') || '';
        const toggleAttribute = key => {
            const value = el.getAttribute(key);
            if (value === 'mixed') return 'mixed';
            return value === 'true' ? true : value === 'false' ? false : null;
        };
        const checked = tag === 'input' && (elType === 'checkbox' || elType === 'radio')
            ? (elType === 'checkbox' && el.indeterminate ? 'mixed' : el.checked)
            : toggleAttribute('aria-checked');
        const hasClickHandler = typeof el.onclick === 'function' || el.hasAttribute('onclick');
        const nativeControl = ['a','area','button','input','textarea','select','summary'].includes(tag);
        // Empty generic tabindex nodes include browser focus-trap sentinels.
        // Being focusable alone is not evidence of an activation control.
        if (!isScrollRegion && !nativeControl && role === tag && !name && !placeholder && !el.isContentEditable && !hasClickHandler) continue;
        const dialog = composedClosest(el, 'dialog, [role="dialog"], [role="alertdialog"]');
        const dialogScope = dialog?.getRootNode();
        const dialogId = dialog ? (dialog.id || 'dialog:' + Array.from(dialogScope.querySelectorAll('dialog, [role="dialog"], [role="alertdialog"]')).indexOf(dialog)) : '';
        const dialogName = dialog ? labelledName(dialog) || dialog.querySelector('h1,h2,h3,h4,h5,h6,[role="heading"]')?.textContent || '' : '';
        const semanticGroup = composedClosest(el.parentElement || el.getRootNode()?.host,
            'article, fieldset, li, tr, [role="group"], [role="listitem"], [role="row"]');
        let group = semanticGroup || el.parentElement;
        // A button wrapper often repeats only the button's own label. Find the
        // nearest bounded visible context, without recognizing component names.
        if (!semanticGroup) {
            const ownText = compactText(el.innerText);
            for (let depth = 0; depth < 4 && group?.parentElement && group.parentElement !== document.body; depth++) {
                if (compactText(group.innerText) !== ownText) break;
                group = group.parentElement;
            }
        }
        // Preserve observed icon metadata as data, never synthesize an action
        // name from it. The model can interpret it in its surrounding context.
        const graphicMetadata = Array.from(el.querySelectorAll('svg, img, [role="img"]')).slice(0, 2)
            .map(graphic => Array.from(graphic.attributes)
                .filter(attribute => attribute.name.startsWith('data-') || ['alt', 'src', 'href', 'aria-label'].includes(attribute.name))
                .filter(attribute => attribute.value)
                .slice(0, 4).map(attribute => attribute.name + '=' + attribute.value).join(' '))
            .filter(Boolean).join('; ');
        const imageLabels = new Set();
        if (observeKeyboardChoices && ['button', 'link'].includes(role)) {
            for (const image of el.querySelectorAll('img[alt]')) {
                if (!image.getClientRects().length || composedClosest(image, '[inert], [aria-hidden="true"]')) continue;
                const label = compactText(image.getAttribute('alt'));
                if (label && getComputedStyle(image).visibility === 'visible') imageLabels.add(label);
            }
        }

        // Stamp element with unique attribute for deterministic interaction
        const ref = 'e' + counter;
        counter++;
        el.setAttribute('data-astra-ref', ref);
        el.setAttribute('data-astra-snapshot', snapshotId);

        const isNew = !prevSet.has(ref) && !prevSet.has(name);
        const region = dialog || el.form || composedClosest(el,
            'nav, main, header, footer, aside, [role="navigation"], [role="main"], [role="banner"], [role="contentinfo"], [role="complementary"], [role="region"], [role="form"]') || document.body;
        const regionRoot = region?.getRootNode() || document;
        if (!regionRoots.has(regionRoot)) {
            const peers = Array.from(regionRoot.querySelectorAll(
                'dialog, [role="dialog"], [role="alertdialog"], form, nav, main, header, footer, aside, [role="navigation"], [role="main"], [role="banner"], [role="contentinfo"], [role="complementary"], [role="region"], [role="form"]'));
            regionRoots.set(regionRoot, {id: regionRoots.size, peers: new Map(peers.map((node, index) => [node, index]))});
        }
        const regionInfo = regionRoots.get(regionRoot);
        const regionKind = dialog ? 'dialog' : el.form ? 'form' : region?.getAttribute('role') || region?.tagName.toLowerCase() || 'document';
        const booleanAttribute = key => el.hasAttribute(key) && ['true', 'false'].includes(el.getAttribute(key)) ? el.getAttribute(key) === 'true' : null;
        const details = composedClosest(el, 'details');
        const sortOrder = composedClosest(el, 'th, [role="columnheader"], [role="rowheader"]')
            ?.getAttribute('aria-sort');

        observed.set(el, results.length);
        if (isScrollRegion && !scrollIdentity.nodes.has(el)) {
            scrollIdentity.nodes.set(el, scrollIdentity.next++);
        }
        results.push({
            ref: ref,
            tag: tag,
            role: role,
            element_type: elType,
            name: name,
            placeholder: placeholder,
            current_value: currentVal,
            link_destination: linkDestination,
            opens_new_tab: (tag === 'a' || tag === 'area') && el.target?.toLowerCase() === '_blank',
            options: options,
            select_choices: selectChoices,
            checked,
            pressed: toggleAttribute('aria-pressed'),
            expanded: booleanAttribute('aria-expanded'),
            selected: booleanAttribute('aria-selected'),
            sort_order: ['none', 'ascending', 'descending', 'other'].includes(sortOrder) ? sortOrder : '',
            controls: el.getAttribute('aria-controls') || '',
            active_descendant: activeChoice,
            pointer_covered: pointerCovered,
            keyboard_focusable: ['option', 'listbox', 'combobox'].includes(role) ? (el.tabIndex >= 0 || el.hasAttribute('tabindex')
                || el.isContentEditable || el.getRootNode().activeElement === el) : null,
            busy: booleanAttribute('aria-busy'),
            details_open: details ? details.open : null,
            region_id: 'root-' + regionInfo.id + ':region-' + (regionInfo.peers.get(region) ?? -1),
            region_kind: regionKind,
            region_name: compactText(labelledName(region) || region?.querySelector('h1,h2,h3,[role="heading"]')?.textContent || ''),
            region_active: activeAncestors.has(region),
            focused: el.getRootNode().activeElement === el,
            is_new: isNew,
            is_in_modal: isInsideAnyModal,
            is_dismiss_button: false,
            document_id: documentId,
            snapshot_id: snapshotId,
            option_values: tag === 'select' ? Array.from(el.options).map(o => o.value) : [],
            disabled: el.matches(':disabled') || !!composedClosest(el, '[aria-disabled="true"]'),
            required: !!el.required || el.getAttribute('aria-required') === 'true',
            autocomplete: autocomplete,
            pattern: el.pattern || '',
            min_length: el.minLength ?? -1,
            max_length: el.maxLength ?? -1,
            validation_message: el.validationMessage || '',
            contenteditable: el.isContentEditable,
            read_only: !!el.readOnly,
            minimum: el.getAttribute('min') || '',
            maximum: el.getAttribute('max') || '',
            step: el.getAttribute('step') || '',
            form_id: el.form ? (el.form.id || 'form:' + Array.from(document.forms).indexOf(el.form)) : '', 
            form_name: compactText(labelledName(el.form)),
            dialog_id: dialogId,
            dialog_name: compactText(dialogName),
            context_text: compactText(group?.innerText),
            description: compactText(describedText(el)),
            graphic_metadata: compactText(graphicMetadata),
            item_label: imageLabels.size === 1 ? [...imageLabels][0] : '',
            has_click_handler: hasClickHandler,
            scroll_required: scrollRequired,
            scroll_position: scrollRegion?.scrollY
                ? [Math.round(el.scrollTop), Math.round(el.scrollHeight - el.clientHeight)] : null,
            scroll_viewport: scrollRegion?.scrollY ? el.clientHeight : 0,
            horizontal_scroll: scrollRegion?.scrollX ? [
                Math.round(el.scrollLeft),
                scrollRegion.rtl ? el.clientWidth - el.scrollWidth : 0,
                scrollRegion.rtl ? 0 : el.scrollWidth - el.clientWidth,
            ] : null,
            horizontal_viewport: scrollRegion?.scrollX ? el.clientWidth : 0,
            scroll_region_id: isScrollRegion ? scrollIdentity.nodes.get(el) : 0,
            scroll_sample_visible: isScrollRegion && scrollSampleVisible(el, rect),
            bounding_box: { x: Math.round(rect.x), y: Math.round(rect.y), width: Math.round(rect.width), height: Math.round(rect.height) },
            selector: `[data-astra-ref="${ref}"][data-astra-snapshot="${snapshotId}"]`
        });
    }

    // Some dialog implementations isolate a rendered background with aria-hidden or inert.
    // Identify that boundary from focus and the controls already exposed by the DOM.
    let focusedIsolatedDialog = false;
    if (observeKeyboardChoices && !activeModals.length && activeControl && observed.size) {
        const dialog = composedClosest(activeControl, 'dialog[open], [role="dialog"], [role="alertdialog"]');
        if (dialog && [...observed.keys()].every(node => composedContains(dialog, node))) {
            focusedIsolatedDialog = rawNodes.some(node => {
                if (composedContains(dialog, node) || !composedClosest(node, '[inert], [aria-hidden="true"]')) return false;
                const box = node.getBoundingClientRect();
                const style = getComputedStyle(node);
                return box.width > 0 && box.height > 0 && style.visibility === 'visible' && style.opacity !== '0';
            });
            if (focusedIsolatedDialog) {
                for (const result of results) result.is_in_modal = true;
            }
        }
    }

    if (observeKeyboardChoices) {
        for (const [owner, index] of observed) {
            const element = results[index];
            if (owner.getAttribute('role') !== 'combobox' || !element.expanded ||
                !element.focused || !element.active_descendant) continue;
            const root = owner.getRootNode();
            const list = root.getElementById?.(element.controls);
            if (!list?.matches('[role="listbox"]') || list.getAttribute('aria-multiselectable') === 'true') continue;
            const options = Array.from(list.querySelectorAll('[role="option"]'));
            if (!options.length || options.length > 12 || options.some(option =>
                !option.id || option.id.length > 160 || !observed.has(option) ||
                option.getAttribute('aria-setsize') && Number(option.getAttribute('aria-setsize')) !== options.length
            )) continue;
            const choices = options.map(option => {
                const item = results[observed.get(option)];
                return [item.ref, option.id, item.name];
            });
            if (new Set(choices.map(choice => choice[1])).size === choices.length
                && choices.some(choice => choice[1] === element.active_descendant[0])) {
                element.keyboard_choices = choices;
            }
        }
    }

    if (scopedScrolling) {
        for (const [element, index] of observed) {
            for (let parent = element.parentElement || element.getRootNode()?.host; parent;
                 parent = parent.parentElement || parent.getRootNode()?.host) {
                if (scrollRegions.has(parent) && observed.has(parent)) {
                    results[index].scroll_region_ref = results[observed.get(parent)].ref;
                    const bounds = element.getBoundingClientRect(), viewport = parent.getBoundingClientRect();
                    results[index].scroll_item_position = [
                        Math.round(bounds.left - viewport.left + parent.scrollLeft),
                        Math.round(bounds.top - viewport.top + parent.scrollTop),
                    ];
                    break;
                }
            }
        }
    }

    let rawBody = "";
    const pre = document.querySelector('pre');
    if (pre) {
        rawBody = (pre.innerText || '').slice(0, 1500);
    } else if (document.body) {
        rawBody = (document.body.innerText || '').slice(0, 1500);
    }

    const frameHosts = Array.from(document.querySelectorAll('iframe, frame'));
    const staticDocument = document.contentType === 'text/html'
        && !document.querySelector('script, object, embed, meta[http-equiv]')
        && rawNodes.every(el => el.tagName === 'A' && el.hasAttribute('href'))
        && !Array.from(document.querySelectorAll('*')).some(el =>
            Array.from(el.attributes).some(attribute => attribute.name.startsWith('on')));
    const linkOnly = staticDocument && !frameHosts.length;
    const documentBusy = observeLiveCheckpoints && observedRoots.some(root =>
        Array.from(root.querySelectorAll('[aria-busy="true"], progress:not([value])')).some(region => {
            const box = region.getBoundingClientRect();
            const style = getComputedStyle(region);
            return box.width > 0 && box.height > 0 && style.visibility === 'visible' && style.opacity !== '0'
                && !composedClosest(region, '[inert], [aria-hidden="true"]');
        }));
    const navigation = performance.getEntriesByType('navigation')[0];
    const verifiedFrameDocument = (scopeOrigin && location.origin === scopeOrigin
        && navigation?.responseStatus >= 200 && navigation.responseStatus < 300)
        || (inlineFrameInScope && document.readyState === 'complete');
    const staticFrameDocument = staticDocument && verifiedFrameDocument
        && frameHosts.every(host => {
            if (host.hasAttribute('sandbox')) return false;
            if (host.hasAttribute('srcdoc')) return true;
            if (!host.hasAttribute('src')) return false;
            try { return host.src === 'about:blank' || new URL(host.src).origin === scopeOrigin; }
            catch (_) { return false; }
        });
    function scopedHttpLink(href, baseURI) {
        try {
            const url = new URL(href, baseURI);
            if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password
                && (!scopeOrigin || url.origin === scopeOrigin)) return url;
        } catch (_) {
            // Malformed destinations do not identify an available route.
        }
        return null;
    }
    let documentLinks = null;
    if (observeLiveCheckpoints && scopeOrigin && (location.origin === scopeOrigin || inlineFrameInScope)) {
        const destinations = new Set();
        for (const root of observedRoots) {
            for (const link of root.querySelectorAll('a[href], area[href]')) {
                const url = scopedHttpLink(link.getAttribute('href'), link.baseURI);
                if (url) destinations.add(url.href);
            }
        }
        documentLinks = Array.from(destinations);
    }
    const staticLinkTargets = () => documentLinks ?? Array.from(document.links, link => link.href);

    return {
        document_id: documentId,
        snapshot_id: snapshotId,
        elements: results,
        alerts: alerts,
        unobservedCanvasCount: unobservedCanvasCount,
        hasOpaqueComponent: hasOpaqueComponent,
        rawBody: rawBody,
        contentType: document.contentType,
        hasModal: activeModals.length > 0 || focusedIsolatedDialog,
        staticLinks: linkOnly ? staticLinkTargets() : null,
        staticFrameLinks: staticFrameDocument ? staticLinkTargets() : null,
        documentLinks,
        inlineFrameInScope,
        frameHostCount: frameHosts.length,
        documentBusy,
        historyEntryId: observeLiveCheckpoints ? window.navigation?.currentEntry?.id : undefined,
        documentStatus: navigation?.responseStatus ?? null,
        nextCounter: counter
    };
}
"""


class DOMDistiller:
    """
    Distills complex browser page states into compact, token-minimal action contexts.
    """

    def __init__(self, *, observe_scroll_regions=False, observe_keyboard_choices=False, frame_key=None):
        self._previous_refs: Set[str] = set()
        self._last_perception_digest: str = ""
        self._observe_scroll_regions = observe_scroll_regions
        self._observe_keyboard_choices = observe_keyboard_choices
        self.observe_live_checkpoints = False
        self._frame_key = frame_key
        self._frame_keys = WeakKeyDictionary() if frame_key is None else None

    async def distill(
        self,
        page: Any,
        target_origin: Optional[str] = None,
        auto_dismiss_overlays: bool = False
    ) -> DistilledDOMState:
        """
        Extracts, ranks, and formats the active page DOM into a DistilledDOMState.
        Observation never clicks or dismisses application dialogs.
        auto_dismiss_overlays remains an ignored compatibility argument.
        """
        page_url = getattr(page, "url", "")
        page_title = ""
        try:
            page_title = await page.title()
        except Exception:
            pass

        elements: List[DistilledElement] = []
        element_map: Dict[str, DistilledElement] = {}
        all_alerts: List[str] = []
        unobserved_canvas_frames: Dict[str, int] = {}
        has_opaque_component = False
        opaque_component_documents: Set[str] = set()
        primary_raw_body = ""
        primary_content_type = ""
        has_modal = False
        start_counter = 1
        unobserved_frame_count = 0
        static_links = None
        static_frame_links = {}
        document_links = {}
        history_entry_id = ""
        frame_host_count = 0
        snapshot_id = uuid.uuid4().hex

        # Inspect main page and all accessible frames
        frames = getattr(page, "frames", [page])

        for f_idx, frame in enumerate(frames):
            try:
                frame_key = ""
                if f_idx:
                    if self._frame_key:
                        frame_key = self._frame_key(frame)
                    else:
                        if frame not in self._frame_keys:
                            self._frame_keys[frame] = uuid.uuid4().hex
                        frame_key = self._frame_keys[frame]
                frame_origin = target_origin
                if not frame_origin and page_url:
                    from urllib.parse import urlparse
                    p = urlparse(page_url)
                    frame_origin = f"{p.scheme}://{p.netloc}"

                data = await frame.evaluate(
                    _DISTILL_JS,
                    [start_counter, list(self._previous_refs), frame_origin, snapshot_id, uuid.uuid4().hex,
                     self._observe_scroll_regions, self._observe_keyboard_choices, self.observe_live_checkpoints]
                )

                if not data:
                    if f_idx != 0:
                        unobserved_frame_count += 1
                    continue

                if f_idx == 0:
                    primary_raw_body = data.get("rawBody", "")
                    primary_content_type = data.get("contentType", "").lower()
                    history_entry_id = data.get("historyEntryId", "")
                    static_links = data.get("staticLinks")
                    has_opaque_component = data.get("hasOpaqueComponent", False)
                frame_host_count += data.get("frameHostCount", 0)
                if data.get("staticFrameLinks") is not None:
                    static_frame_links[frame_key] = data["staticFrameLinks"]
                if data.get("documentLinks") is not None:
                    document_links[frame_key] = data["documentLinks"]

                frame_elements = data.get("elements", [])
                alerts = data.get("alerts", [])
                has_modal = has_modal or data.get("hasModal", False)
                start_counter = data.get("nextCounter", start_counter)

                all_alerts.extend(alerts)
                if count := data.get("unobservedCanvasCount", 0):
                    frame_url = getattr(frame, "url", page_url)
                    unobserved_canvas_frames[frame_url] = unobserved_canvas_frames.get(frame_url, 0) + count

                document_ref = "document-" + str(f_idx)
                document = DistilledElement(
                    ref=document_ref, tag="html", role="document", name="Document",
                    document_id=data.get("document_id", ""), snapshot_id=snapshot_id,
                    frame_url=getattr(frame, "url", page_url), frame_index=f_idx, selector="html", frame_key=frame_key,
                    document_status=data.get("documentStatus"),
                    inline_frame_in_scope=data.get("inlineFrameInScope", False),
                    busy=True if data.get("documentBusy") else None,
                )
                elements.append(document)
                element_map[document_ref] = document
                if data.get("hasOpaqueComponent", False) and document.document_id:
                    opaque_component_documents.add(document.document_id)
                for item in frame_elements:
                    elem = DistilledElement(
                        ref=item["ref"],
                        tag=item["tag"],
                        role=item["role"],
                        name=item.get("name", ""),
                        element_type=item.get("element_type", ""),
                        placeholder=item.get("placeholder", ""),
                        current_value=item.get("current_value", ""),
                        link_destination=item.get("link_destination"),
                        opens_new_tab=item.get("opens_new_tab", False),
                        options=item.get("options", []),
                        document_id=item.get("document_id", ""),
                        snapshot_id=item.get("snapshot_id", ""),
                        option_values=item.get("option_values", []),
                        form_id=item.get("form_id", ""),
                        form_name=item.get("form_name", ""),
                        dialog_id=item.get("dialog_id", ""),
                        dialog_name=item.get("dialog_name", ""),
                        context_text=item.get("context_text", ""),
                        description=item.get("description", ""),
                        graphic_metadata=item.get("graphic_metadata", ""),
                        item_label=item.get("item_label", ""),
                        has_click_handler=item.get("has_click_handler", False),
                        scroll_required=item.get("scroll_required", False),
                        scroll_position=tuple(item["scroll_position"]) if item.get("scroll_position") is not None else None,
                        scroll_viewport=item.get("scroll_viewport", 0),
                        horizontal_scroll=tuple(item["horizontal_scroll"]) if item.get("horizontal_scroll") is not None else None,
                        horizontal_viewport=item.get("horizontal_viewport", 0),
                        scroll_region_ref=item.get("scroll_region_ref", ""),
                        scroll_region_id=item.get("scroll_region_id", 0),
                        scroll_sample_visible=item.get("scroll_sample_visible", False),
                        scroll_item_position=tuple(item["scroll_item_position"]) if item.get("scroll_item_position") is not None else None,
                        required=item.get("required", False),
                        disabled=item.get("disabled", False),
                        autocomplete=item.get("autocomplete", ""),
                        pattern=item.get("pattern", ""),
                        min_length=item.get("min_length", -1),
                        max_length=item.get("max_length", -1),
                        validation_message=item.get("validation_message", ""),
                        contenteditable=item.get("contenteditable", False),
                        read_only=item.get("read_only", False),
                        minimum=item.get("minimum", ""),
                        maximum=item.get("maximum", ""),
                        step=item.get("step", ""),
                        expanded=item.get("expanded"), selected=item.get("selected"),
                        controls=item.get("controls", ""), busy=item.get("busy"),
                        active_descendant=tuple(item["active_descendant"]) if item.get("active_descendant") else None,
                        is_covered=item.get("pointer_covered", False),
                        sort_order=item.get("sort_order", ""),
                        keyboard_focusable=item.get("keyboard_focusable"),
                        keyboard_choices=[tuple(choice) for choice in item.get("keyboard_choices", ())],
                        details_open=item.get("details_open"),
                        region_id=f"frame-{f_idx}:region-{item.get('region_id', '-1')}",
                        region_kind=item.get("region_kind", "document"),
                        region_name=item.get("region_name", ""),
                        region_active=item.get("region_active", False),
                        focused=item.get("focused", False),
                        select_choices=item.get("select_choices", []),
                        checked=item.get("checked"), pressed=item.get("pressed"),
                        is_new=item.get("is_new", False),
                        is_in_modal=item.get("is_in_modal", False),
                        is_dismiss_button=item.get("is_dismiss_button", False),
                        frame_url=getattr(frame, "url", page_url),
                        frame_index=f_idx,
                        frame_key=frame_key,
                        bounding_box=item.get("bounding_box", {}),
                        selector=item.get("selector", f"[data-astra-ref='{item['ref']}']")
                    )
                    elements.append(elem)
                    element_map[elem.ref] = elem
                    num_key = elem.ref.lstrip("e")
                    if num_key and num_key not in element_map:
                        element_map[num_key] = elem

            except Exception as error:
                if f_idx == 0:
                    raise DOMObservationError("Main document could not be observed") from None
                unobserved_frame_count += 1
                logger.debug("Child frame inspection failed (%s)", type(error).__name__)

        if "document-0" not in element_map:
            raise DOMObservationError("Main document returned no observation")

        # Detect pure API endpoints and extract embedded routes
        api_endpoints: List[str] = []
        trimmed_body = primary_raw_body.strip()
        is_api = (primary_content_type == "application/json" or primary_content_type.endswith("+json")
                  or (trimmed_body.startswith("{") and trimmed_body.endswith("}"))
                  or (trimmed_body.startswith("[") and trimmed_body.endswith("]")))
        if is_api:
            try:
                import re
                for m in re.finditer(r'["\'](/[\w\-./]+)["\']', trimmed_body):
                    val = m.group(1)
                    if len(val) > 1 and not val.endswith((".js", ".css", ".png", ".jpg", ".ico")) and val not in api_endpoints:
                        api_endpoints.append(val)
            except Exception:
                pass

        # Update previous refs set for delta tracking
        self._previous_refs = {e.ref for e in elements}

        # Build compact text representation
        lines = []
        if has_modal:
            lines.append("--- [ACTIVE MODAL DIALOG - INTERACTION CONFINED TO DIALOG CONTROLS] ---")

        if all_alerts:
            unique_alerts = list(dict.fromkeys([a.strip() for a in all_alerts if a.strip()]))
            if unique_alerts:
                lines.append("--- [ACTIVE ALERTS & VALIDATION NOTICES] ---")
                for a in unique_alerts:
                    lines.append(f"! NOTICE: {a}")
                lines.append("--------------------------------------------")

        for el in elements:
            lines.append(el.to_compact_line())

        if not elements and primary_raw_body:
            lines.append("--- [NON-HTML / RAW BODY CONTENT (JSON / API / TEXT)] ---")
            lines.append(primary_raw_body[:1200])
            lines.append("---------------------------------------------------------")

        compact_text = "\n".join(lines) if lines else "(No interactive elements found on view)"

        # Calculate perception digest for loop detection
        digest_input = f"{page_url}|{has_modal}|" + "|".join(f"{e.frame_url}:{e.tag}:{e.role}:{e.name}:{e.current_value}:{e.checked}:{e.disabled}:{e.validation_message}" for e in elements)
        if not elements and primary_raw_body:
            digest_input += f"|raw:{hashlib.md5(primary_raw_body.encode()).hexdigest()[:8]}"
        digest_input += "|" + repr(all_alerts) + "|" + primary_raw_body
        if unobserved_canvas_frames:
            digest_input += "|" + json.dumps(unobserved_canvas_frames, sort_keys=True)
        digest_input += "|" + json.dumps([
            [e.expanded, e.selected, e.controls, e.busy, e.details_open, e.region_id, e.select_choices]
            + (["pressed", e.pressed] if e.pressed is not None else [])
            + ([e.active_descendant] if e.active_descendant else [])
            + ([e.keyboard_focusable] if e.keyboard_focusable is not None else [])
            + ([[choice[1:] for choice in e.keyboard_choices]] if e.keyboard_choices else [])
            + (["pointer-covered"] if e.is_covered else [])
            + ([e.frame_key] if e.frame_key else [])
            + ([e.document_status] if e.frame_key and e.document_status is not None else [])
            + ([e.sort_order] if e.sort_order else [])
            + ([e.item_label] if e.item_label else [])
            + (["new-tab"] if e.opens_new_tab else [])
            + ([e.scroll_position, e.scroll_viewport] if e.scroll_position is not None else [])
            + ([e.horizontal_scroll, e.horizontal_viewport] if e.horizontal_scroll is not None else [])
            + ([e.scroll_region_id] if e.scroll_region_id else [])
            + ([e.scroll_sample_visible] if e.scroll_region_id else [])
            for e in elements])
        perception_digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]

        return DistilledDOMState(
            page_url=page_url,
            page_title=page_title,
            interactive_elements=elements,
            element_map=element_map,
            compact_text=compact_text,
            perception_digest=perception_digest,
            has_active_modal=has_modal,
            is_api_endpoint=is_api,
            api_endpoints=api_endpoints,
            visible_alerts=list(set(all_alerts)),
            raw_content=primary_raw_body,
            unobserved_frame_count=unobserved_frame_count,
            static_links=static_links if len(frames) == 1 else None,
            static_frame_tree=len(frames) > 1 and len(static_frame_links) == len(frames)
            and frame_host_count == len(frames) - 1 and not unobserved_frame_count,
            static_frame_links=static_frame_links,
            document_links=document_links,
            unobserved_canvas_frames=unobserved_canvas_frames,
            has_opaque_component=has_opaque_component,
            opaque_component_documents=opaque_component_documents,
            history_entry_id=history_entry_id,
        )

