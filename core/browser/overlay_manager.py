"""
Modal & Consent Overlay Manager.
Detects and dismisses GDPR consent banners, welcome modals, and backdrop overlays that block exploration.
Specifically handles Single-Page Applications (Angular CDK, React Modal, Bootstrap, Material UI).
"""

import logging
import re
from typing import Any, List

logger = logging.getLogger("ai_asset_discovery.overlay_manager")


class OverlayManager:
    """
    Manages automated dismissal of UI blockers before state exploration begins.
    """

    # Common accessible names and button texts used by consent gates and modal dismiss buttons (Multilingual)
    _DISMISS_LABELS: List[str] = [
        "accept all",
        "accept cookies",
        "accept",
        "i agree",
        "got it",
        "dismiss",
        "close",
        "continue",
        "ok",
        "agree",
        "allow all",
        "allow",
        "me want it",
        "close welcome banner",
        # Arabic
        "موافق",
        "قبول الكل",
        "قبول",
        "إغلاق",
        "متابعة",
        "استمرار",
        # Chinese
        "同意",
        "接受所有cookie",
        "接受所有 cookie",
        "接受",
        "关闭",
        "我知道了",
        "继续",
        # German
        "alle akzeptieren",
        "zustimmen",
        "schließen",
        "verstanden",
        # French
        "tout accepter",
        "j'accepte",
        "accepter",
        "fermer",
        "compris",
        # Spanish
        "aceptar todo",
        "acepto",
        "aceptar",
        "cerrar",
        "entendido",
        # Japanese
        "すべて同意",
        "同意する",
        "閉じる"
    ]

    @classmethod
    async def dismiss_overlays_if_present(cls, page: Any, timeout_ms: int = 1500) -> bool:
        """
        Scans the current page for prominent blocking modals or cookie consent overlays,
        and clicks the dismissal button if one is found.
        Works across both standard HTML buttons and SPA framework overlays (Angular CDK, React).
        """
        dismissed_any = False

        # 1. First-line defense: Press Escape to close active modal focus traps
        try:
            await page.keyboard.press("Escape")
        except Exception:
            pass

        # 2. Targeted DOM evaluation for SPA cookie banners, dialog containers and welcome dialogs
        try:
            dismissed_via_js = await page.evaluate("""() => {
                let clicked = false;
                const isVisible = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0 && window.getComputedStyle(el).display !== 'none' && window.getComputedStyle(el).visibility !== 'hidden';
                };

                // A. Modal dialog dismiss buttons first (e.g. Angular Material, Bootstrap, React Modal, HTML5 dialog)
                const dialogBtns = document.querySelectorAll(
                    'mat-dialog-container button, .modal button, [role="dialog"] button, [aria-modal="true"] button, button.close-dialog, ' +
                    'button[aria-label*="Close" i], button[aria-label*="Dismiss" i], [aria-label*="Close" i], [aria-label*="Dismiss" i]'
                );
                dialogBtns.forEach(el => {
                    const txt = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').toLowerCase();
                    if (txt.includes('dismiss') || txt.includes('got it') || txt.includes('close') || txt.includes('ok') || txt.includes('agree') || txt.includes('accept') || txt.includes('continue')) {
                        if (isVisible(el)) {
                            el.click();
                            clicked = true;
                        }
                    }
                });

                // B. Cookie consent banners (CookieConsent, OneTrust, Klaro, etc.)
                const cookieBtns = document.querySelectorAll(
                    '.cc-dismiss, .cc-btn, a[aria-label*="cookie" i], button[aria-label*="cookie" i], ' +
                    'a.cc-btn, button#onetrust-accept-btn-handler, [id*="cookie" i] button'
                );
                cookieBtns.forEach(el => {
                    if (isVisible(el)) {
                        el.click();
                        clicked = true;
                    }
                });

                // C. Neutralize pointer-blocking backdrops so underlying page elements remain clickable
                document.querySelectorAll('.cdk-overlay-backdrop, .modal-backdrop, .overlay-backdrop, .backdrop, [class*="backdrop"]').forEach(b => {
                    b.style.pointerEvents = 'none';
                    if (!document.querySelector('mat-dialog-container, .modal.show, [role="dialog"]')) {
                        b.remove();
                    }
                });

                // D. Neutralize non-form global overlay wrappers if dismiss was clicked
                if (clicked) {
                    document.querySelectorAll('.cdk-overlay-container, .cdk-global-overlay-wrapper').forEach(w => {
                        if (!w.querySelector('input, form')) {
                            w.style.pointerEvents = 'none';
                        }
                    });
                }

                return clicked;
            }""")
            if dismissed_via_js:
                dismissed_any = True
                await page.wait_for_timeout(300)
        except Exception:
            pass

        # 3. Accessible Role Search with exact case-insensitive match
        for label in cls._DISMISS_LABELS:
            pattern = re.compile(rf"^\s*{re.escape(label)}\s*$", re.I)
            try:
                # Check button role
                btn = page.get_by_role("button", name=pattern)
                if await btn.count() > 0:
                    for i in range(await btn.count()):
                        c = btn.nth(i)
                        if await c.is_visible():
                            await c.click(force=True, timeout=timeout_ms)
                            dismissed_any = True
                            await page.wait_for_timeout(200)
            except Exception:
                pass

            try:
                # Check link role (many cookie banners like CookieConsent use <a class="cc-btn">)
                link_btn = page.get_by_role("link", name=pattern)
                if await link_btn.count() > 0:
                    for i in range(await link_btn.count()):
                        c = link_btn.nth(i)
                        if await c.is_visible():
                            await c.click(force=True, timeout=timeout_ms)
                            dismissed_any = True
                            await page.wait_for_timeout(200)
            except Exception:
                pass

        return dismissed_any
