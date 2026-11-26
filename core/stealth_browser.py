"""
Stealth Browser Engine for N-Astra Autonomous Agent.
Integrates Patchright (undetected Playwright) with automatic fallback to standard Playwright.
Neutralizes bot-detection heuristics (Cloudflare Turnstile, DataDome, Akamai, PerimeterX)
and provides stealth Chromium context configurations for production and lab targets.
"""

import logging
import os
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.stealth_browser")

# Probe for Patchright (Undetected Playwright driver)
try:
    import patchright
    from patchright.async_api import (
        async_playwright,
        Playwright as PatchrightPlaywright,
        Browser as PatchrightBrowser,
        BrowserContext as PatchrightContext,
        Page as PatchrightPage,
    )
    IS_PATCHRIGHT = True
    logger.info("[StealthBrowser] Active driver: Patchright (Undetected Playwright C++ CDP stealth engine).")
except ImportError:
    try:
        from playwright.async_api import (
            async_playwright,
            Playwright as PatchrightPlaywright,
            Browser as PatchrightBrowser,
            BrowserContext as PatchrightContext,
            Page as PatchrightPage,
        )
        IS_PATCHRIGHT = False
        logger.info("[StealthBrowser] Active driver: Standard Playwright.")
    except ImportError:
        async_playwright = None
        IS_PATCHRIGHT = False
        logger.warning("[StealthBrowser] Neither Patchright nor Playwright is installed in environment.")


DEFAULT_STEALTH_ARGS: List[str] = [
    "--ignore-certificate-errors",
    "--ignore-certificate-errors-spki-list",
    "--ignore-ssl-errors",
    "--disable-web-security",
    "--allow-running-insecure-content",
    "--allow-insecure-localhost",
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-blink-features=AutomationControlled",
    "--disable-features=IsolateOrigins,site-per-process",
    "--disable-infobars",
    "--window-size=1920,1080",
    "--start-maximized",
]

STEALTH_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36"
)


def is_stealth_driver_active() -> bool:
    """Returns True if the undetectable Patchright driver is active."""
    return IS_PATCHRIGHT


def get_stealth_browser_args(
    extra_args: Optional[List[str]] = None,
    proxy_url: Optional[str] = None,
) -> List[str]:
    """Returns hardened Chromium launch flags that neutralize bot-detection."""
    args = list(DEFAULT_STEALTH_ARGS)
    effective_proxy = proxy_url
    if not effective_proxy:
        try:
            from config import config
            effective_proxy = getattr(config, "proxy", None) if config else None
        except Exception:
            pass
        if not effective_proxy:
            effective_proxy = os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
    if effective_proxy:
        p_clean = effective_proxy.strip()
        if not (p_clean.startswith("http://") or p_clean.startswith("https://") or p_clean.startswith("socks5://")):
            p_clean = f"http://{p_clean}"
        proxy_flag = f"--proxy-server={p_clean}"
        if proxy_flag not in args:
            args.append(proxy_flag)

    if extra_args:
        for arg in extra_args:
            if arg not in args:
                args.append(arg)
    return args


def get_stealth_context_options(
    record_har_path: Optional[str] = None,
    proxy_url: Optional[str] = None,
    extra_options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Returns BrowserContext options configured for stealth browsing:
    Spoofs real viewport, human user-agent, locale, and disables webdriver leaks.
    """
    opts: Dict[str, Any] = {
        "user_agent": STEALTH_USER_AGENT,
        "viewport": {"width": 1920, "height": 1080},
        "device_scale_factor": 1.0,
        "is_mobile": False,
        "has_touch": False,
        "locale": "en-US",
        "timezone_id": "America/New_York",
        "ignore_https_errors": True,
        "accept_downloads": True,
        "bypass_csp": True,
    }

    effective_proxy = proxy_url
    if not effective_proxy:
        try:
            from config import config
            effective_proxy = getattr(config, "proxy", None) if config else None
        except Exception:
            pass
        if not effective_proxy:
            effective_proxy = os.environ.get("HTTP_PROXY") or os.environ.get("ALL_PROXY")
    if effective_proxy:
        p_clean = effective_proxy.strip()
        if not (p_clean.startswith("http://") or p_clean.startswith("https://") or p_clean.startswith("socks5://")):
            p_clean = f"http://{p_clean}"
        opts["proxy"] = {"server": p_clean}

    if record_har_path:
        from pathlib import Path
        Path(record_har_path).parent.mkdir(parents=True, exist_ok=True)
        opts["record_har_path"] = record_har_path
        opts["record_har_mode"] = "minimal"

    if extra_options:
        opts.update(extra_options)

    return opts


async def inject_stealth_scripts(page: Any) -> None:
    """
    Injects evasion scripts into the DOM before scripts execute (via add_init_script).
    Masks navigator.webdriver, hardwareConcurrency, and WebGL fingerprint signatures.
    """
    stealth_js = """
    // Mask navigator.webdriver
    Object.defineProperty(navigator, 'webdriver', {
        get: () => undefined
    });

    // Mask chrome runtime
    window.chrome = {
        runtime: {},
        loadTimes: function() {},
        csi: function() {},
        app: {}
    };

    // Mask plugins length
    Object.defineProperty(navigator, 'plugins', {
        get: () => [1, 2, 3, 4, 5]
    });

    // Mask languages
    Object.defineProperty(navigator, 'languages', {
        get: () => ['en-US', 'en']
    });

    // Mask permissions query
    const originalQuery = window.navigator.permissions ? window.navigator.permissions.query : null;
    if (originalQuery) {
        window.navigator.permissions.query = (parameters) => (
            parameters.name === 'notifications' ?
                Promise.resolve({ state: Notification.permission }) :
                originalQuery(parameters)
        );
    }

    // Mask WebGL vendor & renderer to prevent headless canvas fingerprinting
    try {
        const getParameter = WebGLRenderingContext.prototype.getParameter;
        WebGLRenderingContext.prototype.getParameter = function(parameter) {
            if (parameter === 37445) return 'Intel Inc.';
            if (parameter === 37446) return 'Intel Iris OpenGL Engine';
            return getParameter.apply(this, arguments);
        };
    } catch(e) {}
    """
    try:
        await page.add_init_script(stealth_js)
    except Exception as e:
        logger.debug(f"[StealthBrowser] Failed to inject init script: {e}")
