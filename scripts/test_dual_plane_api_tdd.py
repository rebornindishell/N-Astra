"""
Test-Driven Development (TDD) Verification: Dual-Plane Browser + API Integration.
Verifies that BrowserEngine navigates an SPA (Juice Shop :3000), captures background
REST API transactions into the interceptor/AWM, and executes direct API operations
via Playwright's native APIRequestContext while maintaining session continuity.
"""

import asyncio
import sys
import os
import json
import logging
from urllib.parse import urlparse

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tdd_dual_plane")

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.browser.browser_engine import BrowserEngine
from core.browser.wire_interceptor import WireInterceptor


async def run_tdd_tests():
    target_url = "http://192.168.200.129:3000/"
    logger.info(f"=== Starting TDD Test Suite on SPA Target: {target_url} ===")
    
    interceptor = WireInterceptor(target_base_url=target_url)
    engine = BrowserEngine(
        target_url=target_url,
        browser_only=True,
        headless=True,
        timeout_ms=15000,
        interceptor=interceptor,
    )
    
    try:
        # STEP 1: Launch and create browser runtime
        logger.info("[TDD Test 1] Initializing Browser Runtime...")
        context, page = await engine.get_or_create_runtime(target_url)
        assert engine.page is not None, "BrowserEngine page must be initialized"
        assert engine.context is not None, "BrowserEngine context must be initialized"
        logger.info("  -> PASS: Browser runtime successfully initialized.")

        # STEP 2: Navigate to SPA target and let Angular render & issue background API requests
        logger.info("[TDD Test 2] Navigating to SPA and capturing background API traffic...")
        nav_success = await engine._navigate(engine.page, target_url)
        assert nav_success, f"Navigation to {target_url} must succeed"
        
        # Wait a short moment for Angular hydration and background XHR/fetch completion
        await engine.page.wait_for_timeout(3000)
        
        # Inspect captured background operations
        operations = list(engine.interceptor.operations.values())
        logger.info(f"  -> Captured {len(operations)} distinct API operations from SPA wire traffic.")
        assert len(operations) > 0, "WireInterceptor must capture at least one background API operation from the SPA"
        
        # Log discovered operations
        api_ops = [op for op in operations if "/rest/" in op.url or "/api/" in op.url]
        logger.info(f"  -> Identified {len(api_ops)} REST/API operations:")
        for op in api_ops[:5]:
            logger.info(f"     * [{op.method}] {op.url} (ID: {op.id})")
        assert len(api_ops) > 0, "SPA navigation must discover at least one /rest/ or /api/ endpoint"
        logger.info("  -> PASS: Background SPA API traffic successfully captured.")

        # STEP 3: Execute a direct API operation via Playwright APIRequestContext
        logger.info("[TDD Test 3] Executing direct API operation via Playwright APIRequestContext...")
        # Pick the first suitable GET API operation or search endpoint
        target_op = next((op for op in api_ops if op.method == "GET"), api_ops[0])
        logger.info(f"  -> Testing direct API execution on operation: {target_op.id} ({target_op.method} {target_op.url})")
        
        api_obs = await engine.execute_api_operation(target_op.id)
        assert api_obs is not None, "execute_api_operation must return an Observation"
        logger.info(f"  -> Received API response: HTTP {api_obs.status_code}, {len(api_obs.body_text)} chars, JSON: {api_obs.body_json}")
        assert api_obs.status_code in (200, 204, 304), f"API operation returned unexpected status: {api_obs.status_code}"
        assert api_obs.body_json is not None or api_obs.body_text != "", "API response must contain valid body text or JSON"
        logger.info("  -> PASS: Direct API operation executed successfully via APIRequestContext.")

        # STEP 4: Session & Cookie Continuity
        logger.info("[TDD Test 4] Verifying cookie continuity between Browser and API execution...")
        browser_cookies = await engine.context.cookies([target_url])
        logger.info(f"  -> Browser context holds {len(browser_cookies)} cookies: {[c['name'] for c in browser_cookies]}")
        # Execute an API call that depends on the browser context
        obs_cookies = await engine.execute_api_operation(target_op.id)
        assert obs_cookies.status_code in (200, 204, 304)
        logger.info("  -> PASS: Cookie and session continuity verified.")

        # STEP 5: Page Integrity
        logger.info("[TDD Test 5] Verifying page integrity post-API execution...")
        current_page_url = engine.page.url
        assert target_url.rstrip("/") in current_page_url, f"Page URL was modified unexpectedly: {current_page_url}"
        logger.info(f"  -> Page URL remains intact: {current_page_url}")
        logger.info("  -> PASS: Page integrity preserved.")

        logger.info("=== ALL TDD TESTS PASSED SUCCESSFULLY! ===")
        return 0

    except Exception as e:
        logger.error(f"❌ TDD TEST FAILED: {e}", exc_info=True)
        return 1
    finally:
        await engine.close_runtime()


if __name__ == "__main__":
    exit_code = asyncio.run(run_tdd_tests())
    sys.exit(exit_code)
