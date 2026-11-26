"""
Test-Driven Development (TDD) Fleet Verification: Autonomous Browser Exploration.
Tests that BrowserEngine autonomously explores diverse lab applications (SPAs, modern web,
APIs, traditional web) with supplied credentials, discovering routes, submitting forms,
and capturing API operations, without executing the LogicAuditor security testing module.
"""

import asyncio
import os
import sys
import time
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tdd_browser_fleet")

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.browser.browser_engine import BrowserEngine, BrowserExplorationResult


def load_fleet_inventory(inventory_file: str = "targets_fleet_with_creds.txt") -> List[Dict[str, Any]]:
    """Parse target inventory file into URL and credentials list."""
    inv_path = os.path.abspath(inventory_file)
    if not os.path.exists(inv_path):
        raise FileNotFoundError(f"Inventory file not found: {inv_path}")
    
    targets = []
    with open(inv_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            url = parts[0]
            primary_creds = None
            if len(parts) > 1 and ":" in parts[1]:
                user, pwd = parts[1].split(":", 1)
                primary_creds = {"username": user, "password": pwd}
            targets.append({
                "url": url,
                "credentials": primary_creds,
            })
    return targets


async def test_single_target_exploration(
    target_url: str,
    credentials: Optional[Dict[str, str]] = None,
    budget_seconds: int = 45,
) -> Dict[str, Any]:
    """Test autonomous browser exploration against a single target with assertions."""
    logger.info(f"\n{'='*75}\n[TDD TARGET] Starting Exploration: {target_url}\n{'='*75}")
    parsed = urlparse(target_url)
    target_host = parsed.netloc.replace(":", "_")
    storage_state_dir = os.path.join("output", "sessions")
    os.makedirs(storage_state_dir, exist_ok=True)
    save_storage = os.path.join(storage_state_dir, f"storage_state_{target_host}.json")

    engine = BrowserEngine(
        target_url=target_url,
        browser_only=False, # Full systematic browser exploration, no logic auditor
        headless=True,
        timeout_ms=12000,
        max_pages_ceiling=15,
        max_exploration_seconds=budget_seconds,
    )

    t0 = time.time()
    result = await engine.explore(
        target_url=target_url,
        credentials=credentials,
        save_storage_state_path=save_storage,
        max_exploration_seconds=budget_seconds,
    )
    duration = round(time.time() - t0, 2)

    visited_count = len(result.visited_routes)
    ops_count = len(result.discovered_operations)
    obs_count = len(result.observations)
    
    logger.info(f"[TDD REPORT] Completed: {target_url} in {duration}s")
    logger.info(f"  * Disposition: {result.disposition}")
    logger.info(f"  * Routes Visited: {visited_count}")
    for r in result.visited_routes[:5]:
        logger.info(f"      - {r}")
    logger.info(f"  * Discovered Operations: {ops_count}")
    logger.info(f"  * Wire Observations: {obs_count}")
    
    # Assertions
    assert visited_count >= 1, f"Browser must visit at least the landing route on {target_url}"
    assert ops_count >= 1, f"Browser must capture wire operations on {target_url}"

    return {
        "url": target_url,
        "duration": duration,
        "disposition": result.disposition,
        "visited_routes": visited_count,
        "discovered_operations": ops_count,
        "observations": obs_count,
        "status": "PASS",
    }


async def main():
    inventory = load_fleet_inventory()
    logger.info(f"Loaded {len(inventory)} targets from inventory.")

    # Select representative multi-architecture benchmark targets
    selected_targets = [
        "http://192.168.200.129:8091/",       # DVWA (Traditional PHP/MySQL with Auth)
        "http://192.168.200.129:3000/",       # Juice Shop (Angular SPA with REST APIs)
        "http://192.168.200.129:4000/",       # NodeGoat (Node.js/Express)
        "http://192.168.200.129:8089/",       # bWAPP (PHP Web App)
        "http://192.168.200.129:8098/",       # GoVWA (Golang Web App)
    ]

    results = []
    failed_count = 0

    for t_url in selected_targets:
        match = next((item for item in inventory if item["url"] == t_url or item["url"].rstrip("/") == t_url.rstrip("/")), None)
        creds = match["credentials"] if match else None
        try:
            res = await test_single_target_exploration(t_url, credentials=creds, budget_seconds=30)
            results.append(res)
        except Exception as e:
            logger.error(f"❌ TDD ASSERTION FAILED on {t_url}: {e}", exc_info=True)
            results.append({
                "url": t_url,
                "status": "FAIL",
                "error": str(e),
            })
            failed_count += 1

    logger.info("\n" + "="*80)
    logger.info("                 TDD BROWSER EXPLORATION SUMMARY TABLE")
    logger.info("="*80)
    print(f"{'Target URL':<35} | {'Status':<6} | {'Routes':<6} | {'Operations':<10} | {'Duration'}")
    print("-" * 80)
    for r in results:
        if r["status"] == "PASS":
            print(f"{r['url']:<35} | {r['status']:<6} | {r['visited_routes']:<6} | {r['discovered_operations']:<10} | {r['duration']}s")
        else:
            print(f"{r['url']:<35} | {r['status']:<6} | ERROR: {r.get('error', 'unknown')}")
    print("=" * 80)

    return 1 if failed_count > 0 else 0


if __name__ == "__main__":
    code = asyncio.run(main())
    sys.exit(code)
