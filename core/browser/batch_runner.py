"""
Master Batch Browser AI Exploration Runner.
Iterates through configured applications from the targets manifest.
Runs each target sequentially with credentials via proxy.
Collects discovery traces, network traffic, and execution logs to diagnose real-world browsing behavior.
"""

import argparse
import asyncio
import ipaddress
import json
import logging
import os
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Dict, List, Optional, Any

from batch_scan import MASTER_TARGETS
from core.browser.browser_engine import BrowserEngine, BrowserExplorationResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ai_asset_discovery.batch_runner")


def load_targets_from_manifest(filepath: str) -> List[Dict[str, Any]]:
    """Loads target URLs and credentials from a manifest file."""
    targets = []
    if not os.path.exists(filepath):
        logger.warning(f"Manifest file '{filepath}' not found.")
        return targets

    with open(filepath, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "|" in line:
                url_part, creds_part = line.split("|", 1)
                url = url_part.strip()
                creds = creds_part.strip()
            else:
                url = line.strip()
                creds = ""

            parsed = urllib.parse.urlparse(url)
            port_slug = f"port_{parsed.port}" if parsed.port else "root"
            path_slug = parsed.path.strip("/").replace("/", "_") or "home"
            app_id = f"{port_slug}_{path_slug}"
            targets.append({
                "id": app_id,
                "name": f"{parsed.netloc}{parsed.path}",
                "url": url,
                "credentials": creds,
            })
    return targets


async def run_batch(
    targets_file: Optional[str] = "targets_fleet_with_creds.txt",
    proxy_url: Optional[str] = None,
    headed: bool = False,
    target_filter: Optional[str] = None,
    only_lab_targets: bool = True,
    max_pages: int = 0,
    timeout_seconds: int = 180,
    model_name: Optional[str] = None,
    model_output_tokens: int = 4096,
) -> None:
    """
    Executes sequential exploration across all configured targets.
    """
    output_dir = Path("output/browser_fleet_run")
    output_dir.mkdir(parents=True, exist_ok=True)

    def _is_private_target(url: str) -> bool:
        try:
            host = urllib.parse.urlparse(url).hostname or ""
            if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".local") or host.endswith(".internal"):
                return True
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return False

    # Load targets from file or fallback to MASTER_TARGETS
    if targets_file and os.path.exists(targets_file):
        targets_to_run = load_targets_from_manifest(targets_file)
    else:
        targets_to_run = MASTER_TARGETS

    if only_lab_targets:
        targets_to_run = [t for t in targets_to_run if _is_private_target(t.get("url", ""))]

    if target_filter:
        targets_to_run = [
            t for t in targets_to_run
            if target_filter.lower() in t.get("id", "").lower() or target_filter.lower() in t.get("name", "").lower()
        ]

    print("\n" + "=" * 80)
    print(f"[*] Autonomous Browser AI Fleet Exploration Starting")
    print(f"    • Total Targets to Explore: {len(targets_to_run)}")
    print(f"    • Targets Source: {targets_file or 'MASTER_TARGETS'}")
    print(f"    • Upstream Proxy: {proxy_url or 'Direct (No Proxy)'}")
    print(f"    • Browser Mode: {'Headed (Visible UI)' if headed else 'Headless'}")
    print(f"    • Max Pages Ceiling: {'Unconstrained (Convergence-Driven)' if max_pages <= 0 else max_pages}")
    print(f"    • Target Timeout: {timeout_seconds}s per application")
    print(f"    • Output Directory: {output_dir.resolve()}")
    print("=" * 80 + "\n")

    summary_results = []

    for idx, target in enumerate(targets_to_run, start=1):
        app_id = target.get("id", f"app_{idx}")
        app_name = target.get("name", app_id)
        app_url = target.get("url", "")
        creds_str = target.get("credentials", "")

        username, password = None, None
        if creds_str:
            primary_cred = creds_str.split("|")[0].strip()
            if ":" in primary_cred:
                u_raw, p_raw = primary_cred.split(":", 1)
                username, password = u_raw.strip(), p_raw.strip()

        print(f"\n--------------------------------------------------------------------------------")
        print(f"[*] [{idx}/{len(targets_to_run)}] Launching Autonomous Browser Exploration: {app_name}")
        print(f"    Target URL : {app_url}")
        credentials = None
        if username and password:
            credentials = {"username": username, "password": password}
            print(f"    Credentials: {username} / {'*' * len(password)}")
        else:
            print("    Credentials: None (Unauthenticated / Public)")
        print(f"--------------------------------------------------------------------------------")

        model_opts = {"think": False, "num_ctx": 16384}
        engine = BrowserEngine(
            headless=not headed,
            proxy_url=proxy_url,
            timeout_ms=15000,
            max_pages_ceiling=max_pages,
            max_exploration_seconds=timeout_seconds,
            output_dir=str(output_dir / app_id),
            model_name=model_name,
            model_output_tokens=model_output_tokens,
            model_options=model_opts,
        )

        try:
            result = await engine.explore(
                target_url=app_url,
                credentials=credentials,
                context_id=f"tenant_{app_id}",
            )

            # Save per-target structured artifact
            artifact_file = output_dir / f"{app_id}_discovery.json"
            artifact_data = {
                "target_id": app_id,
                "target_name": app_name,
                "target_url": app_url,
                "authenticated": result.authenticated_successfully,
                "disposition": result.disposition,
                "termination_reason": result.termination_reason,
                "interaction_count": result.interaction_count,
                "elapsed_seconds": result.total_elapsed_seconds,
                "visited_routes": result.visited_routes,
                "harvested_cookies": result.session_identity.cookies if result.session_identity else {},
                "harvested_headers": result.session_identity.headers if result.session_identity else {},
                "discovered_operations": [
                    {
                        "method": op.method,
                        "url": op.url,
                        "is_state_mutating": op.is_state_mutating,
                        "inputs": [vec.get_address_label() for vec in op.input_vectors]
                    }
                    for op in result.discovered_operations
                ]
            }
            with open(artifact_file, "w", encoding="utf-8") as f:
                json.dump(artifact_data, f, indent=2)

            print(f"    [+] Finished: {len(result.discovered_operations)} operations | Routes: {len(result.visited_routes)} | Actions: {result.interaction_count} | Auth: {result.authenticated_successfully} | Disposition: {result.disposition} ({result.total_elapsed_seconds:.1f}s)")
            summary_results.append({
                "app": app_name,
                "url": app_url,
                "auth": result.authenticated_successfully,
                "disposition": result.disposition,
                "reason": result.termination_reason[:40] if result.termination_reason else "",
                "operations": len(result.discovered_operations),
                "routes": len(result.visited_routes),
                "actions": result.interaction_count,
                "time_s": round(result.total_elapsed_seconds, 1),
                "status": "SUCCESS"
            })

        except Exception as e:
            logger.error(f"Error exploring {app_name} ({app_url}): {e}")
            summary_results.append({
                "app": app_name,
                "url": app_url,
                "auth": False,
                "disposition": "error",
                "reason": str(e)[:40],
                "operations": 0,
                "routes": 0,
                "actions": 0,
                "time_s": 0.0,
                "status": f"ERROR: {str(e)[:50]}"
            })

        # Persist running master summary
        with open(output_dir / "fleet_browser_summary.json", "w", encoding="utf-8") as f:
            json.dump(summary_results, f, indent=2)

    # Print Final Master Summary Table
    print("\n" + "=" * 90)
    print("MASTER BATCH BROWSER AI EXPLORATION SUMMARY")
    print("=" * 90)
    print(f"{'Application':<28} | {'Disposition':<12} | {'Auth':<6} | {'Ops':<5} | {'Routes':<6} | {'Actions':<7} | {'Time'}")
    print("-" * 90)
    for s in summary_results:
        print(f"{s['app'][:26]:<28} | {s['disposition'][:12]:<12} | {str(s['auth']):<6} | {s['operations']:<5} | {s['routes']:<6} | {s['actions']:<7} | {s['time_s']}s")
    print("=" * 90 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Master Sequential Batch Browser AI Explorer")
    parser.add_argument("--targets", default="targets_fleet_with_creds.txt", help="Path to targets manifest (default: targets_fleet_with_creds.txt)")
    parser.add_argument("--proxy", default=None, help="Upstream proxy (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--no-proxy", action="store_true", help="Disable proxy routing")
    parser.add_argument("--headed", action="store_true", help="Launch in visible/headed browser mode (default: headless)")
    parser.add_argument("--target", default=None, help="Filter for specific target app by ID or name")
    parser.add_argument("--max-pages", type=int, default=0, help="Max pages ceiling per target app (default: 0 = unconstrained exploration)")
    parser.add_argument("--timeout", type=int, default=180, help="Per-target browser exploration timeout in seconds (default: 180s)")
    parser.add_argument("--model", default=None, help="Model name for cognitive browser (default: active provider model from .env)")
    parser.add_argument("--model-output-tokens", type=int, default=4096, help="Max output tokens for model response (default: 4096)")
    parser.add_argument("--all-targets", action="store_true", help="Run against all master targets including online benchmarks")
    args = parser.parse_args()

    proxy = None if args.no_proxy else args.proxy
    headed = args.headed

    asyncio.run(
        run_batch(
            targets_file=args.targets,
            proxy_url=proxy,
            headed=headed,
            target_filter=args.target,
            only_lab_targets=not args.all_targets,
            max_pages=args.max_pages,
            timeout_seconds=args.timeout,
            model_name=args.model,
            model_output_tokens=args.model_output_tokens,
        )
    )


if __name__ == "__main__":
    main()
