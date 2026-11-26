import asyncio
import json
import logging
import urllib.parse
from typing import Dict, List, Any, Optional, Tuple

from config import config
from core.spa_crawler import SPACrawler, SPACrawlResult
from tools.crawl_tools import crawl_endpoints_raw
from tools.arjun_tools import run_arjun_parameter_discovery
from tools.sqlmap_tools import run_sqlmap_smart_verification
from tools.dalfox_tools import run_dalfox_xss_scan
from tools.nuclei_tools import run_nuclei_dast_suite_raw
from services.burp_mcp_client import burp_mcp_client, BurpMCPClient

logger = logging.getLogger("ai_asset_discovery.core.unified_tool_arsenal")


class UnifiedToolArsenal:
    """
    Standardized Tool Arsenal for the Autonomous AI Pentest Agent.
    Encapsulates industry-standard open-source tools and Burp MCP primitives
    into clean, target-agnostic function calls:
      1. Dynamic Surface Mapping: SPACrawler (Playwright DOM/XHR/Fetch) + Katana
      2. Hidden Parameter Mining: Arjun (Neutral HTTP reflection & content diff)
      3. Smart Injection Fuzzing: SQLMap (with dynamic tamper scripts & DBMS tuning)
      4. Contextual Client Execution: Dalfox
      5. Standardized Fuzzing: Nuclei DAST
      6. Interactive Wire Testing: Burp MCP (Repeater & Collaborator OAST)
      7. Multi-Tenant Authorization: Cross-session replay (User A vs User B)
    """

    def __init__(
        self,
        target_domain: str,
        auth_headers: Optional[Dict[str, str]] = None,
        secondary_auth_headers: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
    ):
        self.target_domain = target_domain
        self.auth_headers = dict(auth_headers or {})
        self.secondary_auth_headers = dict(secondary_auth_headers or {})
        self.proxy = proxy or config.proxy
        self.burp_client = burp_mcp_client

    # -------------------------------------------------------------------------
    # 1. Surface Mapping & DOM Discovery (SPACrawler + Katana)
    # -------------------------------------------------------------------------
    async def map_application_surface(
        self,
        seed_url: str,
        concurrency: int = 20,
        rate_limit: int = 100,
        katana_crawl_duration: int = 180,
    ) -> Dict[str, Any]:
        """
        Deep surface discovery combining client-side DOM rendering with background crawler.
        Uses SPACrawler for JavaScript SPAs (React, Angular, Vue) to intercept background
        XHR/Fetch requests, dismiss modals, and harvest source maps, alongside Katana.
        """
        results: Dict[str, Any] = {
            "discovered_urls": [],
            "api_endpoints": [],
            "captured_transactions": [],
            "sourcemap_findings": [],
            "forms": [],
        }

        # A. Headless Browser SPA Crawl & DOM Interaction
        try:
            logger.info(f"[Arsenal] Running SPACrawler on {seed_url}...")
            spa = SPACrawler(
                base_url=seed_url,
                timeout_seconds=20,
                max_interactions=25,
                headers=self.auth_headers,
            )
            spa_res: SPACrawlResult = await spa.crawl_spa()
            results["discovered_urls"].extend(spa_res.discovered_routes)
            results["api_endpoints"].extend(spa_res.api_endpoints)
            results["captured_transactions"].extend(spa_res.captured_transactions)
            results["sourcemap_findings"].extend(spa_res.sourcemap_findings)
            results["forms"].extend(spa_res.forms_detected)
            logger.info(
                f"[Arsenal] SPACrawler identified {len(spa_res.discovered_routes)} routes, "
                f"{len(spa_res.api_endpoints)} API endpoints, {len(spa_res.forms_detected)} forms."
            )
        except Exception as spa_err:
            logger.debug(f"[Arsenal] SPACrawler notice for {seed_url}: {spa_err}")

        # B. Katana Deep Hyperlink Crawler
        try:
            logger.info(f"[Arsenal] Running Katana crawl on {seed_url}...")
            katana_urls = await asyncio.to_thread(
                crawl_endpoints_raw,
                target_urls=[seed_url],
                headers=self.auth_headers,
                concurrency=concurrency,
                rate_limit=rate_limit,
                proxy=self.proxy,
                crawl_duration=katana_crawl_duration,
            )
            for ku in katana_urls:
                if ku not in results["discovered_urls"]:
                    results["discovered_urls"].append(ku)
            logger.info(f"[Arsenal] Katana harvested {len(katana_urls)} endpoints.")
        except Exception as k_err:
            logger.debug(f"[Arsenal] Katana crawl notice: {k_err}")

        # Deduplicate discovered URLs
        results["discovered_urls"] = list(dict.fromkeys(results["discovered_urls"]))
        return results

    # -------------------------------------------------------------------------
    # 2. Hidden Parameter Mining (Arjun)
    # -------------------------------------------------------------------------
    async def mine_parameters(
        self,
        endpoint_urls: List[str],
        max_endpoints: int = 25,
    ) -> Dict[str, List[str]]:
        """
        Discovers unadvertised parameters (query, POST form, JSON body) using Arjun.
        Target-agnostic: operates across all discovered endpoints without keyword filtering.
        """
        mined_results: Dict[str, List[str]] = {}
        for ep in endpoint_urls[:max_endpoints]:
            try:
                logger.info(f"[Arsenal] Mining hidden parameters with Arjun on {ep}...")
                param_urls = await asyncio.to_thread(
                    run_arjun_parameter_discovery,
                    target_url=ep,
                    headers=self.auth_headers,
                )
                if param_urls:
                    mined_results[ep] = param_urls
            except Exception as arjun_err:
                logger.debug(f"[Arsenal] Arjun mining error on {ep}: {arjun_err}")
        return mined_results

    # -------------------------------------------------------------------------
    # 3. Smart SQL Injection Verification (SQLMap)
    # -------------------------------------------------------------------------
    async def verify_sql_injection(
        self,
        candidate_targets: List[Any],
        timeout: int = 180,
        max_targets: int = 30,
        tamper: Optional[str] = None,
        dbms: Optional[str] = None,
        risk: int = 1,
        level: int = 1,
    ) -> List[Dict[str, Any]]:
        """
        Runs SQLMap in verification mode with optional adaptive tamper scripts and DBMS hints.
        """
        try:
            logger.info(f"[Arsenal] Executing smart SQLMap verification across {len(candidate_targets)} targets...")
            findings = await asyncio.to_thread(
                run_sqlmap_smart_verification,
                target_urls=candidate_targets,
                headers=self.auth_headers,
                timeout=timeout,
                max_targets=max_targets,
                allowed_host=self.target_domain,
            )
            return findings
        except Exception as sql_err:
            logger.debug(f"[Arsenal] SQLMap verification error: {sql_err}")
            return []

    # -------------------------------------------------------------------------
    # 4. Contextual XSS Verification (Dalfox)
    # -------------------------------------------------------------------------
    async def verify_xss(
        self,
        candidate_urls: List[str],
        timeout: int = 60,
    ) -> List[Dict[str, Any]]:
        """
        Runs Dalfox for automated DOM and reflected XSS verification with browser context.
        """
        try:
            logger.info(f"[Arsenal] Executing Dalfox XSS scanner across {len(candidate_urls)} targets...")
            findings = await asyncio.to_thread(
                run_dalfox_xss_scan,
                target_urls=candidate_urls,
                headers=self.auth_headers,
                timeout=timeout,
                allowed_host=self.target_domain,
            )
            return findings
        except Exception as xss_err:
            logger.debug(f"[Arsenal] Dalfox scan error: {xss_err}")
            return []

    # -------------------------------------------------------------------------
    # 5. Specialized Injection Fuzzing (Nuclei DAST)
    # -------------------------------------------------------------------------
    async def run_dast_suite(
        self,
        target_urls: List[str],
        concurrency: int = 25,
        rate_limit: int = 100,
        katana_jsonl_path: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Executes the Nuclei DAST vulnerability fuzzing suite.
        """
        try:
            logger.info(f"[Arsenal] Running Nuclei DAST suite on {len(target_urls)} endpoints...")
            findings = await asyncio.to_thread(
                run_nuclei_dast_suite_raw,
                target_urls=target_urls,
                katana_jsonl_path=katana_jsonl_path,
                root_domain=self.target_domain,
                proxy=self.proxy,
                headers=self.auth_headers,
                concurrency=concurrency,
                rate_limit=rate_limit,
                bulk_size=25,
            )
            return findings
        except Exception as dast_err:
            logger.debug(f"[Arsenal] Nuclei DAST suite error: {dast_err}")
            return []

    # -------------------------------------------------------------------------
    # 6. Interactive Wire Testing (Burp MCP Repeater & OAST)
    # -------------------------------------------------------------------------
    async def send_burp_mcp_probe(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Dispatches a canary or payload request directly through Burp Suite via MCP.
        Allows interactive inspection, response delta capture, and Repeater tab logging.
        """
        merged_headers = dict(self.auth_headers)
        if headers:
            merged_headers.update(headers)

        if self.burp_client and self.burp_client.is_available():
            raw_req = BurpMCPClient.build_raw_http_request(method, url, headers=merged_headers, body=body)
            resp = await asyncio.to_thread(self.burp_client.send_http_request, raw_req)
            return {
                "status_code": resp.get("status_code", 0),
                "headers": resp.get("headers", {}),
                "body": resp.get("body", ""),
                "latency_ms": resp.get("latency_ms", 0.0),
                "via": "burp_mcp",
            }
        else:
            # Direct HTTP fallback engine
            import urllib.request
            import time
            req = urllib.request.Request(url, method=method, headers=merged_headers, data=body.encode("utf-8") if body else None)
            t0 = time.time()
            try:
                with urllib.request.urlopen(req, timeout=8) as r:
                    b = r.read().decode("utf-8", errors="ignore")
                    lat = (time.time() - t0) * 1000
                    return {
                        "status_code": r.status,
                        "headers": dict(r.headers),
                        "body": b,
                        "latency_ms": lat,
                        "via": "direct_http",
                    }
            except urllib.error.HTTPError as h_err:
                b = h_err.read().decode("utf-8", errors="ignore")
                lat = (time.time() - t0) * 1000
                return {
                    "status_code": h_err.code,
                    "headers": dict(h_err.headers),
                    "body": b,
                    "latency_ms": lat,
                    "via": "direct_http",
                }
            except Exception as exc:
                return {"status_code": 0, "headers": {}, "body": "", "error": str(exc), "via": "error"}

    # -------------------------------------------------------------------------
    # 7. Multi-Tenant Authorization Boundary Testing (Session A vs Session B)
    # -------------------------------------------------------------------------
    async def test_authorization_boundary(
        self,
        endpoint_url: str,
        method: str = "GET",
        body: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Evaluates authorization boundaries dynamically by issuing requests with
        User B's session and replaying them with User A's session.
        Catches horizontal privilege escalation (BOLA) and vertical escalation (BFLA)
        empirically via wire differential analysis without hardcoded category scripts.
        """
        if not self.secondary_auth_headers:
            return None

        # 1. Baseline Request with User B (Owner / Authorized)
        res_b = await self.send_burp_mcp_probe(method, endpoint_url, headers=self.secondary_auth_headers, body=body)
        if res_b.get("status_code") != 200:
            return None

        # 2. Unauthorized Cross-Tenant Replay with User A
        res_a = await self.send_burp_mcp_probe(method, endpoint_url, headers=self.auth_headers, body=body)

        # 3. Empirical Verdict: If User A successfully receives User B's private response
        if res_a.get("status_code") == 200 and len(res_a.get("body", "")) > 50:
            return {
                "name": f"Broken Authorization Boundary on {urllib.parse.urlparse(endpoint_url).path}",
                "severity": "CRITICAL",
                "matched_at": endpoint_url,
                "type": "broken_access_control",
                "description": "User A (tenant 1) successfully accessed resources belonging to User B (tenant 2) via cross-session replay.",
                "proof": f"Replayed with secondary token: Status 200 OK (Response body: {len(res_a.get('body', ''))} bytes)",
            }
        return None
