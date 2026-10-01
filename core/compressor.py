import json
import logging
import re
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.core.compressor")


class ContextCompressor:
    """
    Chain-Summarization & Semantic Compressor.
    Converts massive, raw CLI/HTTP dumps (5,000+ lines) into clean, concise,
    information-dense JSON structures tailored for LLM reasoning windows.
    """

    @staticmethod
    def compress_http_results(raw_records: List[Dict[str, Any]], max_items: int = 25) -> Dict[str, Any]:
        live_hosts = []
        tech_summary = {}
        status_codes = {}

        for item in raw_records:
            url = item.get("url") or item.get("input") or ""
            code = item.get("status_code") or item.get("status")
            title = item.get("title", "")
            techs = item.get("technologies", []) or item.get("tech", [])

            if code:
                status_codes[str(code)] = status_codes.get(str(code), 0) + 1

            for t in techs:
                tech_summary[t] = tech_summary.get(t, 0) + 1

            if len(live_hosts) < max_items:
                live_hosts.append({
                    "url": url,
                    "status": code,
                    "title": title[:50] if title else "",
                    "tech": techs[:4],
                })

        return {
            "total_probed": len(raw_records),
            "status_distribution": status_codes,
            "top_technologies": dict(sorted(tech_summary.items(), key=lambda x: x[1], reverse=True)[:10]),
            "sample_endpoints": live_hosts,
        }

    @staticmethod
    def compress_crawl_endpoints(endpoints: List[str], max_endpoints: int = 30) -> Dict[str, Any]:
        """Categorize endpoints into APIs, authentication paths, static assets, and admin portals."""
        apis = []
        auth_paths = []
        admin_paths = []
        params_seen = set()

        for ep in endpoints:
            ep_lower = ep.lower()
            if any(k in ep_lower for k in ("/api/", "/v1/", "/v2/", "/graphql", "/swagger", "/openapi")):
                if len(apis) < max_endpoints:
                    apis.append(ep)
            elif any(k in ep_lower for k in ("login", "auth", "signin", "register", "oauth", "token", "password")):
                if len(auth_paths) < max_endpoints:
                    auth_paths.append(ep)
            elif any(k in ep_lower for k in ("admin", "dashboard", "manage", "portal", "control")):
                if len(admin_paths) < max_endpoints:
                    admin_paths.append(ep)

            # Extract parameter names
            if "?" in ep:
                query_str = ep.split("?", 1)[1]
                for pair in query_str.split("&"):
                    if "=" in pair:
                        params_seen.add(pair.split("=")[0])

        return {
            "total_crawled_count": len(endpoints),
            "high_value_apis": apis[:15],
            "auth_endpoints": auth_paths[:10],
            "admin_endpoints": admin_paths[:10],
            "discovered_parameters": list(params_seen)[:20],
        }

    @staticmethod
    def compress_findings(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        top_critical_findings = []

        for f in findings:
            sev = (f.get("severity") or "INFO").upper()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            if sev in ("CRITICAL", "HIGH") and len(top_critical_findings) < 10:
                top_critical_findings.append({
                    "name": f.get("name") or f.get("template_id"),
                    "target": f.get("matched_at") or f.get("host"),
                    "severity": sev,
                    "cve": f.get("cve_ids", []),
                })

        return {
            "total_findings": len(findings),
            "severity_breakdown": severity_counts,
            "critical_high_highlights": top_critical_findings,
        }
