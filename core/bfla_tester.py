"""
core/bfla_tester.py

Autonomous Broken Function Level Authorization (BFLA) Tester (OWASP API Top 5).
Detects administrative, privileged, and management endpoints and tests whether
lower-privileged users or unauthenticated actors can access or execute them.
"""

import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional

logger = logging.getLogger("ai_asset_discovery.core.bfla_tester")

PRIVILEGED_KEYWORDS = [
    "admin", "administrator", "manage", "manager", "superuser", "internal",
    "delete-all", "user-list", "users/all", "grant", "revoke", "promote",
    "roles", "privilege", "audit-log", "system-status", "config", "settings/security",
    "export/all", "backup/database", "debug/console", "actuator/shutdown",
]

PRIVILEGED_INDICATORS = [
    "admin", "dashboard", "manage users", "user management", "delete user",
    "system configuration", "role management", "server status", "audit log",
    "database export", "permissions", "security settings",
]


class BFLATester:
    """
    Automated BFLA auditing engine.
    Probes privileged API endpoints with standard user or unauthenticated sessions.
    """

    def __init__(
        self,
        base_url: str,
        low_priv_auth: Optional[Dict[str, str]] = None,
        use_burp_mcp: bool = True,
    ):
        self.base_url = base_url
        self.low_priv_auth = low_priv_auth or {}
        self.use_burp_mcp = use_burp_mcp

    def _execute_http(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> Dict[str, Any]:
        try:
            from services.burp_mcp_client import burp_mcp_client
            return burp_mcp_client.send_http1_request(
                method=method,
                target_url=url,
                headers=headers or {},
                body=body,
                timeout=8,
            )
        except Exception as e:
            logger.debug(f"[BFLA Tester] HTTP error: {e}")
            return {"status_code": 0, "headers": {}, "body": "", "error": str(e)}

    def identify_privileged_endpoints(self, endpoints: List[str]) -> List[str]:
        """
        Filters discovered endpoints for administrative or privileged keyword patterns.
        """
        privileged = []
        seen = set()

        for ep in endpoints:
            if not ep or ep in seen:
                continue
            seen.add(ep)

            ep_lower = ep.lower()
            if any(kw in ep_lower for kw in PRIVILEGED_KEYWORDS):
                privileged.append(ep)

        return privileged

    def _extract_title(self, html: str) -> str:
        """Extract HTML <title> tag contents."""
        match = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.IGNORECASE | re.DOTALL)
        return match.group(1).strip() if match else ""

    def audit_endpoints(self, endpoints: List[str], max_targets: int = 30) -> List[Dict[str, Any]]:
        """
        Executes BFLA verification against candidate privileged endpoints.
        Employs baseline differential comparison against the application landing page
        to eliminate false positives caused by AcceptPathInfo or front-controller fallbacks.
        """
        findings: List[Dict[str, Any]] = []
        privileged_eps = self.identify_privileged_endpoints(endpoints)[:max_targets]

        if not privileged_eps:
            return findings

        logger.info(f"[BFLA Tester] Testing {len(privileged_eps)} privileged endpoint candidates for authorization bypass...")

        test_configs = [
            ("Low-Privilege User", self.low_priv_auth),
        ]
        if self.low_priv_auth:
            test_configs.append(("Unauthenticated Visitor", {}))

        # 0. Capture baseline response for each role on base_url
        baseline_cache: Dict[str, Dict[str, Any]] = {}
        for role_name, auth_hdrs in test_configs:
            b_resp = self._execute_http("GET", self.base_url, headers=auth_hdrs)
            b_body = b_resp.get("body", "")
            baseline_cache[role_name] = {
                "status_code": b_resp.get("status_code", 0),
                "body": b_body,
                "body_lower": b_body.lower(),
                "len": len(b_body),
                "title": self._extract_title(b_body),
            }

        for target_url in privileged_eps:
            # Skip testing base_url itself
            if target_url.rstrip("/") == self.base_url.rstrip("/"):
                continue

            for role_name, auth_hdrs in test_configs:
                resp = self._execute_http("GET", target_url, headers=auth_hdrs)
                status = resp.get("status_code", 0)
                body = resp.get("body", "")

                if status == 200 and len(body) > 40:
                    body_lower = body.lower()
                    b_info = baseline_cache.get(role_name, {})
                    b_len = b_info.get("len", 0)
                    b_title = b_info.get("title", "")
                    b_body_lower = b_info.get("body_lower", "")

                    # 1. Differential Check: detect AcceptPathInfo / front-controller fallback
                    # If length is within 5% of baseline AND HTML title is identical, it's the landing page
                    cand_title = self._extract_title(body)
                    len_diff = abs(len(body) - b_len)
                    pct_diff = len_diff / max(b_len, 1)

                    if b_len > 0 and pct_diff < 0.05:
                        if cand_title and b_title and cand_title == b_title:
                            logger.debug(f"[BFLA Filter] Skipped fallback route on {target_url} (identical to baseline title '{cand_title}')")
                            continue

                    # 2. Exclude generic login pages or explicit denial pages
                    is_login_page = "login" in body_lower and ("password" in body_lower or "username" in body_lower)
                    is_denied = any(w in body_lower for w in ("unauthorized", "access denied", "forbidden", "requires admin", "permission denied"))

                    if is_login_page or is_denied:
                        continue

                    # 3. Indicator check: indicators must be NEW relative to the baseline
                    # (prevents matching 'admin' when the baseline page already says 'Logged in as admin')
                    new_priv_indicators = [
                        ind for ind in PRIVILEGED_INDICATORS
                        if ind in body_lower and ind not in b_body_lower
                    ]

                    # Also check for JSON administrative responses not present in baseline
                    is_json_admin = (
                        "application/json" in resp.get("headers", {}).get("Content-Type", "")
                        and any(k in body_lower for k in ('"role":"admin"', '"is_admin":true', '"users":', '"privilege"'))
                        and not any(k in b_body_lower for k in ('"role":"admin"', '"is_admin":true', '"users":', '"privilege"'))
                    )

                    if new_priv_indicators or is_json_admin:
                        matched_indicators = new_priv_indicators if new_priv_indicators else ["admin_json_api"]
                        finding = {
                            "name": "Broken Function Level Authorization (BFLA)",
                            "template_id": "bfla-privileged-function-accessible",
                            "severity": "CRITICAL" if "admin" in target_url.lower() else "HIGH",
                            "matched_at": target_url,
                            "type": "broken_function_authorization",
                            "description": (
                                f"Privileged endpoint '{target_url}' was successfully accessed by "
                                f"a {role_name} without appropriate administrative privileges."
                            ),
                            "remediation": "Implement strict role-based access control (RBAC) checks on every sensitive and administrative endpoint.",
                            "proof": f"Role '{role_name}' received HTTP 200 OK ({len(body)} bytes). Discovered novel privileged indicators: {matched_indicators}. Sample response: {body[:250]}",
                            "details": {
                                "url": target_url,
                                "tested_role": role_name,
                                "status_code": status,
                                "response_length": len(body),
                                "matched_privilege_indicators": matched_indicators,
                            },
                        }
                        findings.append(finding)
                        logger.warning(f"[BFLA Confirmed] Privileged function accessible by {role_name} on {target_url} (Novel indicators: {matched_indicators})")
                        break

        return findings


def run_bfla_audit(
    endpoints: List[str],
    base_url: str,
    low_priv_auth: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Standalone entry point for BFLA testing."""
    tester = BFLATester(base_url, low_priv_auth=low_priv_auth)
    return tester.audit_endpoints(endpoints)
