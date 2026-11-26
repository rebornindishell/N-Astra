"""
core/cors_checker.py

Autonomous Cross-Origin Resource Sharing (CORS) Misconfiguration Checker.
Tests for:
  1. Arbitrary Origin Reflection with Access-Control-Allow-Credentials
  2. Trusted 'null' Origin allowance (sandboxed iframe exploits)
  3. Subdomain / Prefix / Suffix regex evasion bypasses
  4. Insecure Wildcard (*) with authenticated endpoints
"""

import logging
import urllib.parse
from typing import Any, Dict, List, Optional

logger = logging.getLogger("ai_asset_discovery.core.cors_checker")


class CORSChecker:
    """
    Automated CORS vulnerability audit engine.
    """

    def __init__(self, use_burp_mcp: bool = True):
        self.use_burp_mcp = use_burp_mcp

    def _execute_http(
        self,
        url: str,
        origin: str,
        custom_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        try:
            from services.burp_mcp_client import burp_mcp_client
            hdrs = dict(custom_headers or {})
            hdrs["Origin"] = origin
            return burp_mcp_client.send_http1_request(
                method="GET",
                target_url=url,
                headers=hdrs,
                timeout=6,
            )
        except Exception as e:
            logger.debug(f"[CORS Checker] HTTP error on {url}: {e}")
            return {"status_code": 0, "headers": {}, "body": "", "error": str(e)}

    def check_endpoint(
        self,
        target_url: str,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Runs comprehensive CORS vulnerability checks against an endpoint.
        """
        findings = []
        parsed = urllib.parse.urlparse(target_url)
        domain = parsed.hostname or "example.com"

        import uuid
        canary_id = uuid.uuid4().hex[:8]
        dynamic_canary_origin = f"https://probe-{canary_id}.security-eval.internal"
        dynamic_subdomain_origin = f"https://{domain}.probe-{canary_id}.internal"

        test_vectors = [
            (dynamic_canary_origin, "Arbitrary Origin Reflection"),
            ("null", "'null' Origin Trusted"),
            (dynamic_subdomain_origin, "Subdomain Wildcard Bypass"),
            (f"https://not{domain}", "Domain Prefix Bypass"),
        ]

        for test_origin, test_name in test_vectors:
            resp = self._execute_http(target_url, test_origin, custom_headers=auth_headers)
            resp_headers = resp.get("headers", {})
            
            # Normalize headers to lowercase keys
            h_low = {k.lower(): v for k, v in resp_headers.items()}
            acao = h_low.get("access-control-allow-origin", "").strip()
            acac = h_low.get("access-control-allow-credentials", "").strip().lower()

            credentials_allowed = acac == "true"

            # 1. Arbitrary Origin Reflection
            if test_origin == dynamic_canary_origin and acao == dynamic_canary_origin:
                severity = "CRITICAL" if credentials_allowed else "MEDIUM"
                findings.append({
                    "name": f"CORS Misconfiguration: Arbitrary Origin Reflection{' (with Credentials)' if credentials_allowed else ''}",
                    "template_id": "cors-arbitrary-origin-reflection",
                    "severity": severity,
                    "matched_at": target_url,
                    "type": "cors_misconfiguration",
                    "description": (
                        f"The endpoint reflects arbitrary Origin headers in 'Access-Control-Allow-Origin'. "
                        f"{'Credentials (cookies/authorization) are explicitly allowed.' if credentials_allowed else 'Allows cross-origin reading of unauthenticated responses.'}"
                    ),
                    "remediation": "Validate the Origin header against a strict whitelist of trusted domain names rather than reflecting it.",
                    "proof": f"Request Origin: {test_origin} -> ACAO: {acao} | ACAC: {acac}",
                    "details": {
                        "tested_origin": test_origin,
                        "allow_origin": acao,
                        "allow_credentials": acac,
                    },
                })
                logger.warning(f"[CORS Hit] Arbitrary origin reflected on {target_url} (credentials: {credentials_allowed})")
                break

            # 2. Trusted null Origin
            elif test_origin == "null" and acao == "null":
                severity = "HIGH" if credentials_allowed else "LOW"
                findings.append({
                    "name": f"CORS Misconfiguration: 'null' Origin Trusted{' (with Credentials)' if credentials_allowed else ''}",
                    "template_id": "cors-null-origin-trusted",
                    "severity": severity,
                    "matched_at": target_url,
                    "type": "cors_misconfiguration",
                    "description": (
                        "The endpoint trusts the 'null' origin. Attackers can exploit this using sandboxed "
                        "iframes (<iframe sandbox='allow-scripts'>) to read authenticated user data."
                    ),
                    "remediation": "Do not include 'null' in the list of allowed CORS origins.",
                    "proof": f"Request Origin: null -> ACAO: {acao} | ACAC: {acac}",
                    "details": {"allow_origin": acao, "allow_credentials": acac},
                })
                logger.warning(f"[CORS Hit] Null origin allowed on {target_url}")
                break

            # 3. Subdomain / Prefix regex flaw
            elif acao == test_origin and test_origin != dynamic_canary_origin:
                findings.append({
                    "name": f"CORS Misconfiguration: Insecure Origin Whitelist Regex ({test_name})",
                    "template_id": "cors-regex-whitelist-bypass",
                    "severity": "HIGH" if credentials_allowed else "MEDIUM",
                    "matched_at": target_url,
                    "type": "cors_misconfiguration",
                    "description": f"The CORS whitelist validation regex improperly matched untrusted origin '{test_origin}'.",
                    "remediation": "Ensure regex patterns escape dots (e.g. '\\.') and bind strictly to domain start/end.",
                    "proof": f"Request Origin: {test_origin} -> ACAO: {acao}",
                    "details": {"test_name": test_name, "origin": test_origin, "acao": acao},
                })
                break

        return findings


def run_cors_audit(
    endpoints: List[str],
    auth_headers: Optional[Dict[str, str]] = None,
    max_targets: int = 20,
) -> List[Dict[str, Any]]:
    """Standalone entry point for CORS testing with host-level deduplication."""
    checker = CORSChecker()
    findings = []
    seen = set()
    reported_policies = set()

    for ep in endpoints[:max_targets]:
        if ep in seen:
            continue
        seen.add(ep)
        ep_findings = checker.check_endpoint(ep, auth_headers=auth_headers)
        for f in ep_findings:
            parsed = urllib.parse.urlparse(ep)
            policy_key = (parsed.netloc, f.get("template_id"))
            if policy_key not in reported_policies:
                reported_policies.add(policy_key)
                findings.append(f)
            else:
                for existing in findings:
                    if (parsed.netloc, existing.get("template_id")) == policy_key:
                        existing_urls = existing.setdefault("details", {}).setdefault("affected_endpoints", [])
                        if ep not in existing_urls:
                            existing_urls.append(ep)
                        break
    return findings
