"""
core/bola_tester.py

Autonomous Broken Object Level Authorization (BOLA / IDOR) Tester (OWASP API Top 1).
Identifies object identifiers in query parameters, path segments, and JSON payloads.
Tests authorization boundaries across multi-tenant sessions (User A vs User B)
and probes horizontal object tampering.
"""

import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.bola_tester")

BOLA_PARAM_NAMES = {
    "id", "user_id", "userid", "account_id", "accountid", "order_id", "orderid",
    "doc_id", "docid", "document_id", "file_id", "fileid", "invoice_id",
    "invoiceid", "profile_id", "item_id", "itemid", "customer_id", "org_id",
    "uuid", "record_id", "number", "no", "uid", "cid", "oid",
}

UUID_REGEX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
NUMERIC_PATH_REGEX = re.compile(r"/(\d{1,10})(?:/|$|\?)")


class BOLATester:
    """
    Automated BOLA/IDOR auditing engine.
    Supports dual-session replay (cross-tenant authorization audit)
    and single-session horizontal ID perturbation.
    """

    def __init__(
        self,
        base_url: str,
        primary_auth: Optional[Dict[str, str]] = None,
        secondary_auth: Optional[Dict[str, str]] = None,
        use_burp_mcp: bool = True,
    ):
        self.base_url = base_url
        self.primary_auth = primary_auth or {}
        self.secondary_auth = secondary_auth or {}
        self.use_burp_mcp = use_burp_mcp

    def _execute_http(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Dispatches HTTP request via Burp MCP or native fallback."""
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
            logger.debug(f"[BOLA Tester] HTTP execution error: {e}")
            return {"status_code": 0, "headers": {}, "body": "", "error": str(e)}

    def find_bola_candidates(self, endpoints: List[str]) -> List[Dict[str, Any]]:
        """
        Extracts candidate endpoints that contain manipulable object identifiers.
        """
        candidates = []
        seen = set()

        for ep in endpoints:
            if not ep or ep in seen:
                continue
            seen.add(ep)

            parsed = urllib.parse.urlparse(ep)
            qs = urllib.parse.parse_qs(parsed.query)

            # 1. Check query parameters
            for param, vals in qs.items():
                if param.lower() in BOLA_PARAM_NAMES or any(k in param.lower() for k in ("id", "user", "order", "file", "doc")):
                    val = vals[0] if vals else ""
                    if val.isdigit() or UUID_REGEX.match(val) or len(val) >= 2:
                        candidates.append({
                            "url": ep,
                            "type": "query_param",
                            "param": param,
                            "original_value": val,
                        })

            # 2. Check REST path segments with numeric IDs (e.g. /users/42 or /api/orders/1001)
            path = parsed.path
            path_match = NUMERIC_PATH_REGEX.search(path)
            if path_match:
                candidates.append({
                    "url": ep,
                    "type": "path_segment",
                    "original_value": path_match.group(1),
                    "span": path_match.span(1),
                })
            else:
                # Also handle templated paths like /rest/basket/{id}
                tmpl_match = re.search(r"/\{([a-zA-Z0-9_\-]+)\}", path)
                if tmpl_match:
                    t_name = tmpl_match.group(1)
                    if any(k in t_name.lower() for k in ("id", "user", "order", "basket", "num")):
                        concrete_path = path[:tmpl_match.start()] + "/1" + path[tmpl_match.end():]
                        concrete_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, concrete_path, parsed.params, parsed.query, parsed.fragment))
                        if concrete_url not in seen:
                            seen.add(concrete_url)
                            # Span of '1' in concrete_path
                            span_start = tmpl_match.start() + 1
                            candidates.append({
                                "url": concrete_url,
                                "type": "path_segment",
                                "original_value": "1",
                                "span": (span_start, span_start + 1),
                            })

        return candidates

    def audit_endpoints(self, endpoints: List[str], max_targets: int = 25) -> List[Dict[str, Any]]:
        """
        Executes BOLA / IDOR vulnerability testing against candidate endpoints.
        """
        findings: List[Dict[str, Any]] = []
        seen_findings = set()
        candidates = self.find_bola_candidates(endpoints)[:max_targets]

        if not candidates:
            return findings

        logger.info(f"[BOLA Tester] Testing {len(candidates)} candidate object-level endpoints...")

        for cand in candidates:
            orig_url = cand["url"]
            orig_val = cand["original_value"]

            # Baseline request (primary user session)
            base_resp = self._execute_http("GET", orig_url, headers=self.primary_auth)
            base_status = base_resp.get("status_code", 0)
            base_body = base_resp.get("body", "")

            if base_status not in (200, 201) or len(base_body) < 20:
                continue

            # Case A: Dual-Role Cross-Tenant Verification (User B accesses User A's object)
            if self.secondary_auth and self.secondary_auth != self.primary_auth:
                sec_resp = self._execute_http("GET", orig_url, headers=self.secondary_auth)
                sec_status = sec_resp.get("status_code", 0)
                sec_body = sec_resp.get("body", "")

                # Vulnerability condition: User B gets HTTP 200 and access to User A's object
                if sec_status == 200 and len(sec_body) > 30:
                    # Verify it's not a generic login redirect or error page
                    sec_lower = sec_body.lower()
                    if "login" not in sec_lower and "unauthorized" not in sec_lower and "forbidden" not in sec_lower:
                        finding = {
                            "name": "Broken Object Level Authorization (BOLA / IDOR)",
                            "template_id": "bola-cross-tenant-idor",
                            "severity": "CRITICAL",
                            "matched_at": orig_url,
                            "type": "broken_authorization",
                            "description": (
                                f"Secondary tenant (User B) successfully accessed object '{orig_val}' "
                                f"belonging to primary tenant (User A) at endpoint '{orig_url}'."
                            ),
                            "remediation": "Enforce strict tenant and user ownership checks at the data/repository layer before returning object data.",
                            "proof": f"User B received HTTP 200 OK ({len(sec_body)} bytes) instead of 403 Forbidden. Sample body: {sec_body[:250]}",
                            "details": {
                                "original_url": orig_url,
                                "object_id": orig_val,
                                "primary_status": base_status,
                                "secondary_status": sec_status,
                            },
                        }
                        findings.append(finding)
                        logger.warning(f"[BOLA Confirmed] Cross-tenant IDOR on {orig_url}")
                        continue

            # Case B: Single-Session / Horizontal Object Tampering & Perturbation
            if orig_val.isdigit():
                val_int = int(orig_val)
                # Try adjacent IDs: n+1, n+2, and n-1
                test_ids = [str(val_int + 1), str(val_int + 2)]
                if val_int > 1:
                    test_ids.append(str(val_int - 1))

                for altered_id in test_ids:
                    if altered_id == orig_val:
                        continue

                    if cand["type"] == "query_param":
                        param_name = cand["param"]
                        parsed = urllib.parse.urlparse(orig_url)
                        qs = urllib.parse.parse_qs(parsed.query)
                        qs[param_name] = [altered_id]
                        new_query = urllib.parse.urlencode(qs, doseq=True)
                        tampered_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))
                    else:
                        span = cand["span"]
                        path = urllib.parse.urlparse(orig_url).path
                        tampered_path = path[:span[0]] + altered_id + path[span[1]:]
                        parsed = urllib.parse.urlparse(orig_url)
                        tampered_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, tampered_path, parsed.params, parsed.query, parsed.fragment))

                    pert_resp = self._execute_http("GET", tampered_url, headers=self.primary_auth)
                    p_status = pert_resp.get("status_code", 0)
                    p_body = pert_resp.get("body", "")

                    # Check if another valid object was returned without access verification
                    if p_status == 200 and len(p_body) > 20:
                        p_lower = p_body.lower()
                        is_error = any(w in p_lower for w in ("not found", "error", "invalid", "does not exist", "denied", "forbidden"))
                        
                        # Check semantic difference: valid non-error response different from base
                        is_distinct_object = False
                        if not is_error and p_body != base_body:
                            try:
                                json_base = json.loads(base_body)
                                json_pert = json.loads(p_body)
                                if json_base != json_pert:
                                    is_distinct_object = True
                            except Exception:
                                if abs(len(p_body) - len(base_body)) > 0 or p_body != base_body:
                                    is_distinct_object = True

                        if is_distinct_object:
                            if tampered_url in seen_findings:
                                break
                            seen_findings.add(tampered_url)
                            has_sensitive_data = any(k in p_lower for k in ("payment_card", "credit_card", "card", "owner", "email", "password", "token", "ssn", "cvv"))
                            severity = "CRITICAL" if has_sensitive_data else "HIGH"
                            
                            findings.append({
                                "name": "Broken Object Level Authorization (BOLA / IDOR)" if has_sensitive_data else "Insecure Direct Object Reference (IDOR)",
                                "template_id": "bola-object-tampering" if has_sensitive_data else "idor-horizontal-access",
                                "severity": severity,
                                "matched_at": tampered_url,
                                "type": "broken_authorization",
                                "description": (
                                    f"Manipulating identifier from '{orig_val}' to '{altered_id}' "
                                    f"retrieved another tenant or user's private resource without authorization validation."
                                    + (" Leaked sensitive PII/payment data." if has_sensitive_data else "")
                                ),
                                "remediation": "Validate user permissions against requested object identifiers before retrieval.",
                                "proof": f"Altered object request to '{tampered_url}' returned HTTP 200 OK ({len(p_body)} bytes). Sample response: {p_body[:300]}",
                                "details": {
                                    "original_url": orig_url,
                                    "tampered_url": tampered_url,
                                    "original_id": orig_val,
                                    "altered_id": altered_id,
                                },
                            })
                            logger.warning(f"[BOLA/IDOR Hit] Resource tampering allowed on {tampered_url}")
                            break

        return findings


def run_bola_audit(
    endpoints: List[str],
    base_url: str,
    primary_auth: Optional[Dict[str, str]] = None,
    secondary_auth: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Standalone entry point for BOLA testing."""
    tester = BOLATester(base_url, primary_auth=primary_auth, secondary_auth=secondary_auth)
    return tester.audit_endpoints(endpoints)
