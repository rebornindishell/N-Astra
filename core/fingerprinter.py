"""
core/fingerprinter.py

Diagnostic Response Fingerprinter & Context Compressor.
Extracts high-signal diagnostic signatures (HTTP status, server headers,
SQL/DB error strings, stack traces, and input reflection) into a compact
JSON fingerprint (under 200 tokens) for local LLM consumption.
"""

import json
import re
from typing import Any, Dict, List, Optional


class WAFFingerprinter:
    """
    Passive Multi-Signal WAF Attribution & Detection Engine.
    Identifies active perimeter defenses based on response headers, cookies,
    status codes, and challenge/block page DOM markers without active fuzzing.
    """

    WAF_SIGNATURES: Dict[str, Dict[str, Any]] = {
        "Cloudflare": {
            "headers": ["cf-ray", "cf-cache-status"],
            "server_contains": ["cloudflare"],
            "cookies": ["__cf_bm", "cf_clearance", "cf_chl_"],
            "body_markers": ["/cdn-cgi/", "_cf_chl_opt", "challenges.cloudflare.com", "cloudflare"],
        },
        "AWS_WAF": {
            "headers": ["x-amzn-requestid", "x-amz-waf-action", "x-amzn-errortype"],
            "cookies": ["awsalb", "awsalbcors"],
            "body_markers": ["aws waf", "awswaf"],
        },
        "Imperva": {
            "headers": ["x-cdn", "x-iinfo"],
            "header_values": [("x-cdn", "incapsula")],
            "cookies": ["incap_ses", "visid_incap"],
            "body_markers": ["incapsula incident", "powered by incapsula"],
        },
        "ModSecurity": {
            "server_contains": ["mod_security", "modsecurity"],
            "body_markers": ["mod_security", "modsecurity", "owasp crs"],
        },
        "Akamai": {
            "headers": ["akamai-origin-hop", "x-akamai-transformed", "x-akamai-request-id"],
            "cookies": ["ak_bmsc", "bm_sz"],
            "body_markers": ["reference #", "akamai"],
        },
        "F5_BIGIP": {
            "server_contains": ["big-ip"],
            "cookies": ["bigipserver"],
            "body_markers": ["the requested url was rejected. please consult with your administrator"],
        },
        "Sucuri": {
            "headers": ["x-sucuri-id", "x-sucuri-cache"],
            "body_markers": ["sucuri website firewall", "access denied - sucuri"],
        },
        "FortiWeb": {
            "headers": ["fortiwafchecksum"],
            "cookies": ["fortiwafsid"],
            "body_markers": ["fortigate", "fortiweb"],
        },
    }

    @classmethod
    def identify_waf(
        cls,
        headers: Dict[str, str],
        cookies: Optional[Dict[str, str]] = None,
        body: str = "",
        status_code: int = 200,
    ) -> Optional[Dict[str, Any]]:
        norm_headers = {k.lower().strip(): str(v).lower().strip() for k, v in (headers or {}).items()}
        server_val = norm_headers.get("server", "")
        norm_cookies = {k.lower().strip(): str(v).lower().strip() for k, v in (cookies or {}).items()}
        body_sample = body[:2000].lower() if body else ""

        for vendor, sigs in cls.WAF_SIGNATURES.items():
            matched_evidence = []

            for h in sigs.get("headers", []):
                if h in norm_headers:
                    matched_evidence.append(f"Header '{h}' present")

            for h_key, h_sub in sigs.get("header_values", []):
                if h_key in norm_headers and h_sub in norm_headers[h_key]:
                    matched_evidence.append(f"Header '{h_key}: {norm_headers[h_key]}'")

            for s_sub in sigs.get("server_contains", []):
                if s_sub in server_val:
                    matched_evidence.append(f"Server header contains '{s_sub}'")

            for c in sigs.get("cookies", []):
                for cookie_name in norm_cookies.keys():
                    if c in cookie_name:
                        matched_evidence.append(f"Cookie '{cookie_name}' present")

            if status_code in (403, 429, 502, 503) or len(body_sample) < 3000:
                for b_marker in sigs.get("body_markers", []):
                    if b_marker in body_sample:
                        matched_evidence.append(f"Body contains marker '{b_marker}'")

            if matched_evidence:
                return {
                    "vendor": vendor,
                    "confidence": min(1.0, 0.5 + (0.25 * len(matched_evidence))),
                    "evidence": matched_evidence,
                    "is_blocking": status_code in (403, 429),
                }

        if status_code in (403, 429) and any(w in body_sample for w in ("firewall", "blocked", "access denied", "security policy", "waf", "incident id")):
            return {
                "vendor": "Generic_WAF",
                "confidence": 0.6,
                "evidence": [f"HTTP {status_code} with security block terminology in response"],
                "is_blocking": True,
            }

        return None


class ResponseFingerprinter:
    """
    Compresses full HTTP response text into concise diagnostic signals.
    """

    @classmethod
    def extract_fingerprint(
        cls,
        endpoint_url: str,
        method: str,
        status_code: int,
        headers: Dict[str, str],
        body: str,
        params: Optional[List[str]] = None,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Creates an ultra-compact diagnostic fingerprint."""
        norm_headers = {k.lower(): v for k, v in headers.items()}
        server = norm_headers.get("server", "")
        content_type = norm_headers.get("content-type", "")

        detected_errors = []
        if status_code >= 500:
            snippet = body[:120].strip()
            if snippet:
                detected_errors.append(snippet)

        # Check for access control indicators
        auth_signals = []
        body_lower = body[:1000].lower()
        if "403" in str(status_code) or "unauthorized" in body_lower or "forbidden" in body_lower:
            auth_signals.append("access_restricted")
        elif "admin" in body_lower or "dashboard" in body_lower or "root" in body_lower:
            auth_signals.append("privileged_keyword_detected")

        waf_info = WAFFingerprinter.identify_waf(
            headers=headers,
            cookies=cookies,
            body=body,
            status_code=status_code,
        )

        fingerprint = {
            "endpoint": f"{method} {endpoint_url}",
            "status": status_code,
            "server": server[:30] if server else "Unknown",
            "content_type": content_type.split(";")[0] if content_type else "",
            "body_len": len(body),
            "errors": detected_errors[:2],
            "auth_signals": auth_signals,
            "params": params or [],
            "waf": waf_info,
        }

        return fingerprint


fingerprinter = ResponseFingerprinter
