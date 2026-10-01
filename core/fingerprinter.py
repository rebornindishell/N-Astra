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

SQL_ERROR_PATTERNS = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning:\s*mysql_", re.I),
    re.compile(r"unclosed quotation mark after the character string", re.I),
    re.compile(r"microsoft ole db provider for odbc drivers", re.I),
    re.compile(r"pg_query\(\):\s*query failed", re.I),
    re.compile(r"sqlite3::query\(\)", re.I),
    re.compile(r"ora-[0-9]{5}", re.I),
    re.compile(r"org\.hibernate\.", re.I),
]

STACK_TRACE_PATTERNS = [
    re.compile(r"at [a-zA-Z0-9_\.]+\([a-zA-Z0-9_\.]+\.java:[0-9]+\)", re.I),
    re.compile(r"traceback \(most recent call last\):", re.I),
    re.compile(r"fatal error:\s*", re.I),
    re.compile(r"exception in thread \"", re.I),
]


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
    ) -> Dict[str, Any]:
        """Creates an ultra-compact diagnostic fingerprint."""
        norm_headers = {k.lower(): v for k, v in headers.items()}
        server = norm_headers.get("server", "")
        content_type = norm_headers.get("content-type", "")

        detected_errors = []
        # Check SQL error patterns
        for pat in SQL_ERROR_PATTERNS:
            m = pat.search(body)
            if m:
                snippet = body[max(0, m.start() - 20):min(len(body), m.end() + 50)].strip()
                detected_errors.append(snippet[:80])
                break

        # Check Stack trace patterns
        for pat in STACK_TRACE_PATTERNS:
            m = pat.search(body)
            if m:
                snippet = body[max(0, m.start() - 20):min(len(body), m.end() + 50)].strip()
                detected_errors.append(snippet[:80])
                break

        # Check for access control indicators
        auth_signals = []
        body_lower = body[:1000].lower()
        if "403" in str(status_code) or "unauthorized" in body_lower or "forbidden" in body_lower:
            auth_signals.append("access_restricted")
        elif "admin" in body_lower or "dashboard" in body_lower or "root" in body_lower:
            auth_signals.append("privileged_keyword_detected")

        fingerprint = {
            "endpoint": f"{method} {endpoint_url}",
            "status": status_code,
            "server": server[:30] if server else "Unknown",
            "content_type": content_type.split(";")[0] if content_type else "",
            "body_len": len(body),
            "errors": detected_errors[:2],
            "auth_signals": auth_signals,
            "params": params or [],
        }

        return fingerprint


fingerprinter = ResponseFingerprinter
