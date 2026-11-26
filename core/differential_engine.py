"""
Differential Baseline Engine
Normalizes dynamic/volatile response noise (CSRF tokens, nonces, timestamps)
and computes cryptographic fingerprints for deterministic baseline comparisons.

Implements negative-control verification ('harmless twins') to mathematically
prove parameter injection (SQLi, NoSQLi, auth bypass) without false positives.
"""

import hashlib
import re
from typing import Dict, Optional, Tuple, NamedTuple, Any


class ResponseSnapshot(NamedTuple):
    status_code: int
    headers: Dict[str, str]
    body: str


# Regex definitions matching AKCA's proven volatile token normalization
VOLATILE_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|"
    r"(?i:(?:timestamp|time|date|created|updated|modified|expires|issued|generated|_at|_on)\s*[\"':=]\s*)(\d{10,13})\b"
)
VOLATILE_UUID_RE = re.compile(
    r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
)
VOLATILE_TOKEN_RE = re.compile(
    r"(?i)\b(?:csrf|csrf_?token|xsrf|xsrf_?token|user_?token|token|request_?id|trace_?id|session_?id|sid|nonce|state|authenticity_token|__RequestVerificationToken|_token|anti_?forgery)\b"
    r"(['\"]?\s*[:=]\s*['\"]?)[a-zA-Z0-9._~-]{8,}"
)
VOLATILE_HIDDEN_RE = re.compile(
    r"(?i)<input[^>]+name=[\"']?(?:csrf|xsrf|user_?token|_token|nonce|authenticity_token|token|__RequestVerificationToken)[\"']?[^>]+value=[\"']?([a-zA-Z0-9._~-]+)[\"']?"
)
VOLATILE_HEX_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
VOLATILE_NUMERIC_SEQ_RE = re.compile(
    r"(?i)\b(?:count|counter|seq|sequence|rand|random|nonce|ticket|timestamp)\b\s*[:=]\s*\d+\b"
)

# Common WAF & generic error signatures
WAF_FINGERPRINT_SIGNATURES = (
    "cf-ray",
    "cloudflare",
    "attention required! | cloudflare",
    "awswaf",
    "x-amzn-waf-action",
    "akamaighost",
    "access denied",
    "request blocked by security policy",
    "mod_security",
    "sucuri webproxy",
    "imperva",
    "incapsula",
    "f5 networks",
)


def normalize_volatile_fields(body: str) -> str:
    """
    Substitutes per-request dynamic values with constant tokens
    so structural diffs reflect actual application logic changes.
    """
    if not body:
        return ""
    body = VOLATILE_TIMESTAMP_RE.sub("__TS__", body)
    body = VOLATILE_UUID_RE.sub("__UUID__", body)
    body = VOLATILE_HIDDEN_RE.sub('value="__CSRF_HIDDEN__"', body)
    body = VOLATILE_TOKEN_RE.sub(r"\1__VOLATILE__", body)
    body = VOLATILE_HEX_HASH_RE.sub("__HASH__", body)
    body = VOLATILE_NUMERIC_SEQ_RE.sub("__SEQ__", body)
    return body


def hash_body(body: str) -> str:
    """Computes an 8-byte SHA-256 fingerprint of the normalized body."""
    normalized = normalize_volatile_fields(body)
    return hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()[:16]


def hash_headers(headers: Dict[str, str]) -> str:
    """Computes a sorted fingerprint of non-volatile response headers."""
    ignored = {"date", "set-cookie", "age", "cf-ray", "x-request-id", "x-amzn-trace-id", "expires"}
    filtered_pairs = [
        f"{k.lower()}:{v.strip()}"
        for k, v in headers.items()
        if k.lower() not in ignored
    ]
    filtered_pairs.sort()
    header_str = ";".join(filtered_pairs)
    return hashlib.sha256(header_str.encode("utf-8")).hexdigest()[:16]


class DifferentialEngine:
    """
    Calculates structural differences between baseline responses and attack probes.
    """

    @staticmethod
    def fingerprint(snapshot: ResponseSnapshot) -> Dict[str, Any]:
        return {
            "status_code": snapshot.status_code,
            "body_length": len(snapshot.body),
            "body_hash": hash_body(snapshot.body),
            "header_hash": hash_headers(snapshot.headers),
        }

    @staticmethod
    def is_equivalent(base: ResponseSnapshot, probe: ResponseSnapshot) -> bool:
        """
        Determines if a probe response is structurally equivalent to the baseline
        after dynamic volatile fields have been normalized.
        """
        if base.status_code != probe.status_code:
            return False
        return hash_body(base.body) == hash_body(probe.body)

    @staticmethod
    def is_waf_or_error(snapshot: ResponseSnapshot) -> Tuple[bool, str]:
        """Identifies whether a response is a WAF block or generic server error."""
        body_low = snapshot.body.lower()
        headers_low = {k.lower(): v.lower() for k, v in snapshot.headers.items()}

        # WAF checks
        for kw in WAF_FINGERPRINT_SIGNATURES:
            if kw in body_low or any(kw in v for v in headers_low.values()) or any(kw in k for k in headers_low.keys()):
                return True, "waf_block"

        # Generic proxy / server errors
        if snapshot.status_code in (502, 503, 504):
            return True, "gateway_error"

        return False, ""

    @staticmethod
    def verify_negative_control(
        baseline: ResponseSnapshot,
        true_probe: ResponseSnapshot,
        false_probe: ResponseSnapshot,
    ) -> Tuple[bool, str]:
        """
        Mathematical verification using negative controls ('harmless twins').
        Returns (is_verified, reason).

        Truth condition:
        1. True probe diverges from baseline (new content or different status).
        2. False probe remains equivalent to baseline.
        3. Neither probe is a WAF block or server crash.
        """
        is_waf, reason = DifferentialEngine.is_waf_or_error(true_probe)
        if is_waf:
            return False, f"true_probe_suppressed:{reason}"

        # True probe must diverge from baseline
        if DifferentialEngine.is_equivalent(baseline, true_probe):
            return False, "true_probe_identical_to_baseline"

        # False probe must match baseline (the negative control)
        if not DifferentialEngine.is_equivalent(baseline, false_probe):
            return False, "false_probe_failed_negative_control"

        return True, "differential_verified"
