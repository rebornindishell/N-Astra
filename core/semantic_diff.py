"""
core/semantic_diff.py

Phase 4: Deterministic Baseline & Semantic Diff Engine.
Distinguishes real application behavioral anomalies and security violations
from routine dynamic web page fluctuations (timestamps, nonces, ETags, request IDs).
Generates high-signal structured diffs for LLM reasoning rather than raw 50KB HTML dumps.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from core.burp_adapter import NormalizedResponse


@dataclass
class ResponseFingerprint:
    status_code: int
    content_type: str
    content_length: int
    normalized_body_hash: str
    json_keys: Set[str] = field(default_factory=set)
    array_sizes: Dict[str, int] = field(default_factory=dict)
    normalized_fields: Dict[str, Any] = field(default_factory=dict)
    redirect_location: Optional[str] = None
    is_error: bool = False
    error_type: Optional[str] = None
    cache_header: Optional[str] = None


@dataclass
class SemanticDiff:
    """Structured differential between baseline and mutation responses."""
    status_changed: bool
    status_transition: str
    length_delta: int
    structural_change: bool
    meaningful_changes: Dict[str, Dict[str, Any]]
    dynamic_fields_ignored: List[str]
    reflection_detected: bool
    reflection_escaped: bool
    error_triggered: bool
    error_type: Optional[str]
    auth_barrier_hit: bool
    auth_barrier_bypassed: bool
    data_leak_detected: bool
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_changed": self.status_changed,
            "status_transition": self.status_transition,
            "length_delta": self.length_delta,
            "structural_change": self.structural_change,
            "meaningful_changes": self.meaningful_changes,
            "dynamic_fields_ignored": self.dynamic_fields_ignored,
            "reflection_detected": self.reflection_detected,
            "reflection_escaped": self.reflection_escaped,
            "error_triggered": self.error_triggered,
            "error_type": self.error_type,
            "auth_barrier_hit": self.auth_barrier_hit,
            "auth_barrier_bypassed": self.auth_barrier_bypassed,
            "data_leak_detected": self.data_leak_detected,
            "summary": self.summary,
        }


class SemanticDiffEngine:
    """
    Deterministic behavioral differential analyzer.
    Extracts fingerprints, strips dynamic noise, and isolates causal changes.
    """

    # Keys that change per-request and must not trigger false positives
    DYNAMIC_JSON_KEYS = {
        "timestamp", "time", "updated_at", "created_at", "request_id",
        "req_id", "trace_id", "nonce", "csrf", "_csrf", "session_id",
        "elapsed", "duration", "now", "date", "server_time", "uuid",
    }

    # Common database / application runtime error indicators
    SQL_ERROR_PATTERNS = [
        re.compile(r"syntax error at or near", re.I),
        re.compile(r"you have an error in your sql syntax", re.I),
        re.compile(r"warning: mysql_", re.I),
        re.compile(r"unclosed quotation mark after the character string", re.I),
        re.compile(r"quoted string not properly terminated", re.I),
        re.compile(r"pg_query\(\): query failed", re.I),
        re.compile(r"sqlite3::query\(\)", re.I),
        re.compile(r"ora-[0-9]{5}", re.I),
        re.compile(r"microsoft ole db provider for odbc drivers error", re.I),
        re.compile(r"invalid query.*sql", re.I),
    ]

    STACK_TRACE_PATTERNS = [
        re.compile(r"traceback \(most recent call last\):", re.I),
        re.compile(r"exception in thread", re.I),
        re.compile(r"fatal error: uncaught exception", re.I),
        re.compile(r"org\.springframework\.web", re.I),
        re.compile(r"at java\.base\/java\.", re.I),
        re.compile(r"django\.core\.exceptions", re.I),
        re.compile(r"internal server error", re.I),
    ]

    DATA_LEAK_PATTERNS = [
        re.compile(r'"password_hash"\s*:\s*"[^"]+"', re.I),
        re.compile(r'"api_key"\s*:\s*"[^"]+"', re.I),
        re.compile(r'"private_key"\s*:\s*"[^"]+"', re.I),
        re.compile(r'"secret"\s*:\s*"[^"]+"', re.I),
        re.compile(r"root:[x*]:0:0:", re.I),
        re.compile(r"\[boot loader\]", re.I),
        re.compile(r"uid=\d+\([a-zA-Z0-9_\-]+\)\s+gid=\d+", re.I),
    ]

    @classmethod
    def fingerprint(cls, resp: NormalizedResponse) -> ResponseFingerprint:
        """Computes a normalized fingerprint of an HTTP response."""
        content_type = (resp.content_type or resp.headers.get("Content-Type", "")).lower()
        redirect_loc = resp.headers.get("Location") or resp.headers.get("location")
        cache_hdr = resp.headers.get("X-Cache") or resp.headers.get("CF-Cache-Status") or resp.headers.get("Cache-Control")

        # Check for errors
        is_error = resp.status_code >= 400
        error_type = None
        if any(pat.search(resp.body) for pat in cls.SQL_ERROR_PATTERNS):
            is_error = True
            error_type = "SQL_SYNTAX_ERROR"
        elif any(pat.search(resp.body) for pat in cls.STACK_TRACE_PATTERNS):
            is_error = True
            error_type = "STACK_TRACE"
        elif resp.status_code == 404:
            error_type = "NOT_FOUND"
        elif resp.status_code in (401, 403):
            error_type = "AUTH_REJECTED"

        json_keys: Set[str] = set()
        array_sizes: Dict[str, int] = {}
        normalized_fields: Dict[str, Any] = {}

        if resp.json_body is not None:
            cls._extract_json_metadata(resp.json_body, "", json_keys, array_sizes, normalized_fields)
            norm_str = json.dumps(normalized_fields, sort_keys=True)
            body_hash = hashlib.sha256(norm_str.encode("utf-8")).hexdigest()
        else:
            # Mask dynamic dates/uuids in text
            masked_body = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?", "<DATE>", resp.body)
            masked_body = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<UUID>", masked_body, flags=re.I)
            body_hash = hashlib.sha256(masked_body.encode("utf-8", errors="ignore")).hexdigest()

        return ResponseFingerprint(
            status_code=resp.status_code,
            content_type=content_type,
            content_length=resp.content_length or len(resp.body),
            normalized_body_hash=body_hash,
            json_keys=json_keys,
            array_sizes=array_sizes,
            normalized_fields=normalized_fields,
            redirect_location=redirect_loc,
            is_error=is_error,
            error_type=error_type,
            cache_header=cache_hdr,
        )

    @classmethod
    def _extract_json_metadata(
        cls,
        data: Any,
        prefix: str,
        keys: Set[str],
        array_sizes: Dict[str, int],
        normalized_fields: Dict[str, Any],
    ) -> None:
        if isinstance(data, dict):
            for k, v in data.items():
                p = f"{prefix}.{k}" if prefix else k
                keys.add(p)
                if k.lower() in cls.DYNAMIC_JSON_KEYS:
                    normalized_fields[p] = "<DYNAMIC_IGNORED>"
                elif isinstance(v, (dict, list)):
                    cls._extract_json_metadata(v, p, keys, array_sizes, normalized_fields)
                else:
                    normalized_fields[p] = v
        elif isinstance(data, list):
            array_sizes[prefix] = len(data)
            for idx, item in enumerate(data[:10]):  # Sample up to first 10 items
                cls._extract_json_metadata(item, f"{prefix}[{idx}]", keys, array_sizes, normalized_fields)

    @classmethod
    def compare(
        cls,
        baseline: NormalizedResponse,
        test_resp: NormalizedResponse,
        injected_token: Optional[str] = None,
    ) -> SemanticDiff:
        """
        Calculates meaningful differential between baseline and mutated test responses.
        """
        bf = cls.fingerprint(baseline)
        tf = cls.fingerprint(test_resp)

        status_changed = bf.status_code != tf.status_code
        status_transition = f"{bf.status_code} -> {tf.status_code}"
        length_delta = tf.content_length - bf.content_length

        meaningful_changes: Dict[str, Dict[str, Any]] = {}
        dynamic_ignored: List[str] = []

        if bf.normalized_fields or tf.normalized_fields:
            all_keys = set(bf.normalized_fields.keys()).union(set(tf.normalized_fields.keys()))
            for k in all_keys:
                b_val = bf.normalized_fields.get(k)
                t_val = tf.normalized_fields.get(k)
                if b_val == "<DYNAMIC_IGNORED>" or t_val == "<DYNAMIC_IGNORED>":
                    dynamic_ignored.append(k)
                elif b_val != t_val:
                    meaningful_changes[k] = {"baseline": b_val, "test": t_val}

        # Check structural change (schema / keys / HTML tag differences)
        structural_change = (bf.json_keys != tf.json_keys) or (bf.content_type.split(";")[0] != tf.content_type.split(";")[0])

        # Reflection analysis
        reflection_detected = False
        reflection_escaped = False
        if injected_token and injected_token in test_resp.body:
            reflection_detected = True
            # Check if special characters in token were HTML escaped
            if any(c in injected_token for c in ("<", ">", '"', "'")):
                escaped_versions = [
                    injected_token.replace("<", "&lt;").replace(">", "&gt;"),
                    injected_token.replace('"', "&quot;"),
                ]
                if any(esc in test_resp.body for esc in escaped_versions) and injected_token not in test_resp.body:
                    reflection_escaped = True
                else:
                    reflection_escaped = False

        # Error triggers
        error_triggered = tf.is_error and not bf.is_error
        error_type = tf.error_type if error_triggered else None

        # Auth barrier hit: 200 -> 401/403 or redirect to login
        auth_barrier_hit = (
            bf.status_code == 200 and
            (tf.status_code in (401, 403) or (tf.redirect_location and "login" in tf.redirect_location.lower()))
        )

        # Auth barrier bypassed: 401/403 -> 200 with content
        auth_barrier_bypassed = (
            bf.status_code in (401, 403) and
            tf.status_code == 200 and
            tf.content_length > 100
        )

        # Data leak
        data_leak = False
        if any(pat.search(test_resp.body) for pat in cls.DATA_LEAK_PATTERNS) and not any(pat.search(baseline.body) for pat in cls.DATA_LEAK_PATTERNS):
            data_leak = True

        # Build concise high-signal summary for the LLM
        summary_parts = [f"Status: {status_transition}, Length delta: {length_delta:+d}B"]
        if error_triggered:
            summary_parts.append(f"Triggered new server error: {error_type}")
        if reflection_detected:
            summary_parts.append(f"Payload reflected in body (HTML escaped: {reflection_escaped})")
        if auth_barrier_hit:
            summary_parts.append("Encountered authorization barrier (access rejected)")
        if auth_barrier_bypassed:
            summary_parts.append("AUTHORIZATION BYPASS: Unauthenticated/unprivileged request gained HTTP 200 access")
        if data_leak:
            summary_parts.append("DATA LEAK: High-sensitivity tokens/system files identified in response")
        if meaningful_changes:
            ch_keys = list(meaningful_changes.keys())[:5]
            summary_parts.append(f"Changed semantic fields ({len(meaningful_changes)} total): {', '.join(ch_keys)}")
        if dynamic_ignored:
            summary_parts.append(f"Ignored {len(dynamic_ignored)} dynamic volatile fields")

        summary = "; ".join(summary_parts)

        return SemanticDiff(
            status_changed=status_changed,
            status_transition=status_transition,
            length_delta=length_delta,
            structural_change=structural_change,
            meaningful_changes=meaningful_changes,
            dynamic_fields_ignored=dynamic_ignored,
            reflection_detected=reflection_detected,
            reflection_escaped=reflection_escaped,
            error_triggered=error_triggered,
            error_type=error_type,
            auth_barrier_hit=auth_barrier_hit,
            auth_barrier_bypassed=auth_barrier_bypassed,
            data_leak_detected=data_leak,
            summary=summary,
        )
