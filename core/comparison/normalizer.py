import json
import logging
import re
from typing import Any, Dict, List, Union

logger = logging.getLogger("ai_asset_discovery.core.comparison.normalizer")


class ResponseNormalizer:
    """
    First-class Response Normalization Engine.
    Strips volatile dynamic nonces, anti-CSRF tokens, rotating session identifiers,
    timestamps, and non-deterministic serialization before differential analysis.
    """

    # Common dynamic patterns
    _UUID_REGEX = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
    _ISO_DATE_REGEX = re.compile(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
    _UNIX_TS_REGEX = re.compile(r"\b1[6-8]\d{8,11}\b")
    _CSRF_INPUT_REGEX = re.compile(
        r"""name\s*=\s*["'](?:csrf[_-]?token|_token|authenticity[_-]?token|__RequestVerificationToken)["'][^>]*value\s*=\s*["'][^"']+["']""",
        re.I,
    )
    _VIEWSTATE_REGEX = re.compile(r"""(?:__VIEWSTATE|__VIEWSTATEGENERATOR|__EVENTVALIDATION)["'][^>]*value\s*=\s*["'][A-Za-z0-9+/=]{20,}["']""", re.I)
    _CACHE_BUSTER_REGEX = re.compile(r"""[?&](?:_|\bv|timestamp|ts|cb)=\d+""", re.I)

    VOLATILE_JSON_KEYS = {
        "timestamp",
        "time",
        "date",
        "datetime",
        "created_at",
        "updated_at",
        "nonce",
        "csrf",
        "csrf_token",
        "_token",
        "request_id",
        "req_id",
        "trace_id",
        "span_id",
        "session_id",
        "token",
        "etag",
        "_t",
        "cache_buster",
        "rnd",
    }

    @classmethod
    def normalize_body(cls, body: str) -> str:
        """
        Produce a canonical, normalized string representation of an HTTP response body.
        Handles JSON specifically if applicable, otherwise applies text/HTML normalization.
        """
        if not body:
            return ""

        trimmed = body.strip()
        if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")):
            try:
                data = json.loads(trimmed)
                normalized_obj = cls._normalize_json_object(data)
                return json.dumps(normalized_obj, sort_keys=True, separators=(",", ":"))
            except Exception:
                pass  # Fallback to text normalization

        return cls.normalize_text(body)

    @classmethod
    def normalize_text(cls, text: str) -> str:
        """Strips volatile nonces, tokens, and timestamps from text/HTML."""
        if not text:
            return ""

        s = cls._UUID_REGEX.sub("[UUID_NORMALIZED]", text)
        s = cls._ISO_DATE_REGEX.sub("[DATE_NORMALIZED]", s)
        s = cls._CSRF_INPUT_REGEX.sub('name="csrf_token" value="[CSRF_NORMALIZED]"', s)
        s = cls._VIEWSTATE_REGEX.sub('value="[VIEWSTATE_NORMALIZED]"', s)
        s = cls._CACHE_BUSTER_REGEX.sub("?[CACHE_BUSTER_NORMALIZED]", s)
        s = cls._UNIX_TS_REGEX.sub("[TIMESTAMP_NORMALIZED]", s)

        # Normalize excessive whitespace
        s = re.sub(r"[ \t]+", " ", s)
        s = re.sub(r"(\r?\n)+", "\n", s)
        return s.strip()

    @classmethod
    def _normalize_json_object(cls, obj: Any) -> Any:
        """Recursively replaces volatile JSON properties with normalized sentinels."""
        if isinstance(obj, dict):
            new_dict = {}
            for k, v in obj.items():
                k_lower = str(k).lower().strip()
                if k_lower in cls.VOLATILE_JSON_KEYS:
                    new_dict[k] = "[VOLATILE_NORMALIZED]"
                else:
                    new_dict[k] = cls._normalize_json_object(v)
            return new_dict
        elif isinstance(obj, list):
            return [cls._normalize_json_object(item) for item in obj]
        elif isinstance(obj, str):
            # Check if string contains volatile patterns
            if cls._UUID_REGEX.fullmatch(obj):
                return "[UUID_NORMALIZED]"
            if cls._ISO_DATE_REGEX.fullmatch(obj):
                return "[DATE_NORMALIZED]"
            return obj
        return obj
