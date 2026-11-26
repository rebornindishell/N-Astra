"""
core/dast_intelligent/csrf_synchronizer.py

Dynamic Anti-CSRF Token Synchronization for DAST Form Testing.
Detects, acquires, and synchronizes anti-CSRF tokens across state-modifying requests
so that security mutations reach the application logic instead of being rejected by CSRF guards.
"""

import logging
import re
from typing import Any, Dict, Optional, Tuple
import requests

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.csrf_synchronizer")

CSRF_FIELD_REGEX = re.compile(
    r"""<input[^>]+name=['"]([^'"]*(?:csrf|authenticity_token|xsrf)[^'"]*)['"][^>]+value=['"]([^'"]*)['"]""",
    re.IGNORECASE,
)
CSRF_FIELD_REGEX_ALT = re.compile(
    r"""<input[^>]+value=['"]([^'"]*)['"][^>]+name=['"]([^'"]*(?:csrf|authenticity_token|xsrf)[^'"]*)['"]""",
    re.IGNORECASE,
)
CSRF_META_REGEX = re.compile(
    r"""<meta[^>]+name=['"](?:csrf-token|_csrf|xsrf-token)['"][^>]+content=['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


class CSRFTokenSynchronizer:
    """Manages acquisition and dynamic injection of anti-CSRF tokens for DAST."""

    _cached_tokens: Dict[str, Tuple[str, str]] = {}

    @classmethod
    def is_csrf_parameter(cls, param_name: str) -> bool:
        """Determines if a parameter name represents an anti-CSRF protection token."""
        p_low = (param_name or "").lower()
        return any(k in p_low for k in ("csrf", "xsrf", "authenticity_token"))

    @classmethod
    def extract_token_from_html(cls, html_text: str) -> Optional[Tuple[str, str]]:
        """
        Extracts (token_name, token_value) from HTML text.
        Inspects <input type="hidden"> and <meta name="csrf-token">.
        """
        if not html_text or not isinstance(html_text, str):
            return None

        # 1. Standard hidden input
        m = CSRF_FIELD_REGEX.search(html_text)
        if m:
            return m.group(1), m.group(2)

        # 2. Inverted attribute order
        m_alt = CSRF_FIELD_REGEX_ALT.search(html_text)
        if m_alt:
            return m_alt.group(2), m_alt.group(1)

        # 3. Meta tag
        m_meta = CSRF_META_REGEX.search(html_text)
        if m_meta:
            return "csrf_token", m_meta.group(1)

        return None

    @classmethod
    def fetch_fresh_token(
        cls,
        form_origin_url: str,
        session: requests.Session,
        auth_headers: Optional[Dict[str, str]] = None,
        timeout: int = 5,
    ) -> Optional[Tuple[str, str]]:
        """Performs a GET request to the form origin to retrieve a fresh CSRF token."""
        if not form_origin_url or not form_origin_url.startswith("http"):
            return None

        try:
            req_headers = dict(auth_headers or {})
            resp = session.get(form_origin_url, headers=req_headers, timeout=timeout, verify=False)
            token_pair = cls.extract_token_from_html(resp.text)
            if token_pair:
                cls._cached_tokens[form_origin_url] = token_pair
                logger.debug(f"[CSRFTokenSynchronizer] Synchronized fresh token for {form_origin_url}: {token_pair[0]}={token_pair[1][:15]}...")
                return token_pair
        except Exception as e:
            logger.debug(f"[CSRFTokenSynchronizer] Notice fetching fresh token from {form_origin_url}: {e}")

        return cls._cached_tokens.get(form_origin_url)

    @classmethod
    def inject_token_if_needed(
        cls,
        form_data: Dict[str, Any],
        form_url: str,
        session: requests.Session,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Ensures form_data contains a fresh, valid anti-CSRF token prior to mutation dispatch."""
        if not form_data or not isinstance(form_data, dict):
            return form_data

        csrf_key = next((k for k in form_data.keys() if cls.is_csrf_parameter(k)), None)
        if not csrf_key:
            return form_data

        fresh = cls.fetch_fresh_token(form_url, session, auth_headers)
        if fresh:
            name, val = fresh
            updated = dict(form_data)
            updated[csrf_key] = val
            return updated

        return form_data
