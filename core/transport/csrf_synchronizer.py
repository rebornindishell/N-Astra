"""
Dynamic Anti-CSRF Token Synchronizer.
Handles modern Single-Page Applications (SPA) and Double-Submit Cookie frameworks.
Mirrors client-side session tokens to HTTP headers on state-mutating operations.
Target-agnostic and zero hardcoded domain logic.
"""

from typing import Dict, Optional, Tuple


class CsrfSynchronizer:
    """
    Synchronizes anti-CSRF tokens for state-mutating requests.
    
    Enterprise SPAs (React, Angular, Vue, Next.js) and frameworks (Spring Security, Django, Rails)
    use the Double-Submit Cookie pattern or custom headers to prevent cross-site request forgery.
    When tools replay or mutate POST/PUT requests without mirroring the active cookie to the header,
    the request is dropped with 403 Forbidden before reaching the endpoint logic.
    """

    # Generic technical header mappings for known cookie conventions
    _COOKIE_HEADER_PAIRS = [
        ("XSRF-TOKEN", "X-XSRF-TOKEN"),
        ("csrf_token", "X-CSRF-TOKEN"),
        ("_csrf", "X-CSRF-TOKEN"),
        ("csrftoken", "X-CSRFToken"),
        ("anti_csrf", "X-Anti-CSRF"),
    ]

    @classmethod
    def synchronize_headers(
        cls,
        method: str,
        cookies: Dict[str, str],
        headers: Dict[str, str]
    ) -> Dict[str, str]:
        """
        Ensures state-mutating HTTP methods carry synchronized anti-CSRF headers.
        Returns a new headers dictionary with required reflections.
        """
        method_upper = method.upper()
        if method_upper not in {"POST", "PUT", "PATCH", "DELETE"}:
            return dict(headers)

        updated_headers = dict(headers)
        normalized_existing_headers = {k.lower(): k for k in updated_headers.keys()}

        # 1. Match known standard technical cookie names
        for cookie_name, target_header in cls._COOKIE_HEADER_PAIRS:
            # Case-insensitive cookie lookup
            for c_key, c_val in cookies.items():
                if c_key.lower() == cookie_name.lower():
                    # Check if target header is missing
                    if target_header.lower() not in normalized_existing_headers:
                        updated_headers[target_header] = c_val
                        normalized_existing_headers[target_header.lower()] = target_header

        # 2. Heuristic-free pattern: any cookie whose name contains 'csrf' or 'xsrf'
        for c_key, c_val in cookies.items():
            c_lower = c_key.lower()
            if "csrf" in c_lower or "xsrf" in c_lower:
                generic_header = "X-CSRF-TOKEN"
                if generic_header.lower() not in normalized_existing_headers:
                    updated_headers[generic_header] = c_val
                    normalized_existing_headers[generic_header.lower()] = generic_header

        return updated_headers
