"""
Active Session Sentry & Authentication Sentinel
===============================================
Guards long-running DAST and parameter fuzzing workflows against accidental
session invalidation, token expiration, and blind spraying against dead sessions.

Capabilities:
1. Canary-based session health verification.
2. Automated detection of session death (401, 403, or 302 login redirects).
3. Seamless re-authentication callback invocation and token refresh.
"""

import logging
import urllib.parse
import urllib.request
import urllib.error
import ssl
import time
from typing import Callable, Dict, Optional, Tuple, Any

logger = logging.getLogger("ai_asset_discovery.core.session_sentry")


class SessionSentry:
    """
    Active Health Sentry for Authenticated DAST Execution.
    Ensures that fuzzing probes do not continue spraying when session cookies expire.
    """

    def __init__(
        self,
        canary_url: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
        reauth_callback: Optional[Callable[[], Optional[Dict[str, str]]]] = None,
        health_check_interval: int = 25,
    ):
        self.canary_url = canary_url
        self.auth_headers = dict(auth_headers or {})
        self.reauth_callback = reauth_callback
        self.health_check_interval = health_check_interval
        self._request_counter = 0
        self._last_health_check_time = 0.0
        self._is_alive = True

    def set_canary_url(self, url: str):
        """Designates a verified in-app authenticated endpoint as the canary."""
        self.canary_url = url

    def update_auth_headers(self, headers: Dict[str, str]):
        """Updates the active session headers."""
        self.auth_headers.update(headers)
        self._is_alive = True

    def check_health(self, timeout: float = 4.0) -> bool:
        """
        Actively checks whether the current session is valid by probing the canary URL.
        Returns True if authenticated (HTTP 200/204/304), False otherwise.
        """
        if not self.canary_url:
            return True

        clean_hdrs = {k: v for k, v in self.auth_headers.items() if not k.startswith(":")}
        if not any(k.lower() == "user-agent" for k in clean_hdrs):
            clean_hdrs["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra/2.0"

        try:
            req = urllib.request.Request(self.canary_url, headers=clean_hdrs, method="GET")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

            class _NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers, newurl):
                    return None

            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                self._last_health_check_time = time.time()
                self._is_alive = status in (200, 204, 304)
                return self._is_alive

        except urllib.error.HTTPError as he:
            self._last_health_check_time = time.time()
            # 401 Unauthorized or 403 Forbidden indicates dead session
            if he.code in (401, 403):
                self._is_alive = False
                return False
            # 301/302 Redirect to a login page indicates session expiration
            if he.code in (301, 302, 303, 307):
                loc = (he.headers.get("Location") or "").lower()
                if any(kw in loc for kw in ("login", "signin", "auth")):
                    self._is_alive = False
                    return False
            # Other errors (e.g. 500) do not necessarily mean auth is dead
            return True

        except Exception as e:
            logger.debug(f"[SessionSentry] Health check transport notice: {e}")
            return True

    def ensure_healthy_session(self) -> bool:
        """
        Ensures session is healthy before proceeding.
        If unhealthy, triggers re-authentication and updates credentials.
        """
        self._request_counter += 1
        # Periodic heartbeat check or if known dead
        if not self._is_alive or (self._request_counter % self.health_check_interval == 0):
            if not self.check_health():
                logger.warning("[SessionSentry ⚠️] Session detected as dead/invalid! Triggering automated re-authentication...")
                if self.reauth_callback:
                    try:
                        new_headers = self.reauth_callback()
                        if new_headers:
                            self.update_auth_headers(new_headers)
                            logger.info(f"[SessionSentry 🔑] Successfully refreshed session: {list(new_headers.keys())}")
                            return self.check_health()
                    except Exception as reauth_err:
                        logger.error(f"[SessionSentry] Re-authentication failed: {reauth_err}")
                return False
        return True

