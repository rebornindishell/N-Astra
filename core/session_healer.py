"""
Session Healer Engine
Thread-safe session loss detector and automatic re-authentication coordinator,
inspired by AKCA's session healing architecture.

Monitors HTTP responses across all worker threads. If a session is lost
(401 Unauthorized, 302 redirect to login, or token expiration keywords),
the healer coordinates an atomic pause across workers, re-authenticates,
updates active credentials/headers, and resumes execution without losing state.
"""

import asyncio
import logging
import re
import threading
from typing import Callable, Dict, Optional, Tuple, Any

logger = logging.getLogger("ai_asset_discovery.core.session_healer")

LOGIN_PATH_INDICATORS = (
    "/login",
    "/signin",
    "/auth/login",
    "/api/auth/login",
    "/users/sign_in",
    "/oauth/login",
    "/sso",
    "login.php",
    "signin.php",
    "auth.php",
)

EXPIRED_KEYWORDS = (
    "token_expired",
    "session_expired",
    "token is expired",
    "jwt expired",
    "invalid_token",
    "unauthenticated",
    "session timed out",
    "signature has expired",
    "session invalid",
    "not logged in",
)


class SessionLossDetector:
    """Detects session invalidation or expiration from HTTP response properties."""

    @staticmethod
    def detect(status_code: int, headers: Dict[str, str], body: str) -> Tuple[bool, str]:
        # 1. Direct 401 Unauthorized
        if status_code == 401:
            return True, "http_401"

        # 2. Redirect to Login Page
        if 300 <= status_code < 400:
            for k, v in headers.items():
                if k.lower() == "location":
                    loc_lower = v.lower()
                    if any(lp in loc_lower for lp in LOGIN_PATH_INDICATORS):
                        return True, "login_redirect"

        # 3. Explicit JSON or text body expiration notice
        if status_code >= 400 and body:
            body_lower = body.lower()
            if any(kw in body_lower for kw in EXPIRED_KEYWORDS):
                return True, "token_expired"

        return False, ""


class SessionHealer:
    """
    Coordinates thread-safe and async-safe session healing.
    When a worker encounters session loss, it triggers a single atomic re-auth
    while freezing other concurrent probes. Once re-auth succeeds, all probes resume.
    """

    def __init__(
        self,
        initial_headers: Optional[Dict[str, str]] = None,
        reauth_callback: Optional[Callable[[], Dict[str, str]]] = None,
        async_reauth_callback: Optional[Callable[[], Any]] = None,
        max_retries: int = 3,
    ):
        self._lock = threading.RLock()
        self._cv = threading.Condition(self._lock)
        self._async_lock = asyncio.Lock()
        
        self.headers: Dict[str, str] = dict(initial_headers or {})
        self.reauth_callback = reauth_callback
        self.async_reauth_callback = async_reauth_callback
        self.max_retries = max_retries

        self._is_healing = False
        self._heal_count = 0
        self._consecutive_failures = 0
        self._disabled = False

    def is_healing(self) -> bool:
        with self._lock:
            return self._is_healing

    def get_headers(self) -> Dict[str, str]:
        """Returns active headers, blocking if healing is currently in progress."""
        with self._lock:
            while self._is_healing:
                self._cv.wait(timeout=2.0)
            return dict(self.headers)

    async def get_headers_async(self) -> Dict[str, str]:
        """Async-safe header retrieval, yielding while healing is in flight."""
        while self.is_healing():
            await asyncio.sleep(0.5)
        with self._lock:
            return dict(self.headers)

    def handle_response_sync(
        self, status_code: int, headers: Dict[str, str], body: str, trigger_url: str = ""
    ) -> bool:
        """
        Synchronously evaluates a response. If session loss is detected,
        acquires the healing lock, invokes the reauth callback, and updates headers.
        Returns True if healing was executed.
        """
        lost, reason = SessionLossDetector.detect(status_code, headers, body)
        if not lost or self._disabled:
            return False

        with self._lock:
            if self._is_healing:
                # Another worker is already performing reauth
                while self._is_healing:
                    self._cv.wait(timeout=2.0)
                return True

            if not self.reauth_callback:
                logger.debug(f"[SessionHealer] Session lost ({reason}) at {trigger_url}, but no reauth callback configured.")
                return False

            self._is_healing = True
            logger.info(f"[SessionHealer] Session lost ({reason}) at {trigger_url}. Initiating atomic re-authentication...")

        healed = False
        try:
            new_headers = self.reauth_callback()
            if new_headers and isinstance(new_headers, dict):
                with self._lock:
                    self.headers.update(new_headers)
                    self._heal_count += 1
                    self._consecutive_failures = 0
                    healed = True
                logger.info(f"[SessionHealer] Re-authentication successful (total heals: {self._heal_count}).")
            else:
                with self._lock:
                    self._consecutive_failures += 1
                    if self._consecutive_failures >= self.max_retries:
                        logger.warning("[SessionHealer] Max re-auth failures reached. Disabling auto-heal.")
                        self._disabled = True
        except Exception as e:
            logger.error(f"[SessionHealer] Re-authentication error: {e}")
            with self._lock:
                self._consecutive_failures += 1
                if self._consecutive_failures >= self.max_retries:
                    self._disabled = True
        finally:
            with self._lock:
                self._is_healing = False
                self._cv.notify_all()

        return healed

    async def handle_response_async(
        self, status_code: int, headers: Dict[str, str], body: str, trigger_url: str = ""
    ) -> bool:
        """
        Asynchronously evaluates a response and handles atomic reauth.
        """
        lost, reason = SessionLossDetector.detect(status_code, headers, body)
        if not lost or self._disabled:
            return False

        if not self.async_reauth_callback and not self.reauth_callback:
            return False

        async with self._async_lock:
            with self._lock:
                if self._is_healing:
                    return True
                self._is_healing = True

            logger.info(f"[SessionHealer] Session lost ({reason}) at {trigger_url}. Executing async re-authentication...")
            healed = False
            try:
                if self.async_reauth_callback:
                    new_headers = await self.async_reauth_callback()
                else:
                    new_headers = await asyncio.to_thread(self.reauth_callback)

                if new_headers and isinstance(new_headers, dict):
                    with self._lock:
                        self.headers.update(new_headers)
                        self._heal_count += 1
                        self._consecutive_failures = 0
                        healed = True
                    logger.info(f"[SessionHealer] Async re-authentication successful (total heals: {self._heal_count}).")
                else:
                    with self._lock:
                        self._consecutive_failures += 1
                        if self._consecutive_failures >= self.max_retries:
                            self._disabled = True
            except Exception as e:
                logger.error(f"[SessionHealer] Async reauth error: {e}")
                with self._lock:
                    self._consecutive_failures += 1
                    if self._consecutive_failures >= self.max_retries:
                        self._disabled = True
            finally:
                with self._lock:
                    self._is_healing = False
                    self._cv.notify_all()

            return healed

    @staticmethod
    def extract_anti_csrf_token(html_text: str) -> Optional[Tuple[str, str]]:
        """
        Target-agnostic extraction of anti-CSRF token name and value from HTML form DOM.
        Matches common input names like token, csrf_token, _csrf, __RequestVerificationToken, authenticity_token.
        Returns (param_name, token_value) or None.
        """
        if not html_text:
            return None
        patterns = [
            r'<input[^>]+name=["\']([^"\']*(?:csrf|token|xsrf|verification|authenticity)[^"\']*)["\'][^>]+value=["\']([^"\']+)["\']',
            r'<input[^>]+value=["\']([^"\']+)["\'][^>]+name=["\']([^"\']*(?:csrf|token|xsrf|verification|authenticity)[^"\']*)["\']',
        ]
        for p in patterns:
            m = re.search(p, html_text, re.IGNORECASE)
            if m:
                g1, g2 = m.group(1), m.group(2)
                if "value=" in m.group(0)[:m.group(0).find("name=")]:
                    return (g2, g1)
                return (g1, g2)
        return None


# Global singleton instance for platform-wide coordination
global_session_healer = SessionHealer()
