"""
Centralized Session Manager & Single-Flight Token Authority (Phase 5).

Maintains the authoritative single source of truth for active credentials,
session cookies, and Bearer tokens across all concurrent worker subagents.
Guarantees:
1. Token Lease Pattern: Non-blocking lease of active authentication headers.
2. Single-Flight Re-Authentication Mutex: When multiple workers encounter mid-run
   session expiration (HTTP 401/403), exactly ONE re-authentication request is dispatched.
   All other workers wait on an event and receive the new token without duplicate logins.
3. Destructive Route Quarantine: Identifies and isolates session-invalidating endpoints
   (logout, revoke, terminate) from automated fuzzing loops.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional, Set

from config import config

logger = logging.getLogger("ai_asset_discovery.core.session_manager")


class SessionManager:
    """
    Asynchronous token authority managing multi-worker authentication sessions.
    """

    SESSION_REVOCATION_PATHS = {
        "logout", "logoff", "signout", "sign-out", "log-out",
        "revoke", "terminate", "disconnect", "invalidate",
        "delete-account", "unregister",
    }

    def __init__(self):
        self._auth_headers: Dict[str, str] = {}
        self._session_cookies: Dict[str, str] = {}
        self._credentials: Optional[str] = None  # user:pass
        self._seed_url: Optional[str] = None
        self._login_url: Optional[str] = None
        self._token_version: int = 0
        self._last_refresh_time: float = 0.0

        self._lock = asyncio.Lock()
        self._refresh_event = asyncio.Event()
        self._refresh_event.set()

    def initialize_credentials(
        self,
        credentials: Optional[str],
        seed_url: Optional[str] = None,
        initial_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        """Configures initial credentials and baseline auth headers."""
        self._credentials = credentials
        self._seed_url = seed_url
        if initial_headers:
            self._auth_headers = dict(initial_headers)
            self._token_version += 1
            self._last_refresh_time = time.time()
            logger.info(f"[SessionManager] Initialized with {len(self._auth_headers)} auth headers (Version {self._token_version}).")

    def update_headers(self, headers: Dict[str, str]) -> None:
        """Updates active auth headers and increments token version."""
        if headers:
            self._auth_headers.update(headers)
            self._token_version += 1
            self._last_refresh_time = time.time()

    def get_auth_headers(self) -> Dict[str, str]:
        """Non-blocking immediate lease of current active authentication headers."""
        return dict(self._auth_headers)

    def get_token_version(self) -> int:
        return self._token_version

    def is_destructive_path(self, url: str) -> bool:
        """Determines if the URL contains session-killing operations."""
        url_low = url.lower()
        return any(kw in url_low for kw in self.SESSION_REVOCATION_PATHS)

    async def report_auth_failure(
        self,
        failed_token_version: int,
        failed_url: str,
        target_api_base: Optional[str] = None,
    ) -> Dict[str, str]:
        """
        Coordinates single-flight re-authentication across all concurrent workers.
        If another worker has already refreshed the token since this failure occurred,
        returns the newly refreshed headers immediately without calling the target API.
        """
        # If token was already updated while this worker was waiting, fast-path return
        if self._token_version > failed_token_version and self._auth_headers:
            logger.debug(f"[SessionManager] Token already refreshed (V{self._token_version} > V{failed_token_version}), fast-path resuming.")
            return dict(self._auth_headers)

        async with self._lock:
            # Double-check inside the lock
            if self._token_version > failed_token_version and self._auth_headers:
                return dict(self._auth_headers)

            logger.warning(
                f"[SessionManager] Mid-run session invalidation on '{failed_url}'. "
                f"Acquired re-auth lock. Refreshing credentials ({self._credentials})..."
            )
            self._refresh_event.clear()

            new_headers = await self._execute_reauth(target_api_base or self._seed_url)
            if new_headers:
                self._auth_headers = new_headers
                self._token_version += 1
                self._last_refresh_time = time.time()
                logger.info(f"[SessionManager] Re-authentication SUCCESS (New Token Version: {self._token_version}).")
            else:
                logger.error("[SessionManager] Re-authentication FAILED. Retaining existing headers.")

            self._refresh_event.set()
            return dict(self._auth_headers)

    async def _execute_reauth(self, target_base: Optional[str]) -> Optional[Dict[str, str]]:
        """Executes a single, clean authentication handshake."""
        if not self._credentials or not target_base:
            return None

        user, password = "", ""
        if ":" in self._credentials:
            user, password = self._credentials.split(":", 1)
        else:
            user = self._credentials

        try:
            from core.api_auth_engine import APIAuthEngine
            engine = APIAuthEngine(target_base, username=user, password=password)
            session = await asyncio.to_thread(engine.authenticate)
            if session and session.token:
                headers = {}
                headers["Authorization"] = f"Bearer {session.token}"
                headers["Cookie"] = f"token={session.token}"
                return headers
        except Exception as e:
            logger.debug(f"[SessionManager] API re-auth notice: {e}")

        # Form Auth fallback
        try:
            from core.auth_engine import FormAuthEngine
            form_engine = FormAuthEngine(target_base, username=user, password=password)
            session = await asyncio.to_thread(form_engine.authenticate)
            if session and session.cookies:
                c_str = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
                return {"Cookie": c_str}
        except Exception as e:
            logger.debug(f"[SessionManager] Form re-auth notice: {e}")

        return None


# Global Singleton
session_manager = SessionManager()
