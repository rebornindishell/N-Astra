"""
Canary-Gated Session Resiliency Guard.
Isolates input-level authorization rejections from total session death.
Prevents blind spraying when authentication tokens or cookies expire.
"""

from typing import Any, Callable, Dict, Optional
from pydantic import BaseModel, Field
from core.domain.models import Operation, SessionIdentity


class SessionStatus(BaseModel):
    is_alive: bool
    status_code: int
    canary_url: str
    details: str


class SessionDeadException(Exception):
    """Raised when an active session identity fails its canary verification."""
    def __init__(self, context_id: str, canary_url: str, status_code: int):
        self.context_id = context_id
        self.canary_url = canary_url
        self.status_code = status_code
        super().__init__(
            f"Authentication context '{context_id}' is dead: canary {canary_url} returned HTTP {status_code}. "
            f"Halting execution to prevent blind spraying of unauthenticated probes."
        )


class CanaryGuard:
    """
    Guards authenticated test sessions by checking against a baseline canary operation.
    """

    def __init__(self, canary_operation: Optional[Operation] = None):
        self.canary_operation = canary_operation

    def set_canary_operation(self, operation: Operation) -> None:
        """Designates a verified non-mutating operation as the session canary."""
        self.canary_operation = operation

    def verify_session_state(
        self,
        session: SessionIdentity,
        probe_status_code: int,
        canary_executor: Callable[[Operation, SessionIdentity], int]
    ) -> SessionStatus:
        """
        Evaluates whether a 401/403 probe response was an input-level rejection or total session death.
        
        Args:
            session: Active authenticated session identity.
            probe_status_code: The status code observed from the recent test probe.
            canary_executor: Callable that dispatches a request to the canary operation and returns its status code.
        """
        # If the probe didn't receive an auth error, session is presumed active
        if probe_status_code not in {401, 403}:
            return SessionStatus(
                is_alive=True,
                status_code=probe_status_code,
                canary_url=self.canary_operation.url if self.canary_operation else "n/a",
                details="Probe succeeded or returned non-auth status."
            )

        # If no canary operation is defined, we cannot verify definitively
        if not self.canary_operation:
            return SessionStatus(
                is_alive=True,
                status_code=probe_status_code,
                canary_url="none",
                details="No canary operation configured; proceeding with caution."
            )

        # Probe the canary endpoint to test session health
        canary_status = canary_executor(self.canary_operation, session)

        if canary_status in {200, 204}:
            return SessionStatus(
                is_alive=True,
                status_code=canary_status,
                canary_url=self.canary_operation.url,
                details="Session is active. Probe 401/403 was caused by input-level rejection."
            )

        # Canary returned 401/403 or redirect: session is expired/dead
        session.is_active = False
        raise SessionDeadException(
            context_id=session.context_id,
            canary_url=self.canary_operation.url,
            status_code=canary_status
        )
