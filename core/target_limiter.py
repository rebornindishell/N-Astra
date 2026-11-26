"""
Global Target Protection & Adaptive Rate Limiter (Phase 6).

Guarantees target application stability during concurrent multi-worker auditing:
1. Shared Token Bucket: Enforces an aggregate global rate ceiling (default: 15–20 RPS)
   shared across all running worker subagents.
2. Read / Write Concurrency Segregation: Prevents database deadlocks and lock contention
   (e.g., SQLite SQLITE_BUSY: database is locked) by permitting high-concurrency GET requests
   while strictly bounding simultaneous POST/PUT/DELETE write operations (max 1–2).
3. Dynamic Backoff Circuit-Breaker: Automatically pauses all workers and dials back
   concurrency if the target begins returning HTTP 502/503 or connection timeouts.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional

logger = logging.getLogger("ai_asset_discovery.core.target_limiter")


class TargetRateLimiter:
    """
    Adaptive asynchronous rate limiter and concurrency coordinator.
    """

    def __init__(
        self,
        max_rps: float = 15.0,
        max_concurrent_reads: int = 10,
        max_concurrent_writes: int = 2,
    ):
        self.base_rps = max_rps
        self.current_rps = max_rps
        self.tokens = max_rps
        self.last_refill = time.time()

        self._read_semaphore = asyncio.Semaphore(max_concurrent_reads)
        self._write_semaphore = asyncio.Semaphore(max_concurrent_writes)
        self._lock = asyncio.Lock()

        # Circuit breaker state
        self._consecutive_errors: int = 0
        self._is_paused: bool = False
        self._pause_until: float = 0.0

    async def acquire_token(self) -> None:
        """Draws one request token from the global shared token bucket."""
        while True:
            now = time.time()
            if self._is_paused:
                if now < self._pause_until:
                    await asyncio.sleep(self._pause_until - now)
                    continue
                else:
                    self._is_paused = False
                    logger.info("[TargetLimiter] Circuit breaker reset. Resuming worker traffic.")

            async with self._lock:
                now = time.time()
                elapsed = now - self.last_refill
                self.tokens = min(self.current_rps, self.tokens + elapsed * self.current_rps)
                self.last_refill = now

                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return

                # Time until next token is available
                wait_time = (1.0 - self.tokens) / max(0.1, self.current_rps)

            await asyncio.sleep(min(0.2, wait_time))

    async def acquire_read(self) -> None:
        """Acquires a token and read concurrency slot for GET requests."""
        await self.acquire_token()
        await self._read_semaphore.acquire()

    def release_read(self) -> None:
        self._read_semaphore.release()

    async def acquire_write(self) -> None:
        """Acquires a token and write concurrency slot for state-mutating requests (POST/PUT/DELETE)."""
        await self.acquire_token()
        await self._write_semaphore.acquire()

    def release_write(self) -> None:
        self._write_semaphore.release()

    def report_response(self, status_code: int, url: str) -> None:
        """Tracks target health and activates adaptive backoff if instability is detected."""
        if status_code in (502, 503, 504, 0):
            self._consecutive_errors += 1
            if self._consecutive_errors >= 3 and not self._is_paused:
                self._is_paused = True
                self._pause_until = time.time() + 4.0
                self.current_rps = max(5.0, self.current_rps * 0.5)
                logger.warning(
                    f"[TargetLimiter] Target instability detected ({self._consecutive_errors} errors, e.g. {status_code} on '{url}'). "
                    f"Pausing all workers for 4.0s and throttling rate to {self.current_rps:.1f} RPS."
                )
        elif status_code == 200:
            if self._consecutive_errors > 0:
                self._consecutive_errors = max(0, self._consecutive_errors - 1)
            # Slowly ramp rate back up to base_rps
            if self.current_rps < self.base_rps:
                self.current_rps = min(self.base_rps, self.current_rps + 0.5)


# Global Singleton
target_limiter = TargetRateLimiter()
