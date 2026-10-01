"""
core/concurrency_manager.py

Dual-Pool Asynchronous Concurrency Manager.
Isolates fast HTTP probes (CORS, reflections, status, headers) from slow
time-based injection payloads (sleep(10), OAST callbacks, heavy payloads).
Guarantees zero head-of-line blocking across the autonomous testing loop.
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Dict, Any

logger = logging.getLogger("ai_asset_discovery.core.concurrency_manager")


class DualPoolConcurrencyManager:
    """
    Manages separate concurrency pools for fast vs slow security tests.
    """

    def __init__(self, fast_limit: int = 12, slow_limit: int = 2):
        self.fast_limit = fast_limit
        self.slow_limit = slow_limit
        self._fast_semaphore: asyncio.Semaphore = None
        self._slow_semaphore: asyncio.Semaphore = None
        
        self.stats = {
            "fast_active": 0,
            "fast_total": 0,
            "slow_active": 0,
            "slow_total": 0,
        }

    def _ensure_semaphores(self) -> None:
        if self._fast_semaphore is None:
            self._fast_semaphore = asyncio.Semaphore(self.fast_limit)
        if self._slow_semaphore is None:
            self._slow_semaphore = asyncio.Semaphore(self.slow_limit)

    @asynccontextmanager
    async def fast_slot(self) -> AsyncGenerator[None, None]:
        """Acquires a slot in the fast-track testing pool."""
        self._ensure_semaphores()
        await self._fast_semaphore.acquire()
        self.stats["fast_active"] += 1
        self.stats["fast_total"] += 1
        try:
            yield
        finally:
            self.stats["fast_active"] = max(0, self.stats["fast_active"] - 1)
            self._fast_semaphore.release()

    @asynccontextmanager
    async def slow_slot(self) -> AsyncGenerator[None, None]:
        """Acquires a slot in the isolated slow-track (time-based) testing pool."""
        self._ensure_semaphores()
        await self._slow_semaphore.acquire()
        self.stats["slow_active"] += 1
        self.stats["slow_total"] += 1
        try:
            yield
        finally:
            self.stats["slow_active"] = max(0, self.stats["slow_active"] - 1)
            self._slow_semaphore.release()

    @asynccontextmanager
    async def auto_slot(self, is_time_based: bool = False) -> AsyncGenerator[None, None]:
        """Automatically routes to the appropriate pool based on payload characteristics."""
        if is_time_based:
            async with self.slow_slot():
                yield
        else:
            async with self.fast_slot():
                yield

    def get_metrics(self) -> Dict[str, Any]:
        """Returns live utilization statistics across both pools."""
        return {
            "fast_pool": {
                "limit": self.fast_limit,
                "active": self.stats["fast_active"],
                "total_completed": self.stats["fast_total"],
            },
            "slow_pool": {
                "limit": self.slow_limit,
                "active": self.stats["slow_active"],
                "total_completed": self.stats["slow_total"],
            },
        }


# Global singleton instance
concurrency_mgr = DualPoolConcurrencyManager(fast_limit=12, slow_limit=2)
