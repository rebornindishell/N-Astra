"""
services/llm_dispatcher.py

Single-Flight Local LLM Serial Dispatcher with Adaptive Backpressure.
Queues local LLM inferences sequentially (max_workers=1) to prevent Ollama
head-of-line queue lag and false timeouts. Measures latency only during active
inference and gracefully falls back to deterministic rules if model is congested.
"""

import asyncio
import time
import logging
from typing import Any, Dict, Optional, Callable

logger = logging.getLogger("ai_asset_discovery.services.llm_dispatcher")


class LocalLLMDispatcher:
    """
    Serial dispatcher for local LLM prompts.
    """

    def __init__(self, default_timeout: float = 12.0, max_consecutive_slow: int = 2):
        self.default_timeout = default_timeout
        self.max_consecutive_slow = max_consecutive_slow
        self._lock = asyncio.Lock()  # Guarantees single-flight active inference
        self._consecutive_slow_count = 0
        self._circuit_open = False

    @property
    def is_congested(self) -> bool:
        """Returns True if the local LLM is currently experiencing severe latency."""
        return self._circuit_open

    async def execute_single_flight(
        self,
        llm_callable: Callable[[], Any],
        fallback_fn: Optional[Callable[[], Any]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        """
        Acquires exclusive inference lock and executes LLM call with a timer
        that runs ONLY during active inference, not while waiting in queue.
        """
        effective_timeout = timeout or self.default_timeout

        # If circuit is open due to severe congestion, invoke fallback immediately
        if self._circuit_open and fallback_fn:
            logger.debug("[LLMDispatcher] Circuit open — using deterministic fallback.")
            return fallback_fn()

        async with self._lock:
            start_t = time.time()
            try:
                # Timer runs strictly while model is inferring
                res = await asyncio.wait_for(llm_callable(), timeout=effective_timeout)
                duration = time.time() - start_t
                
                if duration > (effective_timeout * 0.85):
                    self._consecutive_slow_count += 1
                else:
                    self._consecutive_slow_count = 0
                    self._circuit_open = False

                if self._consecutive_slow_count >= self.max_consecutive_slow:
                    self._circuit_open = True
                    logger.warning("[LLMDispatcher] Local LLM congested. Temporary backpressure activated.")

                return res
            except (asyncio.TimeoutError, Exception) as err:
                duration = time.time() - start_t
                self._consecutive_slow_count += 1
                if self._consecutive_slow_count >= self.max_consecutive_slow:
                    self._circuit_open = True
                logger.warning(f"[LLMDispatcher] Local LLM timeout/error after {round(duration, 2)}s: {err}")
                if fallback_fn:
                    return fallback_fn()
                return None

    def reset_circuit(self) -> None:
        """Manually resets the congestion circuit breaker."""
        self._circuit_open = False
        self._consecutive_slow_count = 0


# Global singleton
llm_dispatcher = LocalLLMDispatcher()
