"""
N-Astra Base Worker Interface
=============================
Abstract base class for all autonomous domain workers (Web, API, AI/LLM, Cloud, Network, Verifier).
Enforces the OODA loop (Observe -> Orient -> Decide -> Act) and direct stigmergic coordination.
"""

import abc
import asyncio
import logging
import time
from typing import Any, Dict, List, Optional
from core.blackboard import StigmergicBlackboard, FactNode, IntentNode

logger = logging.getLogger("ai_asset_discovery.core.engine.base_worker")


class BaseWorker(abc.ABC):
    """
    Role-specific or roleless autonomous worker that executes leased intents
    from the Stigmergic Blackboard and posts empirical facts back.
    """

    def __init__(
        self,
        worker_id: str,
        blackboard: StigmergicBlackboard,
        supported_domains: List[str],
        heartbeat_interval_seconds: float = 15.0,
    ):
        self.worker_id = worker_id
        self.blackboard = blackboard
        self.supported_domains = supported_domains
        self.heartbeat_interval_seconds = heartbeat_interval_seconds
        self.is_running = False
        self.current_intent: Optional[IntentNode] = None
        self._task: Optional[asyncio.Task] = None
        self.completed_tasks_count = 0
        self.failed_tasks_count = 0

    @abc.abstractmethod
    async def execute_intent(self, intent: IntentNode) -> List[FactNode]:
        """
        Execute the leased intent and return any newly discovered facts.
        Must be implemented by domain-specific workers.
        """
        pass

    async def run_loop(self):
        """Worker lifecycle loop: leases intents, executes, and writes back facts."""
        self.is_running = True
        logger.info(f"[WORKER:{self.worker_id}] Started. Supported domains: {self.supported_domains}")

        while self.is_running:
            try:
                # 1. Attempt to lease an intent matching our domain capabilities
                intent = self.blackboard.lease_next_intent(
                    worker_id=self.worker_id,
                    domains=self.supported_domains,
                    lease_duration_seconds=60.0,
                )

                if not intent:
                    # No work available right now; sleep briefly before checking again
                    await asyncio.sleep(0.5)
                    continue

                self.current_intent = intent
                logger.info(f"[WORKER:{self.worker_id}] Leased {intent.id} ({intent.intent_type}) -> {intent.target_url}")

                # 2. Start background heartbeat task to prevent lease timeout on long tasks
                heartbeat_task = asyncio.create_task(self._heartbeat_loop(intent.id))

                try:
                    # 3. Execute the actual domain intent
                    discovered_facts = await self.execute_intent(intent)

                    # 4. Mark intent complete and record facts
                    self.blackboard.complete_intent(
                        intent_id=intent.id,
                        worker_id=self.worker_id,
                        resulting_facts=discovered_facts,
                    )
                    self.completed_tasks_count += 1
                except Exception as e:
                    logger.error(f"[WORKER:{self.worker_id}] Error executing {intent.id}: {e}", exc_info=True)
                    self.blackboard.fail_intent(
                        intent_id=intent.id,
                        worker_id=self.worker_id,
                        error_msg=str(e),
                        requeue=True,
                    )
                    self.failed_tasks_count += 1
                finally:
                    heartbeat_task.cancel()
                    self.current_intent = None

            except asyncio.CancelledError:
                logger.info(f"[WORKER:{self.worker_id}] Cancelled.")
                break
            except Exception as e:
                logger.error(f"[WORKER:{self.worker_id}] Unexpected loop error: {e}", exc_info=True)
                await asyncio.sleep(1.0)

        self.is_running = False

    async def _heartbeat_loop(self, intent_id: str):
        """Periodically extend the lease on the blackboard while executing."""
        while self.is_running:
            try:
                await asyncio.sleep(self.heartbeat_interval_seconds)
                extended = self.blackboard.heartbeat_lease(
                    intent_id=intent_id,
                    worker_id=self.worker_id,
                    additional_seconds=45.0,
                )
                if not extended:
                    break
            except asyncio.CancelledError:
                break

    def start(self) -> asyncio.Task:
        """Start the worker inside an asyncio background task."""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self.run_loop())
        return self._task

    async def stop(self):
        """Gracefully stop the worker."""
        self.is_running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info(f"[WORKER:{self.worker_id}] Stopped.")
