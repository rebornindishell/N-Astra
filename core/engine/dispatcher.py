"""
N-Astra Autonomous Dispatcher & Swarm Orchestrator
==================================================
Manages the concurrent worker pool, scheduler ticks, lease heartbeats,
and task dispatching across multi-domain offensive agents (Cairn & ARTEX pattern).
"""

import asyncio
import logging
import time
from typing import Any, Dict, List, Optional
from core.blackboard import StigmergicBlackboard, global_blackboard, IntentNode, FactNode
from core.engine.workers.base_worker import BaseWorker

logger = logging.getLogger("ai_asset_discovery.core.engine.dispatcher")


class AutonomousDispatcher:
    """
    Central scheduler that ticks continuously to manage the worker swarm,
    reclaim expired task leases, and provide fleet telemetry.
    """

    def __init__(
        self,
        blackboard: Optional[StigmergicBlackboard] = None,
        max_concurrency: int = 6,
        tick_interval_seconds: float = 0.5,
    ):
        self.blackboard = blackboard or global_blackboard
        self.max_concurrency = max_concurrency
        self.tick_interval_seconds = tick_interval_seconds
        self.workers: Dict[str, BaseWorker] = {}
        self.is_running = False
        self._dispatcher_task: Optional[asyncio.Task] = None
        self.start_time: float = 0.0

    def register_worker(self, worker: BaseWorker):
        """Register a specialized worker instance with the dispatcher."""
        self.workers[worker.worker_id] = worker
        logger.info(f"[DISPATCHER] Registered worker {worker.worker_id} for domains {worker.supported_domains}")

    def bootstrap_target(
        self,
        target_url: str,
        domain: str = "web",
        initial_intent_type: str = "EXPLORE_DOM",
        priority: float = 5.0,
        context: Optional[Dict[str, Any]] = None,
    ) -> IntentNode:
        """Seed a new target into the Fact-Intent Blackboard to trigger autonomous investigation."""
        logger.info(f"[DISPATCHER] Bootstrapping target {target_url} ({domain}:{initial_intent_type})")
        return self.blackboard.post_intent(
            domain=domain,
            intent_type=initial_intent_type,
            target_url=target_url,
            context=context or {},
            priority=priority,
        )

    async def _dispatcher_loop(self):
        """High-frequency scheduler loop managing leases and worker health."""
        self.is_running = True
        self.start_time = time.time()
        logger.info(f"[DISPATCHER] Swarm scheduler active. Concurrency cap: {self.max_concurrency}")

        # Start all registered workers
        for worker in self.workers.values():
            worker.start()

        while self.is_running:
            try:
                # 1. Clean up any expired or abandoned leases
                reclaimed = self.blackboard.reclaim_expired_leases()
                if reclaimed > 0:
                    logger.warning(f"[DISPATCHER] Reclaimed {reclaimed} abandoned intent leases")

                # 2. Check worker health and restart if any crashed unexpectedly
                for wid, worker in self.workers.items():
                    if worker.is_running and (worker._task is None or worker._task.done()):
                        if worker._task and worker._task.exception():
                            logger.error(f"[DISPATCHER] Worker {wid} crashed with: {worker._task.exception()}. Restarting...")
                        worker.start()

                await asyncio.sleep(self.tick_interval_seconds)

            except asyncio.CancelledError:
                logger.info("[DISPATCHER] Dispatcher cancelled.")
                break
            except Exception as e:
                logger.error(f"[DISPATCHER] Error in scheduler tick: {e}", exc_info=True)
                await asyncio.sleep(1.0)

        self.is_running = False

    def start(self) -> asyncio.Task:
        """Start the dispatcher background loop."""
        if self._dispatcher_task is None or self._dispatcher_task.done():
            self._dispatcher_task = asyncio.create_task(self._dispatcher_loop())
        return self._dispatcher_task

    async def stop(self):
        """Stop all workers and the central dispatcher."""
        self.is_running = False
        logger.info("[DISPATCHER] Shutting down worker swarm...")

        # Stop workers first
        stop_tasks = [w.stop() for w in self.workers.values()]
        if stop_tasks:
            await asyncio.gather(*stop_tasks, return_exceptions=True)

        # Stop dispatcher loop
        if self._dispatcher_task and not self._dispatcher_task.done():
            self._dispatcher_task.cancel()
            try:
                await self._dispatcher_task
            except asyncio.CancelledError:
                pass
        logger.info("[DISPATCHER] Swarm shutdown complete.")

    def get_telemetry(self) -> Dict[str, Any]:
        """Fetch real-time fleet telemetry for mission control."""
        active_workers = sum(1 for w in self.workers.values() if w.current_intent is not None)
        total_completed = sum(w.completed_tasks_count for w in self.workers.values())
        total_failed = sum(w.failed_tasks_count for w in self.workers.values())
        elapsed = time.time() - self.start_time if self.start_time > 0 else 0

        return {
            "uptime_seconds": round(elapsed, 1),
            "total_registered_workers": len(self.workers),
            "active_busy_workers": active_workers,
            "idle_workers": len(self.workers) - active_workers,
            "total_tasks_completed": total_completed,
            "total_tasks_failed": total_failed,
            "blackboard_stats": self.blackboard.get_graph_snapshot()["statistics"],
            "worker_details": [
                {
                    "worker_id": w.worker_id,
                    "supported_domains": w.supported_domains,
                    "is_busy": w.current_intent is not None,
                    "current_intent_id": w.current_intent.id if w.current_intent else None,
                    "current_target": w.current_intent.target_url if w.current_intent else None,
                    "completed_count": w.completed_tasks_count,
                    "failed_count": w.failed_tasks_count,
                }
                for w in self.workers.values()
            ],
        }
