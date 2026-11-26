"""
N-Astra Stigmergic Blackboard Engine (Inspired by Cairn & Pentest-Swarm-AI)
==========================================================================
Coordinates multi-domain autonomous agents and workers through a shared,
reactive Fact-Intent Directed Acyclic Graph (DAG) and stigmergic memory.
Workers coordinate solely by modifying the shared blackboard (stigmergy).
"""

import asyncio
import json
import logging
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.blackboard")


# ============================================================================
# Core Graph Primitives: Facts, Intents, Hints (Cairn Pattern)
# ============================================================================

class FactNode(BaseModel):
    """
    An immutable, verified empirical wire finding or discovered truth
    written back to the shared blackboard.
    """
    id: str = Field(default_factory=lambda: f"fact_{uuid.uuid4().hex[:8]}")
    domain: str = Field(..., description="Domain: web, api, ai_llm, cloud, network, host")
    fact_type: str = Field(..., description="Type: discovered_endpoint, valid_session, entity_instance, wire_transaction, ai_tool_detected, service_port, candidate_vulnerability")
    target_url: str = Field(..., description="Canonical target URL or host")
    data: Dict[str, Any] = Field(default_factory=dict, description="Arbitrary technical facts")
    discovered_by: str = Field(default="System", description="Worker or agent that discovered the fact")
    confidence: float = Field(default=1.0, description="Empirical confidence score (0.0 to 1.0)")
    source_intent_id: Optional[str] = Field(default=None, description="Intent that produced this fact")
    timestamp: float = Field(default_factory=time.time)


class IntentNode(BaseModel):
    """
    An actionable hypothesis, probe, or exploration goal awaiting
    execution by a specialized worker.
    """
    id: str = Field(default_factory=lambda: f"intent_{uuid.uuid4().hex[:8]}")
    domain: str = Field(..., description="Domain: web, api, ai_llm, cloud, network, host")
    intent_type: str = Field(..., description="Type: EXPLORE_DOM, INGEST_API_SPEC, PROBE_BOLA, PROMPT_INJECTION, SSRF_METADATA, VERIFY_ORACLE, LOLBIN_RECON")
    priority_score: float = Field(default=1.0, description="Pheromone priority weight (0.1 to 10.0)")
    target_url: str = Field(..., description="Target URL or host to act on")
    context: Dict[str, Any] = Field(default_factory=dict, description="Execution parameters and context")
    status: str = Field(default="pending", description="Status: pending, leased, completed, failed, dropped")
    lease_holder: Optional[str] = Field(default=None, description="Worker ID currently executing this intent")
    lease_expires_at: Optional[float] = Field(default=None, description="Unix timestamp when lease expires")
    retry_count: int = Field(default=0, description="Number of times this intent has been retried")
    max_retries: int = Field(default=3, description="Maximum retry attempts")
    supporting_fact_ids: List[str] = Field(default_factory=list, description="Facts that inspired this intent")
    error_message: Optional[str] = Field(default=None, description="Last error encountered if failed")
    created_at: float = Field(default_factory=time.time)
    completed_at: Optional[float] = None


class OperatorHint(BaseModel):
    """
    Dynamic human-in-the-loop steering cues or scope overrides
    injected at runtime without halting execution.
    """
    id: str = Field(default_factory=lambda: f"hint_{uuid.uuid4().hex[:8]}")
    directive: str = Field(..., description="Natural language or structured operator guidance")
    target_url: Optional[str] = Field(default=None, description="Optional target constraint")
    priority: float = Field(default=5.0, description="Priority weight (1.0 to 10.0)")
    consumed: bool = Field(default=False)
    created_at: float = Field(default_factory=time.time)


# ============================================================================
# Legacy Compatibility Item
# ============================================================================

class BlackboardItem(BaseModel):
    id: str = Field(default_factory=lambda: f"item_{int(time.time()*1000)}")
    topic: str = Field(..., description="Topic: asset, endpoint, secret, credential, finding, cve, port")
    producer_agent: str = Field(..., description="Agent name that posted the item")
    data: Dict[str, Any] = Field(default_factory=dict)
    weight: float = Field(default=1.0, description="Pheromone priority weight (0.1 to 10.0)")
    consumed_by: Set[str] = Field(default_factory=set)
    created_at: float = Field(default_factory=time.time)


# ============================================================================
# Stigmergic Blackboard
# ============================================================================

class StigmergicBlackboard:
    """
    Central Stigmergic Memory and Reactive Fact-Intent DAG Engine.
    Maintains authoritative state across Web, API, AI/LLM, Cloud, and Network workers.
    """

    def __init__(self):
        # Legacy topic storage for full backwards compatibility
        self._items: Dict[str, BlackboardItem] = {}
        self._topic_index: Dict[str, List[str]] = {}
        self._listeners: List[Callable[[Any], None]] = []

        # Next-Gen Fact-Intent DAG storage
        self._facts: Dict[str, FactNode] = {}
        self._intents: Dict[str, IntentNode] = {}
        self._hints: Dict[str, OperatorHint] = {}

        # Indices for sub-millisecond retrieval
        self._facts_by_target: Dict[str, List[str]] = {}
        self._facts_by_domain: Dict[str, List[str]] = {}
        self._intents_by_target: Dict[str, List[str]] = {}
        self._intents_by_domain: Dict[str, List[str]] = {}

    # ------------------------------------------------------------------------
    # Fact Management (Truth Store)
    # ------------------------------------------------------------------------

    def post_fact(
        self,
        domain: str,
        fact_type: str,
        target_url: str,
        data: Dict[str, Any],
        producer: str = "System",
        confidence: float = 1.0,
        source_intent_id: Optional[str] = None,
    ) -> FactNode:
        """Register an empirical truth discovered by a worker."""
        fact = FactNode(
            domain=domain,
            fact_type=fact_type,
            target_url=target_url,
            data=data,
            discovered_by=producer,
            confidence=confidence,
            source_intent_id=source_intent_id,
        )
        self._facts[fact.id] = fact

        # Update target and domain indices
        if target_url not in self._facts_by_target:
            self._facts_by_target[target_url] = []
        self._facts_by_target[target_url].append(fact.id)

        if domain not in self._facts_by_domain:
            self._facts_by_domain[domain] = []
        self._facts_by_domain[domain].append(fact.id)

        # Notify active listeners
        self._notify_listeners(fact)

        logger.info(f"[BLACKBOARD:FACT] [{producer}] ({domain}:{fact_type}) -> {target_url} [{fact.id}]")
        return fact

    def get_facts(
        self,
        domain: Optional[str] = None,
        fact_type: Optional[str] = None,
        target_url: Optional[str] = None,
    ) -> List[FactNode]:
        """Query facts filtered by domain, type, or target."""
        if target_url and target_url in self._facts_by_target:
            candidates = [self._facts[fid] for fid in self._facts_by_target[target_url] if fid in self._facts]
        elif domain and domain in self._facts_by_domain:
            candidates = [self._facts[fid] for fid in self._facts_by_domain[domain] if fid in self._facts]
        else:
            candidates = list(self._facts.values())

        results = []
        for f in candidates:
            if domain and f.domain != domain:
                continue
            if fact_type and f.fact_type != fact_type:
                continue
            if target_url and f.target_url != target_url:
                continue
            results.append(f)
        return results

    # ------------------------------------------------------------------------
    # Intent Management (Actionable Queue & Leases)
    # ------------------------------------------------------------------------

    def post_intent(
        self,
        domain: str,
        intent_type: str,
        target_url: str,
        context: Dict[str, Any],
        priority: float = 1.0,
        supporting_facts: Optional[List[str]] = None,
        max_retries: int = 3,
    ) -> IntentNode:
        """Register a new actionable exploration or audit task."""
        # Deduplication check: Avoid queuing duplicate pending/leased identical intents
        for existing in self._intents.values():
            if (
                existing.status in ("pending", "leased")
                and existing.target_url == target_url
                and existing.intent_type == intent_type
                and existing.context == context
            ):
                # Update priority if new pheromone weight is higher
                if priority > existing.priority_score:
                    existing.priority_score = priority
                return existing

        intent = IntentNode(
            domain=domain,
            intent_type=intent_type,
            target_url=target_url,
            context=context,
            priority_score=priority,
            supporting_fact_ids=supporting_facts or [],
            max_retries=max_retries,
        )
        self._intents[intent.id] = intent

        if target_url not in self._intents_by_target:
            self._intents_by_target[target_url] = []
        self._intents_by_target[target_url].append(intent.id)

        if domain not in self._intents_by_domain:
            self._intents_by_domain[domain] = []
        self._intents_by_domain[domain].append(intent.id)

        self._notify_listeners(intent)
        logger.debug(f"[BLACKBOARD:INTENT] Queued ({domain}:{intent_type}) [prio: {priority:.1f}] -> {target_url}")
        return intent

    def lease_next_intent(
        self,
        worker_id: str,
        domains: Optional[List[str]] = None,
        lease_duration_seconds: float = 60.0,
    ) -> Optional[IntentNode]:
        """
        Lease the highest-priority pending intent matching the worker's allowed domains.
        Guarantees atomic exclusive leasing.
        """
        self.reclaim_expired_leases()
        now = time.time()

        # Find eligible pending intents
        candidates = [
            i for i in self._intents.values()
            if i.status == "pending" and (domains is None or i.domain in domains)
        ]

        if not candidates:
            return None

        # Sort by pheromone priority descending, then FIFO by creation time
        candidates.sort(key=lambda x: (x.priority_score, -x.created_at), reverse=True)
        selected = candidates[0]

        selected.status = "leased"
        selected.lease_holder = worker_id
        selected.lease_expires_at = now + lease_duration_seconds

        logger.debug(f"[BLACKBOARD:LEASE] Intent {selected.id} ({selected.intent_type}) leased to {worker_id} for {lease_duration_seconds}s")
        return selected

    def heartbeat_lease(self, intent_id: str, worker_id: str, additional_seconds: float = 30.0) -> bool:
        """Extend lease for a long-running active worker."""
        intent = self._intents.get(intent_id)
        if intent and intent.status == "leased" and intent.lease_holder == worker_id:
            intent.lease_expires_at = time.time() + additional_seconds
            return True
        return False

    def complete_intent(
        self,
        intent_id: str,
        worker_id: str,
        resulting_facts: Optional[List[FactNode]] = None,
    ) -> bool:
        """Mark intent as successfully completed."""
        intent = self._intents.get(intent_id)
        if intent and intent.status == "leased" and intent.lease_holder == worker_id:
            intent.status = "completed"
            intent.completed_at = time.time()
            intent.lease_holder = None
            intent.lease_expires_at = None
            logger.info(f"[BLACKBOARD:DONE] Intent {intent.id} ({intent.intent_type}) completed by {worker_id}")
            return True
        return False

    def fail_intent(
        self,
        intent_id: str,
        worker_id: str,
        error_msg: str,
        requeue: bool = True,
    ) -> bool:
        """Handle intent failure; requeue if retry budget remains."""
        intent = self._intents.get(intent_id)
        if not intent:
            return False

        intent.error_message = error_msg
        intent.retry_count += 1
        intent.lease_holder = None
        intent.lease_expires_at = None

        if requeue and intent.retry_count < intent.max_retries:
            intent.status = "pending"
            intent.priority_score = max(0.1, intent.priority_score * 0.8)  # Mild decay
            logger.warning(f"[BLACKBOARD:RETRY] Intent {intent.id} failed ({error_msg}). Retrying ({intent.retry_count}/{intent.max_retries})")
        else:
            intent.status = "failed"
            logger.error(f"[BLACKBOARD:FAIL] Intent {intent.id} permanently failed: {error_msg}")
        return True

    def reclaim_expired_leases(self) -> int:
        """Check for and reclaim expired worker leases back into pending status."""
        now = time.time()
        reclaimed = 0
        for intent in self._intents.values():
            if intent.status == "leased" and intent.lease_expires_at and intent.lease_expires_at < now:
                logger.warning(f"[BLACKBOARD:TIMEOUT] Reclaiming expired lease on {intent.id} from worker {intent.lease_holder}")
                intent.status = "pending"
                intent.lease_holder = None
                intent.lease_expires_at = None
                intent.retry_count += 1
                reclaimed += 1
        return reclaimed

    def get_intents(
        self,
        domain: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[IntentNode]:
        """Fetch all intents filtered by domain or status."""
        results = []
        for i in self._intents.values():
            if domain and i.domain != domain:
                continue
            if status and i.status != status:
                continue
            results.append(i)
        return results

    # ------------------------------------------------------------------------
    # Operator Hints (Human Steering)
    # ------------------------------------------------------------------------

    def post_hint(self, directive: str, target_url: Optional[str] = None, priority: float = 5.0) -> OperatorHint:
        """Inject human steering into the blackboard."""
        hint = OperatorHint(directive=directive, target_url=target_url, priority=priority)
        self._hints[hint.id] = hint
        self._notify_listeners(hint)
        logger.info(f"[BLACKBOARD:HINT] Human directive injected: {directive}")
        return hint

    def get_unconsumed_hints(self, target_url: Optional[str] = None) -> List[OperatorHint]:
        """Fetch unconsumed operator hints."""
        results = []
        for h in self._hints.values():
            if not h.consumed:
                if target_url is None or h.target_url is None or h.target_url == target_url:
                    results.append(h)
        results.sort(key=lambda x: x.priority, reverse=True)
        return results

    def mark_hint_consumed(self, hint_id: str):
        hint = self._hints.get(hint_id)
        if hint:
            hint.consumed = True

    # ------------------------------------------------------------------------
    # Telemetry & Graph Snapshot (For Web Console & Cytoscape)
    # ------------------------------------------------------------------------

    def get_graph_snapshot(self) -> Dict[str, Any]:
        """
        Generate complete graph topology for real-time visualization:
        Returns nodes (targets, endpoints, entities, findings) and edges (transitions).
        """
        nodes = []
        edges = []

        # Target nodes
        seen_targets = set()
        for f in self._facts.values():
            if f.target_url and f.target_url not in seen_targets:
                seen_targets.add(f.target_url)
                nodes.append({
                    "id": f.target_url,
                    "label": f.target_url,
                    "type": "target",
                    "domain": f.domain,
                })

        # Fact nodes
        for f in self._facts.values():
            nodes.append({
                "id": f.id,
                "label": f"{f.domain}:{f.fact_type}",
                "type": "fact",
                "domain": f.domain,
                "data": f.data,
            })
            if f.target_url:
                edges.append({
                    "source": f.target_url,
                    "target": f.id,
                    "relation": "has_fact",
                })

        # Open Intents
        for i in self._intents.values():
            if i.status in ("pending", "leased"):
                nodes.append({
                    "id": i.id,
                    "label": f"INTENT:{i.intent_type}",
                    "type": "intent",
                    "domain": i.domain,
                    "status": i.status,
                    "priority": i.priority_score,
                })
                if i.target_url:
                    edges.append({
                        "source": i.target_url,
                        "target": i.id,
                        "relation": "has_intent",
                    })

        return {
            "statistics": {
                "total_facts": len(self._facts),
                "total_intents": len(self._intents),
                "pending_intents": sum(1 for i in self._intents.values() if i.status == "pending"),
                "leased_intents": sum(1 for i in self._intents.values() if i.status == "leased"),
                "completed_intents": sum(1 for i in self._intents.values() if i.status == "completed"),
                "total_hints": len(self._hints),
            },
            "nodes": nodes,
            "edges": edges,
        }

    # ------------------------------------------------------------------------
    # Legacy Stigmergic Blackboard Compatibility Methods
    # ------------------------------------------------------------------------

    def post(self, topic: str, data: Dict[str, Any], producer: str = "System", weight: float = 1.0) -> BlackboardItem:
        """Legacy post method for existing agents."""
        item = BlackboardItem(
            topic=topic,
            producer_agent=producer,
            data=data,
            weight=weight,
        )
        self._items[item.id] = item
        if topic not in self._topic_index:
            self._topic_index[topic] = []
        self._topic_index[topic].append(item.id)

        # Notify listeners
        self._notify_listeners(item)

        logger.debug(f"[BLACKBOARD:LEGACY] [{producer}] posted to '{topic}' (weight: {weight})")
        return item

    def get_unconsumed_by(self, agent_name: str, topic: Optional[str] = None) -> List[BlackboardItem]:
        """Fetch legacy items not yet processed by a specific agent, sorted by weight descending."""
        item_ids = self._topic_index.get(topic, []) if topic else list(self._items.keys())
        results = []
        for iid in item_ids:
            item = self._items.get(iid)
            if item and agent_name not in item.consumed_by:
                results.append(item)
        results.sort(key=lambda x: x.weight, reverse=True)
        return results

    def mark_consumed(self, item_id: str, agent_name: str):
        item = self._items.get(item_id)
        if item:
            item.consumed_by.add(agent_name)

    def register_listener(self, callback: Callable[[Any], None]):
        self._listeners.append(callback)

    def get_all_by_topic(self, topic: str) -> List[Dict[str, Any]]:
        item_ids = self._topic_index.get(topic, [])
        return [self._items[iid].data for iid in item_ids if iid in self._items]

    def _notify_listeners(self, item: Any):
        for cb in self._listeners:
            try:
                cb(item)
            except Exception as e:
                logger.error(f"Blackboard listener error: {e}")

    def clear(self):
        self._items.clear()
        self._topic_index.clear()
        self._facts.clear()
        self._intents.clear()
        self._hints.clear()
        self._facts_by_target.clear()
        self._facts_by_domain.clear()
        self._intents_by_target.clear()
        self._intents_by_domain.clear()


# Global Blackboard Instance
global_blackboard = StigmergicBlackboard()
