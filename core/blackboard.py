import asyncio
import json
import logging
import time
from typing import Dict, List, Any, Optional, Set, Callable
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.blackboard")


class BlackboardItem(BaseModel):
    id: str = Field(default_factory=lambda: f"item_{int(time.time()*1000)}")
    topic: str = Field(..., description="Topic: asset, endpoint, secret, credential, finding, cve, port")
    producer_agent: str = Field(..., description="Agent name that posted the item")
    data: Dict[str, Any] = Field(default_factory=dict)
    weight: float = Field(default=1.0, description="Pheromone priority weight (0.1 to 10.0)")
    consumed_by: Set[str] = Field(default_factory=set)
    created_at: float = Field(default_factory=time.time)


class StigmergicBlackboard:
    """
    Shared Stigmergic Memory (inspired by Pentest-Swarm-AI).
    Allows multi-domain agents (EASM, Burp, Browser, Nessus Validator, OAST)
    to asynchronously post findings and react to state changes based on pheromone priority.
    """

    def __init__(self):
        self._items: Dict[str, BlackboardItem] = {}
        self._topic_index: Dict[str, List[str]] = {}
        self._listeners: List[Callable[[BlackboardItem], None]] = []

    def post(self, topic: str, data: Dict[str, Any], producer: str = "System", weight: float = 1.0) -> BlackboardItem:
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
        for cb in self._listeners:
            try:
                cb(item)
            except Exception as e:
                logger.error(f"Blackboard listener error: {e}")

        logger.debug(f"[BLACKBOARD] [{producer}] posted to '{topic}' (weight: {weight})")
        return item

    def get_unconsumed_by(self, agent_name: str, topic: Optional[str] = None) -> List[BlackboardItem]:
        """Fetch items not yet processed by a specific agent, sorted by weight descending."""
        item_ids = self._topic_index.get(topic, []) if topic else list(self._items.keys())
        results = []
        for iid in item_ids:
            item = self._items.get(iid)
            if item and agent_name not in item.consumed_by:
                results.append(item)
        
        # Sort by pheromone weight descending
        results.sort(key=lambda x: x.weight, reverse=True)
        return results

    def mark_consumed(self, item_id: str, agent_name: str):
        item = self._items.get(item_id)
        if item:
            item.consumed_by.add(agent_name)

    def register_listener(self, callback: Callable[[BlackboardItem], None]):
        self._listeners.append(callback)

    def get_all_by_topic(self, topic: str) -> List[Dict[str, Any]]:
        item_ids = self._topic_index.get(topic, [])
        return [self._items[iid].data for iid in item_ids if iid in self._items]

    def clear(self):
        self._items.clear()
        self._topic_index.clear()


# Global Blackboard Instance
global_blackboard = StigmergicBlackboard()
