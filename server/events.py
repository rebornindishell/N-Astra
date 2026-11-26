import asyncio
import json
import logging
import time
from typing import Dict, List, Any, Callable, Optional

logger = logging.getLogger("ai_asset_discovery.server.events")


class EventStreamManager:
    """
    Real-time event broadcasting system for agent thoughts, tool execution logs,
    and asset discovery notifications. Supports SSE (Server-Sent Events) and WebSocket clients.
    """

    def __init__(self):
        self._subscribers: List[asyncio.Queue] = []
        self._history: List[Dict[str, Any]] = []
        self._max_history = 500

    def emit(self, event_type: str, data: Dict[str, Any], agent_name: str = "System"):
        """Emit an event to all connected listeners."""
        payload = {
            "id": f"evt_{int(time.time() * 1000)}",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "agent": agent_name,
            "type": event_type,
            "data": data,
        }
        self._history.append(payload)
        if len(self._history) > self._max_history:
            self._history.pop(0)

        # Real-time console output for CLI users and multi-lane worker observability
        if event_type == "terminal_log" and "line" in data:
            print(data["line"], flush=True)
        elif event_type == "worker_status":
            w_name = data.get("worker_name", "Worker")
            prog = data.get("progress", 0)
            tot = data.get("total", 0)
            act = data.get("current_action", "")
            finds = data.get("findings", 0)
            print(f"\x1b[36m[*] [{w_name}] [{prog}/{tot}] (Hits: {finds}) -> {act}\x1b[0m", flush=True)

        # Notify active queue subscribers
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(payload)
            except Exception:
                pass

    def subscribe(self) -> asyncio.Queue:
        """Subscribe a new client queue to the event stream."""
        queue = asyncio.Queue()
        self._subscribers.append(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue):
        """Unsubscribe a client queue."""
        if queue in self._subscribers:
            self._subscribers.remove(queue)

    def get_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._history[-limit:]

    def clear(self):
        self._history.clear()


# Global singleton event bus
event_bus = EventStreamManager()
