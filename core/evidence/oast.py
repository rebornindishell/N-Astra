import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger("ai_asset_discovery.core.evidence.oast")


@dataclass
class OASTEvent:
    token: str
    protocol: str  # "dns", "http", "https", "ldap"
    source_ip: str
    timestamp: float = field(default_factory=time.time)
    raw_data: Dict[str, Any] = field(default_factory=dict)


class OASTCorrelator:
    """Correlates out-of-band server interactions with injected canary tokens."""

    def __init__(self):
        self._events: Dict[str, List[OASTEvent]] = {}

    def register_event(self, token: str, protocol: str, source_ip: str, raw_data: Optional[Dict[str, Any]] = None) -> None:
        if token not in self._events:
            self._events[token] = []
        self._events[token].append(
            OASTEvent(
                token=token,
                protocol=protocol,
                source_ip=source_ip,
                raw_data=raw_data or {},
            )
        )

    def get_events(self, token: str) -> List[OASTEvent]:
        return self._events.get(token, [])

    def has_interaction(self, token: str) -> bool:
        return len(self._events.get(token, [])) > 0


# Singleton instance
oast_correlator = OASTCorrelator()
