"""
core/proxy_sync.py

Live Burp Proxy Synchronization Daemon.
Continuously or periodically polls Burp Suite Proxy HTTP history via Burp MCP,
normalizes captured wire traffic using BurpAdapter, deduplicates static resources,
and ingests active REST, GraphQL, and authenticated API endpoints into the World Model.
"""

import logging
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from core.burp_adapter import BurpAdapter, NormalizedRequest, NormalizedResponse
from services.burp_mcp_client import BurpMCPClient, burp_mcp_client

logger = logging.getLogger("ai_asset_discovery.core.proxy_sync")

# File extensions to ignore to keep the World Model focused on dynamic API endpoints
STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".map",
    ".mp4", ".mp3", ".wav", ".pdf",
    ".js", ".mjs", ".cjs", ".wasm",
)


class BurpProxySync:
    """
    Synchronizes Burp Suite proxy history with the platform's active investigation state.
    """

    def __init__(self, mcp_client: Optional[BurpMCPClient] = None, scope_host: Optional[str] = None):
        self.mcp_client = mcp_client or burp_mcp_client
        self.scope_host = (scope_host or "").lower()
        self.seen_signatures: Set[str] = set()

    def sync_proxy_traffic(
        self,
        count: int = 50,
        regex_filter: str = "",
    ) -> List[Tuple[NormalizedRequest, NormalizedResponse]]:
        """
        Polls Burp Suite's proxy history, normalizes traffic, filters static assets,
        and returns new unique (NormalizedRequest, NormalizedResponse) pairs.
        """
        if not self.mcp_client.is_available():
            logger.debug("[ProxySync] Burp MCP is not active on port 9876. Skipping sync.")
            return []

        flt = regex_filter or self.scope_host
        raw_items = self.mcp_client.get_proxy_history(regex_filter=flt, count=count)

        new_traffic: List[Tuple[NormalizedRequest, NormalizedResponse]] = []

        for req, resp in raw_items:
            path_clean = req.path.split("?")[0].lower()
            if path_clean.endswith(STATIC_EXTENSIONS):
                continue

            # Scope enforcement
            if self.scope_host and self.scope_host not in req.host.lower() and self.scope_host not in req.url.lower():
                continue

            # Unique interaction signature (Method + clean path + param keys + status)
            param_keys = sorted([p[0] for p in req.get_all_parameter_names()])
            sig = f"{req.method.upper()}:{path_clean}:{','.join(param_keys)}:{resp.status_code}"

            if sig in self.seen_signatures:
                continue

            self.seen_signatures.add(sig)
            new_traffic.append((req, resp))

        logger.info(
            "[ProxySync] Synced %d new dynamic API interactions from Burp Proxy (Total unique seen: %d)",
            len(new_traffic),
            len(self.seen_signatures),
        )
        return new_traffic

    def ingest_into_world_model(
        self,
        world_model: Any,
        count: int = 50,
        regex_filter: str = "",
    ) -> int:
        """
        Ingests newly discovered proxy endpoints and parameter locations into the World Model.
        """
        new_items = self.sync_proxy_traffic(count=count, regex_filter=regex_filter)
        ingested_count = 0

        for req, resp in new_items:
            try:
                op_data = {
                    "method": req.method,
                    "url": req.url,
                    "path": req.path,
                    "headers": req.headers,
                    "query_params": req.query_params,
                    "body_params": req.form_params or (req.json_body if isinstance(req.json_body, dict) else {}),
                    "raw_body": req.body_raw,
                    "status_code": resp.status_code,
                    "response_headers": resp.headers,
                    "body_sample": resp.body[:1000] if resp.body else "",
                    "source": "burp_proxy_sync",
                }
                if hasattr(world_model, "record_observed_interaction"):
                    world_model.record_observed_interaction(req=req, resp=resp)
                    ingested_count += 1
                elif hasattr(world_model, "add_endpoint"):
                    world_model.add_endpoint(req.url, method=req.method)
                    ingested_count += 1
            except Exception as e:
                logger.debug("[ProxySync] World model ingestion notice: %s", e)

        return ingested_count
