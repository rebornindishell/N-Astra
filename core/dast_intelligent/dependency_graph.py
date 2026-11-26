"""
core/dast_intelligent/dependency_graph.py

Microsoft RESTler-Style Operation Dependency Graph (ODG) and Dynamic Entity Store.
Features:
- Producer-consumer dependency detection (e.g., POST /orders -> id -> DELETE /orders/{id})
- Dynamic runtime entity harvesting
- Automatic cleanup / teardown of synthetic test entities
- Path template substitution with live entity IDs
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.dependency_graph")


class SyntheticEntity:
    """Represents a dynamically created synthetic entity in the target application."""

    def __init__(
        self,
        resource_type: str,
        entity_id: str,
        teardown_method: str = "DELETE",
        teardown_url: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
    ):
        self.resource_type = resource_type
        self.entity_id = str(entity_id)
        self.teardown_method = teardown_method.upper()
        self.teardown_url = teardown_url
        self.auth_headers = auth_headers or {}


class DASTEntityStore:
    """Manages synthetic test entity lifecycles to prevent test-data pollution."""

    def __init__(self):
        self._entities: Dict[str, List[SyntheticEntity]] = {}

    def register(self, entity: SyntheticEntity) -> None:
        """Register a newly harvested or created entity."""
        res_key = entity.resource_type.lower()
        if res_key not in self._entities:
            self._entities[res_key] = []
        self._entities[res_key].append(entity)
        logger.debug(f"[DASTEntityStore] Registered entity: {res_key} -> {entity.entity_id}")

    def get_latest_id(self, resource_type: str) -> Optional[str]:
        """Retrieve the most recently registered ID for a resource type."""
        res_key = resource_type.lower()
        ents = self._entities.get(res_key, [])
        return ents[-1].entity_id if ents else None

    def get_all(self, resource_type: str) -> List[str]:
        """Retrieve all active IDs for a resource type."""
        res_key = resource_type.lower()
        return [e.entity_id for e in self._entities.get(res_key, [])]

    def teardown_all(self, session: Optional[Any] = None) -> int:
        """
        Executes teardown HTTP requests (typically DELETE) for all registered synthetic entities.
        Returns count of successfully cleaned entities.
        """
        cleaned = 0
        import requests

        active_sess = session or requests.Session()
        for res_type, ent_list in list(self._entities.items()):
            for ent in reversed(ent_list):
                if ent.teardown_url and ent.teardown_method:
                    try:
                        resp = active_sess.request(
                            method=ent.teardown_method,
                            url=ent.teardown_url,
                            headers=ent.auth_headers,
                            timeout=5,
                        )
                        if resp.status_code in (200, 204, 404):
                            cleaned += 1
                    except Exception as clean_err:
                        logger.debug(f"[DASTEntityStore] Teardown error for {ent.teardown_url}: {clean_err}")
        self._entities.clear()
        if cleaned > 0:
            logger.info(f"[DASTEntityStore] Cleaned up {cleaned} synthetic test entities.")
        return cleaned


class DASTDependencyGraph:
    """
    Constructs and queries the RESTler Operation Dependency Graph.
    Connects producer operations (POST /orders) with consumer operations (GET/PUT/DELETE /orders/{id}).
    """

    def __init__(self, entity_store: Optional[DASTEntityStore] = None):
        self.entity_store = entity_store or DASTEntityStore()
        self.producers: Dict[str, Dict[str, Any]] = {}  # resource_name -> {method, url, body_template}
        self.teardowns: Dict[str, str] = {}  # resource_name -> teardown url template

    def register_operation(self, method: str, url: str, path_template: Optional[str] = None, body_template: Optional[Any] = None) -> None:
        """Analyze and register an operation in the dependency graph."""
        method_u = method.upper()
        norm_path = path_template or urlparse(url).path

        # 1. Producer Detection (POST to collection endpoint)
        # e.g., POST /api/orders or POST /api/users
        if method_u == "POST" and not re.search(r"\{[a-zA-Z0-9_-]+\}", norm_path):
            segs = [s for s in norm_path.strip("/").split("/") if s]
            if segs:
                res_name = segs[-1].lower()
                self.producers[res_name] = {
                    "method": "POST",
                    "url": url,
                    "body_template": body_template or {},
                }
                logger.debug(f"[DASTDependencyGraph] Registered producer for '{res_name}': POST {url}")

        # 2. Teardown Detection (DELETE to singleton endpoint)
        # e.g., DELETE /api/orders/{id}
        if method_u == "DELETE" and re.search(r"\{[a-zA-Z0-9_-]+\}", norm_path):
            segs = [s for s in norm_path.strip("/").split("/") if s]
            if len(segs) >= 2:
                res_name = segs[-2].lower()
                self.teardowns[res_name] = url
                logger.debug(f"[DASTDependencyGraph] Registered teardown for '{res_name}': DELETE {url}")

    def resolve_path_template(
        self,
        url_with_template: str,
        session: Optional[Any] = None,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[str, Optional[str]]:
        """
        Replaces path template parameters (e.g., {id}, {order_id}) with live harvested entity IDs.
        If no ID is available in the entity store, attempts to invoke the registered producer to create one.
        Returns: (resolved_url, used_entity_id)
        """
        matches = re.findall(r"\{([a-zA-Z0-9_-]+)\}", url_with_template)
        if not matches:
            return url_with_template, None

        parsed = urlparse(url_with_template)
        segs = [s for s in parsed.path.strip("/").split("/") if s]

        resolved_url = url_with_template
        last_id = None

        for match_param in matches:
            # Determine resource name from preceding path segment
            res_name = None
            for i, seg in enumerate(segs):
                if f"{{{match_param}}}" in seg and i > 0:
                    res_name = segs[i - 1].lower()
                    break

            if not res_name:
                res_name = match_param.replace("_id", "").replace("id", "").lower() or "item"

            # 1. Check if we already have an entity in the store
            cached_id = self.entity_store.get_latest_id(res_name)
            if cached_id:
                resolved_url = resolved_url.replace(f"{{{match_param}}}", str(cached_id))
                last_id = cached_id
                continue

            # 2. If producer is available, invoke it to harvest an ID dynamically
            if res_name in self.producers and session:
                prod = self.producers[res_name]
                try:
                    import requests
                    resp = session.request(
                        method=prod["method"],
                        url=prod["url"],
                        json=prod["body_template"] if prod["body_template"] else {"name": "dast_test"},
                        headers=auth_headers or {},
                        timeout=5,
                    )
                    if resp.status_code in (200, 201):
                        data = resp.json() if "application/json" in resp.headers.get("Content-Type", "") else {}
                        # Extract harvested ID
                        harvested_id = (
                            data.get("id")
                            or data.get("_id")
                            or data.get(f"{res_name}_id")
                            or (data.get("data", {}).get("id") if isinstance(data.get("data"), dict) else None)
                        )
                        if harvested_id:
                            teardown_tmpl = self.teardowns.get(res_name)
                            teardown_u = teardown_tmpl.replace(f"{{{match_param}}}", str(harvested_id)) if teardown_tmpl else None
                            self.entity_store.register(
                                SyntheticEntity(
                                    resource_type=res_name,
                                    entity_id=str(harvested_id),
                                    teardown_url=teardown_u,
                                    auth_headers=auth_headers,
                                )
                            )
                            resolved_url = resolved_url.replace(f"{{{match_param}}}", str(harvested_id))
                            last_id = str(harvested_id)
                            continue
                except Exception as prod_err:
                    logger.debug(f"[DASTDependencyGraph] Producer invocation error for {res_name}: {prod_err}")

            # 3. Fallback: use realistic scalar boundary
            fallback_id = "1"
            resolved_url = resolved_url.replace(f"{{{match_param}}}", fallback_id)
            last_id = fallback_id

        return resolved_url, last_id

