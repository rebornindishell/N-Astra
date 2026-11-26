"""
Reachability & Precondition Synthesis Engine (DARPA SHERPA & Theori Branch-Flipper Pattern).
Automatically resolves prerequisite multi-step workflow dependencies (e.g. authentication,
CSRF nonces, entity creation, sequential workflow states) so deep business logic can be tested
without artificial 401/403 or empty-cart rejections.
"""

import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.reachability")


class ReachabilityEngine:
    """
    Graph-guided workflow precondition resolver and producer-consumer synthesizer.
    """

    @classmethod
    def find_producer_operations(
        cls,
        target_path: str,
        world_model: Any,
        is_unseeded: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Queries the World Model graph to identify producer operations capable of satisfying
        preconditions for target_path (e.g. creating resources or populating collections).
        Target-agnostic: matches on REST entity path segment overlap (e.g. /basket/1 -> /api/BasketItems)
        and detects database initialization/bootstrap operations when target state is unseeded.
        """
        producers = []
        if not world_model or not hasattr(world_model, "graph"):
            return producers

        norm_path = target_path.strip().lower()
        path_segments = [s for s in norm_path.split("/") if s and not s.isdigit() and len(s) > 2]
        COMMON_API_PREFIXES = {
            "api", "rest", "v1", "v2", "v3", "v4", "app", "web", "service",
            "services", "endpoint", "endpoints", "public", "private", "internal"
        }
        filtered_target_segs = [s for s in path_segments if s not in COMMON_API_PREFIXES]

        TRANSPORT_OR_METADATA_PATTERNS = (
            "/socket.io", "/sockjs", "/ws", "/signalr", "/webpack",
            "/hot-update", "/telemetry", "/analytics", "/metrics", "/events"
        )

        for node_id, data in world_model.graph.nodes(data=True):
            if data.get("node_type") != "HTTPOperation":
                continue

            op_method = (data.get("method") or "").upper()
            op_path = (data.get("raw_path") or data.get("canonical_path") or "").lower()

            # Guard: Ignore background transport protocols and telemetry endpoints
            if any(t in op_path for t in TRANSPORT_OR_METADATA_PATTERNS):
                continue

            op_segments = [s for s in op_path.split("/") if s and not s.isdigit() and len(s) > 2]
            filtered_op_segs = [s for s in op_segments if s not in COMMON_API_PREFIXES]

            # Case A: Unseeded target state -> match graph initializers or parameterless creator operations (AGENTS.md Section 5.3)
            if is_unseeded and (data.get("is_initializer") or (op_method in ("POST", "PUT") and not any(c in op_path for c in ("{", ":", "?")))):
                # If target has entity segments, verify initializer/creator relates to target domain entity
                if data.get("is_initializer") or (filtered_target_segs and filtered_op_segs and any((seg == op_seg or seg in op_seg or op_seg in seg) for seg in filtered_target_segs for op_seg in filtered_op_segs)):
                    producers.append({
                        "method": op_method or "POST",
                        "url": data.get("raw_url") or "",
                        "path": data.get("raw_path") or op_path,
                        "sample_body": data.get("sample_body") or {},
                        "source": "bootstrap_initializer",
                    })
                    continue

            # Case B: Entity creation producers (typically POST, PUT)
            if op_method in ("POST", "PUT"):
                # Entity segment correlation: match on true business entity names (e.g. 'basket' in 'basketitems')
                has_correlation = False
                if filtered_target_segs and filtered_op_segs:
                    has_correlation = any(
                        (seg == op_seg or seg in op_seg or op_seg in seg)
                        for seg in filtered_target_segs
                        for op_seg in filtered_op_segs
                    )
                if has_correlation:
                    producers.append({
                        "method": op_method,
                        "url": data.get("raw_url") or "",
                        "path": data.get("raw_path") or op_path,
                        "sample_body": data.get("sample_body") or {},
                        "source": data.get("source") or "world_model",
                    })

        return producers

    @classmethod
    def execute_precondition_workflow(
        cls,
        producer: Dict[str, Any],
        scalpel: Any,
        session_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Executes a benign producer operation through Scalpel to satisfy the prerequisite state.
        Extracts resulting cookies, tokens, or created entity IDs and registers them into EntityStore.
        """
        method = producer.get("method", "POST")
        url = producer.get("url") or ""
        sample_body = producer.get("sample_body") or {}
        
        req_data = json.dumps(sample_body) if isinstance(sample_body, dict) and sample_body else None
        headers = dict(session_headers or {})
        if req_data:
            headers["Content-Type"] = "application/json"

        logger.info(f"[ReachabilityEngine 🔗 Precondition Satisfier] Executing producer {method} {url}")
        status, body = scalpel.send_probe(url, method=method, headers=headers, data=req_data)

        extracted_context: Dict[str, Any] = {
            "status": status,
            "success": status in (200, 201, 204),
            "cookies": scalpel.last_probe_headers.get("set-cookie", ""),
            "created_id": None,
            "created_entities": {},
        }

        # Automatically harvest newly produced entities into WorldModel EntityStore
        if scalpel and hasattr(scalpel, "world_model") and scalpel.world_model:
            wm = scalpel.world_model
            if hasattr(wm, "entity_store") and wm.entity_store and 200 <= status < 400 and body:
                owner_val = getattr(scalpel, "active_identity", "active_user")
                if not isinstance(owner_val, str):
                    owner_val = "active_user"
                harvested = wm.entity_store.harvest_from_response(
                    response_body=body,
                    source_op=url,
                    owner=owner_val,
                    status_code=status,
                )
                for rec in harvested:
                    extracted_context["created_entities"][rec.name] = rec.value
                    if not extracted_context["created_id"] and ("id" in rec.name.lower() or rec.name.endswith("_id")):
                        extracted_context["created_id"] = str(rec.value)

        # Fallback JSON parsing for top-level ID/token keys if EntityStore not active
        if not extracted_context["created_id"] and body and body.strip().startswith("{"):
            try:
                resp_json = json.loads(body)
                if isinstance(resp_json, dict):
                    c_id = resp_json.get("id") or resp_json.get("data", {}).get("id") or resp_json.get("_id") or resp_json.get("token")
                    if c_id:
                        extracted_context["created_id"] = str(c_id)
            except Exception:
                pass

        return extracted_context
