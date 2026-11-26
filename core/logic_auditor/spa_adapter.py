import logging
from typing import Dict, List, Any, Optional
from .world_model import ApplicationWorldModel
from .normalizer import EndpointNormalizer

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.spa_adapter")


class SPAObservationAdapter:
    """
    Adapter between SPACrawler and ApplicationWorldModel.
    Consumes SPACrawlResult and populates the World Model without modifying core/spa_crawler.py.
    Guarantees:
    - DISCOVERED != EXECUTED distinction
    - UI routes (e.g. /#/profile) preserved as UIRoute nodes
    - API endpoints (e.g. GET /api/v1/resource/1) preserved as HTTPOperation nodes (never page.goto() targets)
    - Sourcemap findings tagged with provenance='sourcemap'
    - Captured transactions ingested with full preserved fidelity
    """

    def __init__(self, world_model: ApplicationWorldModel):
        self.world_model = world_model
        self.normalizer = EndpointNormalizer()

    def ingest_crawl_result(self, crawl_result: Any) -> Dict[str, int]:
        """
        Ingests a SPACrawlResult object (or dictionary representation) into the World Model.
        Returns counts of ingested entities.
        """
        # Support Pydantic, dataclass, and dict
        import dataclasses
        if hasattr(crawl_result, "model_dump"):
            data = crawl_result.model_dump()
        elif hasattr(crawl_result, "dict"):
            data = crawl_result.dict()
        elif dataclasses.is_dataclass(crawl_result):
            data = dataclasses.asdict(crawl_result)
        elif isinstance(crawl_result, dict):
            data = crawl_result
        elif hasattr(crawl_result, "__dict__"):
            data = vars(crawl_result)
        else:
            logger.warning("[SPAObservationAdapter] Unrecognized crawl result format.")
            return {"routes": 0, "api_endpoints": 0, "forms": 0, "transactions": 0}

        counts = {
            "routes": 0,
            "api_endpoints": 0,
            "forms": 0,
            "transactions": 0,
            "sourcemap_findings": 0,
        }

        # 1. Ingest Discovered UI Routes
        discovered_routes = data.get("discovered_routes") or []
        for r in discovered_routes:
            if not r or r in ("#", "javascript:void(0)", "javascript:;"):
                continue
            self.world_model.add_ui_route(
                route_or_url=r,
                discovered=True,
                visited=False,
                source="spa_crawler",
                provenance="observed",
            )
            counts["routes"] += 1

        # 2. Ingest Discovered API Endpoints (pure operations, NOT navigation targets)
        api_endpoints = data.get("api_endpoints") or []
        for ep_info in api_endpoints:
            if isinstance(ep_info, dict):
                method = ep_info.get("method", "GET")
                endpoint = ep_info.get("endpoint") or ep_info.get("url") or ""
            elif isinstance(ep_info, str):
                method = "GET"
                endpoint = ep_info
            else:
                continue

            if endpoint:
                self.world_model.add_http_operation(
                    method=method,
                    raw_url=endpoint,
                    discovered=True,
                    executed=False,
                    source="spa_crawler",
                    provenance="spa_crawled",
                )
                counts["api_endpoints"] += 1

        # 3. Ingest Detected Forms
        forms = data.get("forms_detected") or []
        for f in forms:
            action = f.get("action") or "/"
            method = (f.get("method") or "POST").upper()
            form_id = f"form_{method}_{action}"
            
            # Register form action as UIAction in World Model
            self.world_model.add_ui_action(
                action_id=form_id,
                role="form",
                label=f"Form Submit: {action}",
                action_type="form_submit",
                associated_ui_route=action if not EndpointNormalizer.is_api_endpoint(action) else None,
            )
            
            # Construct sample form body from discovered inputs
            sample_form_body = {}
            for inp in f.get("inputs", []):
                p_name = inp.get("name") or inp.get("id")
                if p_name:
                    p_val = inp.get("value") or ("test_identity@lab.local" if "email" in p_name.lower() else ("synthetic_auth_token" if "password" in p_name.lower() else "sample_input"))
                    sample_form_body[p_name] = p_val

            # Register underlying HTTPOperation
            op_id = self.world_model.add_http_operation(
                method=method,
                raw_url=action,
                discovered=True,
                executed=False,
                source="spa_crawler",
                provenance="form_analysis",
                sample_body=sample_form_body,
            )

            # Register form inputs as parameters
            for inp in f.get("inputs", []):
                p_name = inp.get("name") or inp.get("id")
                if p_name:
                    p_node = f"param:{op_id}:{p_name}"
                    if p_node not in self.world_model.graph:
                        self.world_model.graph.add_node(
                            p_node,
                            node_type="Parameter",
                            name=p_name,
                            param_type="body" if method != "GET" else "query",
                            sample_value=inp.get("type", "text"),
                        )
                        self.world_model.graph.add_edge(op_id, p_node, relationship="HAS_PARAMETER")

            counts["forms"] += 1

        # 4. Ingest Captured Network Transactions
        transactions = data.get("captured_transactions") or []
        for tx in transactions:
            self.world_model.ingest_observation(
                raw_tx=tx,
                source="spa_crawler",
                provenance="observed",
                identity_id="anonymous",
            )
            counts["transactions"] += 1

        # 5. Ingest Sourcemap Findings (distinct provenance='sourcemap', executed=False)
        sm_findings = data.get("sourcemap_findings") or []
        for sm in sm_findings:
            for sm_route in sm.get("discovered_routes", []):
                self.world_model.add_ui_route(
                    route_or_url=sm_route,
                    discovered=True,
                    visited=False,
                    source="sourcemap",
                    provenance="sourcemap",
                )
                counts["sourcemap_findings"] += 1

            for sm_ep in sm.get("potential_endpoints", []):
                self.world_model.add_http_operation(
                    method="GET",
                    raw_url=sm_ep,
                    discovered=True,
                    executed=False,
                    source="sourcemap",
                    provenance="sourcemap",
                )
                counts["sourcemap_findings"] += 1

        logger.info(
            f"[SPAObservationAdapter] Ingested into World Model: {counts['routes']} routes, "
            f"{counts['api_endpoints']} API ops, {counts['forms']} forms, "
            f"{counts['transactions']} HTTP observations, {counts['sourcemap_findings']} sourcemap discoveries."
        )
        return counts
