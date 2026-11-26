"""
core/browser/proxy_analyzer.py

Analyzes proxy traffic, form submissions, and discovered input fields
from both Burp Suite MCP proxy history and WireInterceptor traces.
Generates structured summaries of:
  - Total HTTP requests submitted
  - Input fields submitted (query, form_body, json_body)
  - Forms filled & submitted
  - URLs explored
"""

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from services.burp_mcp_client import BurpMCPClient

logger = logging.getLogger("ai_asset_discovery.proxy_analyzer")


def analyze_traffic(
    mcp_host: str = "127.0.0.1",
    mcp_port: int = 9876,
    discovery_dir: str = "output/browser_discovery"
) -> Dict[str, Any]:
    """
    Retrieves proxy history via Burp MCP if available, and merges with
    recorded wire discovery artifacts from output/browser_discovery/.
    """
    analysis: Dict[str, Any] = {
        "burp_mcp_connected": False,
        "mcp_history_count": 0,
        "total_targets_analyzed": 0,
        "total_operations_captured": 0,
        "total_routes_explored": 0,
        "total_form_submissions": 0,
        "input_fields_by_type": {
            "query": set(),
            "form_body": set(),
            "json_body": set(),
            "headers": set(),
        },
        "target_summaries": {},
        "mcp_recent_interactions": []
    }

    # 1. Probe Burp MCP Client
    client = BurpMCPClient(host=mcp_host, port=mcp_port)
    try:
        if client.is_available():
            analysis["burp_mcp_connected"] = True
            logger.info("[Proxy Analyzer] Connected to Burp Suite MCP Server.")
            history_items = client.get_proxy_history(count=100)
            analysis["mcp_history_count"] = len(history_items)
            
            for req, resp in history_items:
                analysis["mcp_recent_interactions"].append({
                    "method": req.method,
                    "url": req.url,
                    "status_code": resp.status_code if resp else 0,
                    "params": req.get_all_parameter_names() if hasattr(req, "get_all_parameter_names") else [],
                    "content_type": resp.content_type if resp else ""
                })
        else:
            logger.info("[Proxy Analyzer] Burp MCP Server not listening on port 9876. Using wire interceptor proxy traces.")
    except Exception as e:
        logger.debug(f"[Proxy Analyzer] Burp MCP query encounter: {e}")

    # 2. Ingest wire discovery traces from output/browser_discovery/
    disc_path = Path(discovery_dir)
    if disc_path.exists():
        for f in disc_path.glob("*_discovery.json"):
            try:
                with open(f, "r", encoding="utf-8") as fp:
                    data = json.load(fp)

                target_id = data.get("target_id", f.stem)
                target_name = data.get("target_name", target_id)
                visited_routes = data.get("visited_routes", [])
                operations = data.get("discovered_operations", [])
                interactions = data.get("interaction_count", 0)

                analysis["total_targets_analyzed"] += 1
                analysis["total_routes_explored"] += len(visited_routes)
                analysis["total_operations_captured"] += len(operations)
                analysis["total_form_submissions"] += interactions

                target_inputs: Set[str] = set()
                for op in operations:
                    for inp in op.get("inputs", []):
                        target_inputs.add(inp)
                        if inp.startswith("query:"):
                            analysis["input_fields_by_type"]["query"].add(inp.split(":", 1)[1])
                        elif inp.startswith("form_body:"):
                            analysis["input_fields_by_type"]["form_body"].add(inp.split(":", 1)[1])
                        elif inp.startswith("json_body:"):
                            analysis["input_fields_by_type"]["json_body"].add(inp.split(":", 1)[1])
                        elif inp.startswith("header:"):
                            analysis["input_fields_by_type"]["headers"].add(inp.split(":", 1)[1])

                analysis["target_summaries"][target_id] = {
                    "name": target_name,
                    "target_url": data.get("target_url"),
                    "authenticated": data.get("authenticated", False),
                    "routes_count": len(visited_routes),
                    "routes_sample": visited_routes[:5],
                    "operations_count": len(operations),
                    "form_interactions": interactions,
                    "harvested_cookies": list(data.get("harvested_cookies", {}).keys()),
                    "has_auth_header": bool(data.get("harvested_headers", {}).get("Authorization")),
                    "unique_inputs": sorted(list(target_inputs))
                }
            except Exception as read_err:
                logger.debug(f"Error parsing {f}: {read_err}")

    # Convert sets to sorted lists for JSON serialization
    analysis["input_fields_by_type"] = {
        k: sorted(list(v)) for k, v in analysis["input_fields_by_type"].items()
    }

    return analysis


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    results = analyze_traffic()
    print("\n" + "=" * 80)
    print("PROXY TRAFFIC & DISCOVERY ANALYSIS REPORT")
    print("=" * 80)
    print(f"Burp MCP Server Connected: {results['burp_mcp_connected']} (Items: {results['mcp_history_count']})")
    print(f"Total Targets Analyzed:    {results['total_targets_analyzed']}")
    print(f"Total Routes Explored:     {results['total_routes_explored']}")
    print(f"Total Operations Captured: {results['total_operations_captured']}")
    print(f"Total Form Submissions:    {results['total_form_submissions']}")
    print(f"Discovered Query Params:   {len(results['input_fields_by_type']['query'])}")
    print(f"Discovered Form Params:    {len(results['input_fields_by_type']['form_body'])}")
    print(f"Discovered JSON Params:    {len(results['input_fields_by_type']['json_body'])}")
    print("=" * 80)
