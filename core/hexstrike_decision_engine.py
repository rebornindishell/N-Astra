import json
import logging
import re
import urllib.parse
from typing import Dict, List, Any, Optional, Set

logger = logging.getLogger("ai_asset_discovery.core.hexstrike_decision_engine")


class HexStrikeDecisionEngine:
    """
    Intelligent Security Decision & Parameter Optimization Engine.
    Dynamically maps discovered technology fingerprints and attack surfaces
    to optimal toolchains, specialized Nuclei template tags, and high-probability
    fuzz paths using NucleiVectorRAG and HackTricksVectorRAG.
    Zero hardcoded technology dictionaries.
    """

    _nuclei_rag_instance = None
    _hacktricks_rag_instance = None
    _hybrid_graph_rag_instance = None

    @classmethod
    def _get_nuclei_rag(cls):
        if cls._nuclei_rag_instance is None:
            try:
                from core.nuclei_rag import NucleiVectorRAG
                cls._nuclei_rag_instance = NucleiVectorRAG()
            except Exception as e:
                logger.debug(f"[HexStrike] NucleiVectorRAG init note: {e}")
        return cls._nuclei_rag_instance

    @classmethod
    def _get_hacktricks_rag(cls):
        if cls._hacktricks_rag_instance is None:
            try:
                from core.hacktricks_rag import HackTricksVectorRAG
                cls._hacktricks_rag_instance = HackTricksVectorRAG()
            except Exception as e:
                logger.debug(f"[HexStrike] HackTricksVectorRAG init note: {e}")
        return cls._hacktricks_rag_instance

    @classmethod
    def _get_hybrid_graph_rag(cls):
        if cls._hybrid_graph_rag_instance is None:
            try:
                from core.hybrid_graph_rag import hybrid_graph_rag
                cls._hybrid_graph_rag_instance = hybrid_graph_rag
            except Exception as e:
                logger.debug(f"[HexStrike] HybridGraphRAG init note: {e}")
        return cls._hybrid_graph_rag_instance

    @classmethod
    def optimize_scan_strategy(
        cls,
        target: str,
        detected_techs: List[str],
        open_ports: Optional[List[int]] = None,
        endpoints: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Analyze target state dynamically and generate an optimized toolchain execution plan
        by querying Nuclei and HackTricks Vector RAGs.
        """
        ports = open_ports or [80, 443]
        tech_list = [t.strip() for t in detected_techs if t and t.strip()]
        tech_lower = [t.lower() for t in tech_list]

        recommended_tools: Set[str] = {"httpx", "katana", "nuclei"}
        custom_nuclei_tags: Set[str] = {"cve", "exposure", "misconfig"}
        priority_paths: Set[str] = {"/.env", "/.git/config", "/robots.txt"}

        # Determine intensity profile based on target port count
        intensity = "balanced"
        if len(ports) > 10:
            intensity = "deep_infrastructure"
            recommended_tools.add("naabu")

        # 1. Dynamic Nuclei Template Tag Harvesting via NucleiVectorRAG
        nuclei_rag = cls._get_nuclei_rag()
        if nuclei_rag:
            for tech in tech_list:
                try:
                    rag_results = nuclei_rag.query_semantic(f"{tech} vulnerability cve rce", top_k=6)
                    for item in rag_results:
                        raw_tags = item.get("tags") or ""
                        if raw_tags:
                            for tag in raw_tags.split(","):
                                tag_clean = tag.strip().lower()
                                if tag_clean and len(tag_clean) > 2 and tag_clean not in ("vuln", "intrusive", "packetstorm"):
                                    custom_nuclei_tags.add(tag_clean)
                except Exception as e:
                    logger.debug(f"[HexStrike] Error querying Nuclei RAG for {tech}: {e}")

        # Fallback / heuristic tag injection if RAG returns minimal tags
        for tech in tech_lower:
            custom_nuclei_tags.add(tech.replace(" ", "-"))

        # 2. Dynamic Tool Selection based on RAG Graph Traversal & Endpoint Topology
        # Evaluate endpoints for structured APIs, dynamic parameters, and wire interfaces
        has_dynamic_inputs = False
        has_api_surface = False

        if endpoints:
            for ep in endpoints:
                ep_low = ep.lower()
                parsed = urllib.parse.urlparse(ep)
                if parsed.query or any(c in ep for c in ("?", "&", "=")):
                    has_dynamic_inputs = True
                path_segments = [s for s in parsed.path.strip("/").split("/") if s]
                if any(s.isdigit() or len(s) > 16 for s in path_segments):
                    has_dynamic_inputs = True
                    has_api_surface = True
                if any(seg in ("api", "rest", "v1", "v2", "v3", "graphql", "swagger", "openapi") for seg in path_segments):
                    has_api_surface = True

        # Check if RAG attack graph for detected technologies indicates database, web input, or API vulnerabilities
        rag_suggested_classes = set()
        hybrid_rag = cls._get_hybrid_graph_rag()
        if hybrid_rag and hybrid_rag.is_indexed():
            for tech in tech_list[:3]:
                try:
                    g_res = hybrid_rag.get_attack_graph(tech=tech)
                    for v in g_res.get("suggested_vulnerabilities", []):
                        rag_suggested_classes.add(v.lower())
                except Exception:
                    pass

        has_db = has_dynamic_inputs or any("sql" in v or "database" in v for v in rag_suggested_classes)
        has_web_input = has_dynamic_inputs or any("xss" in v or "injection" in v for v in rag_suggested_classes)
        has_api = has_api_surface or any("api" in v or "bola" in v or "idor" in v for v in rag_suggested_classes)

        if has_db:
            recommended_tools.add("sqlmap")
            custom_nuclei_tags.add("sqli")

        if has_web_input:
            recommended_tools.add("dalfox")
            custom_nuclei_tags.add("xss")

        if has_api:
            recommended_tools.add("api_spec_ingestor")
            recommended_tools.add("bola_tester")
            custom_nuclei_tags.add("api")
            custom_nuclei_tags.add("idor")
            priority_paths.update([
                "/swagger.json", "/openapi.json", "/api-docs", "/v2/api-docs",
                "/swagger-ui.html", "/api/v1", "/rest"
            ])

        # 3. Dynamic Fuzz Path Harvesting via HackTricks Vector RAG
        # 3. Dynamic Fuzz Path & Vulnerability Harvesting via HackTricks & Hybrid Graph RAG
        ht_rag = cls._get_hacktricks_rag()
        if ht_rag:
            for tech in tech_list[:4]:
                try:
                    ht_results = ht_rag.query_semantic(f"{tech} common paths endpoints misconfiguration", top_k=3)
                    for htr in ht_results:
                        sec = (htr.get("section") or "").lower()
                        title = (htr.get("title") or "").lower()
                        # Extract potential route segments from titles or sections
                        found_paths = re.findall(r"(/[a-zA-Z0-9_\-\.\{\}]+)", f"{sec} {title}")
                        for fp in found_paths[:3]:
                            if len(fp) > 2 and not fp.endswith((".md", ".png", ".jpg")):
                                priority_paths.add(fp)
                except Exception as e:
                    logger.debug(f"[HexStrike] Error querying HackTricks RAG for {tech}: {e}")

        # 4. Hybrid Graph RAG Traversal (PortSwigger, OWASP API, BChecks)
        hybrid_rag = cls._get_hybrid_graph_rag()
        graph_insights: Dict[str, Any] = {"suggested_vulns": [], "portswigger_labs": [], "bchecks": []}
        if hybrid_rag and hybrid_rag.is_indexed():
            for tech in tech_list[:3]:
                try:
                    g_res = hybrid_rag.get_attack_graph(tech=tech)
                    if g_res.get("relevant_portswigger_labs"):
                        graph_insights["portswigger_labs"].extend([l["title"] for l in g_res["relevant_portswigger_labs"][:2]])
                    if g_res.get("relevant_bchecks"):
                        graph_insights["bchecks"].extend([b["title"] for b in g_res["relevant_bchecks"][:2]])
                except Exception as e:
                    logger.debug(f"[HexStrike] Error querying HybridGraphRAG: {e}")

        # Ensure reasonable caps on tag list for Nuclei CLI execution
        curated_tags = sorted(list(custom_nuclei_tags))[:30]
        curated_paths = sorted(list(priority_paths))[:25]

        plan = {
            "target": target,
            "detected_technologies": tech_list,
            "recommended_toolchain": sorted(list(recommended_tools)),
            "optimized_nuclei_tags": ",".join(curated_tags),
            "priority_fuzz_endpoints": curated_paths,
            "recommended_intensity": intensity,
            "hybrid_graph_insights": graph_insights,
            "reasoning": (
                f"Dynamically evaluated {len(tech_list)} technologies ({', '.join(tech_list[:4])}) "
                f"using Nuclei, HackTricks, and Hybrid Graph RAG (PortSwigger/OWASP API/BChecks). "
                f"Activated {len(recommended_tools)} tools and {len(curated_tags)} targeted vulnerability tags."
            ),
        }

        logger.info(f"[HEXSTRIKE DECISION] Generated dynamic strategy for {target}: {len(recommended_tools)} tools, {len(curated_tags)} tags.")
        return plan
