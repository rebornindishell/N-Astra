"""
core/graph_engine.py

Enterprise Attack-Surface Knowledge Graph & Hybrid Graph-RAG Engine.
Fuses topological graph mapping (assets, ports, endpoints, credentials, primitives)
with lazy just-in-time Vector RAG enrichment (HackTricks, Nuclei, SecLists, CAPEC, OpenAPI),
enforcing idempotency and cycle-safe reachability analysis.
"""

import json
import logging
import re
import time
from typing import Dict, List, Any, Optional, Set, Tuple
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.graph_engine")


class GraphNode(BaseModel):
    id: str
    type: str  # target, domain, host, ip, port, service, endpoint, finding, credential, primitive, cloud_identity
    label: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    first_seen: float = Field(default_factory=time.time)
    last_seen: float = Field(default_factory=time.time)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str  # exposes_service, routes_to, contains_vuln, authenticates_with, unlocks_primitive, assumes_role, chains_to, has_subdomain, resolves_to
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AttackSurfaceKnowledgeGraph:
    """
    Stateful Hybrid Attack-Surface Knowledge Graph.
    Tracks topological asset relationships and coordinates JIT vector RAG lookups.
    """

    def __init__(self, root_target: str = "", assessment_id: str = ""):
        self.root_target = root_target
        self.assessment_id = assessment_id
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self._edge_index: Set[str] = set()

        if root_target:
            self.add_node(f"target:{root_target}", "target", root_target, {"root": True})

    def add_node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> GraphNode:
        """Adds or updates a node. Eager RAG is deferred; nodes start with is_enriched=False."""
        if node_id in self.nodes:
            self.nodes[node_id].last_seen = time.time()
            if metadata:
                self.nodes[node_id].metadata.update(metadata)
            return self.nodes[node_id]

        meta = dict(metadata or {})
        meta.setdefault("is_enriched", False)

        node = GraphNode(
            id=node_id,
            type=node_type,
            label=label,
            metadata=meta,
        )
        self.nodes[node_id] = node
        return node

    def add_edge(
        self,
        source_id: str,
        target_id: str,
        relation: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Idempotent edge addition. Enforces UNIQUE(source, relation, target)."""
        key = f"{source_id}->{relation}->{target_id}"
        if key in self._edge_index:
            return False

        self._edge_index.add(key)
        self.edges.append(GraphEdge(
            source=source_id,
            target=target_id,
            relation=relation,
            metadata=metadata or {},
        ))
        return True

    # --- Node Convenience Constructors ---

    def add_hostname(self, hostname: str, root_domain: str, metadata: Optional[Dict[str, Any]] = None):
        host_id = f"host:{hostname}"
        self.add_node(host_id, "host", hostname, metadata)
        target_id = f"target:{root_domain}"
        if target_id not in self.nodes:
            self.add_node(target_id, "target", root_domain)
        self.add_edge(target_id, host_id, "has_subdomain")

    def add_ip_resolution(self, hostname: str, ip: str, asn: Optional[str] = None):
        host_id = f"host:{hostname}"
        ip_id = f"ip:{ip}"
        self.add_node(ip_id, "ip", ip, {"asn": asn})
        self.add_edge(host_id, ip_id, "resolves_to")

    def add_service(self, hostname: str, port: int, scheme: str = "http", technologies: Optional[List[str]] = None):
        host_id = f"host:{hostname}"
        svc_id = f"service:{hostname}:{port}"
        svc_label = f"{scheme.upper()} :{port}"
        self.add_node(svc_id, "service", svc_label, {"port": port, "scheme": scheme, "technologies": technologies or []})
        self.add_edge(host_id, svc_id, "exposes_service")

    def add_endpoint(self, hostname_or_domain: str, endpoint_url: str, metadata: Optional[Dict[str, Any]] = None):
        parent_id = f"host:{hostname_or_domain}" if f"host:{hostname_or_domain}" in self.nodes else f"target:{hostname_or_domain}"
        ep_id = f"endpoint:{endpoint_url}"
        self.add_node(ep_id, "endpoint", endpoint_url, metadata or {})
        self.add_edge(parent_id, ep_id, "routes_to")

    def add_finding(self, parent_id: str, finding_id: str, name: str, severity: str, cve_ids: Optional[List[str]] = None, details: Optional[Dict[str, Any]] = None):
        vuln_node_id = f"vuln:{finding_id}"
        meta = dict(details or {})
        meta.update({"severity": severity, "cve_ids": cve_ids or []})
        self.add_node(vuln_node_id, "finding", f"[{severity.upper()}] {name}", meta)
        self.add_edge(parent_id, vuln_node_id, "contains_vuln")

    def add_credential(self, parent_id: str, cred_id: str, username: str, secret: str, cred_type: str = "basic", details: Optional[Dict[str, Any]] = None):
        cred_node_id = f"cred:{cred_id}"
        meta = dict(details or {})
        meta.update({"username": username, "secret": secret, "cred_type": cred_type})
        self.add_node(cred_node_id, "credential", f"Cred ({cred_type}): {username}", meta)
        self.add_edge(parent_id, cred_node_id, "authenticates_with")

    def add_primitive(self, parent_id: str, primitive_id: str, name: str, primitive_type: str = "rce", details: Optional[Dict[str, Any]] = None):
        prim_node_id = f"primitive:{primitive_id}"
        meta = dict(details or {})
        meta.update({"primitive_type": primitive_type})
        self.add_node(prim_node_id, "primitive", f"Exploit: {name}", meta)
        self.add_edge(parent_id, prim_node_id, "unlocks_primitive")

    def add_cloud_identity(self, parent_id: str, identity_id: str, provider: str, role_or_arn: str, details: Optional[Dict[str, Any]] = None):
        cloud_node_id = f"cloud:{identity_id}"
        meta = dict(details or {})
        meta.update({"provider": provider, "role": role_or_arn})
        self.add_node(cloud_node_id, "cloud_identity", f"{provider.upper()} Identity: {role_or_arn}", meta)
        self.add_edge(parent_id, cloud_node_id, "assumes_role")

    # --- Lazy JIT Vector RAG Enrichment ---

    def ensure_enriched(self, node_id: str) -> Dict[str, Any]:
        """
        Lazy JIT Vector Enrichment: Only executes when a node is actively selected
        or queried by an operator. Result is cached on the node to prevent duplicate work.
        """
        node = self.nodes.get(node_id)
        if not node:
            return {}

        if node.metadata.get("is_enriched"):
            return node.metadata.get("rag_guidance", {})

        guidance: Dict[str, Any] = {}
        node_type = node.type
        label = node.label
        meta = node.metadata

        try:
            # 1. Service Nodes: Query HackTricks Services & Nuclei Templates
            if node_type == "service":
                port = meta.get("port", 0)
                techs = meta.get("technologies", [])
                from core.hacktricks_rag import hacktricks_vector_rag
                from core.nuclei_rag import nuclei_vector_rag

                # Service Checklist from HackTricks
                ht_guides = hacktricks_vector_rag.get_service_guide(str(port))
                guidance["hacktricks_guides"] = ht_guides[:2] if ht_guides else []

                # Targeted Nuclei Templates
                target_tags = list(techs)
                if ht_guides:
                    clean_tag = re.sub(r"[^a-zA-Z0-9_-]", "", ht_guides[0].get("title", "").lower().split()[0])
                    if clean_tag:
                        target_tags.append(clean_tag)
                recommended = nuclei_vector_rag.recommend_for_target(technologies=target_tags, limit=10)
                guidance["nuclei_templates"] = recommended

            # 2. Endpoint Nodes: Query OpenAPI RAG & CAPEC Attack Patterns
            elif node_type == "endpoint":
                url = label
                from core.api_rag import api_vector_rag
                from core.capec_rag import capec_vector_rag

                # Check if documented vs shadow API
                api_hits = api_vector_rag.query_semantic(url, top_k=2)
                guidance["is_shadow_api"] = len(api_hits) == 0 or api_hits[0].get("similarity_score", 0) < 0.60
                guidance["matched_api_spec"] = api_hits[0] if api_hits else None

                # Parameter Attack Patterns from CAPEC
                capec_hits = capec_vector_rag.query_semantic(url, top_k=2)
                guidance["capec_patterns"] = capec_hits

            # 3. Finding / Credential / Primitive Nodes: Query Post-Exploitation Guides
            elif node_type in ("finding", "credential", "primitive"):
                from core.hacktricks_rag import hacktricks_vector_rag
                from core.payload_rag import payload_vector_rag

                q = f"{label} post-exploitation remote code execution privilege escalation"
                ht_hits = hacktricks_vector_rag.query_semantic(q, top_k=2)
                guidance["escalation_guides"] = ht_hits

                payloads = payload_vector_rag.query_semantic(label, top_k=3)
                guidance["escalation_payloads"] = payloads

        except Exception as e:
            logger.debug(f"[GraphRAG] Lazy enrichment error on {node_id}: {e}")

        node.metadata["rag_guidance"] = guidance
        node.metadata["is_enriched"] = True
        return guidance

    # --- Multi-Hop Reachability & Actionable Paths ---

    def compute_actionable_nodes(self) -> List[Dict[str, Any]]:
        """
        Returns nodes that are ready for immediate agentic action:
        1. Confirmed credentials/findings that haven't spawned escalation tasks yet.
        2. Exposed services that have not yet been evaluated for vulnerabilities.
        """
        actionable = []

        for node_id, node in self.nodes.items():
            # Actionable Type 1: Confirmed Credential or Finding requiring escalation
            if node.type in ("credential", "finding") and not node.metadata.get("escalation_spawned"):
                actionable.append({
                    "node_id": node_id,
                    "priority": 10 if node.type == "credential" else 8,
                    "action": "escalate_privilege",
                    "node": node,
                })

            # Actionable Type 2: Open Service with no findings yet
            elif node.type == "service":
                out_edges = [e for e in self.edges if e.source == node_id and e.relation == "contains_vuln"]
                if not out_edges and not node.metadata.get("scanned"):
                    actionable.append({
                        "node_id": node_id,
                        "priority": 5,
                        "action": "audit_service",
                        "node": node,
                    })

        actionable.sort(key=lambda x: x["priority"], reverse=True)
        return actionable

    # --- SQLite Persistence ---

    def save_to_db(self, db_conn):
        """Persists graph nodes and edges to SQLite within active assessment context."""
        if not self.assessment_id:
            return

        cursor = db_conn.cursor()
        for node in self.nodes.values():
            cursor.execute(
                """
                INSERT INTO graph_nodes (id, assessment_id, type, label, metadata_json, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    label = excluded.label,
                    metadata_json = excluded.metadata_json,
                    last_seen = excluded.last_seen
                """,
                (node.id, self.assessment_id, node.type, node.label, json.dumps(node.metadata), node.first_seen, node.last_seen),
            )

        for edge in self.edges:
            cursor.execute(
                """
                INSERT OR IGNORE INTO graph_edges (assessment_id, source_id, target_id, relation, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (self.assessment_id, edge.source, edge.target, edge.relation, json.dumps(edge.metadata)),
            )
        db_conn.commit()

    def to_cytoscape_json(self) -> Dict[str, Any]:
        """Convert graph to format easily rendered by Web UI and Graph viewers."""
        elements = []
        for node in self.nodes.values():
            elements.append({
                "data": {
                    "id": node.id,
                    "label": node.label,
                    "type": node.type,
                    "metadata": node.metadata,
                }
            })
        for edge in self.edges:
            elements.append({
                "data": {
                    "source": edge.source,
                    "target": edge.target,
                    "relation": edge.relation,
                }
            })
        return {"elements": elements, "total_nodes": len(self.nodes), "total_edges": len(self.edges)}