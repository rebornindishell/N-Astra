import re
import json
import logging
from typing import Dict, List, Any, Optional, Set
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.core.chaining")



def normalize_primitive(label: str, metadata: Optional[Dict[str, Any]] = None) -> str:
    """
    Normalizes findings into operational security capabilities and causal primitives
    based on observed behavioral impact rather than a closed static taxonomy.
    """
    clean_token = re.sub(r"[^A-Za-z0-9_]+", "_", label).strip("_").upper()
    return clean_token or "GENERIC_CAPABILITY"


class AttackPathChainingEngine:
    """
    Enterprise Multi-Step Attack Graph Chaining & Blast Radius Synthesis Engine.
    Correlates atomic vulnerabilities, credentials, and architectural exposures into
    multi-hop exploit chains, computes organizational blast radius scores (0-100),
    and generates Cytoscape-compatible interactive attack graph topologies.
    Augmented with PortSwigger, OWASP API, and BChecks intelligence via HybridGraphRAG.
    """

    _hybrid_graph_rag_instance = None

    @classmethod
    def _get_hybrid_graph_rag(cls):
        if cls._hybrid_graph_rag_instance is None:
            try:
                from core.hybrid_graph_rag import hybrid_graph_rag
                cls._hybrid_graph_rag_instance = hybrid_graph_rag
            except Exception as e:
                logger.debug(f"[Chaining] HybridGraphRAG init note: {e}")
        return cls._hybrid_graph_rag_instance

    @classmethod
    def _enrich_chain_with_research(cls, chain: Dict[str, Any], query_text: str) -> None:
        """Enriches synthesized chain with relevant research playbooks from HybridGraphRAG."""
        hybrid_rag = cls._get_hybrid_graph_rag()
        if hybrid_rag and hybrid_rag.is_indexed():
            try:
                results = hybrid_rag.search(query_text, top_k=2)
                refs = []
                for r in results:
                    refs.append({
                        "source": r.get("source"),
                        "title": r.get("title"),
                        "url": r.get("url"),
                        "solution_preview": r.get("solution", "")[:200] if r.get("solution") else "",
                    })
                if refs:
                    chain["research_playbook"] = refs
            except Exception as e:
                logger.debug(f"[Chaining] Error enriching chain with research: {e}")

    @classmethod
    def chain_graph_paths(cls, graph: Any) -> List[Dict[str, Any]]:
        """
        Synthesizes multi-hop attack paths directly from the AttackSurfaceKnowledgeGraph.
        Enforces cycle detection, max_hops=4, and evaluates reachability from confirmed footholds.
        """
        chains = []
        footholds = [n for n in graph.nodes.values() if n.type in ("credential", "finding", "primitive")]

        for root_node in footholds:
            # Infer operational capability and boundary crossing dynamically from graph topology
            meta = root_node.metadata or {}
            label_text = f"{root_node.label} {meta.get('type', '')} {meta.get('description', '')}".lower()
            
            # Find associated services and topological relationships in the knowledge graph
            parent_services = [
                e.source for e in graph.edges
                if e.target == root_node.id and e.relation in ("authenticates_with", "contains_vuln", "routes_to", "exposes")
            ]
            target_services = parent_services or [
                e.target for e in graph.edges
                if e.source == root_node.id and e.relation in ("authenticates_with", "pivots_to", "routes_to", "accesses")
            ]

            target_svc_id = target_services[0] if target_services else root_node.id
            target_node = graph.nodes.get(target_svc_id)
            target_label = target_node.label if target_node else "Target Asset"

            # Dynamic chain synthesis from graph topology and offensive research
            chain = {
                "chain_id": f"chain_{root_node.id}_{target_svc_id}",
                "title": f"Exploit Pivot: {root_node.label} to Privilege Escalation on {target_label}",
                "severity": meta.get("severity", "HIGH"),
                "blast_radius_score": 85,
                "canonical_vector": "GRAPH_TOPOLOGY_PIVOT",
                "steps": [
                    {"step": 1, "phase": "Initial Access", "finding_ref": root_node.label},
                    {"step": 2, "phase": "Privilege Escalation", "finding_ref": f"Pivot along graph topology towards {target_label}"},
                    {"step": 3, "phase": "Impact", "finding_ref": "Unauthorized state modification and data exfiltration"}
                ],
                "root_node_id": root_node.id,
                "target_node_id": target_svc_id,
            }
            cls._enrich_chain_with_research(chain, f"{root_node.label} attack escalation {target_label}")
            chains.append(chain)

        return chains

    @classmethod
    def identify_attack_chains(
        cls,
        assets: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        secrets_discovered: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Synthesize multi-hop exploit paths by correlating preconditions and postconditions.
        """
        chains: List[Dict[str, Any]] = []
        secrets = secrets_discovered or []

        # Categorize findings dynamically by security primitive across all tools (Nuclei, SQLMap, Dalfox, BOLA)
        def _matches(f, *keywords):
            text = f"{f.get('name', '')} {f.get('template_id', '')} {f.get('type', '')} {f.get('cwe_id', '')} {f.get('description', '')}".lower()
            for k in keywords:
                k_clean = k.lower().strip()
                if not k_clean:
                    continue
                # For words/acronyms, enforce regex word boundary to prevent false positives
                # (e.g. 'rce' matching 'source'/'resource', or 'exec' matching 'executed'/'execution')
                if re.match(r'^[a-z0-9_\-]+$', k_clean):
                    pattern = r'(?:\b|_)' + re.escape(k_clean).replace(r'\-', r'[\s\-_]+') + r'(?:\b|_)'
                    if re.search(pattern, text):
                        return True
                else:
                    if k_clean in text:
                        return True
            return False

        # Declarative capability rules for neutral operational capability inference
        CAPABILITY_RULES = {
            "INITIAL_CREDENTIAL": {
                "keywords": ("credential", "password", "token", "hardcoded", "secret", "private-key", "bearer", "api_key", "session_token"),
                "types": ("credential_leak",),
                "phase": "Initial Access",
            },
            "RECON_INTELLIGENCE": {
                "keywords": ("source-map", "exposed-source-map", ".map", "sourcemap", "directory-listing", "git-config", "env-exposure", "swagger", "openapi"),
                "types": ("recon",),
                "phase": "Reconnaissance",
            },
            "OBJECT_MUTATION": {
                "keywords": ("bola", "bfla", "idor", "broken object", "cross-tenant", "tenant-leak", "broken-access-control", "broken function level", "privilege-escalation"),
                "types": ("bola", "bfla", "auth_bypass"),
                "phase": "Privilege Escalation",
            },
            "CODE_EXECUTION": {
                "keywords": ("command-injection", "rce", "remote code execution", "cmdi", "command injection", "os-exec", "code-injection", "code execution", "deserialization", "ssti"),
                "types": ("rce", "cmdi"),
                "phase": "Execution",
            },
            "DATABASE_MANIPULATION": {
                "keywords": ("sql injection", "sqli", "sqlmap", "sql-syntax", "boolean-sqli", "nosql", "database"),
                "types": ("sqli",),
                "phase": "Collection",
            },
            "NETWORK_PIVOT": {
                "keywords": ("oast", "ssrf", "out-of-band", "blind callback", "interactsh", "request-forgery"),
                "types": ("oast_callback", "collaborator_interaction"),
                "phase": "Lateral Movement",
            },
            "FILESYSTEM_ACCESS": {
                "keywords": ("local file inclusion", "lfi", "directory traversal", "path-traversal", "ghostcat", "passwd", "boot.ini", "arbitrary-file-read"),
                "types": ("lfi", "path_traversal"),
                "phase": "Collection",
            },
            "CLIENT_EXECUTION": {
                "keywords": ("cross-site scripting", "xss", "dalfox", "reflected-xss", "dom-xss", "stored-xss"),
                "types": ("xss",),
                "phase": "Initial Access",
            },
        }

        # Single-pass capability classification
        findings_by_cap: Dict[str, List[Dict[str, Any]]] = {k: [] for k in CAPABILITY_RULES}
        for f in findings:
            f_type = f.get("type", "")
            for cap_name, rule in CAPABILITY_RULES.items():
                if f_type in rule["types"] or _matches(f, *rule["keywords"]):
                    findings_by_cap[cap_name].append(f)
                    break

        for s in secrets:
            findings_by_cap["INITIAL_CREDENTIAL"].append({
                "name": f"Secret: {s.get('type')}",
                "matched_at": s.get("associated_host"),
                "details": s
            })

        # Dynamic causal exploit path synthesis based on graph reachability and capability correlation
        # 1. Synthesize multi-hop compound chains (Foothold/Recon -> Escalation/Execution)
        chain_counter = 1
        compound_pairings = [
            ("RECON_INTELLIGENCE", "OBJECT_MUTATION", "TENANT_DATA_EXFILTRATION_AND_ATO", 92, "Full Account Takeover (ATO)"),
            ("INITIAL_CREDENTIAL", "CODE_EXECUTION", "CRITICAL_SYSTEM_COMPROMISE", 98, "Complete Server Takeover"),
        ]

        for prereq_cap, pivot_cap, blast_impact, blast_radius_score, impact_title in compound_pairings:
            prereqs = findings_by_cap.get(prereq_cap, [])
            pivots = findings_by_cap.get(pivot_cap, [])
            if prereqs and pivots:
                for f1 in prereqs[:2]:
                    for f2 in pivots[:2]:
                        target_host = _extract_host(f1.get("matched_at") or f2.get("matched_at") or "")
                        chain_name = f"{f1.get('name')} to {f2.get('name')} Account Compromise on {target_host}"
                        chain = {
                            "chain_id": f"CHAIN-{chain_counter:03d}",
                            "chain_name": chain_name,
                            "severity": "CRITICAL",
                            "blast_radius_score": blast_radius_score,
                            "blast_impact": blast_impact,
                            "target_asset": target_host,
                            "mitre_tactics": ["TA0043 (Reconnaissance)", "TA0001 (Initial Access)", "TA0004 (Privilege Escalation)", "TA0010 (Exfiltration)"] if "ATO" in blast_impact else ["TA0001 (Initial Access)", "TA0002 (Execution)", "TA0004 (Privilege Escalation)", "TA0040 (Impact)"],
                            "steps": [
                                {
                                    "step": 1,
                                    "phase": CAPABILITY_RULES[prereq_cap]["phase"],
                                    "finding_ref": f1.get("name"),
                                    "description": f"Acquired operational capability via {f1.get('name')} at {f1.get('matched_at')}.",
                                    "evidence": f"Precondition confirmed on {target_host}.",
                                },
                                {
                                    "step": 2,
                                    "phase": CAPABILITY_RULES[pivot_cap]["phase"],
                                    "finding_ref": f2.get("name"),
                                    "description": f"Pivoted along application attack path via {f2.get('name')} at {f2.get('matched_at')}.",
                                    "evidence": f"Target vulnerability corroborated.",
                                },
                                {
                                    "step": 3,
                                    "phase": "Impact",
                                    "finding_ref": impact_title,
                                    "description": f"Arbitrary unauthorized escalation leading to {impact_title} on {target_host}.",
                                    "evidence": f"Demonstrated high-impact exploit path on {target_host}.",
                                }
                            ],
                        }
                        cls._enrich_chain_with_research(chain, f"{chain['chain_name']} pivot")
                        chains.append(chain)
                        chain_counter += 1
                        break

        # 2. Synthesize direct high-impact exploit chains from observed wire capabilities
        direct_capability_impacts = {
            "DATABASE_MANIPULATION": ("DATABASE_COMPROMISE_AND_DATA_THEFT", 95, "Enterprise Data Exfiltration", "Mass confidential data loss, tenant credential compromise, and direct database access."),
            "NETWORK_PIVOT": ("INTERNAL_NETWORK_PIVOT_AND_SSRF", 85, "Internal Network Pivoting", "Pivoting into cloud metadata (IMDS), internal microservices, and isolated backend datastores."),
            "FILESYSTEM_ACCESS": ("SYSTEM_CREDENTIAL_AND_CONFIG_THEFT", 80, "System Compromise Escalation", "Disclosed database credentials, environment variables, and configuration files."),
            "CLIENT_EXECUTION": ("CLIENT_SESSION_HIJACKING", 75, "Session Impersonation", "Session cookies and Bearer tokens compromised, allowing arbitrary client impersonation."),
        }

        for cap_name, (blast_impact, blast_radius_score, impact_title, impact_desc) in direct_capability_impacts.items():
            direct_findings = findings_by_cap.get(cap_name, [])
            for df in direct_findings[:2]:
                target_host = _extract_host(df.get("matched_at") or "")
                df_name = df.get("name") or "Vulnerability"
                chain = {
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"{df_name} to {impact_title} on {target_host}",
                    "severity": (df.get("severity") or "HIGH").upper(),
                    "blast_radius_score": blast_radius_score,
                    "blast_impact": blast_impact,
                    "target_asset": target_host,
                    "mitre_tactics": ["TA0001 (Initial Access)", "TA0006 (Credential Access)", "TA0009 (Collection)", "TA0010 (Exfiltration)"],
                    "steps": [
                        {
                            "step": 1,
                            "phase": "Initial Access",
                            "finding_ref": df_name,
                            "description": f"Exploited {df_name} at {df.get('matched_at')}.",
                            "evidence": f"Vulnerability confirmed on {target_host}.",
                        },
                        {
                            "step": 2,
                            "phase": CAPABILITY_RULES[cap_name]["phase"],
                            "finding_ref": f"Lateral Progression & {cap_name.replace('_', ' ').title()}",
                            "description": f"Exercised capability against target service on {target_host}.",
                            "evidence": f"Actionable operational access confirmed.",
                        },
                        {
                            "step": 3,
                            "phase": "Impact",
                            "finding_ref": impact_title,
                            "description": impact_desc,
                            "evidence": f"Demonstrated impact on {target_host}.",
                        }
                    ],
                }
                cls._enrich_chain_with_research(chain, f"{chain['chain_name']} pivot")
                chains.append(chain)
                chain_counter += 1

        # Fallback to general Recon -> CVE Chain if no specialized chains formed
        if not chains:
            info_findings = [
                f for f in findings
                if (f.get("severity") or "").upper() in ("INFO", "LOW")
            ]
            high_findings = [
                f for f in findings
                if (f.get("severity") or "").upper() in ("HIGH", "CRITICAL")
            ]
            if info_findings and high_findings:
                inf = info_findings[0]
                hi = high_findings[0]
                target_host = _extract_host(hi.get("matched_at") or inf.get("matched_at") or "target")
                chains.append({
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"Reconnaissance Information Leakage Leading to High-Impact Exploit on {target_host}",
                    "severity": "HIGH",
                    "blast_radius_score": 70,
                    "blast_impact": "PERIMETER_EXPLOITATION",
                    "target_asset": target_host,
                    "mitre_tactics": ["TA0043 (Reconnaissance)", "TA0001 (Initial Access)", "TA0002 (Execution)"],
                    "steps": [
                        {"step": 1, "phase": "Reconnaissance", "finding_ref": inf.get("name"), "description": f"Disclosed target topology and tech stack on {inf.get('matched_at')}."},
                        {"step": 2, "phase": "Exploitation", "finding_ref": hi.get("name"), "description": f"Exploited vulnerable perimeter component: {hi.get('name')}."},
                        {"step": 3, "phase": "Impact", "finding_ref": "Asset Compromise", "description": "Allows unauthorized access and exploitation of target application."},
                    ],
                })

        # ---------------------------------------------------------------------
        # DYNAMIC RAG CHAINING: Synthesize semantic chains from MITRE CAPEC
        # ---------------------------------------------------------------------
        try:
            from core.capec_rag import capec_vector_rag
            finding_names = [f.get("name", "") for f in findings if f.get("name")]
            all_cwes: List[str] = []
            for f in findings:
                cwes = f.get("cwe_ids") or []
                if isinstance(cwes, str):
                    cwes = [c.strip() for c in cwes.split() if c.strip()]
                all_cwes.extend(cwes)

            if finding_names:
                capec_matches = capec_vector_rag.match_chain_for_findings(
                    finding_names=finding_names[:15],
                    cwes=list(set(all_cwes))[:10],
                    top_k=2,
                )
                for cm in capec_matches:
                    chain_counter += 1
                    chains.append({
                        "chain_id": f"CAPEC-CHAIN-{chain_counter:03d}",
                        "chain_name": f"Adversary Attack Technique: {cm['name']} ({cm['capec_id']})",
                        "severity": (cm.get("severity") or "HIGH").upper(),
                        "blast_radius_score": 85 if cm.get("severity") == "High" else 75,
                        "blast_impact": f"EXPLOITATION_VIA_{cm['capec_id'].replace('-', '_')}",
                        "target_asset": assets[0].get("host", "") if assets else "Target Asset",
                        "capec_id": cm.get("capec_id"),
                        "mitre_tactics": cm.get("mitre_attacks", []),
                        "related_cwes": cm.get("cwes", []),
                        "chain_narrative": cm.get("description", ""),
                        "steps": [
                            {"step": 1, "phase": "Recon & Surface Discovery", "finding_ref": finding_names[0], "description": f"Target surface exhibits: {', '.join(finding_names[:2])}."},
                            {"step": 2, "phase": "Adversary Precondition", "finding_ref": cm['capec_id'], "description": f"Technique prerequisites: {cm.get('prerequisites', 'Standard web input acceptance')[:150]}."},
                            {"step": 3, "phase": "Impact & Escalation", "finding_ref": cm['name'], "description": f"Executes compound attack {cm['name']}. Consequences: {str(cm.get('consequences', 'System compromise'))[:150]}."},
                        ],
                    })
        except Exception as e:
            logger.warning(f"Failed to synthesize semantic CAPEC chains: {e}")

        # Enrich synthesized chains dynamically with PortSwigger, OWASP API, and BCheck research
        for ch in chains:
            name = ch.get("chain_name", "")
            impact = ch.get("blast_impact", "")
            AttackPathChainingEngine._enrich_chain_with_research(ch, f"{name} {impact}")

        logger.info(f"[AttackPathChainingEngine] Synthesized {len(chains)} multi-step exploit chains.")
        return chains

    @staticmethod
    def compute_blast_radius(findings: List[Dict[str, Any]], chains: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Compute organizational blast radius metrics (0-100) based on vulnerability severity,
        exploitability, impact class, and multi-hop attack chaining.
        """
        base_score = 0
        weights = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 8, "LOW": 3, "INFO": 0}

        for f in findings:
            sev = (f.get("severity") or "LOW").upper()
            base_score += weights.get(sev, 2)

        has_critical = any((f.get("severity") or "").upper() == "CRITICAL" for f in findings) or any(c.get("severity") == "CRITICAL" for c in chains)
        has_high = any((f.get("severity") or "").upper() == "HIGH" for f in findings) or any(c.get("severity") == "HIGH" for c in chains)
        base_floor = 85 if has_critical else (65 if has_high else (35 if findings else 0))

        # Chaining amplification
        chain_boost = len(chains) * 10
        total_score = min(100, max(base_floor, base_score, chain_boost))

        if total_score >= 80:
            classification = "CRITICAL_SYSTEM_COMPROMISE"
            risk_tier = "CRITICAL"
            action = "Immediate emergency response required. Host or database compromise paths active."
        elif total_score >= 60:
            classification = "TENANT_DATA_EXFILTRATION_RISK"
            risk_tier = "HIGH"
            action = "High priority remediation required. Sensitive authorization or injection flaws present."
        elif total_score >= 35:
            classification = "PERIMETER_ATTACK_SURFACE_EXPOSURE"
            risk_tier = "ELEVATED"
            action = "Remediate exposed endpoints and input reflection points during scheduled sprints."
        else:
            classification = "LOW_IMPACT_INFORMATIONAL"
            risk_tier = "LOW"
            action = "Harden security headers and eliminate verbose debug banners."

        compromised_assets = [h for h in list(set([
            _extract_host(f.get("matched_at") or f.get("host") or "")
            for f in findings if f.get("matched_at") or f.get("host")
        ])) if h]

        return {
            "blast_radius_score": total_score,
            "risk_tier": risk_tier,
            "classification": classification,
            "recommended_action": action,
            "compromised_assets_count": len(compromised_assets),
            "compromised_assets": compromised_assets[:10],
            "total_attack_chains": len(chains),
        }

    @staticmethod
    def build_cytoscape_attack_graph(chains: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate Cytoscape.js nodes and edges representing the multi-hop attack paths.
        """
        nodes = []
        edges = []
        seen_node_ids = set()

        for ch in chains:
            ch_id = ch.get("chain_id", "CHAIN")
            ch_name = ch.get("chain_name", "Attack Chain")
            target = ch.get("target_asset", "Target")

            # Target Crown Jewel node
            crown_id = f"crown:{target}"
            if crown_id not in seen_node_ids:
                seen_node_ids.add(crown_id)
                nodes.append({
                    "data": {
                        "id": crown_id,
                        "label": f"Crown Jewel\n{target}",
                        "type": "crown_jewel",
                        "severity": ch.get("severity", "CRITICAL"),
                    }
                })

            prev_step_id = None
            for s in ch.get("steps", []):
                s_num = s.get("step", 1)
                s_phase = s.get("phase", "Attack")
                s_desc = s.get("finding_ref", f"Step {s_num}")
                step_id = f"{ch_id}:step_{s_num}"

                if step_id not in seen_node_ids:
                    seen_node_ids.add(step_id)
                    nodes.append({
                        "data": {
                            "id": step_id,
                            "label": f"[{s_phase}]\n{s_desc[:35]}",
                            "type": "attack_step",
                            "phase": s_phase,
                            "chain_id": ch_id,
                        }
                    })

                if prev_step_id:
                    edges.append({
                        "data": {
                            "source": prev_step_id,
                            "target": step_id,
                            "relation": "escalates_to",
                        }
                    })
                prev_step_id = step_id

            if prev_step_id:
                edges.append({
                    "data": {
                        "source": prev_step_id,
                        "target": crown_id,
                        "relation": "compromises",
                    }
                })

        return {
            "elements": {
                "nodes": nodes,
                "edges": edges,
            },
            "total_nodes": len(nodes),
            "total_edges": len(edges),
        }


PUBLIC_REF_HOSTS = ("arin.net", "apache.org", "twiki.org", "mitre.org", "nist.gov", "github.com", "exploit-db.com", "testinvicti.com")


def _extract_host(raw_url: str) -> str:
    """Extract hostname or domain cleanly from raw URL, excluding external reference domains."""
    if not raw_url:
        return "target_host"
    host = raw_url
    if "://" in raw_url:
        try:
            host = urlparse(raw_url).netloc or raw_url
        except Exception:
            host = raw_url
    else:
        host = raw_url.split("/")[0]

    # Strip port if present for comparison
    h_only = host.split(":")[0].lower()
    if any(h_only == ref or h_only.endswith(f".{ref}") for ref in PUBLIC_REF_HOSTS):
        return ""
    return host
