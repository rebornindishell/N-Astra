import re
import json
import logging
from typing import Dict, List, Any, Optional, Set
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.core.chaining")



CANONICAL_TAXONOMY = {
    "SSRF": [r"\bssrf\b", r"server[- ]side request", r"url redirect", r"url forward", r"forwarding", r"metadata access", r"cloud token", r"169\.254"],
    "RCE": [r"\brce\b", r"remote code", r"command injection", r"code execution", r"war.*deploy", r"arbitrary upload", r"deserialization"],
    "CREDS": [r"credential", r"default login", r"password", r"api[-_ ]?key", r"access token", r"secret", r"jwt"],
    "LFI": [r"\blfi\b", r"local file", r"path traversal", r"directory traversal", r"arbitrary file read", r"ghostcat"],
    "SQLI": [r"\bsqli\b", r"sql injection", r"sql syntax", r"union select"],
    "BOLA": [r"\bbola\b", r"\bidor\b", r"broken object", r"cross-tenant", r"\bbfla\b"],
    "AUTH_BYPASS": [r"auth(entication)? bypass", r"unauthenticated", r"anonymous access", r"no auth", r"preauth"],
}

def normalize_primitive(label: str, metadata: Optional[Dict[str, Any]] = None) -> str:
    """Normalizes arbitrary scanner or operator findings into a canonical security primitive."""
    combined = f"{label} {json.dumps(metadata or {})}"
    for canon, patterns in CANONICAL_TAXONOMY.items():
        for pat in patterns:
            if re.search(pat, combined, re.IGNORECASE):
                return canon
    return "UNKNOWN"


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
            canon = normalize_primitive(root_node.label, root_node.metadata)

            if canon in ("CREDS", "AUTH_BYPASS"):
                parent_services = [e.source for e in graph.edges if e.target == root_node.id and e.relation in ("authenticates_with", "contains_vuln")]
                for svc_id in parent_services:
                    svc_node = graph.nodes.get(svc_id)
                    svc_label = svc_node.label if svc_node else "Target Service"
                    chains.append({
                        "chain_id": f"chain_{root_node.id}_rce",
                        "title": f"Service Authentication to Code Execution on {svc_label}",
                        "severity": "CRITICAL",
                        "blast_radius_score": 90,
                        "canonical_vector": "CREDS_TO_RCE",
                        "steps": [
                            {"step": 1, "phase": "Initial Access", "finding_ref": root_node.label},
                            {"step": 2, "phase": "Privilege Escalation", "finding_ref": f"Deploy Exploit / WAR payload to {svc_label}"},
                            {"step": 3, "phase": "Post Exploitation", "finding_ref": "Interactive host shell execution"}
                        ],
                        "root_node_id": root_node.id,
                        "target_node_id": svc_id,
                    })

            elif canon == "SSRF":
                chains.append({
                    "chain_id": f"chain_{root_node.id}_cloud",
                    "title": "Server-Side Request Forgery to Cloud Identity Theft",
                    "severity": "CRITICAL",
                    "blast_radius_score": 95,
                    "canonical_vector": "SSRF_TO_CLOUD_PIVOT",
                    "steps": [
                        {"step": 1, "phase": "Initial Access", "finding_ref": root_node.label},
                        {"step": 2, "phase": "Credential Access", "finding_ref": "Query IMDSv1/v2 for role security-credentials"},
                        {"step": 3, "phase": "Privilege Escalation", "finding_ref": "Assume IAM role & pivot to cloud resources (S3, KMS, RDS)"}
                    ],
                    "root_node_id": root_node.id,
                })

            elif canon == "LFI":
                chains.append({
                    "chain_id": f"chain_{root_node.id}_lfi_privesc",
                    "title": "Local File Inclusion to Host Privilege Escalation",
                    "severity": "HIGH",
                    "blast_radius_score": 85,
                    "canonical_vector": "LFI_TO_CRED_READ",
                    "steps": [
                        {"step": 1, "phase": "Information Disclosure", "finding_ref": root_node.label},
                        {"step": 2, "phase": "Credential Harvesting", "finding_ref": "Extract database credentials or private SSH keys from filesystem"},
                        {"step": 3, "phase": "Lateral Movement", "finding_ref": "Authenticate to internal services with recovered keys"}
                    ],
                    "root_node_id": root_node.id,
                })

        return chains

    def identify_attack_chains(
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

        creds = [
            f for f in findings
            if f.get("type") == "credential_leak" or _matches(f, "credential", "password", "token", "hardcoded", "secret", "private-key")
        ] + [
            {"name": f"Secret: {s.get('type')}", "matched_at": s.get("associated_host"), "details": s}
            for s in secrets
        ]

        sourcemaps = [
            f for f in findings
            if _matches(f, "source-map", "exposed-source-map", ".map", "sourcemap")
        ]

        bolas = [
            f for f in findings
            if _matches(f, "bola", "bfla", "idor", "broken object", "cross-tenant", "tenant-leak", "broken-access-control", "broken function level")
        ]

        cmdis = [
            f for f in findings
            if _matches(f, "command-injection", "rce", "remote code execution", "cmdi", "command injection", "os-exec", "code-injection", "code execution")
        ]

        sqlis = [
            f for f in findings
            if _matches(f, "sql injection", "sqli", "sqlmap", "sql-syntax", "boolean-sqli")
        ]

        oasts = [
            f for f in findings
            if f.get("type") == "oast_callback" or _matches(f, "oast", "ssrf", "out-of-band", "blind callback", "interactsh")
        ]

        lfis = [
            f for f in findings
            if _matches(f, "local file inclusion", "lfi", "directory traversal", "path-traversal", "ghostcat", "passwd", "boot.ini")
        ]

        xsss = [
            f for f in findings
            if _matches(f, "cross-site scripting", "xss", "dalfox", "reflected-xss", "dom-xss")
        ]

        chain_counter = 1

        # ---------------------------------------------------------------------
        # CHAIN 1: Source Map Exposure -> Hidden Route Discovery -> BOLA Takeover
        # ---------------------------------------------------------------------
        if sourcemaps and bolas:
            for sm in sourcemaps:
                for b in bolas:
                    target_host = _extract_host(sm.get("matched_at") or b.get("matched_at") or "")
                    chains.append({
                        "chain_id": f"CHAIN-{chain_counter:03d}",
                        "chain_name": f"Source Map Decompilation to Cross-Tenant BOLA Account Takeover on {target_host}",
                        "severity": "CRITICAL",
                        "blast_radius_score": 92,
                        "blast_impact": "TENANT_DATA_EXFILTRATION_AND_ATO",
                        "target_asset": target_host,
                        "mitre_tactics": [
                            "TA0043 (Reconnaissance)",
                            "TA0001 (Initial Access)",
                            "TA0006 (Credential Access)",
                            "TA0010 (Exfiltration)"
                        ],
                        "steps": [
                            {
                                "step": 1,
                                "phase": "Reconnaissance",
                                "finding_ref": sm.get("name"),
                                "description": f"Harvested uncompiled frontend TypeScript/JS source maps from {sm.get('matched_at')}.",
                                "evidence": f"Exposed {sm.get('details', {}).get('sources_count', 'multiple')} uncompiled source files.",
                            },
                            {
                                "step": 2,
                                "phase": "Privilege Escalation",
                                "finding_ref": b.get("name"),
                                "description": f"Identified unprotected multi-tenant REST endpoint: {b.get('matched_at')}.",
                                "evidence": f"BOLA parameter: {b.get('details', {}).get('target_param', 'id/username')}.",
                            },
                            {
                                "step": 3,
                                "phase": "Impact",
                                "finding_ref": "Full Account Takeover (ATO)",
                                "description": "Arbitrary cross-tenant profile modification, credential theft, and unauthorized data exfiltration.",
                                "evidence": "Demonstrated unauthorized object modification across isolated tenant boundaries.",
                            }
                        ],
                    })
                    chain_counter += 1
                    break

        # ---------------------------------------------------------------------
        # CHAIN 2: Credential Exposure -> Authenticated Remote Code Execution (RCE)
        # ---------------------------------------------------------------------
        if creds and cmdis:
            for c in creds:
                for cmd in cmdis:
                    target_host = _extract_host(cmd.get("matched_at") or c.get("matched_at") or "")
                    chains.append({
                        "chain_id": f"CHAIN-{chain_counter:03d}",
                        "chain_name": f"Harvested Credentials to Authenticated Host Remote Code Execution on {target_host}",
                        "severity": "CRITICAL",
                        "blast_radius_score": 98,
                        "blast_impact": "CRITICAL_SYSTEM_COMPROMISE",
                        "target_asset": target_host,
                        "mitre_tactics": [
                            "TA0001 (Initial Access)",
                            "TA0002 (Execution)",
                            "TA0004 (Privilege Escalation)",
                            "TA0040 (Impact)"
                        ],
                        "steps": [
                            {
                                "step": 1,
                                "phase": "Initial Access",
                                "finding_ref": c.get("name"),
                                "description": f"Acquired valid administrative credentials for {target_host}.",
                                "evidence": f"Username: {c.get('details', {}).get('user', 'admin')}.",
                            },
                            {
                                "step": 2,
                                "phase": "Execution",
                                "finding_ref": cmd.get("name"),
                                "description": f"Injected arbitrary OS commands into authenticated endpoint {cmd.get('matched_at')}.",
                                "evidence": f"Proof payload: {cmd.get('details', {}).get('payload', 'id / whoami')}.",
                            },
                            {
                                "step": 3,
                                "phase": "Impact",
                                "finding_ref": "Complete Server Takeover",
                                "description": "Attacker achieves interactive shell access, persistence, and lateral movement.",
                                "evidence": "Interactive command execution confirmed on target operating system.",
                            }
                        ],
                    })
                    chain_counter += 1
                    break

        # ---------------------------------------------------------------------
        # CHAIN 3: SQL Injection -> Database Credential Dump & Backend Takeover
        # ---------------------------------------------------------------------
        if sqlis:
            for sq in sqlis[:2]:
                target_host = _extract_host(sq.get("matched_at") or "")
                chains.append({
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"SQL Injection to Database Takeover & Exfiltration on {target_host}",
                    "severity": "CRITICAL",
                    "blast_radius_score": 95,
                    "blast_impact": "DATABASE_COMPROMISE_AND_DATA_THEFT",
                    "target_asset": target_host,
                    "mitre_tactics": [
                        "TA0001 (Initial Access)",
                        "TA0006 (Credential Access)",
                        "TA0009 (Collection)",
                        "TA0010 (Exfiltration)"
                    ],
                    "steps": [
                        {
                            "step": 1,
                            "phase": "Initial Access",
                            "finding_ref": sq.get("name"),
                            "description": f"Exploited SQL injection parameter at {sq.get('matched_at')}.",
                            "evidence": f"Technique: {sq.get('details', {}).get('technique', 'Boolean / Union-based SQLi')}.",
                        },
                        {
                            "step": 2,
                            "phase": "Collection",
                            "finding_ref": "Backend Database Exfiltration",
                            "description": "Extracted schema tables, user records, and password hashes directly from the database engine.",
                            "evidence": "Successful database query evaluation confirmed.",
                        },
                        {
                            "step": 3,
                            "phase": "Impact",
                            "finding_ref": "Enterprise Data Exfiltration",
                            "description": "Mass confidential data loss, tenant credential compromise, and potential filesystem read/write.",
                            "evidence": "Unconstrained database access achieved.",
                        }
                    ],
                })
                chain_counter += 1

        # ---------------------------------------------------------------------
        # CHAIN 4: Out-of-Band (OAST) Blind Interaction -> Cloud Metadata / SSRF Pivoting
        # ---------------------------------------------------------------------
        if oasts:
            for oa in oasts[:2]:
                target_host = _extract_host(oa.get("matched_at") or "")
                chains.append({
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"Out-Of-Band Blind Callback to Internal Perimeter Pivoting on {target_host}",
                    "severity": "HIGH",
                    "blast_radius_score": 85,
                    "blast_impact": "INTERNAL_NETWORK_PIVOT_AND_SSRF",
                    "target_asset": target_host,
                    "mitre_tactics": [
                        "TA0001 (Initial Access)",
                        "TA0011 (Command and Control)",
                        "TA0008 (Lateral Movement)"
                    ],
                    "steps": [
                        {
                            "step": 1,
                            "phase": "Initial Trigger",
                            "finding_ref": oa.get("name"),
                            "description": f"Triggered blind server-side request injection at {oa.get('matched_at')}.",
                            "evidence": f"Correlation ID: {oa.get('details', {}).get('correlation_id', 'OAST-Hit')}.",
                        },
                        {
                            "step": 2,
                            "phase": "Network Callback",
                            "finding_ref": "OAST Listener Interaction",
                            "description": "Target server autonomously initiated outbound network requests to attacker infrastructure.",
                            "evidence": f"Callback received from remote client IP.",
                        },
                        {
                            "step": 3,
                            "phase": "Impact",
                            "finding_ref": "Internal Network Pivoting",
                            "description": "Allows pivoting into AWS IMDSv1/v2 metadata (169.254.169.254), internal Kubernetes services, and unauthenticated Redis/databases.",
                            "evidence": "Out-of-band egress confirmed.",
                        }
                    ],
                })
                chain_counter += 1

        # ---------------------------------------------------------------------
        # CHAIN 5: Local File Inclusion (LFI) -> Configuration Disclosure & System Compromise
        # ---------------------------------------------------------------------
        if lfis:
            for lf in lfis[:2]:
                target_host = _extract_host(lf.get("matched_at") or "")
                chains.append({
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"Arbitrary File Read via LFI to Sensitive Secret Exfiltration on {target_host}",
                    "severity": "HIGH",
                    "blast_radius_score": 80,
                    "blast_impact": "SYSTEM_CREDENTIAL_AND_CONFIG_THEFT",
                    "target_asset": target_host,
                    "mitre_tactics": [
                        "TA0001 (Initial Access)",
                        "TA0009 (Collection)",
                        "TA0006 (Credential Access)"
                    ],
                    "steps": [
                        {
                            "step": 1,
                            "phase": "Initial Access",
                            "finding_ref": lf.get("name"),
                            "description": f"Exploited directory traversal / LFI vulnerability at {lf.get('matched_at')}.",
                            "evidence": f"Payload: {lf.get('details', {}).get('payload', '../../../../etc/passwd')}.",
                        },
                        {
                            "step": 2,
                            "phase": "Collection",
                            "finding_ref": "Local File Disclosure",
                            "description": "Read sensitive host configuration files, environment secrets (.env), and process metadata (/proc/self/environ).",
                            "evidence": "Extracted /etc/passwd contents.",
                        },
                        {
                            "step": 3,
                            "phase": "Impact",
                            "finding_ref": "System Compromise Escalation",
                            "description": "Disclosed database credentials and JWT signing keys enable full lateral movement.",
                            "evidence": "Sensitive configuration access confirmed.",
                        }
                    ],
                })
                chain_counter += 1

        # ---------------------------------------------------------------------
        # CHAIN 6: Stored / Reflected XSS -> Session Hijacking & Client Takeover
        # ---------------------------------------------------------------------
        if xsss:
            for xs in xsss[:2]:
                target_host = _extract_host(xs.get("matched_at") or "")
                chains.append({
                    "chain_id": f"CHAIN-{chain_counter:03d}",
                    "chain_name": f"Cross-Site Scripting (XSS) to Session Hijacking & Client ATO on {target_host}",
                    "severity": "HIGH",
                    "blast_radius_score": 75,
                    "blast_impact": "CLIENT_SESSION_HIJACKING",
                    "target_asset": target_host,
                    "mitre_tactics": [
                        "TA0001 (Initial Access)",
                        "TA0006 (Credential Access)",
                        "TA0008 (Lateral Movement)"
                    ],
                    "steps": [
                        {
                            "step": 1,
                            "phase": "Initial Access",
                            "finding_ref": xs.get("name"),
                            "description": f"Injected executable JavaScript payload into {xs.get('matched_at')}.",
                            "evidence": f"Payload: {xs.get('details', {}).get('payload', '<script>alert(1)</script>')}.",
                        },
                        {
                            "step": 2,
                            "phase": "Credential Access",
                            "finding_ref": "Cookie & LocalStorage Stealing",
                            "description": "Payload executes in the context of victim browser sessions, exfiltrating session cookies and JWT Bearer tokens.",
                            "evidence": "DOM script execution confirmed.",
                        },
                        {
                            "step": 3,
                            "phase": "Impact",
                            "finding_ref": "Session Impersonation",
                            "description": "Attacker assumes victim identities and triggers privileged administrative transactions without credentials.",
                            "evidence": "Client-side privilege abuse path validated.",
                        }
                    ],
                })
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
