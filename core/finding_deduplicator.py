"""
core/finding_deduplicator.py
Unified Finding Correlation, Deduplication, and Proof Consolidation Engine.

Ensures that overlapping vulnerability detections across multiple tools
(e.g., Nuclei reflected-detection, Nuclei xss-fuzz, Dalfox XSS) on the same endpoint
and parameter are consolidated into a single authoritative finding with the highest-fidelity
execution proof attached.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs, urlunparse

logger = logging.getLogger("ai_asset_discovery.core.finding_deduplicator")


class FindingDeduplicator:
    """
    Consolidates and deduplicates vulnerability findings based on
    normalized endpoint, parameter, and vulnerability taxonomy.
    """

    # Hierarchy of evidence authority (higher score = more definitive proof)
    TOOL_AUTHORITY_SCORES = {
        "sqlmap": 100,
        "dalfox": 95,
        "oast": 90,
        "collaborator": 90,
        "jwt": 85,
        "nuclei_dast": 75,
        "nuclei": 60,
        "bfla": 55,
        "bola": 50,
        "cors": 45,
        "secret": 40,
        "generic": 10,
    }

    @staticmethod
    def _normalize_url(url: str) -> str:
        """Strip query parameters and fragments for baseline endpoint matching."""
        if not url:
            return ""
        parsed = urlparse(url)
        # Normalize trailing slash except root
        path = parsed.path.rstrip("/") if parsed.path != "/" else "/"
        return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))

    @staticmethod
    def _extract_parameter(finding: Dict[str, Any]) -> str:
        """Extract the targeted parameter from finding metadata or URL."""
        # 1. Direct param in details
        details = finding.get("details") or {}
        if isinstance(details, dict):
            for k in ("parameter", "param", "param_name", "injected_param"):
                if details.get(k):
                    return str(details[k]).lower().strip()

        # 2. Extract from curl command or raw request
        raw = finding.get("raw") or {}
        if isinstance(raw, dict):
            req_str = str(raw.get("request", "")) + " " + str(raw.get("curl-command", ""))
            param_match = re.search(r"(?:parameter|param|Injected parameter):\s*([a-zA-Z0-9_\-\.]+)", req_str, re.IGNORECASE)
            if param_match:
                return param_match.group(1).lower().strip()

        # 3. Extract from matched_at query string
        matched_at = finding.get("matched_at", "")
        if "?" in matched_at:
            query = urlparse(matched_at).query
            params = list(parse_qs(query).keys())
            if params:
                return params[0].lower().strip()

        return ""

    @staticmethod
    def _categorize_vulnerability(finding: Dict[str, Any]) -> str:
        """Classify finding into canonical vulnerability taxonomy."""
        name = (finding.get("name") or "").lower()
        t_id = (finding.get("template_id") or "").lower()
        cve_ids = [str(c).lower() for c in finding.get("cve_ids", [])]
        combined = f"{name} {t_id} {' '.join(cve_ids)}"

        if any(k in combined for k in ("xss", "cross-site scripting", "cwe-79")):
            return "XSS"
        if any(k in combined for k in ("sql", "sqli", "cwe-89")):
            return "SQLI"
        if any(k in combined for k in ("ssrf", "server-side request forgery", "cwe-918")):
            return "SSRF"
        if any(k in combined for k in ("rce", "command injection", "cmdi", "cwe-78")):
            return "RCE"
        if any(k in combined for k in ("xxe", "xml external entity", "cwe-611")):
            return "XXE"
        if any(k in combined for k in ("jwt", "token verification", "alg:none")):
            return "JWT"
        if any(k in combined for k in ("bola", "idor", "broken object level authorization")):
            return "BOLA"
        if any(k in combined for k in ("bfla", "broken function level authorization")):
            return "BFLA"
        if any(k in combined for k in ("cors", "cross-origin resource sharing")):
            return "CORS"
        if any(k in combined for k in ("secret", "api key", "token leak", "credential")):
            return "SECRET"
        if any(k in combined for k in ("graphql", "introspection")):
            return "GRAPHQL"
        if any(k in combined for k in ("open redirect", "url redirect", "cwe-601")):
            return "OPEN_REDIRECT"
        if any(k in combined for k in ("path traversal", "directory traversal", "lfi", "cwe-22")):
            return "PATH_TRAVERSAL"
        if any(k in combined for k in ("log4j", "jndi")):
            return "LOG4J"
        if finding.get("type") == "cve_exposure" or t_id.startswith("cve-") or cve_ids:
            cve_key = (cve_ids[0] if cve_ids else t_id).upper()
            return f"CVE_{cve_key}"

        return t_id.split("-")[0] if "-" in t_id else "GENERIC"

    @classmethod
    def _score_finding(cls, finding: Dict[str, Any]) -> int:
        """Calculates authority score based on tool and verification fidelity."""
        t_id = (finding.get("template_id") or "").lower()
        name = (finding.get("name") or "").lower()
        details = finding.get("details") or {}
        raw = finding.get("raw") or {}

        score = 10
        if "sqlmap" in t_id or "sqlmap" in name:
            score = cls.TOOL_AUTHORITY_SCORES["sqlmap"]
        elif "dalfox" in t_id or "dalfox" in name:
            score = cls.TOOL_AUTHORITY_SCORES["dalfox"]
        elif "oast" in t_id or "collaborator" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["oast"]
        elif "jwt" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["jwt"]
        elif "dast" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["nuclei_dast"]
        elif "nuclei" in t_id or "cve-" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["nuclei"]
        elif "bfla" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["bfla"]
        elif "bola" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["bola"]
        elif "cors" in t_id:
            score = cls.TOOL_AUTHORITY_SCORES["cors"]

        # Bonus for actual DOM verification or payload confirmation
        if isinstance(raw, dict) and raw.get("curl-command"):
            score += 5
        if isinstance(details, dict) and (details.get("verified") or details.get("extracted_results")):
            score += 10

        return score

    @classmethod
    def consolidate_findings(cls, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Groups and deduplicates findings by (base_url, parameter, vuln_category).
        The highest authority finding is retained as primary, with all other
        tool matches consolidated into corroborating_evidence.
        """
        if not findings:
            return []

        grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}

        for f in findings:
            t_id = (f.get("template_id") or "").lower()
            is_server_level = "header-leak" in t_id or "gateway" in t_id or "fingerprint" in t_id or "tech-disclosure" in t_id
            if is_server_level:
                p_u = urlparse(f.get("matched_at", ""))
                base_url = f"{p_u.scheme}://{p_u.netloc}" if p_u.netloc else cls._normalize_url(f.get("matched_at", ""))
            else:
                base_url = cls._normalize_url(f.get("matched_at", ""))
            param = cls._extract_parameter(f)
            category = cls._categorize_vulnerability(f)

            key = (base_url, param, category)
            if key not in grouped:
                grouped[key] = []
            grouped[key].append(f)

        consolidated: List[Dict[str, Any]] = []

        for (base_url, param, category), cluster in grouped.items():
            if len(cluster) == 1:
                consolidated.append(cluster[0])
                continue

            # Sort by authority score descending
            cluster.sort(key=lambda item: cls._score_finding(item), reverse=True)
            primary = dict(cluster[0])

            # Consolidate corroborating evidence from remaining entries
            corroborating = []
            all_cves = set(primary.get("cve_ids") or [])
            all_template_ids = {primary.get("template_id")}

            for secondary in cluster[1:]:
                sec_tid = secondary.get("template_id")
                if sec_tid and sec_tid not in all_template_ids:
                    all_template_ids.add(sec_tid)
                    corroborating.append({
                        "tool": sec_tid,
                        "name": secondary.get("name"),
                        "severity": secondary.get("severity"),
                        "matched_at": secondary.get("matched_at"),
                    })
                for cve in secondary.get("cve_ids") or []:
                    all_cves.add(cve)

            primary["cve_ids"] = list(all_cves)
            if corroborating:
                details = dict(primary.get("details") or {})
                details["corroborating_evidence"] = corroborating
                primary["details"] = details

            consolidated.append(primary)

        logger.info(
            f"[Finding Deduplicator] Consolidated {len(findings)} raw findings into "
            f"{len(consolidated)} high-fidelity, verified findings."
        )
        return consolidated
