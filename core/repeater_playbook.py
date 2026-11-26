"""
core/repeater_playbook.py

Burp Suite Repeater Tab Seeding & Manual Testing Playbook Generator.
Automatically seeds named Repeater tabs via Burp MCP for confirmed High & Critical findings,
with authentic HTTP wire requests (preserving active session cookies) and context-aware,
parameter-specific escalation payloads tailored to the detected tech stack.
"""

import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional

logger = logging.getLogger("ai_asset_discovery.core.repeater_playbook")


class RepeaterPlaybookEngine:
    """
    Automated Burp Repeater integration & manual verification playbook generator.
    Produces high-fidelity, actionable Repeater tabs with valid requests and real payloads.
    """

    @classmethod
    def _extract_param_name(cls, url_str: str, finding: Dict[str, Any]) -> str:
        """Extracts the specific vulnerable parameter name from URL or finding metadata."""
        for k in ("parameter", "param", "vuln_param", "field", "fuzz_param"):
            if finding.get(k):
                return str(finding[k])
        # Parse from URL query string
        parsed = urllib.parse.urlparse(url_str)
        if parsed.query:
            q_pairs = urllib.parse.parse_qsl(parsed.query)
            if q_pairs:
                return q_pairs[0][0]
        return "param"

    @classmethod
    def _detect_dbms(cls, tech_stack: List[str], text_corpus: str) -> str:
        """Determines backend DBMS from tech stack and response corpus."""
        combined = " ".join(tech_stack).lower() + " " + text_corpus.lower()
        if any(k in combined for k in ("mysql", "mariadb")):
            return "mysql"
        if any(k in combined for k in ("postgres", "postgresql", "pgsql")):
            return "postgresql"
        if any(k in combined for k in ("mssql", "sql server", "microsoft")):
            return "mssql"
        if any(k in combined for k in ("oracle", "ora-")):
            return "oracle"
        if any(k in combined for k in ("sqlite", "sqlite3")):
            return "sqlite"
        return "mysql"  # default standard for web testbeds

    @classmethod
    def _detect_os(cls, tech_stack: List[str], text_corpus: str) -> str:
        """Determines target operating system from tech stack and response corpus."""
        combined = " ".join(tech_stack).lower() + " " + text_corpus.lower()
        if any(k in combined for k in ("windows", "iis", "win32", "win64", "c:\\")):
            return "windows"
        return "linux"

    @classmethod
    def generate_playbook(
        cls,
        finding: Dict[str, Any],
        tab_name: str,
        technologies: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Creates structured human testing recipe with reproduction steps and escalation payloads."""
        tech_list = technologies or []
        finding_text = f"{finding.get('name', '')} {finding.get('template_id', '')} {finding.get('description', '')} {str(finding.get('raw', {}))}"
        target_url = finding.get("matched_at") or finding.get("url") or ""
        param = cls._extract_param_name(target_url, finding)
        dbms = cls._detect_dbms(tech_list, finding_text)
        os_env = cls._detect_os(tech_list, finding_text)
        vuln_name = finding.get("name") or finding.get("vulnerability") or "Security Vulnerability"
        cat = cls._categorize_finding(finding)

        # Dynamic retrieval from BurpKnowledgeInterface and PayloadVectorRAG
        technique = f"Cognitive Pentest Playbook: {vuln_name}"
        sec_inv = "Application state and wire data must remain invariant under untrusted user input"
        escalation: List[str] = []

        is_exposure = any(k in cat for k in ("EXPOSURE", "CVE", "INFO", "DISCOVERY", "SENSITIVE"))

        if is_exposure:
            escalation = [
                "Unauthenticated Verification: Send request without Cookie or Authorization header",
                "Session Separation: Send request with standard unprivileged user session",
                "Access Control Test: Verify if sensitive resources or administrative endpoints are blocked",
            ]
            steps = [
                f"1. Open Repeater tab '{tab_name}' in Burp Suite.",
                f"2. Inspect the endpoint at {target_url}.",
                "3. Click 'Send' to record the exposed HTTP response data.",
                "4. Strip authentication headers to verify unauthenticated accessibility.",
                "5. Confirm sensitive attributes (credentials, tokens, debug metadata, or version exposures) in response body.",
            ]
        else:
            try:
                from core.burp_knowledge_interface import BurpKnowledgeInterface
                kb = BurpKnowledgeInterface()
                playbooks = kb.get_playbooks_for_context(
                    category=cat,
                    method=finding.get("method", "GET"),
                    path=target_url,
                    param_name=param,
                    param_value=finding.get("extracted_results", ""),
                    param_location=finding.get("param_location", "query"),
                    tech_stack=" ".join(tech_list),
                )
                if playbooks:
                    pb = playbooks[0]
                    technique = pb.technique
                    sec_inv = pb.security_invariant
                    for m in pb.mutations[:5]:
                        label = m.get("label", "payload")
                        val = m.get("value", "")
                        escalation.append(f"{label}: {param}={val}")
            except Exception:
                pass

            # Supplement with dynamic SecLists RAG payloads
            try:
                from core.payload_rag import PayloadVectorRAG
                rag = PayloadVectorRAG()
                retrieved = rag.retrieve_payloads(f"{cat} {vuln_name} {param} {' '.join(tech_list)}", top_k=4)
                for p in retrieved:
                    raw_p = p.get("payload", "").strip()
                    if raw_p and not any(raw_p in e for e in escalation):
                        escalation.append(f"SecLists Evasion: {param}={raw_p}")
            except Exception:
                pass

            if not escalation:
                escalation = [
                    f"Boundary Probe: {param}='\"--/*><",
                    f"Differential Mutation: {param}=0 or 1",
                    f"Protocol Header Probe: X-Forwarded-For: 127.0.0.1",
                ]

            steps = [
                f"1. Open Repeater tab '{tab_name}' in Burp Suite.",
                f"2. Inspect the '{param}' input on {target_url}.",
                "3. Click 'Send' to record the baseline HTTP response envelope.",
                f"4. Substitute '{param}' with escalation payloads to test invariance: {sec_inv}.",
                "5. Inspect response body, status code shifts, and execution delays to verify finding.",
            ]

        rem = finding.get("remediation")
        if not rem:
            rem = f"Apply strict input validation, contextual output encoding, and parameterized interfaces for {vuln_name}."

        return {
            "tab_name": tab_name,
            "category": cat.lower(),
            "vulnerability": f"{vuln_name} on parameter '{param}'" if not is_exposure else vuln_name,
            "target_url": target_url,
            "steps": steps,
            "escalation_payloads": escalation,
            "remediation": rem,
        }

    @classmethod
    def _categorize_finding(cls, finding: Dict[str, Any]) -> str:
        """Determines the core vulnerability category for playbook generation."""
        if finding.get("category"):
            return str(finding["category"]).strip().upper()
        if finding.get("type"):
            return str(finding["type"]).strip().upper()
        name = finding.get("name", "")
        return name.split(":")[0].strip().upper() if name else "VULNERABILITY"

    @classmethod
    def _extract_payload(cls, finding: Dict[str, Any]) -> str:
        """Extracts the specific injection payload from finding metadata."""
        for k in ("payload", "vuln_payload", "attack_payload"):
            if finding.get(k):
                return str(finding[k])
        details = finding.get("details") or {}
        for k in ("payload", "vuln_payload", "attack_payload"):
            if details.get(k):
                return str(details[k])
        raw = finding.get("raw") or {}
        if raw.get("payload"):
            return str(raw["payload"])
        extracted = finding.get("extracted_results") or raw.get("extracted-results") or []
        if isinstance(extracted, list) and extracted:
            return str(extracted[0])
        return ""

    @classmethod
    def _build_authentic_request(
        cls,
        finding: Dict[str, Any],
        matched_at: str,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> str:
        """
        Constructs an authentic, executable RFC 2616 HTTP request wire format.
        Preserves session cookies and injects the trigger parameter and payload
        so clicking 'Send' in Burp reproduces the flaw.
        """
        try:
            from services.burp_mcp_client import BurpMCPClient
        except Exception:
            BurpMCPClient = None

        active_hdrs = dict(auth_headers or {})

        # Extract target vector parameters
        param = cls._extract_param_name(matched_at, finding)
        payload = cls._extract_payload(finding)
        method = (
            finding.get("method")
            or (finding.get("details") or {}).get("method")
            or (finding.get("raw") or {}).get("method")
            or "GET"
        ).upper()

        # If Nuclei/tool provided raw request text, normalize and inject auth headers
        raw_candidate = finding.get("request") or finding.get("raw_request") or (finding.get("raw") or {}).get("request")
        if (
            raw_candidate
            and isinstance(raw_candidate, str)
            and raw_candidate.strip().startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS "))
        ):
            # Normalize using BurpMCPClient helper if available
            if BurpMCPClient:
                normalized = BurpMCPClient.normalize_raw_http_request(raw_candidate, matched_at)
            else:
                normalized = raw_candidate

            if "Cookie" in active_hdrs and "Cookie:" not in normalized and "cookie:" not in normalized:
                host_match = re.search(r"(Host:[^\r\n]+[\r\n]+)", normalized, re.IGNORECASE)
                if host_match:
                    normalized = normalized.replace(
                        host_match.group(1),
                        f"{host_match.group(1)}Cookie: {active_hdrs['Cookie']}\r\n"
                    )
            return normalized

        # Construct high-fidelity request via BurpMCPClient with parameter population
        body = finding.get("body") or (finding.get("raw") or {}).get("body") or ""
        effective_param = param if param and param != "param" else None
        effective_payload = payload if payload else None

        if BurpMCPClient:
            return BurpMCPClient.build_raw_http_request(
                method=method,
                target_url=matched_at,
                headers=active_hdrs,
                body=body,
                param_name=effective_param,
                payload=effective_payload,
            )

        # Fallback pure-python builder if BurpMCPClient not loaded
        parsed = urllib.parse.urlparse(matched_at)
        host = parsed.hostname or "127.0.0.1"
        is_ssl = parsed.scheme.lower() == "https"
        port = parsed.port or (443 if is_ssl else 80)
        host_header = f"{host}:{port}" if ((is_ssl and port != 443) or (not is_ssl and port != 80)) else host

        path = parsed.path or "/"
        query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        query_dict = dict(query_pairs)

        if method in ("GET", "HEAD", "DELETE") and effective_param and effective_payload:
            query_dict[effective_param] = effective_payload
            path = f"{path}?{urllib.parse.urlencode(query_dict)}"
        elif parsed.query:
            path = f"{path}?{parsed.query}"

        hdrs = {
            "Host": host_header,
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        }
        for k, v in active_hdrs.items():
            hdrs[k] = v

        if method in ("POST", "PUT", "PATCH") and not body and effective_param and effective_payload:
            body = urllib.parse.urlencode({effective_param: effective_payload})

        body_bytes = body.encode("utf-8") if body else b""
        if body or method in ("POST", "PUT", "PATCH"):
            if "Content-Type" not in hdrs and "content-type" not in hdrs:
                hdrs["Content-Type"] = "application/x-www-form-urlencoded"
            hdrs["Content-Length"] = str(len(body_bytes))

        lines = [f"{method} {path} HTTP/1.1"]
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        raw_req = "\r\n".join(lines) + "\r\n\r\n"
        if body:
            raw_req += body
        return raw_req

    @classmethod
    def seed_repeater_tabs(
        cls,
        findings: List[Dict[str, Any]],
        auth_headers: Optional[Dict[str, str]] = None,
        technologies: Optional[List[str]] = None,
        max_tabs: int = 15,
    ) -> List[Dict[str, Any]]:
        """
        Processes high & critical findings, seeds named Repeater tabs via Burp MCP
        pre-populated with authentic HTTP requests, session cookies, and contextual playbooks.
        """
        try:
            from services.burp_mcp_client import burp_mcp_client
        except Exception:
            return findings

        seeded_count = 0
        seen_keys = set()

        for f in findings:
            sev = str(f.get("severity", "")).upper()
            if sev not in ("CRITICAL", "HIGH"):
                continue

            matched_at = f.get("matched_at") or f.get("url") or ""
            f_name = f.get("name", "Vuln").split(":")[0].strip()
            param_tag = cls._extract_param_name(matched_at, f)
            finding_key = (matched_at, f_name, param_tag)
            if not matched_at or finding_key in seen_keys:
                continue
            seen_keys.add(finding_key)

            if seeded_count >= max_tabs:
                break

            # 1. Clean Tab Name
            parsed = urllib.parse.urlparse(matched_at)
            path_tag = parsed.path.rstrip("/").split("/")[-1] or "/"
            if param_tag and param_tag != "param":
                tab_name = f"[{sev[:4]}] {f_name[:12]} - {param_tag[:10]}"[:45]
            else:
                tab_name = f"[{sev[:4]}] {f_name[:15]} - {path_tag[:10]}"[:45]

            # 2. Build Authentic HTTP Request with Active Session State & Parameters
            raw_req = cls._build_authentic_request(f, matched_at, auth_headers=auth_headers)

            # 3. Seed Repeater tab via Burp MCP
            tab_created = burp_mcp_client.create_repeater_tab(
                tab_name=tab_name,
                target_url=matched_at,
                raw_http_request=raw_req,
            )

            # 4. Generate Context-Aware Manual Verification Playbook
            playbook = cls.generate_playbook(f, tab_name, technologies=technologies)
            f["burp_repeater_tab"] = tab_name if tab_created else None
            f["manual_playbook"] = playbook

            if tab_created:
                seeded_count += 1
                logger.info(f"[Repeater Playbook] Seeded Burp tab '{tab_name}' for {matched_at}")

        return findings
