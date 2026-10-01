"""
core/burp_knowledge_interface.py

Phase 5: Hybrid RAG & Knowledge Graph Retrieval Interface.
Provides contextual, methodology-driven knowledge retrieval from PortSwigger Web Security Academy
and HackTricks rather than generic document search.
Transforms HTTP endpoint context into structured pentest playbooks, security invariants,
and concrete validation criteria.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from core.skill_registry import SkillRegistry

logger = logging.getLogger("ai_asset_discovery.core.burp_knowledge_interface")


@dataclass
class VulnerabilityPlaybook:
    category: str
    technique: str
    prerequisites: List[str]
    security_invariant: str
    testing_strategy: str
    mutations: List[Dict[str, Any]]
    expected_secure: List[str]
    expected_insecure: List[str]
    validation_criteria: List[str]
    portswigger_references: List[Dict[str, str]] = field(default_factory=list)


class BurpKnowledgeInterface:
    """
    Interfaces with the PortSwigger Academy database and attack-surface knowledge graph.
    Translates observed traffic primitives into structured attack hypotheses and testing playbooks.
    """

    KB_FILE = Path("data/portswigger_labs_and_solutions.json")

    def __init__(self):
        self._labs_data: List[Dict[str, Any]] = []
        self._load_portswigger_kb()

    def _load_portswigger_kb(self) -> None:
        if self.KB_FILE.exists():
            try:
                with open(self.KB_FILE, "r", encoding="utf-8") as f:
                    self._labs_data = json.load(f)
                logger.info(f"[Burp KB] Loaded {len(self._labs_data)} PortSwigger Academy labs from {self.KB_FILE}")
            except Exception as e:
                logger.warning(f"[Burp KB] Error loading {self.KB_FILE}: {e}")
        else:
            logger.warning(f"[Burp KB] File {self.KB_FILE} not found. Fallback to builtin playbooks.")

    def find_portswigger_references(self, category: str, limit: int = 2) -> List[Dict[str, str]]:
        """Retrieves matching PortSwigger Academy labs and solution methodologies."""
        cat_norm = category.lower().replace("_", "-")
        matches = []
        for lab in self._labs_data:
            lab_cat = lab.get("category", "").lower()
            if cat_norm in lab_cat or lab_cat in cat_norm:
                matches.append({
                    "title": lab.get("title", ""),
                    "url": lab.get("url", ""),
                    "description": lab.get("description", "")[:200] + "...",
                    "solution": lab.get("solution", "")[:250] + "...",
                })
                if len(matches) >= limit:
                    break
        return matches

    def _get_rag_mutations(
        self,
        vuln_type: str,
        param_name: str,
        tech_stack: str,
        limit: int = 4,
    ) -> List[Dict[str, Any]]:
        """Queries the local dense vector index for SecLists payloads tailored to parameter and tech stack."""
        try:
            from core.payload_rag import payload_vector_rag
            target_vuln = "lfi" if vuln_type == "traversal" else vuln_type
            payloads = payload_vector_rag.get_targeted_payloads(
                vuln_type=target_vuln,
                parameter_name=param_name,
                tech_stack=tech_stack,
                limit=limit,
            )
            return [{"label": f"seclists_{vuln_type}_{i+1}", "value": p} for i, p in enumerate(payloads)]
        except Exception as e:
            logger.debug(f"[Burp KB] PayloadVectorRAG retrieval note: {e}")
            return []

    def get_playbooks_for_context(
        self,
        method: str,
        path: str,
        param_name: str,
        param_value: Any,
        param_location: str,
        content_type: str = "",
        is_authenticated: bool = True,
        tech_stack: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> List[VulnerabilityPlaybook]:
        """
        Dynamically derives targeted investigation playbooks based on parameter semantics,
        location, content-type, detected technology stack, and dynamic vector RAG retrieval.
        """
        playbooks: List[VulnerabilityPlaybook] = []
        p_name = param_name.lower()
        p_val_str = str(param_value) if param_value is not None else ""
        p_location = (param_location or "").lower()
        c_type = content_type.lower()
        method = method.upper()

        # Infer target technology stack from headers if not explicitly provided
        tech = tech_stack or ""
        if not tech and headers:
            h_low = {k.lower(): v.lower() for k, v in headers.items()}
            server = h_low.get("server", "")
            x_powered = h_low.get("x-powered-by", "")
            combo = f"{server} {x_powered}".strip()
            if "php" in combo or "apache" in combo or "ubuntu" in combo:
                tech = "Linux PHP Apache"
            elif "iis" in combo or "windows" in combo or "asp" in combo:
                tech = "Windows IIS ASP.NET"
            elif "nginx" in combo:
                tech = "Linux Nginx"
        if not tech:
            tech = "Linux PHP Apache"

        # 1. BOLA / Broken Object Level Authorization (IDOR)
        # Condition: Numerical or identifier parameter in URL path or body
        if (p_name in ("id", "user_id", "userid", "account_id", "account", "order_id", "doc_id", "item_id") or
            (p_val_str.isdigit() and len(p_val_str) < 10)):
            playbooks.append(VulnerabilityPlaybook(
                category="BOLA",
                technique="Horizontal Object Identifier Tampering",
                prerequisites=[
                    "Authenticated session",
                    "Resource belongs to a specific user",
                ],
                security_invariant="User A must not access or mutate objects belonging to User B",
                testing_strategy="Increment or decrement object identifier while preserving session tokens",
                mutations=[
                    {"label": "adjacent_id", "value": int(p_val_str) + 1 if p_val_str.isdigit() else "1002"},
                    {"label": "alternate_id", "value": int(p_val_str) - 1 if p_val_str.isdigit() and int(p_val_str) > 1 else "1000"},
                ],
                expected_secure=["403 Forbidden", "404 Not Found", "Authorization error"],
                expected_insecure=["200 OK with distinct foreign object data"],
                validation_criteria=[
                    "Response is HTTP 200",
                    "Returned object ID matches mutated ID",
                    "Returned semantic fields (name, email, data) differ from baseline",
                ],
                portswigger_references=self.find_portswigger_references("access-control"),
            ))

        # 2. SQL Injection
        # Condition: Parameters likely to be queried in SQL WHERE, ORDER BY, or search clauses
        if (p_name in ("id", "category", "search", "q", "query", "user", "username", "filter", "sort", "order") or
            p_location in ("query", "form_body")):
            sqli_muts = [
                {"label": "quote_probe", "value": f"{p_val_str}'"},
                {"label": "boolean_true", "value": f"{p_val_str}' OR 1=1 -- "},
                {"label": "boolean_false", "value": f"{p_val_str}' AND 1=2 -- "},
            ]
            sqli_muts.extend(self._get_rag_mutations("sqli", p_name, tech, limit=3))
            playbooks.append(VulnerabilityPlaybook(
                category="SQLI",
                technique="Differential Boolean & Error-Based SQL Injection",
                prerequisites=["Parameter is concatenated into backend database query"],
                security_invariant="Database query structure must remain invariant under untrusted user input",
                testing_strategy="Inject single quote delimiter, arithmetic tautology, and comment sequences",
                mutations=sqli_muts,
                expected_secure=["Input validation rejection (400)", "Graceful query execution with 0 results", "No database error"],
                expected_insecure=["Database syntax error (500/200)", "Unexpected result expansion on 1=1", "Result suppression on 1=2"],
                validation_criteria=[
                    "Server response contains explicit SQL syntax error pattern",
                    "Boolean differential: 1=1 returns baseline data whereas 1=2 returns empty set or error",
                ],
                portswigger_references=self.find_portswigger_references("sql-injection"),
            ))

        # 3. Mass Assignment / Privilege Escalation
        # Condition: POST / PUT / PATCH with JSON or URL-encoded body
        if method in ("POST", "PUT", "PATCH") and ("json" in c_type or param_location == "json_body"):
            playbooks.append(VulnerabilityPlaybook(
                category="MASS_ASSIGNMENT",
                technique="Privileged Property Injection via JSON Payload",
                prerequisites=["Object binding / deserializer automatically maps request fields to backend model"],
                security_invariant="User-submitted payload must not bind to privileged server-side properties",
                testing_strategy="Inject unprompted administrative properties ('role', 'is_admin', 'admin', 'verified')",
                mutations=[
                    {"label": "role_admin", "value": "admin", "param": "role"},
                    {"label": "is_admin_true", "value": True, "param": "is_admin"},
                    {"label": "admin_flag", "value": 1, "param": "admin"},
                ],
                expected_secure=["400 Bad Request (unknown field)", "Properties silently ignored without privilege upgrade"],
                expected_insecure=["200 OK echoing elevated privilege in response body", "Account upgraded to administrator"],
                validation_criteria=[
                    "Response JSON reflects 'role': 'admin' or 'is_admin': true",
                    "Privileged endpoints subsequently become accessible",
                ],
                portswigger_references=self.find_portswigger_references("api-testing"),
            ))

        # 4. Cross-Site Scripting (XSS)
        # Condition: String parameters reflected in HTML responses
        if p_name in ("search", "q", "query", "term", "name", "comment", "message", "title", "text", "email"):
            xss_muts = [
                {"label": "canary_probe", "value": "ai_sec_test<xss_probe>1337"},
                {"label": "svg_onload", "value": "<svg/onload=confirm(1)>"},
            ]
            xss_muts.extend(self._get_rag_mutations("xss", p_name, tech, limit=3))
            playbooks.append(VulnerabilityPlaybook(
                category="XSS",
                technique="Context-Aware Reflected XSS Probe",
                prerequisites=["Parameter value is echoed in HTML document body or attribute"],
                security_invariant="Untrusted user input must be contextually encoded before rendering into HTML/DOM",
                testing_strategy="Inject unique alphanumeric canary with HTML boundary characters (<>'\")",
                mutations=xss_muts,
                expected_secure=["HTML entities encoded (&lt; &gt; &quot;)", "400 Bad Request WAF rejection"],
                expected_insecure=["Unescaped HTML tags reflected verbatim in response body"],
                validation_criteria=[
                    "Exact payload substring '<xss_probe>' appears unescaped in response body",
                    "Response Content-Type is text/html",
                ],
                portswigger_references=self.find_portswigger_references("cross-site-scripting"),
            ))

        # 5. Server-Side Request Forgery (SSRF) / Out-of-Band (OAST)
        # Condition: Parameters expecting URLs, hostnames, destinations, or webhooks
        if p_name in ("url", "target", "dest", "redirect", "endpoint", "callback", "webhook", "src", "path", "domain", "host", "uri"):
            ssrf_muts = [
                {"label": "localhost_probe", "value": "http://127.0.0.1:80/"},
                {"label": "collaborator_probe", "value": "<COLLABORATOR_URL>"},
            ]
            ssrf_muts.extend(self._get_rag_mutations("ssrf", p_name, tech, limit=3))
            playbooks.append(VulnerabilityPlaybook(
                category="SSRF",
                technique="Blind Out-of-Band (OAST) & Localhost SSRF",
                prerequisites=["Backend server fetches or resolves user-specified remote resource"],
                security_invariant="Server must not perform unauthorized network requests to intranet or external domains",
                testing_strategy="Substitute parameter with loopback (127.0.0.1) and Burp Collaborator OAST domain",
                mutations=ssrf_muts,
                expected_secure=["400 Invalid URL", "Connection to non-whitelisted domain refused"],
                expected_insecure=["Asynchronous DNS/HTTP callback received at Collaborator", "Internal service response reflected"],
                validation_criteria=[
                    "Burp Collaborator records inbound DNS or HTTP interaction from target server IP",
                ],
                portswigger_references=self.find_portswigger_references("ssrf"),
            ))

        # 6. File Inclusion (LFI / RFI) & PHP Stream Wrappers
        # Condition: Parameter represents a file, template, view, page, or document reference
        is_file_param = (
            p_name in ("file", "filename", "path", "page", "template", "doc", "view", "img", "download", "include", "source", "read", "load")
            or any(p_val_str.lower().endswith(ext) for ext in (".php", ".html", ".htm", ".txt", ".jsp", ".asp", ".aspx"))
        )

        if is_file_param:
            base_resource = p_val_str if (p_val_str and "/" not in p_val_str and "\\" not in p_val_str) else "include.php"
            lfi_mutations: List[Dict[str, Any]] = [
                {"label": "direct_posix_passwd", "value": "/etc/passwd"},
                {"label": "direct_posix_hosts", "value": "/etc/hosts"},
                {"label": "direct_win_ini", "value": "C:\\windows\\win.ini"},
                {"label": "direct_win_hosts", "value": "C:\\windows\\system32\\drivers\\etc\\hosts"},
                {"label": "php_filter_base64", "value": f"php://filter/convert.base64-encode/resource={base_resource}"},
                {"label": "direct_posix_nullbyte", "value": "/etc/passwd%00"},
            ]
            # Augment with dynamic SecLists LFI vectors
            lfi_mutations.extend(self._get_rag_mutations("lfi", p_name, tech, limit=4))
            # Remote File Inclusion (RFI) via Burp Collaborator placeholder
            lfi_mutations.append({"label": "collaborator_rfi", "value": "<COLLABORATOR_URL>"})

            playbooks.append(VulnerabilityPlaybook(
                category="FILE_INCLUSION",
                technique="Direct Local/Remote File Inclusion (LFI/RFI) & Stream Wrappers",
                prerequisites=["Application passes user parameter to runtime include/require or file rendering function"],
                security_invariant="Application runtime must never include or execute unwhitelisted local or remote files",
                testing_strategy="Inject direct filesystem absolute paths, PHP filter wrappers for base64 source leakage, and Collaborator RFI URLs",
                mutations=lfi_mutations,
                expected_secure=["404 Not Found", "400 Bad Request", "Access Denied", "File rejected by allowlist"],
                expected_insecure=["POSIX /etc/passwd root account entry", "Hosts file entry", "Decoded PHP source code via base64 stream wrapper"],
                validation_criteria=[
                    "InvariantVerifier.verify_lfi_invariant or verify_php_wrapper_base64 matches",
                    "Burp Collaborator logs inbound interaction from remote file inclusion",
                ],
                portswigger_references=self.find_portswigger_references("file-path-traversal"),
            ))

            # 7. Path Traversal (Directory Traversal)
            # Relative traversal sequences for APIs that concatenate a base directory
            traversal_mutations: List[Dict[str, Any]] = [
                {"label": "relative_posix_passwd", "value": "../../../../etc/passwd"},
                {"label": "relative_win_ini", "value": "..\\..\\..\\..\\windows\\win.ini"},
                {"label": "deep_posix_passwd", "value": "../../../../../../../../etc/passwd"},
                {"label": "nested_strip_bypass", "value": "....//....//....//....//etc/passwd"},
                {"label": "nested_win_bypass", "value": "....\\\\....\\\\....\\\\windows\\\\win.ini"},
            ]
            # Augment with dynamic SecLists Traversal vectors
            traversal_mutations.extend(self._get_rag_mutations("traversal", p_name, tech, limit=4))

            playbooks.append(VulnerabilityPlaybook(
                category="PATH_TRAVERSAL",
                technique="Arbitrary File Read via Directory Traversal",
                prerequisites=["Application passes file parameter to underlying filesystem API without canonicalization"],
                security_invariant="Path resolution must be strictly constrained to application storage roots",
                testing_strategy="Inject relative dot-dot-slash traversal sequences, deep traversals, and nested stripping bypasses",
                mutations=traversal_mutations,
                expected_secure=["400/404 Not Found", "Access Denied", "Path canonicalized safely"],
                expected_insecure=["POSIX /etc/passwd root account entry or Windows INI section headers"],
                validation_criteria=[
                    "InvariantVerifier.verify_lfi_invariant matches",
                ],
                portswigger_references=self.find_portswigger_references("file-path-traversal"),
            ))

        # 8. Web Cache Poisoning / Deception
        # Condition: Caching headers present or unkeyed header / path inputs
        if p_name in ("v", "cb", "cachebuster", "utm_source") or p_location == "header":
            playbooks.append(VulnerabilityPlaybook(
                category="WEB_CACHE",
                technique="Unkeyed Input Header Poisoning & Cache Deception",
                prerequisites=["Intermediate or edge HTTP cache caches dynamic responses"],
                security_invariant="Unkeyed request components must not alter cached response served to other users",
                testing_strategy="Inject unkeyed header (X-Forwarded-Host) or path extension with cache buster",
                mutations=[
                    {"label": "forwarded_host", "value": "<COLLABORATOR_URL>", "param": "X-Forwarded-Host", "location": "header"},
                ],
                expected_secure=["Header ignored or not reflected in cached response"],
                expected_insecure=["X-Cache: HIT with unkeyed payload reflected in subsequent user requests"],
                validation_criteria=[
                    "Subsequent request without the unkeyed header receives cached response containing the injected value",
                ],
                portswigger_references=self.find_portswigger_references("web-cache-poisoning"),
            ))

        # 9. OS Command Injection
        # Condition: Parameters accepting hostnames, IPs, system commands, or exec inputs
        if p_name in ("ip", "host", "hostname", "cmd", "command", "exec", "ping", "domain", "query", "target"):
            cmdi_muts = [
                {"label": "pipe_whoami", "value": f"{p_val_str} | whoami" if p_val_str else "127.0.0.1 | whoami"},
                {"label": "semicolon_id", "value": f"{p_val_str}; id" if p_val_str else "127.0.0.1; id"},
                {"label": "ampersand_whoami", "value": f"{p_val_str} & whoami" if p_val_str else "127.0.0.1 & whoami"},
            ]
            cmdi_muts.extend(self._get_rag_mutations("cmdi", p_name, tech, limit=3))
            playbooks.append(VulnerabilityPlaybook(
                category="COMMAND_INJECTION",
                technique="OS Command Concatenation & Pipe Injection",
                prerequisites=["Parameter is passed to shell/exec system call without sanitization"],
                security_invariant="Application must never execute unauthorized operating system shell commands",
                testing_strategy="Inject command separators (; | &) with standard diagnostic commands (whoami, id)",
                mutations=cmdi_muts,
                expected_secure=["Input validation error", "System command denied", "Output sanitized"],
                expected_insecure=["Output of 'whoami' or 'uid=' reflected in response body"],
                validation_criteria=[
                    "Response body contains 'uid=' or user account identifier from shell execution",
                ],
                portswigger_references=self.find_portswigger_references("os-command-injection"),
            ))

        # 10. Augment with Declarative Skills from SkillRegistry
        matched_skills = SkillRegistry.match_skills(
            method=method,
            path=path,
            param_name=p_name,
            param_value=param_value,
            param_location=p_location,
            content_type=c_type,
            headers=headers,
            tech_stack=tech,
        )
        existing_categories = set(p.category for p in playbooks)
        for skill in matched_skills:
            if skill.category not in existing_categories:
                muts = list(skill.mutations)
                rag_muts = self._get_rag_mutations(skill.category.lower(), p_name, tech, limit=3)
                if rag_muts:
                    muts.extend(rag_muts)

                playbooks.append(VulnerabilityPlaybook(
                    category=skill.category,
                    technique=skill.name,
                    prerequisites=[f"Parameter '{p_name}' ({p_location}) processed by endpoint runtime"],
                    security_invariant=skill.description,
                    testing_strategy=f"Execute {skill.name} using declarative skill mutations and invariant proofs.",
                    mutations=muts,
                    expected_secure=["400 Bad Request", "403 Forbidden", "Input rejection"],
                    expected_insecure=["Unsanitized execution", "Leaked sensitive data or state modification"],
                    validation_criteria=[f"Invariant verification for {skill.invariant_type}"],
                    portswigger_references=self.find_portswigger_references(skill.category),
                ))
                existing_categories.add(skill.category)

        return playbooks

    def mine_portswigger_knowledge_for_category(self, category: str, top_k: int = 5) -> Dict[str, Any]:
        """
        Mines the PortSwigger Academy database for labs, solutions, and tactical methodologies
        belonging to a specific category.
        """
        cat_norm = category.lower().replace("_", "-")
        all_matches = [lab for lab in self._labs_data if cat_norm in lab.get("category", "").lower() or lab.get("category", "").lower() in cat_norm]
        matching_labs = []
        common_solutions = []
        for lab in all_matches[:top_k]:
            matching_labs.append({
                "title": lab.get("title", ""),
                "url": lab.get("url", ""),
                "description": lab.get("description", ""),
                "solution": lab.get("solution", ""),
            })
            sol = lab.get("solution", "")
            if sol:
                common_solutions.append(sol[:150].replace("\n", " ").strip())

        return {
            "category": category,
            "total_matching_labs": len(all_matches),
            "labs": matching_labs,
            "sample_solutions": common_solutions,
        }
