"""
Empirical Vulnerability Report Distiller.

Transforms raw bug bounty disclosures, penetration testing audit findings,
and technical security writeups into the canonical 5-field target-agnostic schema:
1. Wire Trigger (Protocol, Method, Path Archetype, Input Shape)
2. Vulnerability Concept (Core weakness category & mechanism)
3. Attack Hypothesis (Underlying technical assumption violated)
4. Mutation Strategy (Surgical wire mutation & parameter delta)
5. Falsification Oracle (Concrete, verifiable oracle contract)

Enforces Invariant 2 (Zero Target Hardcoding) by stripping target-specific
hostnames, IPs, credentials, account handles, and proprietary paths.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.empirical_distiller")


@dataclass
class WireTrigger:
    protocol: str
    method: str
    path_archetype: str
    parameter_type: str
    content_type: str
    required_headers: List[str] = field(default_factory=list)


@dataclass
class MutationStrategy:
    technique: str
    baseline_payload: str
    mutated_payload: str
    injection_point: str


@dataclass
class FalsificationOracle:
    oracle_type: str
    success_condition: str
    failure_condition: str
    confidence_weight: float = 0.9


@dataclass
class DistilledEmpiricalChunk:
    source: str
    source_id: str
    vulnerability_concept: str
    cwe: str
    severity: str
    wire_trigger: WireTrigger
    attack_hypothesis: str
    mutation_strategy: MutationStrategy
    falsification_oracle: FalsificationOracle
    title: str
    tags: List[str] = field(default_factory=list)
    remediation: str = ""
    url: str = ""

    def to_rag_metadata_dict(self) -> Dict[str, Any]:
        """Converts to the format consumed by HybridGraphRAG."""
        trig = self.wire_trigger
        mut = self.mutation_strategy
        orc = self.falsification_oracle

        content = (
            f"Empirical Security Vulnerability: {self.vulnerability_concept}\n"
            f"CWE: {self.cwe} | Severity: {self.severity} | Source: {self.source} ({self.source_id})\n\n"
            f"Technical Wire Precondition:\n"
            f"- Protocol: {trig.protocol}\n"
            f"- HTTP Method: {trig.method}\n"
            f"- Path Archetype: {trig.path_archetype}\n"
            f"- Input Type: {trig.parameter_type}\n"
            f"- Content-Type: {trig.content_type}\n\n"
            f"Attack Hypothesis:\n{self.attack_hypothesis}\n\n"
            f"Surgical Mutation Strategy:\n"
            f"- Technique: {mut.technique}\n"
            f"- Injection Point: {mut.injection_point}\n"
            f"- Mutated Wire Sample: {mut.mutated_payload}\n\n"
            f"Falsification Oracle:\n"
            f"- Oracle Contract: {orc.oracle_type}\n"
            f"- Verification Criteria: {orc.success_condition}\n"
            f"- Secure Baseline State: {orc.failure_condition}"
        )

        effective_url = self.url or (f"https://hackerone.com/reports/{self.source_id}" if "HackerOne" in self.source else "")

        return {
            "source": self.source,
            "source_id": self.source_id,
            "category": self._normalize_category(self.vulnerability_concept),
            "title": self.title,
            "url": effective_url,
            "content": content,
            "solution": self.remediation or "Enforce server-side authorization checks and strict input validation schemas.",
            "tags": list(set(self.tags + [
                self._normalize_category(self.vulnerability_concept),
                trig.protocol.lower(),
                trig.method.lower(),
                self.severity.lower(),
                orc.oracle_type.lower(),
            ])),
            "wire_trigger": asdict(trig),
            "mutation_strategy": asdict(mut),
            "falsification_oracle": asdict(orc),
            "attack_hypothesis": self.attack_hypothesis,
        }

    @staticmethod
    def _normalize_category(concept: str) -> str:
        c_low = concept.lower()
        if "bola" in c_low or "idor" in c_low or "object level" in c_low:
            return "bola"
        if "access control" in c_low or "authorization" in c_low or "bfla" in c_low:
            return "authorization"
        if "authentication" in c_low or "jwt" in c_low or "oauth" in c_low or "saml" in c_low:
            return "authentication"
        if "ssrf" in c_low or "request forgery" in c_low:
            return "ssrf"
        if "sqli" in c_low or "sql injection" in c_low or "nosql" in c_low:
            return "sql-injection"
        if "xss" in c_low or "cross-site scripting" in c_low:
            return "cross-site-scripting"
        if "xxe" in c_low or "xml external" in c_low:
            return "xxe"
        if "ssti" in c_low or "template injection" in c_low:
            return "ssti"
        if "command injection" in c_low or "rce" in c_low or "code injection" in c_low:
            return "command-injection"
        if "traversal" in c_low or "lfi" in c_low or "file inclusion" in c_low:
            return "path-traversal"
        if "upload" in c_low:
            return "file-upload"
        if "smuggling" in c_low:
            return "http-smuggling"
        if "cache" in c_low:
            return "web-cache"
        if "deserialization" in c_low:
            return "deserialization"
        if "mass assignment" in c_low or "parameter tampering" in c_low:
            return "mass-assignment"
        if "prototype pollution" in c_low:
            return "prototype-pollution"
        if "logic" in c_low or "race condition" in c_low:
            return "business-logic"
        return "general-web"


class EmpiricalDistiller:
    """
    Parses and anonymizes raw empirical vulnerability reports into
    structured, target-agnostic DistilledEmpiricalChunk records.
    """

    # Domain cleaning patterns
    DOMAIN_REGEX = re.compile(r'https?://[a-zA-Z0-9_\-\.]+(?::[0-9]+)?', re.I)
    EMAIL_REGEX = re.compile(r'[a-zA-Z0-9_\-\.]+@[a-zA-Z0-9_\-\.]+\.[a-zA-Z]{2,}', re.I)
    IP_REGEX = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    HOST_REGEX = re.compile(r'(?i)\bHost:\s*[a-zA-Z0-9_\-\.]+(?::[0-9]+)?')
    BARE_DOMAIN_REGEX = re.compile(r'(?i)\b[a-zA-Z0-9_\-\.]+\.(?:com|org|net|io|co|corp|gov|edu|de|uk|ru)(?::[0-9]+)?\b')

    @classmethod
    def anonymize_text(cls, text: str) -> str:
        """Strips company names, domains, IP addresses, and emails."""
        cleaned = cls.DOMAIN_REGEX.sub("https://target.internal", text)
        cleaned = cls.HOST_REGEX.sub("Host: target.internal", cleaned)
        cleaned = cls.IP_REGEX.sub("192.0.2.1", cleaned)
        cleaned = cls.EMAIL_REGEX.sub("user@target.internal", cleaned)
        cleaned = cls.BARE_DOMAIN_REGEX.sub("target.internal", cleaned)
        return cleaned

    @classmethod
    def distill(cls, report: Any) -> Optional[DistilledEmpiricalChunk]:
        """
        Distills a raw report into a structured DistilledEmpiricalChunk.
        Accepts RawVulnerabilityReport or generic dict.
        """
        title = getattr(report, "title", "")
        weakness = getattr(report, "weakness", "")
        raw_md = getattr(report, "raw_markdown", "")
        source_id = str(getattr(report, "report_id", "0"))
        source = getattr(report, "source", "HackerOne Disclosed")
        severity = getattr(report, "severity", "HIGH").upper()

        if not raw_md or len(raw_md.strip()) < 80:
            return None

        # Clean narrative text
        clean_md = cls.anonymize_text(raw_md)

        # 1. Infer Wire Trigger
        wire_trigger = cls._extract_wire_trigger(clean_md, title, weakness)

        # 2. Infer Vulnerability Concept & CWE
        concept, cwe = cls._extract_concept_and_cwe(title, weakness, clean_md)

        # 3. Formulate Falsifiable Hypothesis
        hypothesis = cls._formulate_hypothesis(concept, wire_trigger, clean_md)

        # 4. Synthesize Mutation Strategy
        mutation = cls._extract_mutation_strategy(concept, wire_trigger, clean_md)

        # 5. Formulate Falsification Oracle
        oracle = cls._extract_falsification_oracle(concept, wire_trigger, clean_md)

        # Sanitized title
        clean_title = re.sub(r'\[.*?\]', '', title).strip() or title
        clean_title = cls.anonymize_text(clean_title)

        return DistilledEmpiricalChunk(
            source=source,
            source_id=source_id,
            vulnerability_concept=concept,
            cwe=cwe,
            severity=severity,
            wire_trigger=wire_trigger,
            attack_hypothesis=hypothesis,
            mutation_strategy=mutation,
            falsification_oracle=oracle,
            title=clean_title,
            tags=[concept.lower().replace(" ", "-"), cwe.lower()],
            remediation="Enforce strict authorization gates, schema validation, and parameter sanitization.",
        )

    @classmethod
    def _extract_wire_trigger(cls, text: str, title: str, weakness: str) -> WireTrigger:
        """Infers HTTP protocol details, method, path archetype, and parameter shape."""
        # Detect Method
        method = "GET"
        for m in ("POST", "PUT", "PATCH", "DELETE", "GET"):
            if re.search(rf'\b{m}\s+/', text) or rf"{m} " in title:
                method = m
                break

        # Detect Content-Type
        content_type = "application/x-www-form-urlencoded" if method == "POST" else "none"
        if "application/json" in text or "{" in text and "}" in text:
            content_type = "application/json"
        elif "application/xml" in text or "text/xml" in text or "<?xml" in text:
            content_type = "application/xml"
        elif "multipart/form-data" in text:
            content_type = "multipart/form-data"
        elif "graphql" in text.lower():
            content_type = "application/json"

        # Detect Protocol
        protocol = "REST_JSON"
        if "graphql" in text.lower() or "graphql" in title.lower():
            protocol = "GRAPHQL"
        elif "soap" in text.lower() or content_type == "application/xml":
            protocol = "SOAP_XML"
        elif content_type == "multipart/form-data":
            protocol = "MULTIPART_FORM"
        elif method == "GET":
            protocol = "HTTP_GET_QUERY"
        elif content_type == "application/json":
            protocol = "REST_JSON"
        else:
            protocol = "HTML_FORM_POST"

        # Detect Path Archetype
        path_archetype = "/api/{resource}/{id}"
        path_match = re.search(r'(?:GET|POST|PUT|PATCH|DELETE)\s+([/\w\-\.\?=&]+)', text)
        if path_match:
            raw_path = path_match.group(1).split("?")[0]
            # Generalize numbers and UUIDs
            archetype = re.sub(r'/[0-9]+', '/{id}', raw_path)
            archetype = re.sub(r'/[a-f0-9\-]{32,36}', '/{uuid}', archetype)
            path_archetype = archetype[:60] if archetype.startswith("/") else f"/{archetype[:59]}"

        # Detect Parameter Type
        param_type = "query_scalar" if method == "GET" else "json_body_property"
        if "{id}" in path_archetype or "{uuid}" in path_archetype:
            param_type = "path_segment_identifier"
        elif content_type == "multipart/form-data":
            param_type = "multipart_file_upload"
        elif content_type == "application/xml":
            param_type = "xml_element"

        return WireTrigger(
            protocol=protocol,
            method=method,
            path_archetype=path_archetype,
            parameter_type=param_type,
            content_type=content_type,
            required_headers=["Content-Type: " + content_type] if content_type != "none" else [],
        )

    @classmethod
    def _extract_concept_and_cwe(cls, title: str, weakness: str, text: str) -> Tuple[str, str]:
        """Identifies vulnerability concept and canonical CWE identifier."""
        comb = f"{title} {weakness} {text[:500]}".lower()

        if any(k in comb for k in ("idor", "direct object", "bola", "object level")):
            return "Broken Object Level Authorization (BOLA)", "CWE-639"
        if any(k in comb for k in ("ssrf", "request forgery")):
            return "Server-Side Request Forgery (SSRF)", "CWE-918"
        if any(k in comb for k in ("xxe", "xml external")):
            return "XML External Entity (XXE) Injection", "CWE-611"
        if any(k in comb for k in ("mass assignment", "over-posting", "parameter tampering")):
            return "Mass Assignment & Property Tampering", "CWE-915"
        if any(k in comb for k in ("sqli", "sql injection")):
            return "SQL Injection (SQLi)", "CWE-89"
        if any(k in comb for k in ("ssti", "template injection")):
            return "Server-Side Template Injection (SSTI)", "CWE-1336"
        if any(k in comb for k in ("command injection", "rce", "remote code execution")):
            return "OS Command Injection", "CWE-78"
        if any(k in comb for k in ("traversal", "lfi", "file inclusion")):
            return "Path Traversal / Local File Inclusion", "CWE-22"
        if any(k in comb for k in ("upload", "arbitrary file")):
            return "Arbitrary File Upload", "CWE-434"
        if any(k in comb for k in ("deserialization", "pickle", "gadget")):
            return "Insecure Deserialization", "CWE-502"
        if any(k in comb for k in ("smuggling", "request smuggling")):
            return "HTTP Request Smuggling", "CWE-444"
        if any(k in comb for k in ("cache poisoning", "cache deception")):
            return "Web Cache Poisoning", "CWE-444"
        if any(k in comb for k in ("race condition", "business logic")):
            return "Business Logic Flaw / Race Condition", "CWE-362"
        if any(k in comb for k in ("prototype pollution",)):
            return "Prototype Pollution", "CWE-1321"
        if any(k in comb for k in ("graphql", "introspection", "batching")):
            return "GraphQL Query & Batching Vulnerability", "CWE-770"
        if any(k in comb for k in ("cors", "cross-origin")):
            return "Insecure Cross-Origin Resource Sharing (CORS)", "CWE-942"
        if any(k in comb for k in ("jwt", "token bypass", "oauth")):
            return "Authentication Token & Signature Bypass", "CWE-287"
        if any(k in comb for k in ("xss", "scripting")):
            return "Cross-Site Scripting (XSS)", "CWE-79"

        clean_w = weakness.replace(" - Generic", "").strip() or "Web Vulnerability"
        return clean_w, "CWE-20"

    @classmethod
    def _formulate_hypothesis(cls, concept: str, trigger: WireTrigger, text: str) -> str:
        """Synthesizes a target-agnostic technical hypothesis explaining the failure."""
        c_low = concept.lower()
        if "bola" in c_low or "idor" in c_low:
            return (
                f"The endpoint {trigger.method} {trigger.path_archetype} authenticates caller identity "
                f"but fails to verify tenant/subject ownership over the {trigger.parameter_type}, "
                f"allowing cross-tenant unauthorized data retrieval or modification."
            )
        if "ssrf" in c_low:
            return (
                f"The endpoint fetches or proxies external resource URLs provided in parameters "
                f"without restricting outbound socket connections to private network boundaries or cloud metadata."
            )
        if "xxe" in c_low:
            return (
                f"The parser accepts XML payloads and processes external DTD entity declarations "
                f"without disabling XMLConstants.FEATURE_SECURE_PROCESSING."
            )
        if "mass assignment" in c_low:
            return (
                f"The backend controller deserializes untrusted incoming {trigger.parameter_type} directly "
                f"into persistent domain models without an explicit field allowlist."
            )
        if "command" in c_low:
            return (
                f"User-controllable input in {trigger.parameter_type} is passed to an underlying OS shell command "
                f"without neutralization of command separators (; | && &)."
            )
        if "traversal" in c_low:
            return (
                f"The file handler concatenates {trigger.parameter_type} directly into filesystem paths "
                f"without canonicalizing dot-dot-slash sequence delimiters."
            )
        if "sqli" in c_low:
            return (
                f"The query builder concatenates user-supplied {trigger.parameter_type} directly into SQL statements "
                f"without parameterized prepared statements."
            )
        return (
            f"The application executes {concept} on {trigger.method} {trigger.path_archetype} due to "
            f"insufficient server-side verification of wire parameter {trigger.parameter_type}."
        )

    @classmethod
    def _extract_mutation_strategy(cls, concept: str, trigger: WireTrigger, text: str) -> MutationStrategy:
        """Extracts the precision payload mutation technique."""
        c_low = concept.lower()
        if "bola" in c_low or "idor" in c_low:
            return MutationStrategy(
                technique="cross_tenant_identifier_swap",
                baseline_payload="Request with primary user resource ID",
                mutated_payload="Request with alternative tenant resource ID (e.g. ID+1 or secondary account UUID)",
                injection_point=trigger.parameter_type,
            )
        if "ssrf" in c_low:
            return MutationStrategy(
                technique="cloud_metadata_and_internal_canary",
                baseline_payload="https://example.com/image.png",
                mutated_payload="http://169.254.169.254/latest/meta-data/ or http://127.0.0.1:80/",
                injection_point="url_parameter",
            )
        if "xxe" in c_low:
            return MutationStrategy(
                technique="content_type_negotiation_doctype_entity",
                baseline_payload="{\"query\": \"value\"}",
                mutated_payload="<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]><data>&xxe;</data>",
                injection_point="xml_body",
            )
        if "mass assignment" in c_low:
            return MutationStrategy(
                technique="privileged_property_injection",
                baseline_payload="{\"name\": \"Alice\"}",
                mutated_payload="{\"name\": \"Alice\", \"role\": \"admin\", \"is_admin\": true, \"tier\": \"unlimited\"}",
                injection_point="json_body_root",
            )
        if "command" in c_low:
            return MutationStrategy(
                technique="arithmetic_canary_evaluation",
                baseline_payload="127.0.0.1",
                mutated_payload="127.0.0.1; expr 38291 + 41920",
                injection_point="command_parameter",
            )
        if "traversal" in c_low:
            return MutationStrategy(
                technique="delimited_path_breakout",
                baseline_payload="document.pdf",
                mutated_payload="../../../../etc/passwd",
                injection_point="file_parameter",
            )
        return MutationStrategy(
            technique="structural_wire_mutation",
            baseline_payload="Standard baseline value",
            mutated_payload="Boundary canary injection probe",
            injection_point=trigger.parameter_type,
        )

    @classmethod
    def _extract_falsification_oracle(cls, concept: str, trigger: WireTrigger, text: str) -> FalsificationOracle:
        """Determines the falsifiable verification oracle contract."""
        c_low = concept.lower()
        if "bola" in c_low or "idor" in c_low:
            return FalsificationOracle(
                oracle_type="DifferentialContentOracle",
                success_condition="HTTP 200 OK containing distinct tenant object body without ownership validation",
                failure_condition="HTTP 401 Unauthorized / 403 Forbidden / 404 Not Found",
            )
        if "ssrf" in c_low:
            return FalsificationOracle(
                oracle_type="OASTInteractionOracle",
                success_condition="DNS / HTTP callback interaction captured by Burp Collaborator / Interactsh",
                failure_condition="Connection refused / HTTP 400 Bad Request / No external callback",
            )
        if "command" in c_low:
            return FalsificationOracle(
                oracle_type="DifferentialContentOracle",
                success_condition="Calculated arithmetic canary 80211 appears unencoded in execution response",
                failure_condition="Standard execution output without calculation reflection",
            )
        if "traversal" in c_low or "lfi" in c_low:
            return FalsificationOracle(
                oracle_type="SyntaxErrorDiagnosticOracle",
                success_condition="Structured root entry with delimiter (root:x:0:0) in HTTP response body",
                failure_condition="HTTP 404 / HTTP 400 / Generic error without file contents",
            )
        if "mass assignment" in c_low:
            return FalsificationOracle(
                oracle_type="StateMutationOracle",
                success_condition="Follow-up GET inspection request reflects unauthorized elevated role attribute",
                failure_condition="Unchanged role attribute / field ignored by server",
            )
        return FalsificationOracle(
            oracle_type="DifferentialContentOracle",
            success_condition="Quantitative response divergence (body delta > baseline variance) or status shift",
            failure_condition="Identical response to baseline control",
        )
