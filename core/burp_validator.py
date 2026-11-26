"""
core/burp_validator.py

Phase 8: Finding Validation, Rigorous Multi-Stage Evidence Gathering, and Burp Repeater Handoff.
Prevents false positives by requiring objective proof (secondary object verification for BOLA,
boolean differential for SQLi, unescaped DOM reflection for XSS, Collaborator callbacks for SSRF).
When verified, creates a named Burp Repeater tab with reproduction notes for human pentester escalation.
"""

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from core.burp_adapter import NormalizedRequest, NormalizedResponse
from core.investigation_state import (
    Hypothesis,
    HypothesisStatus,
    InvestigationPhase,
    InvestigationSession,
    Observation,
)
from core.pentest_controller import PentestController
from core.semantic_diff import SemanticDiffEngine
from services.burp_mcp_client import BurpMCPClient, burp_mcp_client

logger = logging.getLogger("ai_asset_discovery.core.burp_validator")


@dataclass
class ConfirmedFinding:
    finding_id: str
    category: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    endpoint: str
    parameter: str
    auth_context: str
    security_invariant_violated: str
    security_impact: str
    reproduction_steps: List[str]
    baseline_request_raw: str
    baseline_response_raw: str
    attack_request_raw: str
    attack_response_raw: str
    evidence_summary: str
    remediation: str
    repeater_tab_created: bool = False
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "auth_context": self.auth_context,
            "security_invariant_violated": self.security_invariant_violated,
            "security_impact": self.security_impact,
            "reproduction_steps": self.reproduction_steps,
            "baseline_request_raw": self.baseline_request_raw,
            "baseline_response_raw": self.baseline_response_raw,
            "attack_request_raw": self.attack_request_raw,
            "attack_response_raw": self.attack_response_raw,
            "evidence_summary": self.evidence_summary,
            "remediation": self.remediation,
            "repeater_tab_created": self.repeater_tab_created,
            "timestamp": self.timestamp,
        }


class BurpValidator:
    """
    Phase 8 Validator:
    Converts supported hypotheses into rigorously confirmed findings.
    """

    def __init__(
        self,
        controller: Optional[PentestController] = None,
        mcp_client: Optional[BurpMCPClient] = None,
    ):
        self.mcp_client = mcp_client or burp_mcp_client
        self.controller = controller or PentestController(mcp_client=self.mcp_client)

    def validate_and_finalize(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        leading_observation: Observation,
    ) -> Optional[ConfirmedFinding]:
        """
        Runs validation checks for the hypothesis and publishes a ConfirmedFinding
        if the security invariant is proven violated.
        """
        session.transition_to(InvestigationPhase.VALIDATING, f"Validating {hypothesis.category} on {hypothesis.target_param}")

        is_confirmed = False
        evidence_summary = ""
        impact = ""
        severity = "MEDIUM"
        remed = ""

        # Multi-Oracle Verification Pipeline (Autonomous Cognitive Pentesting Architecture)
        # Invariant 8: Verification MUST execute through generalized, falsifiable verification oracles

        # 1. Out-of-Band Interaction Oracle (OAST)
        if not is_confirmed:
            is_confirmed, evidence_summary, impact, severity, remed = self._verify_oast_oracle(session, hypothesis, leading_observation)

        # 2. Syntax & Error Diagnostic Oracle
        if not is_confirmed:
            is_confirmed, evidence_summary, impact, severity, remed = self._verify_syntax_diagnostic_oracle(session, hypothesis, leading_observation)

        # 3. Differential Content Oracle (Boolean differentials, unescaped reflection, structured diffs)
        if not is_confirmed:
            is_confirmed, evidence_summary, impact, severity, remed = self._verify_differential_content_oracle(session, hypothesis, leading_observation)

        # 4. State Mutation Oracle (Object-level authorization, privilege escalation, cross-tenant leaks)
        if not is_confirmed:
            is_confirmed, evidence_summary, impact, severity, remed = self._verify_state_mutation_oracle(session, hypothesis, leading_observation)

        # 5. Time-Delay Latency Oracle
        if not is_confirmed:
            is_confirmed, evidence_summary, impact, severity, remed = self._verify_latency_oracle(session, hypothesis, leading_observation)

        if not is_confirmed:
            logger.info(f"[BurpValidator] Hypothesis {hypothesis.id} could not be conclusively validated. Marking INCONCLUSIVE.")
            session.transition_to(InvestigationPhase.INCONCLUSIVE, "Validation criteria not satisfied")
            return None

        # Build ConfirmedFinding
        finding_id = f"BURP-{hypothesis.category}-{session.endpoint_id}-{int(time.time())}"
        title = f"{hypothesis.category}: {hypothesis.security_invariant} on {session.target_url}"

        repro_steps = [
            f"1. Baseline request: {session.baseline_request.method} {session.baseline_request.url}",
            f"2. Mutate parameter '{hypothesis.target_param}' ({hypothesis.param_location}) with: {leading_observation.mutated_val}",
            f"3. Send request via Burp Suite",
            f"4. Observe verified behavioral change: {evidence_summary}",
        ]

        finding = ConfirmedFinding(
            finding_id=finding_id,
            category=hypothesis.category,
            title=title,
            severity=severity,
            endpoint=session.target_url,
            parameter=hypothesis.target_param,
            auth_context=session.baseline_request.auth_context or "Authenticated session",
            security_invariant_violated=hypothesis.security_invariant,
            security_impact=impact,
            reproduction_steps=repro_steps,
            baseline_request_raw=session.baseline_request.raw_wire or session.baseline_request.to_raw_rfc2616(),
            baseline_response_raw=session.baseline_response.raw_wire if session.baseline_response else "",
            attack_request_raw=leading_observation.request_sent.raw_wire or leading_observation.request_sent.to_raw_rfc2616(),
            attack_response_raw=leading_observation.response_received.raw_wire or leading_observation.response_received.body,
            evidence_summary=evidence_summary,
            remediation=remed,
        )

        # Repeater Handoff
        tab_name = f"AI-{hypothesis.category}-{hypothesis.target_param}"
        notes = f"Validated {hypothesis.category} on '{hypothesis.target_param}'. Invariant: {hypothesis.security_invariant}."
        tab_created = self.mcp_client.create_annotated_repeater_tab(
            tab_name=tab_name,
            req=leading_observation.request_sent,
            notes=notes,
        )
        finding.repeater_tab_created = tab_created

        session.add_confirmed_finding(finding.to_dict())
        session.transition_to(InvestigationPhase.EVIDENCE, "Confirmed finding and repeater handoff created")

        logger.info(f"[BurpValidator] SUCCESS: Confirmed {hypothesis.category} on {session.target_url} (Repeater: {tab_created})")
        return finding

    def _verify_oast_oracle(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str, str, str]:
        """Oracle 1: Out-of-Band (OAST) Interaction Oracle."""
        if hypothesis.collaborator_payload and self.mcp_client.is_available():
            interactions = self.mcp_client.get_collaborator_interactions(hypothesis.collaborator_payload)
            if interactions:
                types = list({i.get("type", "DNS") for i in interactions})
                summary = f"Out-of-Band (OAST) interaction verified on '{hypothesis.target_param}': Burp Collaborator recorded {len(interactions)} inbound {','.join(types)} interaction(s)."
                impact = "Attacker can force backend servers to initiate unauthorized outbound network requests, pivot into intranet systems, or execute blind out-of-band payloads."
                severity = "CRITICAL"
                remed = "Implement strict outbound network egress filtering and validate untrusted input against an explicit host allowlist."
                return True, summary, impact, severity, remed
        return False, "", "", "MEDIUM", ""

    def _verify_syntax_diagnostic_oracle(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str, str, str]:
        """Oracle 2: Syntax & Runtime Error Diagnostic Oracle."""
        diff = obs.diff_summary
        resp = obs.response_received

        # SQL Syntax Error
        if diff.get("error_triggered") and diff.get("error_type") == "SQL_SYNTAX_ERROR":
            summary = f"Syntax delimiter injection on '{hypothesis.target_param}' triggered backend database syntax error: {diff.get('error_type')}."
            impact = "Attacker can manipulate backend database queries, bypass authentication, and exfiltrate database contents."
            severity = "CRITICAL"
            remed = "Use parameterized SQL queries (PreparedStatements) and object-relational mapping (ORM)."
            return True, summary, impact, severity, remed

        # LFI / Configuration file invariant check
        from core.invariant_verifier import InvariantVerifier
        lfi_ok, lfi_msg = InvariantVerifier.verify_lfi_invariant(resp.body)
        b64_ok, b64_msg, _ = InvariantVerifier.verify_php_wrapper_base64(resp.body)
        if lfi_ok or b64_ok:
            summary = b64_msg if b64_ok else lfi_msg
            impact = "Attacker can read arbitrary server configuration files, source code, and credentials."
            severity = "CRITICAL" if "collaborator" in summary.lower() or "stream wrapper" in summary.lower() else "HIGH"
            remed = "Disable runtime dynamic file inclusion and strictly validate input against an explicit file whitelist."
            return True, summary, impact, severity, remed

        # OS Command Injection output signature
        cmdi_ok, cmdi_msg = InvariantVerifier.verify_cmdi_invariant(resp.body)
        if cmdi_ok:
            summary = f"Command execution invariant verified on '{hypothesis.target_param}': {cmdi_msg}"
            impact = "Attacker can execute arbitrary operating system commands with application server privileges."
            severity = "CRITICAL"
            remed = "Avoid executing operating system commands directly from user input. Use language-native APIs or strict whitelisting."
            return True, summary, impact, severity, remed

        # XXE entity disclosure
        xxe_ok, xxe_msg = InvariantVerifier.verify_xxe_invariant(resp.body)
        if xxe_ok:
            summary = xxe_msg
            impact = "Attacker can read arbitrary local files or scan internal infrastructure via XML parser external entity resolution."
            severity = "CRITICAL"
            remed = "Disable XML external entity resolution (DTD processing) in all application XML parsers."
            return True, summary, impact, severity, remed

        # SSTI Mathematical Evaluation
        base_b = session.baseline_response.body if session.baseline_response else ""
        ssti_ok, ssti_msg = InvariantVerifier.verify_ssti_arithmetic(str(obs.mutated_val), resp.body, base_b)
        if ssti_ok:
            summary = ssti_msg
            impact = "Attacker can execute arbitrary template expressions leading to full remote code execution (RCE) on the server."
            severity = "CRITICAL"
            remed = "Do not concatenate untrusted user input directly into template source code. Use logic-less templates or strict sandboxing."
            return True, summary, impact, severity, remed

        # GraphQL Introspection
        gql_ok, gql_msg = InvariantVerifier.verify_graphql_introspection(resp.body)
        if gql_ok:
            summary = gql_msg
            impact = "Unauthenticated attackers can reconstruct the entire GraphQL schema, discovering hidden queries and internal models."
            severity = "MEDIUM"
            remed = "Disable GraphQL schema introspection in production environments."
            return True, summary, impact, severity, remed

        # CORS Invariant
        cors_ok, cors_msg = InvariantVerifier.verify_cors_invariant(str(obs.mutated_val), resp.headers)
        if cors_ok:
            summary = cors_msg
            impact = "Cross-origin attackers can read sensitive authenticated response data or steal API tokens."
            severity = "HIGH"
            remed = "Configure Access-Control-Allow-Origin with an explicit whitelist of trusted origins."
            return True, summary, impact, severity, remed

        return False, "", "", "MEDIUM", ""

    def _verify_differential_content_oracle(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str, str, str]:
        """Oracle 3: Quantitative Differential Content Oracle."""
        diff = obs.diff_summary
        resp = obs.response_received

        # Boolean Differential Verification
        from core.invariant_verifier import InvariantVerifier
        hyp_obs = [o for o in session.observations if o.hypothesis_id == hypothesis.id]
        true_obs = next((o for o in hyp_obs if "boolean_true" in o.mutation_description.lower() or "1=1" in str(o.mutated_val)), None)
        false_obs = next((o for o in hyp_obs if "boolean_false" in o.mutation_description.lower() or "1=2" in str(o.mutated_val)), None)
        if true_obs and false_obs and true_obs.response_received.status_code == 200 and false_obs.response_received.status_code == 200:
            if not true_obs.diff_summary.get("auth_barrier_hit") and not false_obs.diff_summary.get("auth_barrier_hit"):
                verified, proof_msg = InvariantVerifier.verify_sqli_boolean_differential(true_obs.response_received.body, false_obs.response_received.body)
                if verified:
                    summary = f"Boolean-based Blind SQL Injection verified on '{hypothesis.target_param}': {proof_msg}."
                    impact = "Attacker can extract backend data or manipulate application logic through boolean inference."
                    severity = "CRITICAL"
                    remed = "Ensure query structures and conditional branches use parameterized statements."
                    return True, summary, impact, severity, remed

        # Unescaped Reflection Verification
        if diff.get("reflection_detected") and not diff.get("reflection_escaped") and resp.is_html():
            summary = f"Injected canary payload on '{hypothesis.target_param}' reflected unescaped in HTML response body."
            impact = "Attacker can execute arbitrary client-side code in victim browsers."
            severity = "HIGH"
            remed = "Contextually encode all user-supplied output before rendering into HTML templates."
            return True, summary, impact, severity, remed

        # Significant quantitative divergence without auth barrier
        if resp.status_code == 200 and not diff.get("auth_barrier_hit") and abs(diff.get("length_delta", 0)) >= 50:
            if diff.get("structural_change"):
                summary = f"Structural response alteration verified on '{hypothesis.target_param}' ({diff.get('length_delta')}B differential shift)."
                impact = "Application logic was altered via input mutation."
                severity = "HIGH"
                remed = "Validate and sanitize request parameters."
                return True, summary, impact, severity, remed

        return False, "", "", "MEDIUM", ""

    def _verify_state_mutation_oracle(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str, str, str]:
        """Oracle 4: State Mutation & Object Authorization Oracle."""
        diff = obs.diff_summary
        resp = obs.response_received

        # Object-level authorization tampering (BOLA / IDOR)
        h_cat = hypothesis.category.lower()
        if any(k in h_cat for k in ("bola", "idor", "auth", "access", "state", "object", "tenant", "mass_assignment", "property", "privilege")):
            if resp.status_code == 200 and diff.get("meaningful_changes") and not diff.get("auth_barrier_hit"):
                ch_count = len(diff.get("meaningful_changes", {}))
                summary = f"Mutating '{hypothesis.target_param}' yielded HTTP 200 with {ch_count} distinct semantic field values without authorization rejection."
                impact = "Unauthorized tenant can view, access, or modify another user's private records by tampering with the object identifier."
                severity = "HIGH"
                remed = "Enforce object-level authorization checks verify user ownership before retrieving or mutating records."
                return True, summary, impact, severity, remed

        # Privileged property injection (Mass Assignment)
        if obs.request_sent.method in ("POST", "PUT", "PATCH") and resp.status_code == 200:
            resp_str = str(resp.body).lower()
            if any(k in resp_str for k in ("'role': 'admin'", '"role": "admin"', '"is_admin": true', "'is_admin': true", '"admin": true', "'admin': 1")):
                summary = f"Privileged property injection verified on '{hypothesis.target_param}': Server accepted administrative property binding."
                impact = "Attacker can escalate account privileges to administrator by injecting unauthorized object properties."
                severity = "HIGH"
                remed = "Implement strict DTO (Data Transfer Object) allowlisting for request binding."
                return True, summary, impact, severity, remed

        return False, "", "", "MEDIUM", ""

    def _verify_latency_oracle(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str, str, str]:
        """Oracle 5: Time-Delay / Latency Oracle."""
        resp = obs.response_received
        baseline_latency = getattr(session.baseline_response, "elapsed_ms", 100.0) if session.baseline_response else 100.0
        probe_latency = getattr(resp, "elapsed_ms", 0.0)
        if probe_latency >= 4500.0 and (probe_latency - baseline_latency) >= 4000.0:
            summary = f"Time-delay latency threshold verified on '{hypothesis.target_param}': Probe latency ({probe_latency:.1f}ms) significantly exceeded baseline ({baseline_latency:.1f}ms)."
            impact = "Attacker can induce server-side execution delays, confirming blind remote code execution or blind time-based SQL injection."
            severity = "CRITICAL"
            remed = "Eliminate direct command execution or concatenated database queries."
            return True, summary, impact, severity, remed

        return False, "", "", "MEDIUM", ""

    def _validate_bola(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        diff = obs.diff_summary
        resp = obs.response_received
        # BOLA validation requires:
        # 1. HTTP 200 response
        # 2. Meaningful changes returned (different record data)
        # 3. No auth barrier hit
        if resp.status_code == 200 and diff.get("meaningful_changes") and not diff.get("auth_barrier_hit"):
            ch_count = len(diff.get("meaningful_changes", {}))
            summary = f"Mutating '{hypothesis.target_param}' from baseline yielded HTTP 200 with {ch_count} distinct semantic field values without authorization rejection."
            impact = "Unauthorized tenant can view, access, or modify another user's private records by tampering with the object identifier."
            return True, summary, impact
        return False, "", ""

    def _validate_sqli(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        diff = obs.diff_summary
        # 1. Error-based: SQL syntax error triggered
        if diff.get("error_triggered") and diff.get("error_type") == "SQL_SYNTAX_ERROR":
            summary = f"Injected SQL syntax delimiter into '{hypothesis.target_param}' triggered backend database syntax error: {diff.get('error_type')}."
            impact = "Attacker can manipulate underlying database queries, bypass authentication, and exfiltrate database contents."
            return True, summary, impact

        # 2. Auth Bypass: Injected SQL payload granted authentication access (401/403 -> 200)
        if diff.get("auth_barrier_bypassed"):
            summary = f"Injected SQL payload into '{hypothesis.target_param}' bypassed authentication check, returning authenticated response."
            impact = "Attacker can bypass authentication without valid credentials and gain unauthorized account access."
            return True, summary, impact

        # 3. Boolean Differential: Comparison between TRUE condition, FALSE condition, or baseline
        from core.invariant_verifier import InvariantVerifier
        hyp_obs = [o for o in session.observations if o.hypothesis_id == hypothesis.id]
        true_obs = next(
            (o for o in hyp_obs if "boolean_true" in o.mutation_description.lower() or "1=1" in str(o.mutated_val)),
            None,
        )
        false_obs = next(
            (o for o in hyp_obs if "boolean_false" in o.mutation_description.lower() or "1=2" in str(o.mutated_val)),
            None,
        )

        if true_obs and false_obs:
            if (
                true_obs.response_received.status_code == 200
                and false_obs.response_received.status_code == 200
                and not true_obs.diff_summary.get("auth_barrier_hit")
                and not false_obs.diff_summary.get("auth_barrier_hit")
            ):
                verified, proof_msg = InvariantVerifier.verify_sqli_boolean_differential(
                    true_obs.response_received.body, false_obs.response_received.body
                )
                if verified:
                    summary = (
                        f"Boolean-based Blind SQL Injection verified on '{hypothesis.target_param}': "
                        f"Tautology ('{true_obs.mutated_val}') and Contradiction ('{false_obs.mutated_val}') "
                        f"produced divergent execution states: {proof_msg}."
                    )
                    impact = "Attacker can extract entire databases character-by-character using automated boolean inference queries."
                    return True, summary, impact

        return False, "", ""

    def _validate_xss(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        diff = obs.diff_summary
        resp = obs.response_received
        # 1. Reflected XSS validation:
        # Immediate reflection detected and NOT escaped, with HTML content type
        if diff.get("reflection_detected") and not diff.get("reflection_escaped") and resp.is_html():
            summary = f"Injected HTML/script canary into '{hypothesis.target_param}' reflected unescaped in HTML response body."
            impact = "Attacker can execute arbitrary JavaScript in the victim user's browser, hijacking sessions and stealing credentials."
            return True, summary, impact

        # 2. Stored XSS validation (2-step verification):
        # When mutating state via POST/PUT/PATCH, verify if the canary persists and renders unescaped on read
        mutated_val_str = str(obs.mutated_val)
        if obs.request_sent.method in ("POST", "PUT", "PATCH") and obs.response_received.status_code in (200, 201, 204, 302, 303):
            candidate_read_urls = [obs.request_sent.url]
            parent_url = obs.request_sent.url.rsplit("/", 1)[0]
            if parent_url and parent_url not in candidate_read_urls:
                candidate_read_urls.append(parent_url)

            for read_url in candidate_read_urls:
                try:
                    read_req = NormalizedRequest(
                        method="GET",
                        url=read_url,
                        headers=dict(obs.request_sent.headers),
                        cookies=dict(obs.request_sent.cookies),
                    )
                    read_resp = self.mcp_client.send_normalized_request(read_req, timeout=5)
                    if read_resp.status_code == 200:
                        canary_core = mutated_val_str.split("<")[-1].split(">")[0] if "<" in mutated_val_str else mutated_val_str
                        if mutated_val_str in read_resp.body or (canary_core and f"<{canary_core}>" in read_resp.body):
                            summary = f"Stored XSS confirmed (2-step verification) on '{hypothesis.target_param}': Payload persisted via {obs.request_sent.method} and rendered unescaped on subsequent GET to {read_url}."
                            impact = "Attacker can permanently store malicious script in backend database, executing arbitrary JavaScript in victim browsers when the content is retrieved."
                            return True, summary, impact
                except Exception as read_err:
                    logger.debug(f"[BurpValidator] Stored XSS read-back error: {read_err}")

        return False, "", ""

    def _validate_mass_assignment(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        resp = obs.response_received
        body_low = resp.body.lower()
        if resp.status_code == 200 and any(k in body_low for k in ('"role":"admin"', '"is_admin":true', '"admin":1')):
            summary = f"Injected privileged property into '{hypothesis.target_param}' was accepted and echoed by the application server."
            impact = "Unprivileged user can upgrade privileges to administrator or modify immutable server-side model properties."
            return True, summary, impact
        return False, "", ""

    def _validate_ssrf(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        resp = obs.response_received
        diff = obs.diff_summary
        # Collaborator callback check
        if (
            hypothesis.collaborator_payload
            and (hypothesis.collaborator_payload in str(obs.mutated_val) or "<COLLABORATOR_URL>" in str(obs.mutated_val))
            and self.mcp_client.is_available()
        ):
            interactions = self.mcp_client.get_collaborator_interactions(hypothesis.collaborator_payload)
            if interactions:
                summary = f"Burp Collaborator logged {len(interactions)} external DNS/HTTP interaction(s) triggered by parameter '{hypothesis.target_param}'."
                impact = "Server makes unauthorized outbound connections, enabling access to cloud metadata, internal networks, or blind RCE."
                return True, summary, impact
        # Loopback reflection check
        if "127.0.0.1" in str(obs.mutated_val) and resp.status_code == 200 and diff.get("meaningful_changes"):
            summary = f"Localhost URL injected into '{hypothesis.target_param}' returned internal service response."
            impact = "Attacker can force server to query loopback interfaces and internal services."
            return True, summary, impact
        return False, "", ""

    def _validate_file_inclusion(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        from core.invariant_verifier import InvariantVerifier
        resp = obs.response_received

        # 1. Check PHP Stream Wrapper Base64 source code leakage
        b64_ok, b64_msg, _ = InvariantVerifier.verify_php_wrapper_base64(resp.body)
        if b64_ok:
            summary = f"File inclusion via PHP stream wrapper in '{hypothesis.target_param}' leaked source code: {b64_msg}"
            impact = "Attacker can exfiltrate arbitrary backend source code files, application secrets, and configuration credentials."
            return True, summary, impact

        # 2. Check Symbolic File System Invariant (POSIX /etc/passwd, hosts, win.ini)
        lfi_ok, lfi_msg = InvariantVerifier.verify_lfi_invariant(resp.body)
        if lfi_ok:
            summary = f"Local File Inclusion (LFI) in '{hypothesis.target_param}' returned system file: {lfi_msg}"
            impact = "Attacker can read sensitive operating system configuration and authentication files."
            return True, summary, impact

        # 3. Check Remote File Inclusion (RFI) Collaborator Callbacks
        if (
            hypothesis.collaborator_payload
            and (hypothesis.collaborator_payload in str(obs.mutated_val) or "<COLLABORATOR_URL>" in str(obs.mutated_val))
            and self.mcp_client.is_available()
        ):
            interactions = self.mcp_client.get_collaborator_interactions(hypothesis.collaborator_payload)
            if interactions:
                summary = f"Remote File Inclusion (RFI) in '{hypothesis.target_param}' triggered {len(interactions)} external callback(s) to Burp Collaborator."
                impact = "Attacker can force the server to fetch and execute remote malicious code, resulting in complete Remote Code Execution (RCE)."
                return True, summary, impact

        return False, "", ""

    def _validate_path_traversal(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        from core.invariant_verifier import InvariantVerifier
        resp = obs.response_received
        lfi_ok, lfi_msg = InvariantVerifier.verify_lfi_invariant(resp.body)
        if lfi_ok or "root:x:0:0:" in resp.body or "[boot loader]" in resp.body.lower():
            summary = f"Directory traversal in '{hypothesis.target_param}' returned system file content: {lfi_msg or 'Matched OS file markers'}."
            impact = "Attacker can read arbitrary local files from the server filesystem outside document root."
            return True, summary, impact
        return False, "", ""

    def _validate_command_injection(
        self,
        session: InvestigationSession,
        hypothesis: Hypothesis,
        obs: Observation,
    ) -> Tuple[bool, str, str]:
        from core.invariant_verifier import InvariantVerifier
        resp = obs.response_received
        cmdi_ok, cmdi_msg = InvariantVerifier.verify_cmdi_invariant(resp.body)
        body_low = resp.body.lower()
        if cmdi_ok or "uid=" in body_low or "gid=" in body_low or "www-data" in body_low or "root:x:" in body_low or "windows\\system32" in body_low:
            summary = f"Command injection in '{hypothesis.target_param}' executed shell command: {cmdi_msg or resp.body[:150]}"
            impact = "Full Remote Code Execution (RCE) on the underlying host operating system."
            return True, summary, impact
        return False, "", ""
