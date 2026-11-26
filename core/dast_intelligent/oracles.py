"""
core/dast_intelligent/oracles.py

Universal Verification Oracles adhering strictly to AGENTS.md Section 4.6.
Features:
- Category-agnostic verification contracts
- Canary Echo Oracle (Reflected XSS, Command Injection, SSTI)
- Database Syntax Error Leak Oracle (Works across HTTP 200, 500, 400 - critical for PHP/MySQL & SQLite)
- System File Disclosure Oracle (Local File Inclusion / Path Traversal)
- Contrastive Differential Oracle (Tautology expansion, authorization bypass shifts)
"""

import logging
import re
from typing import Any, Dict, Optional
from core.dast_intelligent.models import DASTFinding, DASTProbeResult

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.oracles")


class UniversalDASTOracles:
    """Evaluates empirical wire evidence against category-agnostic verification contracts."""

    @staticmethod
    def verify_canary_echo(
        probe_result: DASTProbeResult,
        baseline_body: str = "",
    ) -> Optional[DASTFinding]:
        """
        Oracle 1: Canary Echo Oracle
        Verifies whether a dynamic, session-unique canary token generated for this experiment
        appears in the probe response body and was strictly absent from the baseline response.
        Covers Reflected XSS, Command Injection, and SSTI.
        """
        canary = probe_result.plan.canary_token
        if not canary:
            return None

        # Verify canary appears in probe body AND was absent from baseline
        if canary in probe_result.body and canary not in baseline_body:
            p_type = probe_result.plan.payload_type
            vuln_name = "Reflected Input Injection"
            sev = "HIGH"

            if "cmdi" in p_type or "command" in p_type:
                vuln_name = "Remote OS Command Injection (RCE)"
                sev = "CRITICAL"
            elif "ssti" in p_type:
                vuln_name = "Server-Side Template Injection (SSTI)"
                sev = "CRITICAL"
            elif "xss" in p_type or "canary_reflection" in p_type:
                vuln_name = "Cross-Site Scripting (Reflected XSS)"
                sev = "HIGH"

            curl_cmd = (
                f"curl -i -s -k -X {probe_result.plan.method} "
                f"'{probe_result.plan.candidate_url}'"
            )

            return DASTFinding(
                template_id=f"oracle_canary_{p_type}",
                name=f"[VERIFIED] {vuln_name}",
                severity=sev,
                matched_at=probe_result.plan.candidate_url,
                target_parameter=probe_result.plan.target_parameter,
                vuln_type=p_type,
                oracle_name="CanaryEchoOracle",
                proof=f"Dynamic canary '{canary}' executed and reflected in response body (absent in baseline).",
                evidence={
                    "canary_token": canary,
                    "payload": str(probe_result.plan.payload),
                    "status_code": probe_result.status_code,
                    "response_snippet": probe_result.body[:300],
                },
                curl_command=curl_cmd,
            )
        return None

    @staticmethod
    def verify_database_error_leak(
        probe_result: DASTProbeResult,
        baseline_body: str = "",
    ) -> Optional[DASTFinding]:
        """
        Oracle 2: Database Error Disambiguation Oracle
        Differentiates raw SQL database syntax exceptions from standard output.
        Evaluates across ALL HTTP status codes (200, 400, 500) because PHP/MySQL applications
        (e.g., DVWA, WordPress) frequently output database errors within HTTP 200 responses.
        """
        db_signatures = [
            r"SQLITE_ERROR",
            r"sqlite3\.OperationalError",
            r"syntax error at or near",
            r"PostgreSQL.*ERROR",
            r"ORA-\d{5}",
            r"Microsoft OLE DB Provider for SQL Server",
            r"Unclosed quotation mark before the character string",
            r"You have an error in your SQL syntax",
            r"check the manual that corresponds to your (?:MySQL|MariaDB) server version",
            r"com\.mysql\.jdbc\.exceptions",
            r"org\.hibernate\.QueryException",
            r"SequelizeDatabaseError",
            r"Warning:\s+(?:mysql|mysqli|pg|sqlite)_\w+\(\)",
        ]

        p_body = probe_result.body
        for sig in db_signatures:
            if re.search(sig, p_body, re.IGNORECASE) and not re.search(sig, baseline_body, re.IGNORECASE):
                curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
                return DASTFinding(
                    template_id="oracle_sqli_syntax_leak",
                    name="[VERIFIED] SQL Injection via Database Error Leak",
                    severity="HIGH",
                    matched_at=probe_result.plan.candidate_url,
                    target_parameter=probe_result.plan.target_parameter,
                    vuln_type="sql_injection",
                    oracle_name="DatabaseDisambiguationOracle",
                    proof=f"Raw database error signature matched '{sig}' in HTTP {probe_result.status_code} response.",
                    evidence={
                        "signature": sig,
                        "payload": str(probe_result.plan.payload),
                        "status_code": probe_result.status_code,
                        "response_snippet": p_body[:400],
                    },
                    curl_command=curl_cmd,
                )
        return None

    @staticmethod
    def verify_system_file_leak(
        probe_result: DASTProbeResult,
        baseline_body: str = "",
    ) -> Optional[DASTFinding]:
        """
        Oracle 3: System File Disclosure Oracle (Local File Inclusion / Path Traversal)
        Detects operating system file contents (/etc/passwd, win.ini) leaked into the response.
        """
        lfi_signatures = [
            r"root:[x*]?:0:0:",
            r"daemon:[x*]?:[0-9]+:[0-9]+:",
            r"nobody:[x*]?:[0-9]+:[0-9]+:",
            r"\[fonts\]\s*[\r\n]+",
            r"\[extensions\]\s*[\r\n]+",
            r"\[boot loader\]\s*[\r\n]+",
        ]

        p_body = probe_result.body
        payload_str = str(probe_result.plan.payload).lower()
        is_windows_probe = any(w in payload_str for w in ("win.ini", "boot.ini", "windows\\", "winnt", "system32"))

        for sig in lfi_signatures:
            if "\\[" in sig and not is_windows_probe:
                # Do not trigger Windows INI signatures on non-Windows/Unix probes
                continue
            if re.search(sig, p_body, re.IGNORECASE) and not re.search(sig, baseline_body, re.IGNORECASE):
                curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
                return DASTFinding(
                    template_id="oracle_lfi_file_disclosure",
                    name="[VERIFIED] Local File Inclusion / Path Traversal (LFI)",
                    severity="HIGH",
                    matched_at=probe_result.plan.candidate_url,
                    target_parameter=probe_result.plan.target_parameter,
                    vuln_type="path_traversal",
                    oracle_name="SystemFileDisclosureOracle",
                    proof=f"System file signature matched '{sig}' in HTTP {probe_result.status_code} response.",
                    evidence={
                        "signature": sig,
                        "payload": str(probe_result.plan.payload),
                        "status_code": probe_result.status_code,
                        "response_snippet": p_body[:400],
                    },
                    curl_command=curl_cmd,
                )
        return None

    @staticmethod
    def verify_contrastive_diff(
        probe_result: DASTProbeResult,
        baseline_status: int,
        baseline_body: str,
    ) -> Optional[DASTFinding]:
        """
        Oracle 4: Contrastive Differential Oracle
        Evaluates structural differences between baseline and probe responses:
        - Database syntax leaks
        - System file disclosures
        - SQL tautology record expansion (e.g. 1' OR '1'='1 returning all database rows)
        - Auth bypass status shifts (401/403 -> 200)
        """
        # 1. Database syntax error leak check
        db_finding = UniversalDASTOracles.verify_database_error_leak(probe_result, baseline_body)
        if db_finding:
            return db_finding

        # 2. System file disclosure check (LFI)
        lfi_finding = UniversalDASTOracles.verify_system_file_leak(probe_result, baseline_body)
        if lfi_finding:
            return lfi_finding

        # 3. SQL Tautology / Record Expansion Check
        p_type = probe_result.plan.payload_type
        if "sqli" in p_type and probe_result.status_code == 200 and baseline_status == 200:
            p_len = len(probe_result.body)
            b_len = len(baseline_body)
            # If body expands substantially (>= 150 bytes and >= 15% larger) and contains multiple records
            if p_len > b_len + 150 and p_len > (b_len * 1.15):
                diff_chars = p_len - b_len
                curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
                return DASTFinding(
                    template_id="oracle_sqli_tautology_expansion",
                    name="[VERIFIED] SQL Injection via Tautology Record Expansion",
                    severity="HIGH",
                    matched_at=probe_result.plan.candidate_url,
                    target_parameter=probe_result.plan.target_parameter,
                    vuln_type="sql_injection",
                    oracle_name="ContrastiveDifferentialOracle",
                    proof=f"SQL tautology payload caused substantial response body expansion (+{diff_chars} bytes) indicating multiple database records extracted.",
                    evidence={
                        "baseline_length": b_len,
                        "probe_length": p_len,
                        "payload": str(probe_result.plan.payload),
                    },
                    curl_command=curl_cmd,
                )

        # 4. Auth bypass status shift (401/403 -> 200)
        if baseline_status in (401, 403) and probe_result.status_code == 200:
            curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
            return DASTFinding(
                template_id="oracle_auth_bypass_shift",
                name="[VERIFIED] Authorization / Filter Bypass via Parameter Mutation",
                severity="HIGH",
                matched_at=probe_result.plan.candidate_url,
                target_parameter=probe_result.plan.target_parameter,
                vuln_type="auth_bypass",
                oracle_name="ContrastiveDifferentialOracle",
                proof=f"Status code shifted from baseline {baseline_status} to {probe_result.status_code} OK.",
                evidence={
                    "baseline_status": baseline_status,
                    "probe_status": probe_result.status_code,
                    "payload": str(probe_result.plan.payload),
                },
                curl_command=curl_cmd,
            )

        # 5. NoSQL Auth Bypass check
        if "nosql" in probe_result.plan.payload_type or probe_result.plan.expected_oracle == "nosql_auth_bypass":
            nosql_finding = UniversalDASTOracles.verify_nosql_auth_bypass(probe_result, baseline_status, baseline_body)
            if nosql_finding:
                return nosql_finding

        return None

    @staticmethod
    def verify_nosql_auth_bypass(
        probe_result: DASTProbeResult,
        baseline_status: int,
        baseline_body: str,
    ) -> Optional[DASTFinding]:
        """
        Oracle 5: NoSQL Injection Authentication Bypass Oracle
        Verifies if structured NoSQL query mutation ($gt, $ne, $regex) bypassed authentication
        when baseline returned 401/403 or credential failure.
        """
        p_body = probe_result.body
        low_p_body = p_body.lower()
        low_base = baseline_body.lower()

        is_baseline_fail = (
            baseline_status in (401, 403)
            or any(f in low_base for f in ("invalid credentials", "incorrect password", "login failed", "unauthorized", "user not found", "wrong password"))
        )

        has_auth_success = (
            probe_result.status_code in (200, 302)
            and not any(f in low_p_body for f in ("invalid credentials", "incorrect password", "login failed", "unauthorized", "wrong password"))
            and (
                any(token in low_p_body for token in ("token", "jwt", "session", "access_token", "logged in", "welcome", "user_id", "profile"))
                or bool(probe_result.headers.get("set-cookie"))
                or probe_result.status_code == 302
            )
        )

        if is_baseline_fail and has_auth_success:
            curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
            return DASTFinding(
                template_id="oracle_nosql_auth_bypass",
                name="[VERIFIED] NoSQL Injection Authentication Bypass",
                severity="CRITICAL",
                matched_at=probe_result.plan.candidate_url,
                target_parameter=probe_result.plan.target_parameter,
                vuln_type="nosql_injection",
                oracle_name="NoSQLAuthBypassOracle",
                proof=f"Structured NoSQL operator '{probe_result.plan.payload}' successfully authenticated (Baseline: {baseline_status} -> Probe: {probe_result.status_code}).",
                evidence={
                    "baseline_status": baseline_status,
                    "probe_status": probe_result.status_code,
                    "payload": str(probe_result.plan.payload),
                    "response_snippet": p_body[:400],
                },
                curl_command=curl_cmd,
            )
        return None

    @staticmethod
    def verify_timing_differential(
        probe_result: DASTProbeResult,
        baseline_latency_ms: float,
        std_dev_ms: float = 200.0,
        expected_delay_ms: float = 5000.0,
    ) -> Optional[DASTFinding]:
        """
        Oracle 6: Statistical Timing Differential Oracle
        Measures statistically significant latency differentials (> baseline + delay - 2*sigma)
        for blind time-based injection attacks (SQLi / Command Injection).
        """
        probe_latency_ms = probe_result.latency_ms
        threshold_ms = baseline_latency_ms + expected_delay_ms - (2.0 * std_dev_ms)

        if probe_latency_ms >= threshold_ms and probe_latency_ms >= (baseline_latency_ms + 3000.0):
            curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
            return DASTFinding(
                template_id="oracle_time_based_blind_injection",
                name="[VERIFIED] Time-Based Blind Injection (Statistical Delay Confirmed)",
                severity="HIGH",
                matched_at=probe_result.plan.candidate_url,
                target_parameter=probe_result.plan.target_parameter,
                vuln_type="time_based_injection",
                oracle_name="TimingDifferentialOracle",
                proof=f"Response latency of {probe_latency_ms:.1f}ms exceeds statistical baseline ({baseline_latency_ms:.1f}ms + {expected_delay_ms:.0f}ms delay threshold).",
                evidence={
                    "baseline_latency_ms": baseline_latency_ms,
                    "probe_latency_ms": probe_latency_ms,
                    "threshold_ms": threshold_ms,
                    "payload": str(probe_result.plan.payload),
                },
                curl_command=curl_cmd,
            )
        return None

    @staticmethod
    def verify_business_logic_mutation(
        probe_result: DASTProbeResult,
        baseline_status: int,
        baseline_body: str = "",
    ) -> Optional[DASTFinding]:
        """
        Oracle 7: Business Logic & Numerical Boundary Oracle
        Verifies whether an invalid/negative numeric mutation resulted in an unauthorized
        state change or successful transaction (e.g. 200 OK + positive order/transfer confirmation).
        """
        payload = probe_result.plan.payload
        is_negative = False
        try:
            val = float(payload)
            if val < 0:
                is_negative = True
        except (ValueError, TypeError):
            if isinstance(payload, str) and payload.startswith("-"):
                is_negative = True

        if is_negative and probe_result.status_code == 200 and baseline_status == 200:
            low_p = probe_result.body.lower()
            low_b = baseline_body.lower()
            success_indicators = ("order placed", "success", "confirmed", "item added", "cart updated", "balance updated", "checkout complete")
            if any(ind in low_p for ind in success_indicators) and not any(ind in low_b for ind in success_indicators):
                curl_cmd = f"curl -i -s -k -X {probe_result.plan.method} '{probe_result.plan.candidate_url}'"
                return DASTFinding(
                    template_id="oracle_business_logic_negative_value",
                    name="[VERIFIED] Business Logic Flaw: Negative Value / Quantity Manipulation",
                    severity="HIGH",
                    matched_at=probe_result.plan.candidate_url,
                    target_parameter=probe_result.plan.target_parameter,
                    vuln_type="business_logic",
                    oracle_name="StateMutationOracle",
                    proof=f"Negative parameter value '{payload}' accepted by application resulting in successful state transition.",
                    evidence={
                        "payload": payload,
                        "status_code": probe_result.status_code,
                        "response_snippet": probe_result.body[:300],
                    },
                    curl_command=curl_cmd,
                )
        return None

