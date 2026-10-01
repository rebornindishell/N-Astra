"""
core/ambiguous_triage.py

Post-scan LLM triage for ambiguous findings.

During scanning: NO LLM calls. Findings are tagged as ambiguous or high-confidence
by a pure deterministic heuristic (is_ambiguous_finding).

After scan: ambiguous findings are passed through llm_triage_finding() once —
a single structured call that returns {likely_fp, reason, confidence, suggested_verification}.

High-confidence findings (error strings in body, file content exposed, exact CVE match)
skip LLM entirely.
"""

import logging
import re
from typing import Any, Dict, Optional

logger = logging.getLogger("ai_asset_discovery.core.ambiguous_triage")


# ---------------------------------------------------------------------------
# High-confidence indicators — if ANY match, skip LLM (not ambiguous)
# ---------------------------------------------------------------------------

# Strings that, if literally present in the response body, confirm exploitation
_HIGH_CONF_BODY_SIGNATURES = (
    # SQLi error strings
    "you have an error in your sql syntax",
    "warning: mysql",
    "ora-01756",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg::syntaxerror",
    "sqlite exception",
    # LFI / file read
    "root:x:0:0",
    "root:*:0:0:",
    "[boot loader]",
    "[fonts]",
    "[extensions]",
    "# /etc/passwd",
    # RCE / CMDi
    "uid=0(root)",
    "uid=33(www-data)",
    "volume serial number",
    # SSTI evaluated arithmetic
)

# Known-sensitive file paths that return 200 = immediate HIGH
_SENSITIVE_PATH_NAMES = (
    ".env",
    ".git/config",
    ".git/HEAD",
    "phpinfo.php",
    "info.php",
    "setup.php",
    "install.php",
    "config.php",
    "web.config",
    "backup.sql",
    "database.sql",
    "wp-config.php",
    ".htpasswd",
    "id_rsa",
    "server-status",
)

# Nuclei severity levels that are always high-confidence (no LLM needed)
_HIGH_CONF_SEVERITIES = ("critical", "high")

# Nuclei severity levels that always go to LLM triage
_AMBIGUOUS_SEVERITIES = ("info", "unknown")


def is_ambiguous_finding(finding: Dict[str, Any]) -> bool:
    """
    Deterministic heuristic: should this finding be sent to LLM triage?

    Returns True  → ambiguous, queue for post-scan LLM triage
    Returns False → high-confidence, include as-is (no LLM needed)

    Decision logic (first match wins):
      HIGH-CONF (return False):
        - Body contains literal SQL/OS error strings
        - Sensitive file path + HTTP 200
        - Nuclei critical/high with a specific matcher hit
        - SSTI: response body contains evaluated arithmetic result
        - Known CVE with exact version string in response

      AMBIGUOUS (return True):
        - Time-based blind SQLi / time-delay evidence only
        - Blind SSRF (DNS callback only, no body change)
        - Reflected input in body but unclear if executed
        - ffuf hit with unusual status (302, 500) as sole evidence
        - Nuclei info/unknown severity
        - SSTI: payload reflected but not evaluated
        - Sole evidence is response length difference
    """
    severity = str(finding.get("severity", "")).lower()
    vuln_type = str(finding.get("type", finding.get("template_id", ""))).lower()
    response_body = str(finding.get("response", finding.get("body_sample", ""))).lower()
    status_code = finding.get("status_code", finding.get("status", 0))
    path = str(finding.get("path", finding.get("matched_at", ""))).lower()
    evidence = str(finding.get("evidence", finding.get("extracted_results", ""))).lower()
    matcher_name = str(finding.get("matcher_name", "")).lower()
    is_time_based = finding.get("time_based", False) or "time-based" in vuln_type or "time_based" in vuln_type

    # --- HIGH-CONFIDENCE CHECKS (skip LLM) ---

    # 1. Literal error strings in body = confirmed
    if any(sig in response_body for sig in _HIGH_CONF_BODY_SIGNATURES):
        return False

    # 2. Sensitive file path returning 200 = confirmed auth bypass / exposure
    if status_code == 200 and any(p in path for p in _SENSITIVE_PATH_NAMES):
        return False

    # 3. SSTI: arithmetic evaluated (payload was {{7*7}}, body has 49)
    if "ssti" in vuln_type or "template_injection" in vuln_type:
        payload = str(finding.get("payload", ""))
        if _check_ssti_evaluated(payload, response_body):
            return False

    # 4. Nuclei critical/high with a named matcher = specific match, trust it
    if severity in _HIGH_CONF_SEVERITIES and matcher_name and "generic" not in matcher_name:
        return False

    # 5. CVE finding with version string matched
    if "cve-" in vuln_type and evidence:
        return False

    # 6. LFI: OS file signatures already checked via body signatures above
    #    Also check extracted results field
    if "lfi" in vuln_type and any(sig in evidence for sig in ("root:x:", "uid=0")):
        return False

    # --- AMBIGUOUS CHECKS (send to LLM) ---

    # 7. Time-based blind SQLi = behavioral, could be lag
    if is_time_based:
        return True

    # 8. Blind SSRF = DNS callback only
    if "ssrf" in vuln_type and "oast" in str(finding.get("interactsh_protocol", "")).lower():
        return True

    # 9. Nuclei info/unknown = low-signal
    if severity in _AMBIGUOUS_SEVERITIES:
        return True

    # 10. Sole evidence is length difference
    if finding.get("length_diff_only", False):
        return True

    # 11. ffuf hit with unusual status as sole evidence (302/500 with no body proof)
    if "ffuf" in str(finding.get("tool", "")).lower():
        if status_code in (302, 500) and not evidence and not any(sig in response_body for sig in _HIGH_CONF_BODY_SIGNATURES):
            return True

    # Default: not ambiguous enough to warrant LLM
    return False


def _check_ssti_evaluated(payload: str, body: str) -> bool:
    """Return True if an SSTI arithmetic payload was evaluated in the body."""
    _ssti_patterns = [
        (r"\{\{(\d+)\*(\d+)\}\}", lambda a, b: str(int(a) * int(b))),
        (r"\$\{(\d+)\*(\d+)\}", lambda a, b: str(int(a) * int(b))),
        (r"#\{(\d+)\*(\d+)\}", lambda a, b: str(int(a) * int(b))),
        (r"\*\{(\d+)\*(\d+)\}", lambda a, b: str(int(a) * int(b))),
    ]
    for pattern, evaluator in _ssti_patterns:
        m = re.search(pattern, payload)
        if m:
            try:
                expected = evaluator(m.group(1), m.group(2))
                if expected in body:
                    return True
            except Exception:
                pass
    return False


# ---------------------------------------------------------------------------
# Report-phase LLM triage (called AFTER scan completes, non-blocking)
# ---------------------------------------------------------------------------

def llm_triage_finding(finding: Dict[str, Any], timeout: float = 60.0) -> Dict[str, Any]:
    """
    Evaluates candidate security findings using the Laya non-autoregressive decision model
    (single forward pass) and System-2 LLM fallback.
    """
    # 1. Primary: Laya Decision Engine (Fast forward pass, calibrated decision primitives)
    try:
        from core.laya_triage import LayaTriageEngine
        engine = LayaTriageEngine.get_instance()
        decision = engine.predict(finding, timeout=timeout)
        return decision.to_dict()
    except Exception as e:
        logger.debug(f"[Triage] Laya engine failed: {e}")

    # 2. Secondary: Ollama DAST Assistant
    try:
        from core.llm_dast_assistant import LLMDASTAssistant
        if LLMDASTAssistant.is_available():
            vuln_type = finding.get("type", finding.get("template_id", "unknown"))
            parameter = finding.get("parameter", finding.get("param_name", "unknown"))
            payload = finding.get("payload", finding.get("injected_payload", ""))
            request = finding.get("request", finding.get("raw_request", ""))[:800]
            response = finding.get("response", finding.get("response_body", ""))[:800]
            baseline_ms = finding.get("baseline_timing_ms", 0)
            probe_ms = finding.get("timing_ms", finding.get("response_time_ms", 0))
            tool = finding.get("tool", "unknown")
            severity = finding.get("severity", "unknown")

            prompt = (
                f"You are a senior application security analyst performing post-scan triage.\n"
                f"Classify this ambiguous DAST finding as a real vulnerability or a false positive.\n\n"
                f"Finding Type: {vuln_type}\n"
                f"Severity: {severity}\n"
                f"Parameter: {parameter}\n"
                f"Payload: {payload}\n"
                f"Tool: {tool}\n"
                f"Baseline Response Time: {baseline_ms}ms\n"
                f"This Response Time: {probe_ms}ms\n"
                f"HTTP Request:\n{request}\n\n"
                f"HTTP Response:\n{response}\n\n"
                f"Is this a true vulnerability or a false positive? "
                f"Consider: server lag, reflected text vs execution, generic error pages, WAF responses, SPA fallback pages.\n\n"
                f"Respond with JSON ONLY in this exact format:\n"
                f'{{"likely_fp": true/false, "reason": "one concise sentence", '
                f'"confidence": "high|medium|low", "suggested_verification": "one concrete next step or null"}}'
            )

            import json
            resp = LLMDASTAssistant.query_ollama(
                prompt,
                role_preference="specialist",
                max_tokens=200,
                temperature=0.05,
                timeout=timeout,
                format_json=True,
                caller=f"AmbiguousTriage ({vuln_type})",
            )
            if resp:
                m = re.search(r"\{.*?\}", resp, re.DOTALL)
                if m:
                    result = json.loads(m.group(0))
                    return {
                        "likely_fp": bool(result.get("likely_fp", False)),
                        "reason": str(result.get("reason", "LLM triage completed")),
                        "confidence": str(result.get("confidence", "low")),
                        "suggested_verification": result.get("suggested_verification") or None,
                    }
    except Exception as e:
        logger.debug(f"[Triage] Ollama fallback error: {e}")

    return _triage_unavailable()


def _triage_unavailable() -> Dict[str, Any]:
    """Safe default when LLM is offline or response unparseable."""
    return {
        "likely_fp": False,
        "reason": "LLM triage unavailable — include finding for manual review",
        "confidence": "low",
        "suggested_verification": "Manually replay the request and inspect the response",
    }


def run_report_phase_triage(findings: list, timeout_per_finding: float = 60.0) -> list:
    """
    Run post-scan Laya & LLM triage over all findings.
    Ambiguous findings get a `triage` dict attached.
    High-confidence findings pass through untouched.

    Called once after all scanning is complete — never during scanning.
    """
    for finding in findings:
        if is_ambiguous_finding(finding):
            logger.info(
                f"[Laya Triage] Ambiguous finding queued for decision model: "
                f"{finding.get('type', finding.get('template_id', '?'))} "
                f"on {finding.get('matched_at', finding.get('url', '?'))}"
            )
            verdict = llm_triage_finding(finding, timeout=timeout_per_finding)
            finding["triage"] = verdict
            finding["triage_applied"] = True
            if verdict.get("likely_fp"):
                finding["triage_status"] = "FALSE_POSITIVE"
                finding["triage_notes"] = f"[Laya Verified FP] {verdict.get('reason')}"
                logger.warning(
                    f"[Laya Triage] Flagged FALSE POSITIVE: {finding.get('name', finding.get('type'))} | Reason: {verdict.get('reason')}"
                )
        else:
            finding["triage_applied"] = False
    return findings
