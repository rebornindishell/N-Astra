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


# Severity levels that represent tentative or low-signal alerts
_AMBIGUOUS_SEVERITIES = ("info", "unknown", "low")


def is_ambiguous_finding(finding: Dict[str, Any]) -> bool:
    """
    Target-agnostic verification assessment: determines whether a candidate finding
    requires cognitive triage by the Laya decision model or LLM.

    A finding is considered CONFIRMED (not ambiguous, returns False) if:
    - It has an explicit, verified execution artifact or proof from an oracle.
    - It has a confirmed empirical verification verdict with high confidence (>= 0.85).

    A finding is considered AMBIGUOUS (returns True) if:
    - It is marked as tentative, unverified, or requiring verification.
    - Its sole evidence is an unverified latency/timing delta or status code shift.
    - Its sole evidence is a response length difference without execution proof.
    - Its severity is informational/unknown without corroborating execution artifacts.
    """
    # 1. Empirically verified by falsifiable oracles or execution proof
    if finding.get("verified") or finding.get("execution_proof"):
        return False

    confidence = float(finding.get("confidence", 0.0) or 0.0)
    if confidence >= 0.85 and finding.get("poc"):
        return False

    # 2. Ambiguous signals requiring cognitive evaluation
    if finding.get("length_diff_only", False):
        return True

    severity = str(finding.get("severity", "")).lower()
    if severity in _AMBIGUOUS_SEVERITIES:
        return True

    is_time_based = bool(finding.get("time_based", False))
    if is_time_based and not finding.get("control_verified"):
        return True

    status_code = finding.get("status_code", finding.get("status", 0))
    evidence = str(finding.get("evidence", finding.get("extracted_results", ""))).strip()
    if status_code in (302, 500) and not evidence:
        return True

    # Default: non-verified candidate findings go to cognitive triage
    return bool(not finding.get("verified"))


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
