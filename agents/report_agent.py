import json
import logging
from typing import Any, Dict, List, Optional
from agent_framework import Agent, BaseChatClient

logger = logging.getLogger("ai_asset_discovery.agents.report_agent")

REPORT_AGENT_INSTRUCTIONS = """
You are a Lead Security Reporting and Risk Analysis Agent.

Your responsibilities:
1. Synthesize all observations collected across discovery, reconnaissance, research, technology detection, crawling, and vulnerability assessment.
2. Formulate an Executive Summary articulating the overall security posture and attack surface exposure.
3. Prioritize findings based on real-world exploitability, asset criticality, and CVSS impact.
4. For findings marked as ambiguous (triage_applied=True), incorporate the LLM triage verdict (likely_fp, reason, confidence) into the risk rating — downgrade likely false positives to 'Needs Verification'.
5. Provide clear, step-by-step remediation roadmaps for technical teams.
6. Structure your output in professional Markdown with clear sections, risk metrics, and highlights.
"""


def create_report_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="SecurityReportingAgent",
        instructions=REPORT_AGENT_INSTRUCTIONS,
        tools=[],
    )


async def run_triage_pass(
    findings: List[Dict[str, Any]],
    client: Optional[Any] = None,
    timeout_per_finding: float = 60.0,
) -> List[Dict[str, Any]]:
    """
    Post-scan Laya & LLM triage pass over all candidate findings.
    Called ONCE after all scanning tools have completed — never during scanning.

    Findings tagged with _ambiguous=True get a 'triage' dict added:
        {
            "likely_fp": bool,
            "reason": str,
            "confidence": "high|medium|low",
            "suggested_verification": str | None
        }

    High-confidence findings pass through unchanged (triage_applied=False).
    Returns the enriched findings list.
    """
    try:
        from core.ambiguous_triage import run_report_phase_triage
        logger.info(f"[ReportAgent] Starting post-scan Laya triage pass over {len(findings)} findings...")
        enriched = run_report_phase_triage(findings, timeout_per_finding=timeout_per_finding)

        ambiguous_count = sum(1 for f in enriched if f.get("triage_applied"))
        likely_fp_count = sum(1 for f in enriched if f.get("triage", {}).get("likely_fp"))
        logger.info(
            f"[ReportAgent] Triage complete: {ambiguous_count} ambiguous findings triaged, "
            f"{likely_fp_count} flagged as false positives."
        )
        return enriched
    except Exception as e:
        logger.warning(f"[ReportAgent] Triage pass failed (findings returned untouched): {e}")
        return findings


def summarise_triage_results(findings: List[Dict[str, Any]]) -> str:
    """
    Return a brief Markdown summary of triage results suitable for inclusion
    in the final report header.
    """
    total = len(findings)
    triaged = [f for f in findings if f.get("triage_applied")]
    likely_fps = [f for f in triaged if f.get("triage", {}).get("likely_fp")]
    confirmed = total - len(likely_fps)

    lines = [
        "### Post-Scan LLM Triage Summary",
        f"| Metric | Count |",
        f"|--------|-------|",
        f"| Total findings | {total} |",
        f"| High-confidence (no triage needed) | {total - len(triaged)} |",
        f"| Ambiguous findings triaged | {len(triaged)} |",
        f"| Likely false positives (flagged) | {len(likely_fps)} |",
        f"| Confirmed / needs verification | {confirmed} |",
        "",
    ]
    if likely_fps:
        lines.append("**Findings flagged as likely false positives:**")
        for f in likely_fps:
            triage = f.get("triage", {})
            name = f.get("name", f.get("type", "Unknown"))
            url = f.get("matched_at", f.get("url", "?"))
            reason = triage.get("reason", "")
            conf = triage.get("confidence", "")
            lines.append(f"- `{name}` on `{url}` — {reason} *(LLM confidence: {conf})*")

    return "\n".join(lines)

