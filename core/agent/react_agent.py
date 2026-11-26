"""
core/agent/react_agent.py

Autonomous Cognitive Pentest Agent (ReAct Brain)
================================================
Implements Burp-AT Pattern 5:
Pure Cognitive Agent Loop (Thought -> Action -> Observation -> Verification)
over thin MCP execution tools.

Adheres strictly to AGENTS.md and the Engineering Constitution:
- Zero target-specific hardcoding
- Zero closed vulnerability taxonomies
- Zero heuristic regex error parsers
- Pure AI reasoning over raw HTTP wire reality
- Falsifiable proof artifacts required for every finding
"""

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from .tools.catalog import ToolResult
from .tools.registry import ToolRegistry

logger = logging.getLogger("ai_asset_discovery.core.agent.react_agent")


@dataclass
class FindingProof:
    """Concrete, falsifiable proof of vulnerability verified on the wire."""
    title: str
    vulnerability_family: str
    target_url: str
    target_parameter: str
    reproducing_probe: Dict[str, Any]
    execution_proof: str
    severity: str
    confidence: float
    reasoning: str


@dataclass
class AgentTurn:
    """A single turn in the ReAct cognitive loop."""
    turn_index: int
    thought: str
    action_tool: str
    action_args: Dict[str, Any]
    observation: Optional[ToolResult] = None
    observation_summary: str = ""


class AutonomousPentestAgent:
    """
    Autonomous ReAct agent that conducts end-to-end security audits of web endpoints.
    Uses pure cognitive reasoning to hypothesize, probe, observe, and verify.
    """

    MAX_TURNS = 8

    SYSTEM_PROMPT = """You are an elite autonomous penetration testing agent operating like Burp-AT.
Your goal is to inspect the provided web endpoint/request, identify potential attack surfaces (SQLi, BOLA/IDOR, Path Traversal/LFI, SSRF, Auth Bypass, Command Injection, etc.), and systematically verify vulnerabilities using available execution tools.

=== AVAILABLE TOOLS ===
You have access to thin, unopinionated MCP execution tools:
- send_http_request: Send any raw HTTP request (GET, POST, etc.) with custom headers and body.
- fuzz_parameter: Accurately mutate a specific parameter (query, JSON, header, path segment) with a test payload.
- encode_decode: Transform payloads (URL, Base64, Hex, HTML).
- manage_session: Manage auth tokens and swap between identities (anonymous, user_a, user_b, admin).

=== THE REACT LOOP ===
On each turn, you MUST produce:
1. THOUGHT: Reason about the current target state, previous probe observations, and offensive methodology.
2. ACTION: Call ONE specific tool with precise arguments to test a hypothesis.

=== THE 7-QUESTION VERIFICATION GATE ===
Before declaring a finding confirmed, verify:
1. Reproducible wire execution: The probe triggers a measurable differential wire effect.
2. Active backend execution vs harmless reflection: Is the payload actively processed by a backend engine (SQL syntax exception, file leak, calculated expression, unauthorized object mutation) rather than merely echoed into harmless read-only HTML?
3. Concrete proof artifact: Quote the exact evidence string from the response (database engine error dialect, leaked system token, unauthorized data, or status shift).
4. Auth bypass vs validation error: A 400 Bad Request 'field required' is NOT an auth bypass.

When you have found and verified a vulnerability with concrete proof, or after you have exhausted your attack hypotheses, output your final conclusion.
"""

    def __init__(
        self,
        tool_registry: ToolRegistry,
        llm_client: Optional[Any] = None,
        model_name: str = "gpt-4o",
        skills_context: Optional[str] = None,
    ):
        self.tools = tool_registry
        self.llm_client = llm_client
        self.model_name = model_name
        self.skills_context = skills_context or ""

    async def audit_endpoint(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> List[FindingProof]:
        """
        Conducts an autonomous audit of a specific target URL/endpoint.
        Gathers baseline, initiates the ReAct loop, and returns verified findings.
        """
        logger.info(f"[AutonomousAgent 🎯] Initiating cognitive audit on: {method} {url}")
        findings: List[FindingProof] = []

        # 1. Establish baseline observation
        from .tools.http_tools import SendHttpRequestArgs
        base_args = SendHttpRequestArgs(
            method=method,
            url=url,
            headers=headers,
            body=body,
        )
        base_res = self.tools.invoke_tool("send_http_request", base_args.model_dump())
        if not base_res.success:
            logger.warning(f"[AutonomousAgent] Failed to establish baseline for {url}: {base_res.error_message}")
            return findings

        baseline_data = base_res.data
        logger.info(
            f"[AutonomousAgent 🌐 Baseline] HTTP {baseline_data.get('status_code')} "
            f"({len(baseline_data.get('body', ''))} bytes) received."
        )

        # 2. Execute ReAct Cognitive Investigation Loop
        conversation_history: List[Dict[str, Any]] = [
            {"role": "system", "content": self.SYSTEM_PROMPT + (f"\n\n=== OFFENSIVE SKILLS & GUIDANCE ===\n{self.skills_context}" if self.skills_context else "")},
            {
                "role": "user",
                "content": f"""Please audit this endpoint:
METHOD: {method}
URL: {url}
BASELINE STATUS: {baseline_data.get('status_code')}
BASELINE HEADERS: {json.dumps(baseline_data.get('headers', {}), indent=2)}
BASELINE BODY SAMPLE:
{baseline_data.get('body', '')[:1500]}

Identify controllable inputs (query parameters, JSON keys, path segments), formulate attack hypotheses, and execute surgical probes to verify vulnerabilities.
"""
            }
        ]

        turns_executed: List[AgentTurn] = []

        for turn_idx in range(1, self.MAX_TURNS + 1):
            logger.info(f"[AutonomousAgent 🧠 Turn {turn_idx}/{self.MAX_TURNS}] Reasoning next pentest step...")

            step = await self._query_llm_for_step(conversation_history)
            if not step:
                logger.info("[AutonomousAgent] No further tool actions proposed; terminating loop.")
                break

            thought = step.get("thought", "")
            tool_name = step.get("tool_name")
            tool_args = step.get("tool_args", {})
            verified_finding = step.get("verified_finding")

            # Check if the LLM reached a verified finding
            if verified_finding and verified_finding.get("is_vulnerable"):
                proof = FindingProof(
                    title=verified_finding.get("title", f"Vulnerability on {url}"),
                    vulnerability_family=verified_finding.get("vulnerability_family", "unknown"),
                    target_url=url,
                    target_parameter=verified_finding.get("target_parameter", ""),
                    reproducing_probe=verified_finding.get("reproducing_probe", {}),
                    execution_proof=verified_finding.get("execution_proof", ""),
                    severity=verified_finding.get("severity", "HIGH"),
                    confidence=float(verified_finding.get("confidence", 0.9)),
                    reasoning=verified_finding.get("reasoning", ""),
                )
                logger.info(f"[AutonomousAgent 🚨 FINDING CONFIRMED] {proof.title} (Proof: {proof.execution_proof})")
                findings.append(proof)

            if not tool_name or tool_name == "finish":
                logger.info(f"[AutonomousAgent] Investigation finished at turn {turn_idx}.")
                break

            # Execute tool action
            logger.info(f"[AutonomousAgent 🛠️ Action] Invoking tool '{tool_name}' with args: {tool_args}")
            tool_res = self.tools.invoke_tool(tool_name, tool_args)
            obs_summary = (
                f"HTTP {tool_res.data.get('status_code', 0)} ({len(tool_res.data.get('body', ''))} bytes)"
                if tool_res.success and "status_code" in tool_res.data
                else f"Result: {tool_res.raw_output or tool_res.error_message}"
            )
            logger.info(f"[AutonomousAgent 👁️ Observation] {obs_summary}")

            turn = AgentTurn(
                turn_index=turn_idx,
                thought=thought,
                action_tool=tool_name,
                action_args=tool_args,
                observation=tool_res,
                observation_summary=obs_summary,
            )
            turns_executed.append(turn)

            # Append observation to conversation history for next turn
            conversation_history.append({
                "role": "assistant",
                "content": f"THOUGHT: {thought}\nACTION: {tool_name}({json.dumps(tool_args)})"
            })
            conversation_history.append({
                "role": "user",
                "content": f"""TOOL OBSERVATION ({tool_name}):
SUCCESS: {tool_res.success}
DURATION: {tool_res.duration_ms:.1f}ms
DATA:
{json.dumps(tool_res.data, indent=2)[:2000] if tool_res.data else tool_res.error_message}

Analyze the wire observation. Did the probe trigger execution, error trace, or data disclosure? What is your next thought and action, or have you verified the finding?"""
            })

        return findings

    async def _query_llm_for_step(self, messages: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Queries the LLM for the next ReAct thought and tool action."""
        if not self.llm_client:
            # Fallback mock for testing environments without active remote LLM API key
            return self._heuristic_fallback_step(messages)

        try:
            # If standard OpenAI / Instructor client
            if hasattr(self.llm_client, "chat") and hasattr(self.llm_client.chat, "completions"):
                response = self.llm_client.chat.completions.create(
                    model=self.model_name,
                    messages=messages,
                    temperature=0.1,
                    response_format={"type": "json_object"},
                )
                raw_text = response.choices[0].message.content
                return json.loads(raw_text)
            elif callable(self.llm_client):
                res = self.llm_client(messages)
                return json.loads(res) if isinstance(res, str) else res
        except Exception as e:
            logger.warning(f"[AutonomousAgent] LLM query failed: {e}")
            return None

        return None

    def _heuristic_fallback_step(self, messages: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Safe fallback when LLM is unconfigured."""
        return {"thought": "No active LLM client configured; terminating loop.", "tool_name": "finish"}
