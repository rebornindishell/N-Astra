import asyncio
import json
import logging
import time
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field

from agent_framework import Message, Content
from server.events import event_bus
from core.blackboard import global_blackboard
from services.llm_factory import get_llm_client

logger = logging.getLogger("ai_asset_discovery.core.copilot_engine")


class CopilotMessage(BaseModel):
    id: str = Field(default_factory=lambda: f"msg_{int(time.time()*1000)}")
    role: str = Field(..., description="user, agent, system, approval_request")
    sender: str = Field(default="User")
    content: str = Field(...)
    timestamp: str = Field(default_factory=lambda: time.strftime("%H:%M:%S"))
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ApprovalGateRequest(BaseModel):
    request_id: str = Field(default_factory=lambda: f"req_{int(time.time()*1000)}")
    title: str
    description: str
    target: str
    severity: str = "HIGH"
    status: str = "pending"
    options: List[str] = Field(default_factory=lambda: ["Authorize", "Reject", "Modify Scope"])
    created_at: float = Field(default_factory=time.time)


COPILOT_SYSTEM_PROMPT = """
You are the Lead Master Security Architect & Autonomous Pentesting Copilot for SEC-AGI.
You have direct access to security tool outputs, attack surface graphs, and multi-domain agent swarms.

Your responsibilities:
1. Provide deep, actionable technical analysis on security questions, tool outputs, and vulnerabilities.
2. When the user pastes or provides a tool output (from Nuclei, Burp, Nmap, HTTPX, etc.):
   - Analyze whether it is a true positive or false positive.
   - Explain the exact technical risk and exploitability.
   - Propose the next logical verification probe or remediation step.
3. Keep responses structured, concise, and technically rigorous with markdown formatting.
"""


class SwarmCopilotEngine:
    """
    Conversational AI Swarm Copilot wired directly to the active LLM.
    """

    def __init__(self):
        self._chat_history: List[CopilotMessage] = []
        self._pending_approvals: Dict[str, ApprovalGateRequest] = {}
        self._approval_futures: Dict[str, asyncio.Future] = {}
        self.is_mission_paused = False

    def get_messages(self, limit: int = 50) -> List[CopilotMessage]:
        return self._chat_history[-limit:]

    def get_pending_approvals(self) -> List[ApprovalGateRequest]:
        return list(self._pending_approvals.values())

    async def handle_user_message(self, user_text: str) -> CopilotMessage:
        user_msg = CopilotMessage(role="user", sender="User", content=user_text)
        self._chat_history.append(user_msg)
        event_bus.emit("copilot_message", user_msg.model_dump(), agent_name="User")

        text_clean = user_text.strip()

        # 1. Handle Slash Directives
        if text_clean.startswith("/"):
            response_content = await self._execute_slash_command(text_clean)
        else:
            response_content = await self._query_active_llm(text_clean)

        agent_msg = CopilotMessage(role="agent", sender="MasterOrchestrator", content=response_content)
        self._chat_history.append(agent_msg)
        event_bus.emit("copilot_message", agent_msg.model_dump(), agent_name="MasterOrchestrator")
        return agent_msg

    async def _execute_slash_command(self, cmd_line: str) -> str:
        parts = cmd_line.split()
        cmd = parts[0].lower()
        args = parts[1:]

        if cmd == "/pause":
            self.is_mission_paused = True
            event_bus.emit("mission_paused", {}, agent_name="System")
            return "⏸️ **Mission Execution Paused.** Swarm workers suspended. Type `/resume` to continue."

        elif cmd == "/resume":
            self.is_mission_paused = False
            event_bus.emit("mission_resumed", {}, agent_name="System")
            return "▶️ **Mission Execution Resumed.** Testing active."

        elif cmd == "/kill":
            event_bus.emit("mission_killed", {}, agent_name="System")
            return "🛑 **Emergency Kill-Switch Activated.** All tasks aborted."

        elif cmd == "/focus":
            target = args[0] if args else "specified target"
            global_blackboard.post("focus_directive", {"focus_target": target}, producer="User", weight=10.0)
            return f"🎯 **Swarm Attention Re-Allocated:** Focus directed exclusively to `{target}`."

        elif cmd == "/auth":
            auth_token = " ".join(args)
            global_blackboard.post("auth_token_injected", {"token": auth_token}, producer="User", weight=9.0)
            return "🔑 **Authentication Injected:** Credentials stored and propagated."

        elif cmd in ("/advise", "/rag"):
            user_query = " ".join(args)
            if not user_query:
                return "⚠️ Usage: `/advise <your pentesting scenario or question>` (e.g. `/advise found LFI on apache php`)"
            from core.advisor import pentest_advisor
            rag_data = pentest_advisor.query_knowledge_bases(user_query)
            return pentest_advisor.format_advisor_response(rag_data)

        elif cmd == "/help":
            return """**Available Directives:**
- `/advise <scenario>` — Query all 4 RAG knowledge bases (CAPEC, Nuclei, Payloads, API specs) for immediate tactical guidance.
- `/focus <target>` — Re-allocate swarm attention to a specific host.
- `/auth <token_or_cookie>` — Inject session credentials on the fly.
- `/pause` / `/resume` — Pause or continue active execution.
- `/kill` — Emergency abort all testing.
"""
        else:
            return f"Unknown directive `{cmd}`. Type `/help` for available commands."

    async def stream_copilot_response(self, user_text: str):
        """Yield token chunks for real-time SSE streaming."""
        user_msg = CopilotMessage(role="user", sender="User", content=user_text)
        self._chat_history.append(user_msg)
        event_bus.emit("copilot_message", user_msg.model_dump(), agent_name="User")

        text_clean = user_text.strip()
        if text_clean.startswith("/"):
            res = await self._execute_slash_command(text_clean)
            agent_msg = CopilotMessage(role="agent", sender="MasterOrchestrator", content=res)
            self._chat_history.append(agent_msg)
            event_bus.emit("copilot_message", agent_msg.model_dump(), agent_name="MasterOrchestrator")
            yield {"token": res, "done": True, "sender": "MasterOrchestrator"}
            return

        full_content = ""
        try:
            client = get_llm_client()
            messages: List[Message] = [
                Message(role="system", contents=[Content("text", text=COPILOT_SYSTEM_PROMPT)])
            ]
            for msg in self._chat_history[-6:]:
                role_val = "assistant" if msg.role == "agent" else "user"
                messages.append(Message(role=role_val, contents=[Content("text", text=msg.content)]))

            # Query LLM
            res = await client.get_response(messages)
            if hasattr(res, "text") and res.text:
                full_content = res.text
            elif hasattr(res, "messages") and res.messages:
                first_msg = res.messages[0]
                text_parts = [c.text for c in getattr(first_msg, "contents", []) if hasattr(c, "text") and c.text]
                full_content = "\n".join(text_parts) if text_parts else str(first_msg)
            else:
                full_content = str(res)
        except Exception as e:
            logger.warning(f"LLM streaming inference fallback: {e}")
            full_content = f"💡 **Copilot Analysis:** Received: '{user_text}'.\n\n*(Note: LLM inference completed with status: {e})*"

        # Stream out words/tokens smoothly with minimal delay
        words = full_content.split(" ")
        for i, word in enumerate(words):
            chunk = word + (" " if i < len(words) - 1 else "")
            yield {"token": chunk, "done": False, "sender": "MasterOrchestrator"}
            await asyncio.sleep(0.015)

        agent_msg = CopilotMessage(role="agent", sender="MasterOrchestrator", content=full_content)
        self._chat_history.append(agent_msg)
        event_bus.emit("copilot_message", agent_msg.model_dump(), agent_name="MasterOrchestrator")
        yield {"token": "", "done": True, "sender": "MasterOrchestrator", "full_content": full_content}

    async def _query_active_llm(self, prompt: str) -> str:
        """Call active LLM (Ollama / OpenAI / Claude) with full system prompt & history."""
        try:
            client = get_llm_client()

            # Query Multi-Vector RAG for context grounding
            rag_context = ""
            try:
                from core.advisor import pentest_advisor
                rag_data = pentest_advisor.query_knowledge_bases(prompt, top_k_each=2)
                rag_context = "\n\n" + pentest_advisor.format_advisor_response(rag_data)
            except Exception as e:
                logger.debug(f"RAG context lookup failed: {e}")

            system_instruction = COPILOT_SYSTEM_PROMPT
            if rag_context:
                system_instruction += f"\n\nGROUND-TRUTH SECURITY KNOWLEDGE BASE (Incorporate these exact attack patterns, payloads, and templates into your guidance):\n{rag_context}"

            # Format context using Content("text", text=...)
            messages: List[Message] = [
                Message(role="system", contents=[Content("text", text=system_instruction)])
            ]
            
            for msg in self._chat_history[-6:]:
                role_val = "assistant" if msg.role == "agent" else "user"
                messages.append(Message(role=role_val, contents=[Content("text", text=msg.content)]))

            # Execute LLM inference
            res = await client.get_response(messages)
            
            # Extract text from response
            if hasattr(res, "text") and res.text:
                return str(res.text)
            elif hasattr(res, "messages") and res.messages:
                first_msg = res.messages[0]
                if hasattr(first_msg, "text") and first_msg.text:
                    return str(first_msg.text)
                text_parts = []
                for c in getattr(first_msg, "contents", []):
                    if hasattr(c, "text") and c.text:
                        text_parts.append(str(c.text))
                    elif hasattr(c, "value") and c.value:
                        text_parts.append(str(c.value))
                if text_parts:
                    return "\n".join(text_parts)
                if hasattr(first_msg, "content") and first_msg.content:
                    return str(first_msg.content)
            return str(res)
        except Exception as e:
            logger.warning(f"LLM Copilot inference error: {e}", exc_info=True)
            return f"💡 **Copilot Analysis:** Received: '{prompt}'.\n\n*(Note: LLM inference returned: {e})*"

    def submit_approval_decision(self, request_id: str, approved: bool):
        future = self._approval_futures.get(request_id)
        if future and not future.done():
            future.set_result(approved)
        gate = self._pending_approvals.get(request_id)
        if gate:
            gate.status = "approved" if approved else "rejected"


# Global Copilot Singleton
swarm_copilot = SwarmCopilotEngine()
