"""
core/agent/tools/registry.py

Central MCP Tool Registry & Dispatcher
======================================
Implements Burp-AT Pattern 1 & Pattern 2:
- Authoritative source of truth for all tools
- Tool Catalog metadata cleanly decoupled from execution logic
- Permission Tier Gating (ALWAYS_ALLOW vs. ALWAYS_ESCALATE)
- Clean dispatching to thin execution managers
"""

import json
import logging
import time
from typing import Any, Callable, Dict, List, Optional

from .catalog import ExecutionBucket, PermissionTier, ToolCatalogEntry, ToolResult
from .encoder_tools import COMPUTE_HASH_SPEC, ENCODE_DECODE_SPEC, EncoderToolManager
from .http_tools import FUZZ_PARAMETER_SPEC, SEND_HTTP_REQUEST_SPEC, HttpToolManager
from .session_tools import SESSION_MANAGER_SPEC, SessionToolManager

logger = logging.getLogger("ai_asset_discovery.core.agent.tools.registry")


class ToolRegistry:
    """
    Central registry for thin MCP tools.
    Provides tool definitions to the LLM agent and dispatches tool calls.
    """

    def __init__(
        self,
        http_manager: Optional[HttpToolManager] = None,
        encoder_manager: Optional[EncoderToolManager] = None,
        session_manager: Optional[SessionToolManager] = None,
        require_escalation_confirmation: bool = False,
        escalation_callback: Optional[Callable[[str, Dict[str, Any]], bool]] = None,
    ):
        self.http_manager = http_manager or HttpToolManager()
        self.encoder_manager = encoder_manager or EncoderToolManager()
        self.session_manager = session_manager or SessionToolManager()
        self.require_escalation_confirmation = require_escalation_confirmation
        self.escalation_callback = escalation_callback

        self._tools: Dict[str, ToolCatalogEntry] = {}
        self._handlers: Dict[str, Callable[[Any], ToolResult]] = {}

        self._register_default_tools()

    def _register_default_tools(self) -> None:
        """Registers the standard suite of thin MCP pentest tools."""
        # 1. HTTP execution tools
        self.register_tool(
            SEND_HTTP_REQUEST_SPEC,
            lambda args: self.http_manager.send_http_request(args),
        )
        self.register_tool(
            FUZZ_PARAMETER_SPEC,
            lambda args: self.http_manager.fuzz_parameter(args),
        )

        # 2. Encoding / Hash tools
        self.register_tool(
            ENCODE_DECODE_SPEC,
            lambda args: self.encoder_manager.encode_decode(args),
        )
        self.register_tool(
            COMPUTE_HASH_SPEC,
            lambda args: self.encoder_manager.compute_hash(args),
        )

        # 3. Session / Identity tools
        self.register_tool(
            SESSION_MANAGER_SPEC,
            lambda args: self.session_manager.manage_session(args),
        )

    def register_tool(
        self, spec: ToolCatalogEntry, handler: Callable[[Any], ToolResult]
    ) -> None:
        """Registers a tool specification and its execution handler."""
        self._tools[spec.name] = spec
        self._handlers[spec.name] = handler
        logger.debug(f"[ToolRegistry] Registered MCP tool: {spec.name} (Tier: {spec.tier.value}, Bucket: {spec.bucket.value})")

    def get_tool_catalog(self) -> List[ToolCatalogEntry]:
        """Returns all registered tool specifications."""
        return list(self._tools.values())

    def get_tool_specs_for_llm(self) -> List[Dict[str, Any]]:
        """
        Exports tool definitions formatted for LLM function calling
        (compatible with OpenAI, Anthropic, Gemini, and local LLMs).
        """
        specs = []
        for tool in self._tools.values():
            parameters = {}
            if tool.args_schema:
                try:
                    parameters = tool.args_schema.model_json_schema()
                except AttributeError:
                    parameters = tool.args_schema.schema()

            specs.append({
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": parameters,
                },
            })
        return specs

    def invoke_tool(self, tool_name: str, raw_args: Dict[str, Any]) -> ToolResult:
        """
        Dispatches a tool invocation through permission gating and execution timing.
        """
        if tool_name not in self._tools or tool_name not in self._handlers:
            return ToolResult(
                success=False,
                error_message=f"Tool '{tool_name}' not found in registry. Available: {list(self._tools.keys())}",
            )

        spec = self._tools[tool_name]
        handler = self._handlers[tool_name]

        # Permission Tier Gating (Pattern 2)
        if spec.tier == PermissionTier.ALWAYS_ESCALATE and self.require_escalation_confirmation:
            if self.escalation_callback:
                approved = self.escalation_callback(tool_name, raw_args)
                if not approved:
                    logger.warning(f"[ToolRegistry 🛑] Invocation of '{tool_name}' denied by governance policy.")
                    return ToolResult(
                        success=False,
                        error_message=f"Execution of offensive tool '{tool_name}' was denied by user permission policy.",
                    )

        # Validate arguments through Pydantic schema if present
        validated_args = raw_args
        if spec.args_schema:
            try:
                validated_args = spec.args_schema(**raw_args)
            except Exception as e:
                return ToolResult(
                    success=False,
                    error_message=f"Invalid arguments for tool '{tool_name}': {e}",
                )

        # Execute with timing
        start_t = time.perf_counter()
        try:
            result = handler(validated_args)
            if not result.duration_ms:
                result.duration_ms = (time.perf_counter() - start_t) * 1000.0
            return result
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_t) * 1000.0
            logger.error(f"[ToolRegistry] Error executing tool '{tool_name}': {exc}", exc_info=True)
            return ToolResult(
                success=False,
                error_message=f"Execution error: {exc}",
                duration_ms=duration_ms,
            )
