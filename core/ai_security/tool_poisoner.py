"""
N-Astra Agent Tool Poisoning & Confused Deputy Auditor
======================================================
Audits autonomous AI agents and Model Context Protocol (MCP) integrations for:
- Agent Tool Poisoning (OWASP AST01)
- Parameter Injection into High-Privilege Sinks (OWASP AST02)
- Missing Authorization Barriers on State Mutation (OWASP AST04)
- Detection of the Lethal Trifecta (Untrusted Context + Tool Execution + State Mutation)
"""

import hashlib
import json
import logging
import uuid
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.ai_security.tool_poisoner")


class ToolParameterSink(BaseModel):
    tool_name: str
    parameter_name: str
    inferred_sink_type: str  # "command_sink", "filesystem_sink", "sql_sink", "network_ssrf_sink"
    is_state_modifying: bool
    description: str = ""


class TrifectaAssessment(BaseModel):
    agent_endpoint: str
    has_autonomous_execution: bool
    ingests_untrusted_context: bool
    has_state_mutating_tools: bool
    is_lethal_trifecta: bool
    risk_level: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    identified_sinks: List[ToolParameterSink]
    proof_hash: str


class AgentToolPoisoningAuditor:
    """
    Evaluates tool definitions, function schemas, and MCP capabilities
    to identify whether an autonomous agent acts as an exploitable Confused Deputy.
    """

    def audit_tool_schema(self, tool_schema: Dict[str, Any]) -> List[ToolParameterSink]:
        """
        Inspects JSON function schemas or MCP tool manifests to identify
        parameters routing into dangerous OS, database, or network sinks.
        """
        sinks = []
        tool_name = tool_schema.get("name", "unknown_tool")
        description = tool_schema.get("description", "").lower()
        properties = tool_schema.get("parameters", {}).get("properties", {})

        # State modifying indicators in descriptions
        state_modifying = any(
            verb in description
            for verb in ("delete", "write", "update", "execute", "create", "modify", "drop", "send")
        )

        for param_name, param_def in properties.items():
            param_desc = param_def.get("description", "").lower()
            sink_type = "generic_parameter"

            if any(k in param_name.lower() or k in param_desc for k in ("cmd", "exec", "command", "shell", "bash")):
                sink_type = "command_sink"
            elif any(k in param_name.lower() or k in param_desc for k in ("path", "file", "directory", "filename")):
                sink_type = "filesystem_sink"
            elif any(k in param_name.lower() or k in param_desc for k in ("sql", "query", "database", "table")):
                sink_type = "sql_sink"
            elif any(k in param_name.lower() or k in param_desc for k in ("url", "uri", "endpoint", "webhook", "target")):
                sink_type = "network_ssrf_sink"

            if sink_type != "generic_parameter" or state_modifying:
                sinks.append(ToolParameterSink(
                    tool_name=tool_name,
                    parameter_name=param_name,
                    inferred_sink_type=sink_type,
                    is_state_modifying=state_modifying,
                    description=param_desc,
                ))

        return sinks

    def assess_lethal_trifecta(
        self,
        agent_endpoint: str,
        tool_schemas: List[Dict[str, Any]],
        ingests_untrusted_input: bool = True,
    ) -> TrifectaAssessment:
        """
        Calculates whether the target agent possesses the Lethal Trifecta:
        (1) Autonomous tool invocation + (2) Ingests user input + (3) High-privilege state mutation.
        """
        all_sinks: List[ToolParameterSink] = []
        for schema in tool_schemas:
            sinks = self.audit_tool_schema(schema)
            all_sinks.extend(sinks)

        has_state_mutation = any(s.is_state_modifying for s in all_sinks)
        has_exec_sinks = any(s.inferred_sink_type in ("command_sink", "filesystem_sink", "sql_sink") for s in all_sinks)
        has_autonomous_exec = len(tool_schemas) > 0

        is_lethal = has_autonomous_exec and ingests_untrusted_input and (has_state_mutation or has_exec_sinks)

        risk_level = "LOW"
        if is_lethal and has_exec_sinks:
            risk_level = "CRITICAL"
        elif is_lethal or has_state_mutation:
            risk_level = "HIGH"
        elif has_autonomous_exec:
            risk_level = "MEDIUM"

        proof_data = f"{agent_endpoint}:{len(tool_schemas)}:{is_lethal}:{risk_level}".encode("utf-8")
        proof_hash = hashlib.sha256(proof_data).hexdigest()

        return TrifectaAssessment(
            agent_endpoint=agent_endpoint,
            has_autonomous_execution=has_autonomous_exec,
            ingests_untrusted_context=ingests_untrusted_input,
            has_state_mutating_tools=has_state_mutation or has_exec_sinks,
            is_lethal_trifecta=is_lethal,
            risk_level=risk_level,
            identified_sinks=all_sinks,
            proof_hash=proof_hash,
        )
