"""
core/agent/tools/session_tools.py

Thin MCP Session & Identity Management Tools
============================================
Enables multi-tenant access control testing (BOLA, IDOR, Privilege Escalation).
Supports swapping authentication tokens between:
- Anonymous
- Tenant A (Standard User)
- Tenant B (Victim User)
- Administrative User
"""

import json
import logging
from typing import Dict, Optional
from pydantic import BaseModel, Field

from .catalog import ExecutionBucket, PermissionTier, ToolCatalogEntry, ToolResult

logger = logging.getLogger("ai_asset_discovery.core.agent.tools.session_tools")


class SessionManagerArgs(BaseModel):
    """Arguments for session management tool."""
    action: str = Field(description="Action to perform: 'get_active_session', 'switch_identity', 'set_token'")
    identity: Optional[str] = Field(default=None, description="Target identity: 'anonymous', 'user_a', 'user_b', 'admin'")
    header_name: Optional[str] = Field(default="Authorization", description="Header name for token (e.g. 'Authorization' or 'X-Auth-Token')")
    token_value: Optional[str] = Field(default=None, description="Raw token value or header string to store")


class SessionToolManager:
    """Manages identities and multi-tenant authentication contexts."""

    def __init__(self, initial_auth: Optional[Dict[str, str]] = None):
        self.identities: Dict[str, Dict[str, str]] = {
            "anonymous": {},
            "user_a": dict(initial_auth or {}),
            "user_b": {},
            "admin": {},
        }
        self.active_identity = "user_a" if initial_auth else "anonymous"

    def manage_session(self, args: SessionManagerArgs) -> ToolResult:
        """Executes identity management operations."""
        action = args.action.lower().strip()

        if action == "get_active_session":
            headers = self.identities.get(self.active_identity, {})
            return ToolResult(
                success=True,
                data={
                    "active_identity": self.active_identity,
                    "headers": headers,
                    "available_identities": list(self.identities.keys()),
                },
                raw_output=f"Active identity: {self.active_identity}",
            )

        elif action == "switch_identity":
            target = (args.identity or "anonymous").lower().strip()
            if target not in self.identities:
                return ToolResult(
                    success=False,
                    error_message=f"Unknown identity '{target}'. Available: {list(self.identities.keys())}",
                )
            self.active_identity = target
            return ToolResult(
                success=True,
                data={
                    "active_identity": self.active_identity,
                    "headers": self.identities[self.active_identity],
                },
                raw_output=f"Switched active identity to: {self.active_identity}",
            )

        elif action == "set_token":
            ident = (args.identity or self.active_identity).lower().strip()
            h_name = args.header_name or "Authorization"
            t_val = args.token_value or ""

            if ident not in self.identities:
                self.identities[ident] = {}

            self.identities[ident][h_name] = t_val
            return ToolResult(
                success=True,
                data={"identity": ident, "headers": self.identities[ident]},
                raw_output=f"Updated token for '{ident}'",
            )

        return ToolResult(success=False, error_message=f"Unknown action: {action}")


SESSION_MANAGER_SPEC = ToolCatalogEntry(
    name="manage_session",
    description="Manages authentication headers and swaps identities (anonymous, user_a, user_b, admin) for multi-tenant BOLA/privilege testing.",
    tier=PermissionTier.ALWAYS_ALLOW,
    bucket=ExecutionBucket.IMMEDIATE,
    args_schema=SessionManagerArgs,
)
