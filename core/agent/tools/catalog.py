"""
core/agent/tools/catalog.py

MCP Tool Catalog and Metadata
=============================
Defines the schema, permission tiers, and execution buckets for all agent tools.
Complies with Burp-AT Agentic Engineering Patterns:
- Pattern 1: Tool Catalog vs. Tool Logic Separation
- Pattern 2: Permission Tiers (ALWAYS_ALLOW vs. ALWAYS_ESCALATE)
- Pattern 3: Sync vs. Async Execution Buckets
- Pattern 4: Thin Client, Server-Side Intelligence (Zero detection logic in tools)
"""

from enum import Enum
from typing import Any, Callable, Dict, Optional, Type
from pydantic import BaseModel, Field


class PermissionTier(str, Enum):
    """
    Deterministic permission tier determining whether an offensive action
    requires explicit user approval (Pattern 2: Ask vs Act).
    """
    ALWAYS_ALLOW = "ALWAYS_ALLOW"       # Safe, read-only, non-destructive tools (Act immediately)
    ALWAYS_ESCALATE = "ALWAYS_ESCALATE" # Active mutation, fuzzing, or destructive tools (Ask/Escalate)
    UNSPECIFIED = "UNSPECIFIED"         # Default to user engagement policy


class ExecutionBucket(str, Enum):
    """
    Classifies tool execution behavior into one of 4 buckets (Pattern 3):
    - Bucket 1 (IMMEDIATE): Instant calculation/encoding (returns immediately).
    - Bucket 2 (AWAITED_INLINE): Inline HTTP probe awaited until completion.
    - Bucket 3 (SYNC_WINDOW): Probes with up to 15s wait time before background handoff.
    - Bucket 4 (LONG_RUNNING): Full crawl/audit tasks assigned a task_id.
    """
    IMMEDIATE = "IMMEDIATE"
    AWAITED_INLINE = "AWAITED_INLINE"
    SYNC_WINDOW = "SYNC_WINDOW"
    LONG_RUNNING = "LONG_RUNNING"


class ToolResult(BaseModel):
    """
    Uniform result returned by thin MCP tools to the cognitive agent.
    Contains raw wire data with ZERO detection logic or opinionated filtering.
    """
    success: bool = True
    error_message: Optional[str] = None
    data: Dict[str, Any] = Field(default_factory=dict)
    raw_output: str = ""
    duration_ms: float = 0.0
    task_id: Optional[str] = None  # Populated if converted to background task (Bucket 4)


class ToolCatalogEntry(BaseModel):
    """
    Metadata describing an individual tool in the MCP catalog.
    Keeps readable metadata cleanly separated from executable logic.
    """
    name: str
    description: str
    tier: PermissionTier = PermissionTier.ALWAYS_ALLOW
    bucket: ExecutionBucket = ExecutionBucket.AWAITED_INLINE
    sync_window_seconds: float = 15.0
    args_schema: Optional[Type[BaseModel]] = None

    class Config:
        arbitrary_types_allowed = True
