"""
core/agent/tools/__init__.py

Thin MCP Tool Layer
===================
Provides single-purpose, unopinionated execution tools:
- Zero detection logic
- Zero closed vulnerability taxonomies
- Pure wire execution and observation
"""

from .catalog import PermissionTier, ExecutionBucket, ToolCatalogEntry, ToolResult
from .registry import ToolRegistry

__all__ = [
    "PermissionTier",
    "ExecutionBucket",
    "ToolCatalogEntry",
    "ToolResult",
    "ToolRegistry",
]
