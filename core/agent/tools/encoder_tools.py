"""
core/agent/tools/encoder_tools.py

Thin MCP Encoding and Hash Utilities
====================================
Bucket 1 (Instant) safe utilities for payload transformation.
Permission Tier: ALWAYS_ALLOW (Read-only / Safe local transforms).
"""

import base64
import hashlib
import html
import urllib.parse
from typing import Optional
from pydantic import BaseModel, Field

from .catalog import ExecutionBucket, PermissionTier, ToolCatalogEntry, ToolResult


class EncodeDecodeArgs(BaseModel):
    """Arguments for encode_decode tool."""
    text: str = Field(description="The input text string to transform")
    operation: str = Field(
        description="Transformation: 'url_encode', 'url_decode', 'double_url_encode', 'base64_encode', 'base64_decode', 'hex_encode', 'hex_decode', 'html_encode', 'html_decode'"
    )


class ComputeHashArgs(BaseModel):
    """Arguments for compute_hash tool."""
    text: str = Field(description="Text to hash")
    algorithm: str = Field(default="sha256", description="Hash algorithm: 'md5', 'sha1', 'sha256'")


class EncoderToolManager:
    """Performs instant encoding and hashing transforms."""

    def encode_decode(self, args: EncodeDecodeArgs) -> ToolResult:
        """Transforms text according to the requested encoding/decoding."""
        op = args.operation.lower().strip()
        text = args.text

        try:
            if op == "url_encode":
                res = urllib.parse.quote(text, safe="")
            elif op == "url_decode":
                res = urllib.parse.unquote(text)
            elif op == "double_url_encode":
                res = urllib.parse.quote(urllib.parse.quote(text, safe=""), safe="")
            elif op == "base64_encode":
                res = base64.b64encode(text.encode("utf-8")).decode("utf-8")
            elif op == "base64_decode":
                res = base64.b64decode(text.encode("utf-8")).decode("utf-8", errors="replace")
            elif op == "hex_encode":
                res = text.encode("utf-8").hex()
            elif op == "hex_decode":
                res = bytes.fromhex(text).decode("utf-8", errors="replace")
            elif op == "html_encode":
                res = html.escape(text)
            elif op == "html_decode":
                res = html.unescape(text)
            else:
                return ToolResult(success=False, error_message=f"Unknown operation: {op}")

            return ToolResult(
                success=True,
                data={"result": res, "operation": op},
                raw_output=res,
                duration_ms=0.1,
            )
        except Exception as exc:
            return ToolResult(success=False, error_message=str(exc))

    def compute_hash(self, args: ComputeHashArgs) -> ToolResult:
        """Computes cryptographic digest of input text."""
        algo = args.algorithm.lower().strip()
        data = args.text.encode("utf-8")

        try:
            if algo == "md5":
                digest = hashlib.md5(data).hexdigest()
            elif algo == "sha1":
                digest = hashlib.sha1(data).hexdigest()
            elif algo == "sha256":
                digest = hashlib.sha256(data).hexdigest()
            else:
                return ToolResult(success=False, error_message=f"Unsupported hash algorithm: {algo}")

            return ToolResult(
                success=True,
                data={"hash": digest, "algorithm": algo},
                raw_output=digest,
                duration_ms=0.1,
            )
        except Exception as exc:
            return ToolResult(success=False, error_message=str(exc))


ENCODE_DECODE_SPEC = ToolCatalogEntry(
    name="encode_decode",
    description="Transforms a text string using standard encoding/decoding (URL, double-URL, Base64, Hex, HTML).",
    tier=PermissionTier.ALWAYS_ALLOW,
    bucket=ExecutionBucket.IMMEDIATE,
    args_schema=EncodeDecodeArgs,
)

COMPUTE_HASH_SPEC = ToolCatalogEntry(
    name="compute_hash",
    description="Calculates MD5, SHA1, or SHA256 checksums of input strings.",
    tier=PermissionTier.ALWAYS_ALLOW,
    bucket=ExecutionBucket.IMMEDIATE,
    args_schema=ComputeHashArgs,
)
