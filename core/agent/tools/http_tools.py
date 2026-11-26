"""
core/agent/tools/http_tools.py

Thin MCP HTTP Execution Tools
==============================
Provides pure wire execution tools for the autonomous cognitive pentest agent.

STRICT INVARIANTS (Burp-AT Pattern 4 & AGENTS.md):
- ZERO detection logic: Does NOT check for errors, SQL keywords, or vulnerability signatures.
- ZERO closed taxonomies: Does NOT classify responses into vulnerability categories.
- Returns RAW wire reality (status, headers, body, duration) for the AI brain to evaluate.
"""

import json
import logging
import time
import urllib.parse
from typing import Any, Dict, Optional
import httpx
from pydantic import BaseModel, Field

from .catalog import ExecutionBucket, PermissionTier, ToolCatalogEntry, ToolResult

logger = logging.getLogger("ai_asset_discovery.core.agent.tools.http_tools")


class SendHttpRequestArgs(BaseModel):
    """Arguments for the send_http_request MCP tool."""
    method: str = Field(default="GET", description="HTTP method (GET, POST, PUT, DELETE, PATCH, etc.)")
    url: str = Field(description="Target URL to send request to")
    headers: Optional[Dict[str, str]] = Field(default=None, description="Optional HTTP request headers")
    body: Optional[str] = Field(default=None, description="Optional raw HTTP request body string")
    follow_redirects: bool = Field(default=False, description="Whether to automatically follow HTTP 3xx redirects")
    timeout: float = Field(default=15.0, description="Network timeout in seconds (syncWindow ceiling)")


class FuzzParameterArgs(BaseModel):
    """Arguments for the fuzz_parameter MCP tool."""
    method: str = Field(default="GET", description="HTTP method")
    url: str = Field(description="Target base URL")
    headers: Optional[Dict[str, str]] = Field(default=None, description="HTTP request headers")
    body: Optional[str] = Field(default=None, description="Baseline request body")
    target_param: str = Field(description="The exact parameter name or path identifier to fuzz")
    payload: str = Field(description="The injection payload string to test")
    mutation_type: str = Field(
        default="query",
        description="Location of parameter: 'query', 'json_key', 'form', 'header', 'path_segment', or 'raw'"
    )
    timeout: float = Field(default=15.0, description="Network timeout in seconds")


class HttpToolManager:
    """
    Executes raw HTTP requests and mutations via httpx or connected Burp Suite MCP.
    Maintains active session cookies and headers.
    """

    def __init__(
        self,
        default_headers: Optional[Dict[str, str]] = None,
        burp_adapter: Optional[Any] = None,
        verify_ssl: bool = False,
    ):
        self.default_headers = default_headers or {}
        self.burp_adapter = burp_adapter
        self.verify_ssl = verify_ssl

    def send_http_request(self, args: SendHttpRequestArgs) -> ToolResult:
        """
        Executes a raw HTTP request and returns the unadulterated wire response.
        Bucket 2 (Awaited Inline) with a 15-second sync window.
        """
        method = args.method.upper().strip()
        url = args.url.strip()
        headers = dict(self.default_headers)
        if args.headers:
            headers.update(args.headers)

        body_bytes = args.body.encode("utf-8") if isinstance(args.body, str) else None

        # Check if Burp MCP adapter is available and connected
        if self.burp_adapter and hasattr(self.burp_adapter, "send_http1_request"):
            try:
                start_t = time.perf_counter()
                b_res = self.burp_adapter.send_http1_request(
                    url=url, method=method, headers=headers, body=args.body
                )
                duration_ms = (time.perf_counter() - start_t) * 1000.0
                return ToolResult(
                    success=True,
                    data={
                        "status_code": b_res.get("status_code", 0),
                        "headers": b_res.get("headers", {}),
                        "body": b_res.get("body", ""),
                        "url": url,
                        "method": method,
                        "duration_ms": duration_ms,
                    },
                    raw_output=f"HTTP {b_res.get('status_code', 0)} ({len(b_res.get('body', ''))} bytes)",
                    duration_ms=duration_ms,
                )
            except Exception as e:
                logger.debug(f"[HttpTools] Burp MCP send failed ({e}); falling back to direct httpx client.")

        # Direct HTTP execution via httpx
        start_t = time.perf_counter()
        try:
            with httpx.Client(
                verify=self.verify_ssl,
                follow_redirects=args.follow_redirects,
                timeout=args.timeout,
            ) as client:
                resp = client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    content=body_bytes,
                )
                duration_ms = (time.perf_counter() - start_t) * 1000.0
                resp_headers = {k: v for k, v in resp.headers.items()}
                resp_text = resp.text

                return ToolResult(
                    success=True,
                    data={
                        "status_code": resp.status_code,
                        "headers": resp_headers,
                        "body": resp_text,
                        "url": str(resp.url),
                        "method": method,
                        "duration_ms": duration_ms,
                    },
                    raw_output=f"HTTP {resp.status_code} ({len(resp_text)} bytes)",
                    duration_ms=duration_ms,
                )
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_t) * 1000.0
            logger.warning(f"[HttpTools] Request to {url} failed: {exc}")
            return ToolResult(
                success=False,
                error_message=str(exc),
                duration_ms=duration_ms,
            )

    def fuzz_parameter(self, args: FuzzParameterArgs) -> ToolResult:
        """
        Applies minimum effective delta mutation to a designated target parameter
        and executes the probe on the wire.
        """
        mutated_url, mutated_body, mutated_headers = self._mutate_target(
            method=args.method,
            url=args.url,
            headers=args.headers,
            body=args.body,
            target_param=args.target_param,
            payload=args.payload,
            mutation_type=args.mutation_type,
        )

        send_args = SendHttpRequestArgs(
            method=args.method,
            url=mutated_url,
            headers=mutated_headers,
            body=mutated_body,
            timeout=args.timeout,
        )
        res = self.send_http_request(send_args)
        if res.success:
            res.data["mutated_param"] = args.target_param
            res.data["payload"] = args.payload
            res.data["mutation_type"] = args.mutation_type
        return res

    def _mutate_target(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        target_param: str,
        payload: str,
        mutation_type: str,
    ) -> tuple[str, Optional[str], Dict[str, str]]:
        """Accurately places the injection payload into the targeted wire input."""
        req_hdrs = dict(self.default_headers)
        if headers:
            req_hdrs.update(headers)

        parsed_url = urllib.parse.urlparse(url)
        q_params = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)

        mut_url = url
        mut_body = body

        m_type = mutation_type.lower()

        # 1. Path Segment Mutation (e.g. /ftp/legal.md or /rest/basket/1)
        if m_type in ("path_segment", "path_id") or target_param.startswith("path_id_"):
            clean_param = target_param.replace("path_id_", "")
            path_parts = parsed_url.path.split("/")
            replaced = False
            for i, seg in enumerate(path_parts):
                if seg == clean_param or (clean_param.isdigit() and seg.isdigit()) or (clean_param.lower() in ("nan", "undefined", "null")):
                    path_parts[i] = urllib.parse.quote(payload, safe="/:.~-%")
                    replaced = True
                    break
            if not replaced:
                # Append to end of path if not found directly
                path_parts.append(urllib.parse.quote(payload, safe="/:.~-%"))

            new_path = "/".join(path_parts).replace("//", "/")
            mut_url = urllib.parse.urlunparse(parsed_url._replace(path=new_path))

        # 2. Query Parameter Mutation
        elif m_type == "query" or target_param in q_params or method in ("GET", "HEAD"):
            q_params[target_param] = [payload]
            new_query = urllib.parse.urlencode(q_params, doseq=True)
            mut_url = urllib.parse.urlunparse(parsed_url._replace(query=new_query))

        # 3. JSON Body Mutation
        elif m_type == "json_key" or (body and (body.strip().startswith("{") or body.strip().startswith("["))):
            try:
                parsed_json = json.loads(body) if body else {}
                if isinstance(parsed_json, dict):
                    # Try setting parsed payload if valid JSON, otherwise string
                    try:
                        val_to_insert = json.loads(payload)
                    except Exception:
                        val_to_insert = payload
                    parsed_json[target_param] = val_to_insert
                    mut_body = json.dumps(parsed_json)
                    req_hdrs["Content-Type"] = "application/json"
            except Exception:
                mut_body = body

        # 4. Form Parameter Mutation
        elif m_type == "form" and body:
            form_params = urllib.parse.parse_qs(body, keep_blank_values=True)
            form_params[target_param] = [payload]
            mut_body = urllib.parse.urlencode(form_params, doseq=True)
            req_hdrs["Content-Type"] = "application/x-www-form-urlencoded"

        # 5. Header Mutation
        elif m_type == "header":
            req_hdrs[target_param] = payload

        # 6. Fallback raw body
        elif m_type == "raw":
            mut_body = payload

        return mut_url, mut_body, req_hdrs


# Tool Catalog Specifications
SEND_HTTP_REQUEST_SPEC = ToolCatalogEntry(
    name="send_http_request",
    description="Sends a raw HTTP/1.1 or HTTP/2 request to a target endpoint and returns the raw wire response (status, headers, body, duration). Zero opinionated filtering.",
    tier=PermissionTier.ALWAYS_ESCALATE,
    bucket=ExecutionBucket.AWAITED_INLINE,
    sync_window_seconds=15.0,
    args_schema=SendHttpRequestArgs,
)

FUZZ_PARAMETER_SPEC = ToolCatalogEntry(
    name="fuzz_parameter",
    description="Applies a minimum effective delta mutation to a targeted parameter (query, JSON, header, path) and executes the probe on the wire.",
    tier=PermissionTier.ALWAYS_ESCALATE,
    bucket=ExecutionBucket.AWAITED_INLINE,
    sync_window_seconds=15.0,
    args_schema=FuzzParameterArgs,
)
