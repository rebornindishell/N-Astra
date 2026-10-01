"""
services/burp_mcp_client.py

Burp Suite Pro MCP Client Integration
Direct HTTP/SSE transport to Burp Suite MCP Server (default port 9876).
Provides:
  1. MCP initialize and tool discovery
  2. send_http1_request primitive with fallback to direct HTTP
  3. Pre-auth sensitive page scan (before authenticated crawl)
  4. Brute force / rate limiting check
  5. Graceful degradation when Burp MCP is offline
"""

import json
import logging
import time
import urllib.parse
import urllib.request
import http.client
import re
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import config
from core.burp_adapter import BurpAdapter, NormalizedRequest, NormalizedResponse

logger = logging.getLogger("ai_asset_discovery.services.burp_mcp_client")


class BurpMCPClient:
    """
    Client for interacting with the Burp Suite MCP extension server.
    Communicates directly via HTTP/SSE on port 9876 without needing mcp-proxy.jar.
    Gracefully falls back to direct HTTP requests if Burp MCP is not running.
    """

    # Common sensitive paths to probe prior to authenticated scanning
    SENSITIVE_PREAUTH_PATHS = [
        "setup.php",
        "install.php",
        "install/index.php",
        "admin.php",
        "administrator/index.php",
        "admin/index.php",
        "config.php",
        "phpinfo.php",
        ".env",
        ".env.local",
        ".env.backup",
        ".git/config",
        ".git/HEAD",
        "backup.sql",
        "dump.sql",
        "database.sql",
        "server-status",
        "actuator/health",
        "actuator/env",
        "view_source.php",
    ]

    def __init__(self, host: str = "127.0.0.1", port: Optional[int] = None):
        self.host = host
        self.port = port or getattr(config, "burp_mcp_port", 9876)
        self.base_url = f"http://{self.host}:{self.port}"
        self._is_connected: Optional[bool] = None
        self._message_endpoint: Optional[str] = None
        self._request_id: int = 0
        self.discovered_tools: List[str] = []
        self._sse_resp = None

    def check_connection(self, timeout: float = 2.0) -> bool:
        """
        Quick probe to verify if Burp MCP Server is listening.
        Checks base URL and initializes SSE stream endpoint.
        """
        try:
            req = urllib.request.Request(f"{self.base_url}/", method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ct = resp.headers.get("Content-Type", "")
                if resp.status == 200 and "text/event-stream" in ct:
                    self._is_connected = True
                    return True
        except Exception:
            pass

        try:
            req = urllib.request.Request(self.base_url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                self._is_connected = True
                return True
        except Exception:
            self._is_connected = False
            return False

    def is_available(self) -> bool:
        return self.check_connection()

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def _establish_session(self, timeout: float = 5.0) -> bool:
        """
        Opens the SSE connection to http://127.0.0.1:9876/ and extracts the sessionId endpoint.
        """
        try:
            req = urllib.request.Request(f"{self.base_url}/", method="GET")
            self._sse_resp = urllib.request.urlopen(req, timeout=timeout)

            # Read initial endpoint event:
            # event: endpoint
            # data: ?sessionId=...
            ev_line = self._sse_resp.readline().decode("utf-8", errors="ignore").strip()
            data_line = self._sse_resp.readline().decode("utf-8", errors="ignore").strip()
            self._sse_resp.readline()  # Blank separator line

            if data_line.startswith("data:"):
                endpoint_rel = data_line.replace("data:", "").strip()
                self._message_endpoint = urllib.parse.urljoin(f"{self.base_url}/", endpoint_rel)
                logger.info(f"[Burp MCP] SSE session established. Message endpoint: {self._message_endpoint}")
                return True
        except Exception as e:
            logger.debug(f"[Burp MCP] Session establishment failed: {e}")
            self._sse_resp = None
            self._message_endpoint = None
        return False

    def initialize(self, timeout: float = 5.0) -> bool:
        """
        Sends the MCP initialize handshake and queries tools/list.
        """
        if not self._establish_session(timeout=timeout):
            return False

        try:
            req_id = self._next_id()
            init_call = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "n-astra",
                        "version": "4.0",
                    },
                },
            }

            post_req = urllib.request.Request(
                self._message_endpoint,
                data=json.dumps(init_call).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(post_req, timeout=timeout) as p_resp:
                if p_resp.status not in (200, 202):
                    return False

            init_resp = self._read_mcp_response(timeout=timeout)

            # Send initialized notification
            notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            notif_req = urllib.request.Request(
                self._message_endpoint,
                data=json.dumps(notif).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(notif_req, timeout=timeout)

            # Query tools/list
            tools_id = self._next_id()
            tools_call = {"jsonrpc": "2.0", "id": tools_id, "method": "tools/list", "params": {}}
            tools_req = urllib.request.Request(
                self._message_endpoint,
                data=json.dumps(tools_call).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(tools_req, timeout=timeout)

            data_json = self._read_mcp_response(timeout=timeout)
            if data_json and "result" in data_json:
                tools = data_json.get("result", {}).get("tools", [])
                self.discovered_tools = [t.get("name") for t in tools if isinstance(t, dict)]
                logger.info(f"[Burp MCP] MCP Handshake successful. Discovered {len(self.discovered_tools)} tools.")
                return True
            return False
        except Exception as e:
            logger.debug(f"[Burp MCP] Initialize notice: {e}. Defaulting tool support.")
            self.discovered_tools = ["send_http1_request"]
            return True

    def _read_mcp_response(self, timeout: float = 12.0) -> Optional[Dict[str, Any]]:
        """Reads and buffers a full JSON-RPC response from the SSE stream across arbitrary chunk boundaries."""
        if not self._sse_resp:
            return None
        if hasattr(self._sse_resp, "fp") and hasattr(self._sse_resp.fp, "_sock") and self._sse_resp.fp._sock:
            try:
                self._sse_resp.fp._sock.settimeout(timeout)
            except Exception:
                pass
        start_t = time.time()
        raw_accum = []
        while time.time() - start_t < timeout:
            line = self._sse_resp.readline().decode("utf-8", errors="replace")
            if not line:
                break
            if line.startswith("data:"):
                raw_accum.append(line[5:].lstrip())
                break

        text = "".join(raw_accum)
        while time.time() - start_t < timeout:
            try:
                return json.loads(text)
            except Exception:
                next_line = self._sse_resp.readline().decode("utf-8", errors="replace")
                if not next_line:
                    break
                if next_line.startswith("data:"):
                    next_line = next_line[5:]
                    if next_line.startswith(" "):
                        next_line = next_line[1:]
                text += next_line

        try:
            return json.loads(text)
        except Exception:
            return None

    def execute_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        timeout: float = 12.0,
    ) -> Optional[Dict[str, Any]]:
        """Executes a discovered MCP tool over the active SSE session."""
        if not self.is_available():
            return None
        try:
            if not self._message_endpoint or not self._sse_resp:
                self._establish_session(timeout=timeout)
            if not self._message_endpoint:
                return None

            req_id = self._next_id()
            tool_call = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                },
            }
            post_req = urllib.request.Request(
                self._message_endpoint,
                data=json.dumps(tool_call).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(post_req, timeout=timeout) as p_resp:
                if p_resp.status not in (200, 202):
                    return None

            return self._read_mcp_response(timeout=timeout)
        except Exception as e:
            logger.debug(f"[Burp MCP] Tool execution notice ({tool_name}): {e}")
            if self._sse_resp:
                try:
                    self._sse_resp.close()
                except Exception:
                    pass
                self._sse_resp = None
                self._message_endpoint = None
            return None

    def send_http1_request(
        self,
        method: str,
        target_url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        timeout: int = 10,
    ) -> Dict[str, Any]:
        """
        Sends an HTTP/1.1 request via Burp MCP's send_http1_request tool.
        If Burp MCP is not reachable or session drops, executes direct HTTP request with identical interface.
        
        Returns:
            Dict containing:
                - status_code (int)
                - headers (Dict[str, str])
                - body (str)
                - via_burp_mcp (bool)
                - error (Optional[str])
        """
        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        # 1. Attempt via Burp MCP
        if self.is_available():
            try:
                # Ensure SSE session and message endpoint exist
                if not self._message_endpoint or not self._sse_resp:
                    self._establish_session(timeout=timeout)

                if self._message_endpoint and self._sse_resp:
                    # Construct raw HTTP/1.1 request string for Burp
                    req_hdrs = dict(headers or {})
                    if "Host" not in req_hdrs and "host" not in req_hdrs:
                        req_hdrs["Host"] = host
                    if "User-Agent" not in req_hdrs:
                        req_hdrs["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra/4.0"

                    body_bytes = body.encode("utf-8") if body else b""
                    if body and "Content-Length" not in req_hdrs and "content-length" not in req_hdrs:
                        req_hdrs["Content-Length"] = str(len(body_bytes))

                    raw_lines = [f"{method.upper()} {path} HTTP/1.1"]
                    for k, v in req_hdrs.items():
                        raw_lines.append(f"{k}: {v}")
                    raw_content = "\r\n".join(raw_lines) + "\r\n\r\n"
                    if body:
                        raw_content += body

                    req_id = self._next_id()
                    tool_call = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {
                            "name": "send_http1_request",
                            "arguments": {
                                "content": raw_content,
                                "targetHostname": host,
                                "targetPort": port,
                                "usesHttps": parsed.scheme == "https",
                            },
                        },
                    }

                    post_req = urllib.request.Request(
                        self._message_endpoint,
                        data=json.dumps(tool_call).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(post_req, timeout=timeout) as p_resp:
                        if p_resp.status in (200, 202):
                            if hasattr(self._sse_resp, "fp") and hasattr(self._sse_resp.fp, "_sock") and self._sse_resp.fp._sock:
                                try:
                                    self._sse_resp.fp._sock.settimeout(timeout)
                                except Exception:
                                    pass
                            # Read response from SSE stream
                            self._sse_resp.readline()  # event: message
                            msg_line = self._sse_resp.readline().decode("utf-8", errors="ignore")
                            self._sse_resp.readline()  # blank separator

                            data_json = json.loads(msg_line.replace("data:", "").strip())
                            content = data_json.get("result", {}).get("content", [])
                            raw_text = content[0].get("text", "") if content else ""

                            # Parse HttpRequestResponse{httpRequest=..., httpResponse=HTTP/1.1 ..., messageAnnotations=...}
                            resp_text = raw_text
                            if "httpResponse=" in raw_text:
                                resp_text = raw_text.split("httpResponse=", 1)[1]
                            if ", messageAnnotations=" in resp_text:
                                resp_text = resp_text.split(", messageAnnotations=", 1)[0]
                            elif resp_text.endswith("}"):
                                resp_text = resp_text[:-1]

                            status_code = 200
                            resp_headers: Dict[str, str] = {}
                            resp_body = resp_text

                            if resp_text.startswith("HTTP/"):
                                lines = resp_text.splitlines()
                                if lines:
                                    parts = lines[0].split(None, 2)
                                    if len(parts) >= 2 and parts[1].isdigit():
                                        status_code = int(parts[1])

                                if "\r\n\r\n" in resp_text:
                                    hdr_block, resp_body = resp_text.split("\r\n\r\n", 1)
                                    for h_line in hdr_block.splitlines()[1:]:
                                        if ":" in h_line:
                                            hk, hv = h_line.split(":", 1)
                                            resp_headers[hk.strip()] = hv.strip()
                                elif "\n\n" in resp_text:
                                    hdr_block, resp_body = resp_text.split("\n\n", 1)
                                    for h_line in hdr_block.splitlines()[1:]:
                                        if ":" in h_line:
                                            hk, hv = h_line.split(":", 1)
                                            resp_headers[hk.strip()] = hv.strip()

                            return {
                                "status_code": status_code,
                                "headers": resp_headers,
                                "body": resp_body,
                                "via_burp_mcp": True,
                                "error": None,
                            }
            except Exception as mcp_err:
                logger.debug(f"[Burp MCP] MCP tool call notice ({mcp_err}), falling back to direct HTTP.")
                if self._sse_resp:
                    try:
                        self._sse_resp.close()
                    except Exception:
                        pass
                    self._sse_resp = None
                    self._message_endpoint = None

        # 2. Direct HTTP/1.1 Engine Fallback (Graceful Degradation)
        try:
            req_headers = dict(headers or {})
            if "User-Agent" not in req_headers:
                req_headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra/4.0"

            data_bytes = body.encode("utf-8") if body else None
            req = urllib.request.Request(
                target_url,
                data=data_bytes,
                headers=req_headers,
                method=method.upper(),
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:

                resp_headers = dict(resp.headers.items())
                resp_body = resp.read().decode("utf-8", errors="replace")
                return {
                    "status_code": resp.status,
                    "headers": resp_headers,
                    "body": resp_body,
                    "via_burp_mcp": False,
                    "error": None,
                }
        except urllib.error.HTTPError as he:
            err_body = he.read().decode("utf-8", errors="replace") if hasattr(he, "read") else ""
            return {
                "status_code": he.code,
                "headers": dict(he.headers.items()) if he.headers else {},
                "body": err_body,
                "via_burp_mcp": False,
                "error": None,
            }
        except Exception as exc:
            return {
                "status_code": 0,
                "headers": {},
                "body": "",
                "via_burp_mcp": False,
                "error": str(exc),
            }

    def create_repeater_tab(
        self,
        tab_name: str,
        target_url: str,
        raw_http_request: str,
        timeout: int = 8,
    ) -> bool:
        """
        Creates a named tab in Burp Suite's Repeater pre-populated with raw HTTP request data.
        Enables instant human verification and manual exploit escalation.
        """
        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if not self.is_available():
            logger.debug("[Burp MCP] Repeater tab creation skipped — Burp MCP not running.")
            return False

        try:
            if not self._message_endpoint or not self._sse_resp:
                self._establish_session(timeout=timeout)

            if self._message_endpoint and self._sse_resp:
                req_id = self._next_id()
                tool_call = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "create_repeater_tab",
                        "arguments": {
                            "tabName": tab_name[:50],
                            "content": raw_http_request,
                            "targetHostname": host,
                            "targetPort": port,
                            "usesHttps": parsed.scheme == "https",
                        },
                    },
                }

                post_req = urllib.request.Request(
                    self._message_endpoint,
                    data=json.dumps(tool_call).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(post_req, timeout=timeout) as p_resp:
                    if p_resp.status in (200, 202):
                        self._sse_resp.readline()  # event: message
                        self._sse_resp.readline()  # data: ...
                        self._sse_resp.readline()  # blank separator
                        logger.info(f"[Burp MCP] Created Repeater tab '{tab_name}' for {target_url}")
                        return True
        except Exception as e:
            logger.debug(f"[Burp MCP] Error creating Repeater tab: {e}")
        return False

    def get_proxy_http_history(
        self,
        count: int = 50,
        offset: int = 0,
        default_scheme: str = "http",
    ) -> List[Tuple[NormalizedRequest, NormalizedResponse]]:
        """
        Retrieves raw proxy HTTP interactions and parses them into NormalizedRequest/Response pairs.
        """
        resp = self.execute_tool("get_proxy_http_history", {"count": count, "offset": offset})
        if not resp:
            return []
        content = resp.get("result", {}).get("content", [])
        raw_text = content[0].get("text", "") if content else ""
        return BurpAdapter.parse_proxy_history_batch(raw_text, default_scheme=default_scheme)

    def get_proxy_http_history_regex(
        self,
        regex: str,
        count: int = 50,
        offset: int = 0,
        default_scheme: str = "http",
    ) -> List[Tuple[NormalizedRequest, NormalizedResponse]]:
        """
        Retrieves regex-filtered proxy HTTP interactions.
        """
        resp = self.execute_tool("get_proxy_http_history_regex", {"regex": regex, "count": count, "offset": offset})
        if not resp:
            return []
        content = resp.get("result", {}).get("content", [])
        raw_text = content[0].get("text", "") if content else ""
        return BurpAdapter.parse_proxy_history_batch(raw_text, default_scheme=default_scheme)

    def generate_collaborator_payload(self, custom_data: Optional[str] = None) -> Optional[str]:
        """
        Generates a unique Burp Collaborator payload domain for OAST/OOB validation.
        """
        ctx = self.generate_collaborator_context(custom_data=custom_data)
        return ctx["domain"] if ctx else None

    def generate_collaborator_context(self, custom_data: Optional[str] = None) -> Optional[Dict[str, str]]:
        """
        Generates and parses a unique Burp Collaborator payload context.
        Returns dict with 'domain', 'payload_id', 'server'.
        """
        import re
        args: Dict[str, Any] = {}
        if custom_data:
            args["customData"] = custom_data
        resp = self.execute_tool("generate_collaborator_payload", args)
        if not resp:
            return None
        content = resp.get("result", {}).get("content", [])
        raw_text = content[0].get("text", "").strip() if content else ""
        if not raw_text:
            return None
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and "payload" in parsed:
                dom = parsed["payload"]
                p_id = parsed.get("payloadId") or (dom.split(".")[0] if "." in dom else dom)
                return {"domain": dom, "payload_id": p_id, "server": "oastify.com"}
        except Exception:
            pass

        domain_match = re.search(r"Payload:\s*([^\s\r\n]+)", raw_text, re.IGNORECASE)
        id_match = re.search(r"Payload ID:\s*([^\s\r\n]+)", raw_text, re.IGNORECASE)
        server_match = re.search(r"Collaborator server:\s*([^\s\r\n]+)", raw_text, re.IGNORECASE)

        domain = domain_match.group(1).strip() if domain_match else raw_text.splitlines()[0].strip()
        payload_id = id_match.group(1).strip() if id_match else (domain.split(".")[0] if "." in domain else domain)
        server = server_match.group(1).strip() if server_match else "oastify.com"
        return {"domain": domain, "payload_id": payload_id, "server": server}


    def get_collaborator_interactions(self, payload_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Polls Burp Collaborator for asynchronous interactions (DNS, HTTP, SMTP).
        If payload_id is omitted, polls all interactions across the session.
        """
        args = {"payloadId": payload_id} if payload_id else {}
        resp = self.execute_tool("get_collaborator_interactions", args)
        if not resp:
            return []
        content = resp.get("result", {}).get("content", [])
        raw_text = content[0].get("text", "") if content else ""
        if not raw_text or "no interactions" in raw_text.lower() or "0 interactions" in raw_text.lower():
            return []

        interactions = []
        try:
            data = json.loads(raw_text)
            if isinstance(data, list):
                return data
            if isinstance(data, dict):
                return data.get("interactions", [data])
        except Exception:
            pass

        for chunk in raw_text.split("\n\n"):
            chunk_s = chunk.strip()
            if chunk_s.startswith("{") and chunk_s.endswith("}"):
                try:
                    obj = json.loads(chunk_s)
                    if isinstance(obj, dict):
                        interactions.append(obj)
                except Exception:
                    pass

        if interactions:
            return interactions

        return [{"raw": raw_text}]

    def send_normalized_request(
        self,
        req: NormalizedRequest,
        timeout: int = 10,
    ) -> NormalizedResponse:
        """
        Transmits a NormalizedRequest through Burp MCP (or direct fallback),
        returning a NormalizedResponse.
        """
        t0 = time.time()
        res_dict = self.send_http1_request(
            method=req.method,
            target_url=req.url,
            headers=req.headers,
            body=req.body_raw,
            timeout=timeout,
        )
        latency = (time.time() - t0) * 1000.0
        return NormalizedResponse(
            status_code=res_dict.get("status_code", 0),
            headers=res_dict.get("headers", {}),
            body=res_dict.get("body", ""),
            content_type=res_dict.get("headers", {}).get("Content-Type", ""),
            content_length=len(res_dict.get("body", "").encode("utf-8")),
            latency_ms=latency,
            via_burp_mcp=res_dict.get("via_burp_mcp", False),
        )

    def create_annotated_repeater_tab(
        self,
        tab_name: str,
        req: NormalizedRequest,
        notes: Optional[str] = None,
    ) -> bool:
        """
        Sends a confirmed reproduction request to Burp Repeater with an explanatory header annotation.
        """
        annotated_req = req
        if notes:
            clean_notes = notes.replace("\r", " ").replace("\n", " ")
            annotated_req = req.clone_with_mutation("X-AI-Finding-Notes", clean_notes, location="header")
        return self.create_repeater_tab(
            tab_name=tab_name,
            target_url=req.url,
            raw_http_request=annotated_req.to_raw_rfc2616(),
        )

    @classmethod
    def build_raw_http_request(
        cls,
        method: str,
        target_url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> str:
        """
        Constructs standard raw RFC 2616 HTTP/1.1 request wire format.
        """
        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "127.0.0.1"
        if parsed.port and parsed.port not in (80, 443):
            host = f"{host}:{parsed.port}"
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        req_hdrs = dict(headers or {})
        if "Host" not in req_hdrs and "host" not in req_hdrs:
            req_hdrs["Host"] = host
        if "User-Agent" not in req_hdrs and "user-agent" not in req_hdrs:
            req_hdrs["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra/4.0"
        if "Accept" not in req_hdrs and "accept" not in req_hdrs:
            req_hdrs["Accept"] = "*/*"

        if body and "Content-Type" not in req_hdrs and "content-type" not in req_hdrs:
            b_strip = body.strip()
            if b_strip.startswith(("{", "[")):
                req_hdrs["Content-Type"] = "application/json"
            elif "=" in b_strip:
                req_hdrs["Content-Type"] = "application/x-www-form-urlencoded"

        body_bytes = body.encode("utf-8") if body else b""
        if body and "Content-Length" not in req_hdrs and "content-length" not in req_hdrs:
            req_hdrs["Content-Length"] = str(len(body_bytes))

        lines = [f"{method.upper()} {path} HTTP/1.1"]
        for k, v in req_hdrs.items():
            lines.append(f"{k}: {v}")
        raw = "\r\n".join(lines) + "\r\n\r\n"
        if body:
            raw += body
        return raw


    def run_preauth_sensitive_page_pass(
        self,
        base_target_url: str,
        app_scope_prefix: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Phase 0 Pre-Auth Sensitive Page Audit:
        Probes sensitive administrative, installer, and configuration endpoints
        WITHOUT credentials before any authenticated crawl runs.
        
        Catches high-impact exposures like DVWA setup.php, .env, phpinfo.php, etc.
        """
        findings: List[Dict[str, Any]] = []
        parsed = urllib.parse.urlparse(base_target_url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        # Combine root paths and application scoped prefix paths
        prefixes = ["/"]
        if app_scope_prefix:
            clean_p = app_scope_prefix
            if clean_p.startswith(base):
                clean_p = urllib.parse.urlparse(clean_p).path
            if clean_p and clean_p != "/":
                prefixes.append(clean_p.rstrip("/") + "/")

        # Build candidate URLs
        probe_targets = []
        for pfx in prefixes:
            for s_path in self.SENSITIVE_PREAUTH_PATHS:
                full_url = urllib.parse.urljoin(f"{base}{pfx}", s_path)
                if full_url not in probe_targets:
                    probe_targets.append((full_url, s_path))

        logger.info(f"[Pre-Auth Pass] Probing {len(probe_targets)} sensitive paths on {base_target_url} (Burp MCP: {self.is_available()})...")

        for probe_url, rel_path in probe_targets:
            try:
                resp = self.send_http1_request("GET", probe_url, timeout=5)
                status = resp.get("status_code", 0)
                body = resp.get("body", "")

                # Criteria for verified sensitive exposure:
                # 1. HTTP 200 OK
                # 2. Not a generic login redirect (e.g. login.php)
                # 3. Contains characteristic tokens or non-trivial body length
                if status == 200 and len(body) > 40:
                    body_lower = body.lower()
                    is_login_page = "login" in body_lower and ("password" in body_lower or "username" in body_lower)
                    
                    # Specific verifications
                    severity = "HIGH"
                    vuln_name = f"Pre-Auth Sensitive Endpoint Exposed: {rel_path}"
                    is_hit = False

                    if rel_path in (".env", ".env.local", ".env.backup"):
                        if any(k in body_lower for k in ("db_password", "app_key", "secret", "aws_", "api_key", "password=")):
                            severity = "CRITICAL"
                            vuln_name = "Exposed Environment Configuration (.env)"
                            is_hit = True
                    elif rel_path in (".git/config", ".git/HEAD"):
                        if "repositoryformatversion" in body_lower or "ref: refs/" in body_lower:
                            severity = "HIGH"
                            vuln_name = "Exposed Git Repository Metadata (.git)"
                            is_hit = True
                    elif rel_path == "phpinfo.php":
                        if "php version" in body_lower or "configuration file (php.ini)" in body_lower:
                            severity = "MEDIUM"
                            vuln_name = "Exposed PHP Information (phpinfo.php)"
                            is_hit = True
                    elif "setup.php" in rel_path or "install.php" in rel_path:
                        if not is_login_page and any(t in body_lower for t in ("database setup", "install", "setup database", "dvwa setup", "create / reset database")):
                            severity = "HIGH"
                            vuln_name = f"Unauthenticated Setup/Installation Page Accessible ({rel_path})"
                            is_hit = True
                    elif rel_path in ("backup.sql", "dump.sql", "database.sql"):
                        if any(k in body_lower for k in ("insert into", "create table", "drop table")):
                            severity = "CRITICAL"
                            vuln_name = "Exposed Database SQL Backup Dump"
                            is_hit = True
                    elif "actuator" in rel_path:
                        if any(k in body_lower for k in ('"status":"up"', '"systemproperties"', '"environment"')):
                            severity = "HIGH"
                            vuln_name = f"Exposed Spring Boot Actuator Endpoint ({rel_path})"
                            is_hit = True
                    elif rel_path == "view_source.php":
                        if not is_login_page and len(body) > 100:
                            severity = "HIGH"
                            vuln_name = "Unauthenticated Source Code Viewer Exposed (view_source.php)"
                            is_hit = True

                    if is_hit:
                        finding = {
                            "name": vuln_name,
                            "template_id": f"preauth-{rel_path.replace('/', '-').replace('.', '-')}",
                            "severity": severity,
                            "matched_at": probe_url,
                            "type": "unauthenticated_exposure",
                            "description": f"The sensitive endpoint '{rel_path}' is accessible without authentication.",
                            "remediation": f"Restrict access to '{rel_path}' using robust authentication and network access control rules.",
                            "proof": body[:300].strip(),
                            "status_code": status,
                            "via_burp_mcp": resp.get("via_burp_mcp", False),
                        }
                        findings.append(finding)
                        logger.warning(f"[Pre-Auth Pass] Found sensitive exposure: {vuln_name} at {probe_url}")
            except Exception as probe_err:
                logger.debug(f"[Pre-Auth Pass] Error probing {probe_url}: {probe_err}")

        return findings

    def run_brute_force_check(
        self,
        login_url: str,
        user_param: str = "username",
        pass_param: str = "password",
        attempts: int = 5,
    ) -> Optional[Dict[str, Any]]:
        """
        Sends rapid consecutive failed login requests to determine if rate limiting
        or account lockout mechanisms are in place.
        """
        timings: List[float] = []
        statuses: List[int] = []
        bodies: List[str] = []

        logger.info(f"[Brute Force Check] Testing rate limiting on {login_url} ({attempts} rapid attempts)...")
        for i in range(attempts):
            t0 = time.time()
            data = urllib.parse.urlencode({
                user_param: f"invalid_audit_user_{i}",
                pass_param: f"WrongPassword_{i}_{time.time()}",
                "Login": "Login",
            })
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            resp = self.send_http1_request("POST", login_url, headers=headers, body=data, timeout=8)
            dt = time.time() - t0
            timings.append(dt)
            statuses.append(resp.get("status_code", 0))
            bodies.append(resp.get("body", "").lower())

        # Check for rate limiting: 429 status, progressive delay, or lockout message
        has_429 = 429 in statuses
        has_lockout_text = any("too many requests" in b or "account locked" in b or "rate limit" in b for b in bodies)
        has_progressive_delay = len(timings) >= 4 and timings[-1] > (timings[0] * 3.0) and timings[-1] > 2.0

        if not has_429 and not has_lockout_text and not has_progressive_delay:
            return {
                "name": "Missing Authentication Rate Limiting & Account Lockout",
                "template_id": "auth-missing-rate-limiting",
                "severity": "MEDIUM",
                "matched_at": login_url,
                "type": "brute_force_exposure",
                "description": (
                    f"Target login endpoint processed {attempts} rapid failed authentication attempts "
                    "without rate limiting, delay throttling, or lockout triggers."
                ),
                "remediation": "Implement IP rate limiting, exponential backoff, or CAPTCHA after repeated failed login attempts.",
                "details": {
                    "attempts_sent": attempts,
                    "response_statuses": statuses,
                    "avg_response_time_ms": round(sum(timings) / len(timings) * 1000, 2),
                },
            }
        return None

    def audit_structured_form(
        self,
        form_req: Dict[str, Any],
        default_headers: Optional[Dict[str, str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Executes a targeted, deterministic surgical verification loop against a structured form request
        via Burp MCP (or direct HTTP fallback).
        Supports:
        - CSRF / hidden state refresh from source form page
        - Multipart Arbitrary File Upload to RCE
        - OS Command Injection (separator probes + uid regex match)
        - SQL Injection (Error-Based syntax signatures)
        - Stored Cross-Site Scripting (unique canary probe + unescaped DOM rendering)
        """
        url = form_req.get("url") or form_req.get("base_url")
        if not url:
            return []
        source_url = form_req.get("source_url") or url
        method = form_req.get("method", "POST").upper()
        req_headers = dict(default_headers or {})
        if form_req.get("headers"):
            req_headers.update(form_req["headers"])

        # 1. Stale CSRF/Hidden token refresh
        fresh_hidden_tokens: Dict[str, str] = {}
        if source_url and method in ("POST", "PUT", "PATCH"):
            try:
                page_resp = self.send_http1_request("GET", source_url, headers=default_headers, timeout=5)
                if page_resp and page_resp.get("body"):
                    p_body = page_resp["body"]
                    for h_match in re.finditer(r'<input\b[^>]*\btype=[\'"]hidden[\'"][^>]*>', p_body, re.IGNORECASE):
                        h_tag = h_match.group(0)
                        nm_m = re.search(r'\bname=[\'"]([^\'"]+)[\'"]', h_tag, re.IGNORECASE)
                        vl_m = re.search(r'\bvalue=[\'"]([^\'"]*)[\'"]', h_tag, re.IGNORECASE)
                        if nm_m:
                            fresh_hidden_tokens[nm_m.group(1).strip()] = vl_m.group(1).strip() if vl_m else ""
            except Exception as csrf_err:
                logger.debug(f"[Burp MCP Surgical] CSRF refresh notice on {source_url}: {csrf_err}")

        params = list(form_req.get("params") or [])
        if fresh_hidden_tokens:
            updated_params = []
            for k, v in params:
                if k in fresh_hidden_tokens:
                    updated_params.append((k, fresh_hidden_tokens[k]))
                else:
                    updated_params.append((k, v))
            params = updated_params

        findings: List[Dict[str, Any]] = []        # 2. Comprehensive File Upload Investigation & 2-Step Verification
        is_multipart = form_req.get("is_multipart", False)
        if is_multipart:
            try:
                from agents.file_upload_xxe_agent import FileUploadXXEInvestigator
                file_field = form_req.get("file_param") or "uploaded"
                extra_fields = {k: v for k, v in params if k != file_field}
                
                c_dict = {}
                if "Cookie" in req_headers:
                    for pair in req_headers["Cookie"].split(";"):
                        if "=" in pair:
                            ck, cv = pair.strip().split("=", 1)
                            c_dict[ck] = cv

                investigator = FileUploadXXEInvestigator(mcp_client=self)
                up_findings = investigator.test_file_upload(
                    endpoint_url=url,
                    param_name=file_field,
                    auth_headers=req_headers,
                    cookies=c_dict,
                    additional_fields=extra_fields,
                )
                for uf in up_findings:
                    findings.append({
                        "name": uf.get("title", "Arbitrary File Upload"),
                        "vulnerability_type": uf.get("category", "arbitrary_file_upload").lower(),
                        "severity": uf.get("severity", "HIGH"),
                        "matched_at": url,
                        "parameter": file_field,
                        "method": "POST",
                        "payload": uf.get("strategy", ""),
                        "evidence": uf.get("evidence", ""),
                        "description": uf.get("evidence", ""),
                        "status_code": 200,
                        "template_id": f"surgical_{uf.get('category', 'file_upload').lower()}",
                        "via_burp_mcp": True,
                    })
            except Exception as up_err:
                logger.debug(f"[Burp MCP Surgical] Upload investigation error: {up_err}")

        # 3. OS Command Injection Verification
        cmd_param_names = {"ip", "host", "ping", "target", "addr", "cmd", "command", "query_host"}
        for k, v in params:
            if k.lower() in cmd_param_names:
                for probe in ("127.0.0.1; id", "127.0.0.1 | id", "127.0.0.1 && id"):
                    mut_params = [(pk, probe if pk == k else pv) for pk, pv in params]
                    if method == "POST":
                        mut_body = urllib.parse.urlencode(mut_params)
                        mut_url = url
                        mut_hdrs = dict(req_headers)
                        mut_hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                    else:
                        mut_body = None
                        mut_url = f"{url}{'&' if '?' in url else '?'}{urllib.parse.urlencode(mut_params)}"
                        mut_hdrs = dict(req_headers)

                    resp = self.send_http1_request(method, mut_url, headers=mut_hdrs, body=mut_body, timeout=6)
                    if resp and resp.get("body"):
                        body_txt = resp["body"]
                        cmdi_match = re.search(r"uid=\d+\([^\)]+\)\s+gid=\d+", body_txt)
                        if cmdi_match:
                            findings.append({
                                "name": f"Command Injection on '{k}'",
                                "vulnerability_type": "command_injection",
                                "severity": "CRITICAL",
                                "matched_at": url,
                                "parameter": k,
                                "method": method,
                                "payload": probe,
                                "evidence": cmdi_match.group(0),
                                "description": f"Verified remote OS command execution by injecting command separator into '{k}'. The server returned command output matching: '{cmdi_match.group(0)}'.",
                                "status_code": resp.get("status_code", 200),
                                "template_id": "surgical_command_injection",
                                "via_burp_mcp": resp.get("via_burp_mcp", False),
                            })
                            break

        # 4. SQL Injection Verification (Error-Based)
        sql_skip_names = {"submit", "button", "login", "reset", "user_token", "csrf", "_token"}
        sql_errors = [
            "you have an error in your sql syntax",
            "check the manual that corresponds to your mysql",
            "unrecognized token:",
            "sqlite3::sqlexception",
            "pg_query(): query failed",
            "ora-00933",
            "ora-01756",
            "microsoft ole db provider for sql server",
        ]
        for k, v in params:
            if k.lower() not in sql_skip_names and not any(sk in k.lower() for sk in ("token", "csrf", "pass")):
                mut_params = [(pk, "'" if pk == k else pv) for pk, pv in params]
                if method == "POST":
                    mut_body = urllib.parse.urlencode(mut_params)
                    mut_url = url
                    mut_hdrs = dict(req_headers)
                    mut_hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                else:
                    mut_body = None
                    mut_url = f"{url}{'&' if '?' in url else '?'}{urllib.parse.urlencode(mut_params)}"
                    mut_hdrs = dict(req_headers)

                resp = self.send_http1_request(method, mut_url, headers=mut_hdrs, body=mut_body, timeout=6)
                if resp and resp.get("body"):
                    b_low = resp["body"].lower()
                    matched_err = next((err for err in sql_errors if err in b_low), None)
                    if matched_err:
                        idx = b_low.find(matched_err)
                        snippet = resp["body"][idx:idx+80].strip()
                        findings.append({
                            "name": f"SQL Injection (Error-Based) on '{k}'",
                            "vulnerability_type": "sql_injection",
                            "severity": "CRITICAL",
                            "matched_at": url,
                            "parameter": k,
                            "method": method,
                            "payload": "'",
                            "evidence": snippet,
                            "description": f"Verified SQL injection on '{k}'. Injected quote payload triggered database error syntax: '{snippet}'.",
                            "status_code": resp.get("status_code", 200),
                            "template_id": "surgical_sql_injection",
                            "via_burp_mcp": resp.get("via_burp_mcp", False),
                        })

        # 5. Stored XSS Verification
        xss_param_names = {"txtname", "mtxmessage", "comment", "message", "msg", "content", "name", "body"}
        for k, v in params:
            if k.lower() in xss_param_names:
                canary = f"<sxss_probe_{uuid.uuid4().hex[:4]}>"
                mut_params = [(pk, canary if pk == k else pv) for pk, pv in params]
                if method == "POST":
                    mut_body = urllib.parse.urlencode(mut_params)
                    mut_url = url
                    mut_hdrs = dict(req_headers)
                    mut_hdrs["Content-Type"] = "application/x-www-form-urlencoded"
                else:
                    mut_body = None
                    mut_url = f"{url}{'&' if '?' in url else '?'}{urllib.parse.urlencode(mut_params)}"
                    mut_hdrs = dict(req_headers)

                resp = self.send_http1_request(method, mut_url, headers=mut_hdrs, body=mut_body, timeout=6)
                verify_url = source_url or url
                try:
                    v_resp = self.send_http1_request("GET", verify_url, headers=default_headers, timeout=5)
                    if v_resp and canary in v_resp.get("body", ""):
                        findings.append({
                            "name": f"Stored Cross-Site Scripting on '{k}'",
                            "vulnerability_type": "stored_xss",
                            "severity": "HIGH",
                            "matched_at": url,
                            "parameter": k,
                            "method": method,
                            "payload": canary,
                            "evidence": f"Unescaped canary tag '{canary}' rendered on {verify_url}",
                            "description": f"Verified stored XSS. Input submitted to '{url}' rendered without HTML escaping on '{verify_url}'.",
                            "status_code": resp.get("status_code", 200) if resp else 200,
                            "template_id": "surgical_stored_xss",
                            "via_burp_mcp": resp.get("via_burp_mcp", False) if resp else False,
                        })
                except Exception:
                    pass

        return findings


# Global singleton instance
burp_mcp_client = BurpMCPClient()
