"""
core/burp_adapter.py

Phase 2: Burp Adapter & Normalized HTTP Request/Response Model.
Provides a clean, standardized abstraction layer between raw Burp Suite wire formats / MCP outputs
and the autonomous investigation state machine.
"""

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class NormalizedRequest:
    """Standardized representation of an HTTP request for autonomous investigation."""
    method: str
    url: str
    scheme: str = "http"
    host: str = "127.0.0.1"
    port: int = 80
    path: str = "/"
    headers: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, List[str]] = field(default_factory=dict)
    form_params: Dict[str, List[str]] = field(default_factory=dict)
    json_body: Optional[Any] = None
    body_raw: str = ""
    content_type: str = ""
    cookies: Dict[str, str] = field(default_factory=dict)
    auth_context: Optional[str] = None  # e.g., 'unauthenticated', 'role_a', 'role_b'
    raw_wire: str = ""

    def get_all_parameter_names(self) -> List[Tuple[str, str]]:
        """Returns list of (parameter_name, location) tuples."""
        params = []
        for qk in self.query_params.keys():
            params.append((qk, "query"))
        for fk in self.form_params.keys():
            params.append((fk, "form_body"))
        if isinstance(self.json_body, dict):
            for jk in self.json_body.keys():
                params.append((jk, "json_body"))
        for ck in self.cookies.keys():
            if ck.lower() not in ("phpsessid", "jsessionid", "asp.net_sessionid", "session", "connect.sid"):
                params.append((ck, "cookie"))
        return params

    def clone_with_mutation(
        self,
        param_name: str,
        new_value: Any,
        location: str = "auto",
    ) -> "NormalizedRequest":
        """
        Creates a new NormalizedRequest with ONE mutated parameter value,
        preserving all other headers, cookies, tokens, and wire structure (Minimum Effective Delta).
        """
        new_req = NormalizedRequest(
            method=self.method,
            url=self.url,
            scheme=self.scheme,
            host=self.host,
            port=self.port,
            path=self.path,
            headers=dict(self.headers),
            query_params={k: list(v) for k, v in self.query_params.items()},
            form_params={k: list(v) for k, v in self.form_params.items()},
            json_body=json.loads(json.dumps(self.json_body)) if self.json_body is not None else None,
            body_raw=self.body_raw,
            content_type=self.content_type,
            cookies=dict(self.cookies),
            auth_context=self.auth_context,
        )

        loc = location.lower()
        if loc == "auto":
            if param_name in new_req.query_params:
                loc = "query"
            elif param_name in new_req.form_params:
                loc = "form_body"
            elif isinstance(new_req.json_body, dict) and param_name in new_req.json_body:
                loc = "json_body"
            elif param_name in new_req.cookies:
                loc = "cookie"
            elif param_name in new_req.headers or param_name.title() in new_req.headers:
                loc = "header"
            else:
                # Default to query if GET, form_body if POST
                loc = "query" if new_req.method.upper() == "GET" else "form_body"

        val_str = str(new_value)
        if loc == "query":
            new_req.query_params[param_name] = [val_str]
            # Update path and URL query string
            encoded_query = urllib.parse.urlencode(new_req.query_params, doseq=True)
            clean_path = new_req.path.split("?")[0]
            new_req.path = f"{clean_path}?{encoded_query}" if encoded_query else clean_path
            new_req.url = f"{new_req.scheme}://{new_req.host}:{new_req.port}{new_req.path}"

        elif loc == "form_body":
            new_req.form_params[param_name] = [val_str]
            new_req.body_raw = urllib.parse.urlencode(new_req.form_params, doseq=True)
            new_req.headers["Content-Length"] = str(len(new_req.body_raw.encode("utf-8")))

        elif loc == "json_body":
            if not isinstance(new_req.json_body, dict):
                new_req.json_body = {}
            if isinstance(new_value, str) and (new_value.strip().startswith("{") or new_value.strip().startswith("[")):
                try:
                    new_req.json_body[param_name] = json.loads(new_value)
                except Exception:
                    new_req.json_body[param_name] = new_value
            else:
                new_req.json_body[param_name] = new_value
            new_req.body_raw = json.dumps(new_req.json_body)
            new_req.headers["Content-Length"] = str(len(new_req.body_raw.encode("utf-8")))

        elif loc == "cookie":
            new_req.cookies[param_name] = val_str
            new_req.headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in new_req.cookies.items())

        elif loc == "header":
            new_req.headers[param_name] = val_str

        elif loc == "path":
            clean_path = new_req.path.split("?")[0].rstrip("/")
            query_part = ("?" + new_req.path.split("?", 1)[1]) if "?" in new_req.path else ""
            segments = clean_path.split("/")
            replaced = False
            for i in range(len(segments) - 1, -1, -1):
                seg = segments[i]
                if seg and (seg == str(param_name) or (seg.isdigit() and str(new_value) != seg)):
                    segments[i] = val_str
                    replaced = True
                    break
            if not replaced:
                # If no segment directly matched or was numeric, append the new object ID
                segments.append(val_str)
            new_req.path = "/".join(segments) + query_part
            new_req.url = f"{new_req.scheme}://{new_req.host}:{new_req.port}{new_req.path}"

        new_req.raw_wire = new_req.to_raw_rfc2616()
        return new_req

    def to_raw_rfc2616(self) -> str:
        """Serializes the normalized request into standard RFC 2616 HTTP/1.1 wire format."""
        headers = dict(self.headers)
        if "Host" not in headers and "host" not in headers:
            host_header = self.host
            if self.port and self.port not in (80, 443):
                host_header = f"{self.host}:{self.port}"
            headers["Host"] = host_header

        if "User-Agent" not in headers and "user-agent" not in headers:
            headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AI-Burp-Agent/1.0"

        if self.cookies and "Cookie" not in headers and "cookie" not in headers:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())

        body = self.body_raw or ""
        if body:
            body_bytes = body.encode("utf-8")
            if "Content-Length" not in headers and "content-length" not in headers:
                headers["Content-Length"] = str(len(body_bytes))

        lines = [f"{self.method.upper()} {self.path} HTTP/1.1"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")

        raw = "\r\n".join(lines) + "\r\n\r\n"
        if body:
            raw += body
        return raw


@dataclass
class NormalizedResponse:
    """Standardized representation of an HTTP response for behavioral diffing."""
    status_code: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    content_type: str = ""
    content_length: int = 0
    json_body: Optional[Any] = None
    latency_ms: float = 0.0
    via_burp_mcp: bool = True
    raw_wire: str = ""

    def is_html(self) -> bool:
        return "text/html" in self.content_type.lower() or "<html" in self.body[:200].lower()

    def is_json(self) -> bool:
        return "application/json" in self.content_type.lower() or self.json_body is not None


class BurpAdapter:
    """
    Translates between raw Burp Suite proxy/MCP data formats and normalized HTTP objects.
    Robustly handles truncated bodies, unescaped newlines, and varied Content-Types.
    """

    @staticmethod
    def parse_raw_http_request(
        raw_wire: str,
        scheme: str = "http",
        default_host: str = "127.0.0.1",
        default_port: int = 80,
    ) -> NormalizedRequest:
        """Parses an RFC 2616 HTTP/1.1 request wire string into a NormalizedRequest."""
        lines = raw_wire.splitlines()
        if not lines:
            return NormalizedRequest(method="GET", url=f"{scheme}://{default_host}:{default_port}/")

        req_line = lines[0].strip()
        parts = req_line.split()
        method = parts[0].upper() if len(parts) > 0 else "GET"
        path = parts[1] if len(parts) > 1 else "/"

        headers: Dict[str, str] = {}
        body = ""
        header_end_idx = len(lines)

        for idx, line in enumerate(lines[1:], start=1):
            if not line.strip():
                header_end_idx = idx
                break
            if ":" in line:
                hk, hv = line.split(":", 1)
                headers[hk.strip()] = hv.strip()

        if header_end_idx < len(lines):
            body = "\r\n".join(lines[header_end_idx + 1:])

        # Extract Host and Port
        host_header = headers.get("Host") or headers.get("host") or default_host
        host = host_header
        port = default_port
        if ":" in host_header:
            h_parts = host_header.split(":", 1)
            host = h_parts[0]
            if h_parts[1].isdigit():
                port = int(h_parts[1])

        # Extract Cookies
        cookies: Dict[str, str] = {}
        cookie_header = headers.get("Cookie") or headers.get("cookie") or ""
        if cookie_header:
            for item in cookie_header.split(";"):
                if "=" in item:
                    ck, cv = item.split("=", 1)
                    cookies[ck.strip()] = cv.strip()

        # Extract Query Parameters
        query_params: Dict[str, List[str]] = {}
        if "?" in path:
            q_str = path.split("?", 1)[1]
            parsed_q = urllib.parse.parse_qs(q_str, keep_blank_values=True)
            query_params = {k: list(v) for k, v in parsed_q.items()}

        # Extract Content-Type and Body
        content_type = headers.get("Content-Type") or headers.get("content-type") or ""
        form_params: Dict[str, List[str]] = {}
        json_body = None

        body_stripped = body.strip()
        is_json_type = "application/json" in content_type.lower() or (not content_type and body_stripped.startswith(("{", "[")))
        is_form_type = "application/x-www-form-urlencoded" in content_type.lower() or (not content_type and "=" in body_stripped and not is_json_type)

        if is_json_type and body:
            try:
                json_body = json.loads(body)
                content_type = "application/json"
                headers["Content-Type"] = "application/json"
            except Exception:
                json_body = None
        elif is_form_type and body:
            try:
                parsed_f = urllib.parse.parse_qs(body, keep_blank_values=True)
                form_params = {k: list(v) for k, v in parsed_f.items()}
                content_type = "application/x-www-form-urlencoded"
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            except Exception:
                pass

        full_url = f"{scheme}://{host}:{port}{path}"

        return NormalizedRequest(
            method=method,
            url=full_url,
            scheme=scheme,
            host=host,
            port=port,
            path=path,
            headers=headers,
            query_params=query_params,
            form_params=form_params,
            json_body=json_body,
            body_raw=body,
            content_type=content_type,
            cookies=cookies,
            raw_wire=raw_wire,
        )

    @staticmethod
    def parse_raw_http_response(raw_wire: str, latency_ms: float = 0.0) -> NormalizedResponse:
        """Parses an RFC 2616 HTTP response wire string into a NormalizedResponse."""
        if not raw_wire:
            return NormalizedResponse(status_code=0, latency_ms=latency_ms)

        lines = raw_wire.splitlines()
        status_code = 200
        if lines:
            status_line = lines[0].strip()
            parts = status_line.split(None, 2)
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])

        headers: Dict[str, str] = {}
        body = ""
        header_end_idx = len(lines)

        for idx, line in enumerate(lines[1:], start=1):
            if not line.strip():
                header_end_idx = idx
                break
            if ":" in line:
                hk, hv = line.split(":", 1)
                headers[hk.strip()] = hv.strip()

        if header_end_idx < len(lines):
            body = "\r\n".join(lines[header_end_idx + 1:])

        content_type = headers.get("Content-Type") or headers.get("content-type") or ""
        content_length = len(body.encode("utf-8"))
        if "Content-Length" in headers and headers["Content-Length"].isdigit():
            content_length = int(headers["Content-Length"])

        json_body = None
        if ("application/json" in content_type.lower() or body.strip().startswith(("{", "["))) and body:
            try:
                json_body = json.loads(body.strip())
            except Exception:
                json_body = None

        return NormalizedResponse(
            status_code=status_code,
            headers=headers,
            body=body,
            content_type=content_type,
            content_length=content_length,
            json_body=json_body,
            latency_ms=latency_ms,
            raw_wire=raw_wire,
        )

    @classmethod
    def repair_truncated_json_string(cls, text: str) -> Dict[str, Any]:
        """
        Repairs truncated or unescaped JSON text emitted by Burp MCP history tools.
        Guarantees extraction of raw request and response wire strings.
        """
        try:
            return json.loads(text, strict=False)
        except Exception:
            t = text.rstrip()
            if t.endswith("\\"):
                t = t[:-1]
            for suffix in ['"}', '}', '"]}', ']']:
                try:
                    return json.loads(t + suffix, strict=False)
                except Exception:
                    pass

            # Regex-based wire extraction fallback
            req_m = re.search(r'"request"\s*:\s*"(.*?)(?:"\s*,\s*"response")', t, re.DOTALL)
            req_val = req_m.group(1) if req_m else ""
            resp_m = re.search(r'"response"\s*:\s*"(.*)', t, re.DOTALL)
            resp_val = resp_m.group(1).rstrip('"}') if resp_m else ""
            try:
                req_decoded = req_val.encode().decode("unicode_escape", errors="replace")
            except Exception:
                req_decoded = req_val
            try:
                resp_decoded = resp_val.encode().decode("unicode_escape", errors="replace")
            except Exception:
                resp_decoded = resp_val

            return {"request": req_decoded, "response": resp_decoded}

    @classmethod
    def parse_mcp_proxy_history_item(
        cls,
        raw_item_text: str,
        default_scheme: str = "http",
    ) -> Tuple[NormalizedRequest, NormalizedResponse]:
        """Parses an individual item returned by Burp MCP's get_proxy_http_history."""
        parsed_dict = cls.repair_truncated_json_string(raw_item_text)
        raw_req = parsed_dict.get("request", "")
        raw_resp = parsed_dict.get("response", "")

        req = cls.parse_raw_http_request(raw_req, scheme=default_scheme)
        resp = cls.parse_raw_http_response(raw_resp)
        return req, resp

    @classmethod
    def parse_proxy_history_batch(
        cls,
        raw_text: str,
        default_scheme: str = "http",
    ) -> List[Tuple[NormalizedRequest, NormalizedResponse]]:
        """
        Parses the full text payload returned by get_proxy_http_history or
        get_proxy_http_history_regex into a list of (NormalizedRequest, NormalizedResponse).
        """
        results: List[Tuple[NormalizedRequest, NormalizedResponse]] = []
        if not raw_text or not raw_text.strip():
            return results

        text = raw_text.strip()
        # Attempt to parse as top-level JSON array
        try:
            items = json.loads(text)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        req_str = item.get("request", "")
                        resp_str = item.get("response", "")
                        req = cls.parse_raw_http_request(req_str, scheme=default_scheme)
                        resp = cls.parse_raw_http_response(resp_str)
                        results.append((req, resp))
                    elif isinstance(item, str):
                        results.append(cls.parse_mcp_proxy_history_item(item, default_scheme=default_scheme))
                return results
        except Exception:
            pass

        # If it's a single dict
        try:
            single = json.loads(text)
            if isinstance(single, dict) and ("request" in single or "response" in single):
                req = cls.parse_raw_http_request(single.get("request", ""), scheme=default_scheme)
                resp = cls.parse_raw_http_response(single.get("response", ""))
                return [(req, resp)]
        except Exception:
            pass

        # Check for multiple newline-separated JSON objects emitted by Burp MCP
        chunks = [c.strip() for c in text.split("\n\n") if c.strip()]
        if len(chunks) > 1:
            for ch in chunks:
                try:
                    ch_dict = cls.repair_truncated_json_string(ch)
                    if ch_dict and ("request" in ch_dict or "response" in ch_dict):
                        req = cls.parse_raw_http_request(ch_dict.get("request", ""), scheme=default_scheme)
                        resp = cls.parse_raw_http_response(ch_dict.get("response", ""))
                        results.append((req, resp))
                except Exception:
                    pass
            if results:
                return results

        # Fallback: regex split by object boundaries
        # Look for {"request": ... "response": ...}
        chunks = re.findall(r'\{\s*"request"\s*:.*?(?=\}\s*,\s*\{\s*"request"|\}\s*\]|\Z)', text, re.DOTALL)
        if chunks:
            for ch in chunks:
                ch_clean = ch.strip()
                if not ch_clean.endswith("}"):
                    ch_clean += "}"
                results.append(cls.parse_mcp_proxy_history_item(ch_clean, default_scheme=default_scheme))
        else:
            # Last-ditch: attempt single item repair
            results.append(cls.parse_mcp_proxy_history_item(text, default_scheme=default_scheme))

        return [r for r in results if r[0].method and r[0].url]

