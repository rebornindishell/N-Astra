"""
Stateful API Specification & Collection Ingestion Engine
Parses OpenAPI 2.0 / 3.0 (Swagger) specifications and Postman Collections v2.1.
Extracts path templates, methods, parameters, and request body schemas to synthesize
fully parameterized, typed endpoints for deep DAST fuzzing and BOLA/BFLA matrix auditing.
"""

import json
import logging
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("ai_asset_discovery.core.api_spec_ingestor")


class APISpecIngestor:
    """
    Ingests OpenAPI, Swagger, and Postman specs from files or live endpoints.
    Synthesizes executable REST endpoints and parameterized attack targets.
    """

    COMMON_SPEC_PATHS = [
        "/openapi.json",
        "/swagger.json",
        "/v2/api-docs",
        "/v3/api-docs",
        "/api-docs",
        "/swagger/v1/swagger.json",
        "/api/swagger.json",
        "/api/openapi.json",
        "/swagger/properties.json",
        "/properties.json",
        "/swagger/index.html",
        "/swagger-ui.html",
        "/swagger-ui/index.html",
        "/swagger/",
        "/api/docs",
        "/docs",
    ]

    @classmethod
    def _extract_spec_url_from_html(cls, html_content: str, source_url: str) -> Optional[str]:
        """Inspect HTML/JS documentation pages for client-side OpenAPI/Swagger specification URLs."""
        spec_patterns = [
            r'url\s*[:=]\s*["\']([^"\']+\.(?:json|yaml|yml))["\']',
            r'url\s*[:=]\s*["\']([^"\']+)["\']',
            r'SwaggerUIBundle\(\{[^}]*url:\s*["\']([^"\']+)["\']',
            r'["\']([^"\']*(?:swagger|openapi|properties|api-docs)[^"\']*\.(?:json|yaml|yml))["\']',
            r'href\s*=\s*["\']([^"\']+\.(?:json|yaml|yml))["\']',
        ]
        for pat in spec_patterns:
            matches = re.findall(pat, html_content, re.IGNORECASE)
            for m in matches:
                m_str = m.strip()
                if m_str and not m_str.endswith(".js") and not m_str.endswith(".css") and not m_str.endswith(".html"):
                    resolved = urllib.parse.urljoin(source_url, m_str)
                    return resolved
        return None

    @classmethod
    def auto_discover_spec(
        cls,
        base_url: str,
        timeout: int = 4,
        candidate_urls: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Probe common OpenAPI / Swagger paths and inspect candidate URLs (e.g. from crawler/ffuf).
        Supports dynamic client-side JavaScript/HTML spec parsing (e.g. Swagger UI loading properties.json).
        """
        p = urllib.parse.urlparse(base_url)
        clean_base = f"{p.scheme}://{p.netloc}"

        probe_targets = [f"{clean_base}{path}" for path in cls.COMMON_SPEC_PATHS]
        if candidate_urls:
            for cu in candidate_urls:
                if cu and cu not in probe_targets:
                    cu_lower = cu.lower()
                    if any(k in cu_lower for k in ("swagger", "openapi", "api-doc", "docs", "properties.json")):
                        probe_targets.insert(0, cu)

        seen_probes = set()

        for target_url in probe_targets:
            if target_url in seen_probes:
                continue
            seen_probes.add(target_url)

            try:
                req = urllib.request.Request(
                    target_url,
                    headers={"Accept": "application/json, text/html, */*", "User-Agent": "Mozilla/5.0"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        content_type = resp.headers.get("Content-Type", "").lower()
                        body = resp.read().decode("utf-8", errors="ignore")

                        # Case A: Direct JSON / YAML specification
                        if "openapi" in body or "swagger" in body or "paths" in body:
                            try:
                                data = json.loads(body)
                                if isinstance(data, dict) and ("paths" in data or "openapi" in data or "swagger" in data):
                                    logger.info(f"[API Ingestor] Discovered live API specification at: {target_url}")
                                    return {"url": target_url, "spec": data, "type": "openapi"}
                            except Exception:
                                pass

                        # Case B: HTML/JS Documentation Page (e.g. Swagger UI client loading properties.json)
                        if "<html" in body.lower() or "swagger" in body.lower() or "swaggeruibundle" in body.lower():
                            spec_url = cls._extract_spec_url_from_html(body, target_url)
                            if spec_url and spec_url not in seen_probes:
                                seen_probes.add(spec_url)
                                try:
                                    s_req = urllib.request.Request(
                                        spec_url,
                                        headers={"Accept": "application/json, */*", "User-Agent": "Mozilla/5.0"}
                                    )
                                    with urllib.request.urlopen(s_req, timeout=timeout) as s_resp:
                                        if s_resp.status == 200:
                                            s_body = s_resp.read().decode("utf-8", errors="ignore")
                                            s_data = json.loads(s_body)
                                            if isinstance(s_data, dict) and ("paths" in s_data or "openapi" in s_data or "swagger" in s_data):
                                                logger.info(f"[API Ingestor] Discovered client-side resolved API spec: {spec_url} (via {target_url})")
                                                return {"url": spec_url, "spec": s_data, "type": "openapi"}
                                except Exception as s_err:
                                    logger.debug(f"[API Ingestor] Error fetching resolved spec {spec_url}: {s_err}")

            except Exception:
                continue

        return None

    @classmethod
    def parse_spec_file(cls, file_path: Union[str, Path]) -> Dict[str, Any]:
        """Load and parse an OpenAPI or Postman file from disk."""
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"API specification file '{file_path}' does not exist.")

        raw_text = p.read_text(encoding="utf-8")
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            # Attempt basic YAML parsing if available or raise
            try:
                import yaml
                data = yaml.safe_load(raw_text)
            except Exception:
                raise ValueError(f"Could not parse '{file_path}' as JSON or YAML.")

        if "info" in data and ("item" in data or "_postman_id" in data.get("info", {})):
            return {"type": "postman", "data": data}
        elif "paths" in data or "openapi" in data or "swagger" in data:
            return {"type": "openapi", "data": data}
        else:
            return {"type": "unknown", "data": data}

    @classmethod
    def extract_endpoints_from_openapi(
        cls,
        spec: Dict[str, Any],
        base_url: str,
    ) -> List[Dict[str, Any]]:
        """
        Parse OpenAPI/Swagger object and synthesize fully parameterized target endpoints.
        Returns list of structured endpoints: method, url, query_params, body, headers.
        """
        p = urllib.parse.urlparse(base_url)
        clean_base = f"{p.scheme}://{p.netloc}"

        # Resolve basePath if OpenAPI 2.0 Swagger
        base_path = spec.get("basePath", "").rstrip("/")
        paths = spec.get("paths", {})
        synthesized_targets = []

        for route_path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            for method_str, op in path_item.items():
                method = method_str.upper()
                if method not in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                    continue

                # 1. Resolve path parameters (e.g. /users/{username} -> /users/admin or /users/1)
                resolved_path = route_path
                raw_path_params = [
                    param.get("name") for param in (op.get("parameters", []) + path_item.get("parameters", []))
                    if isinstance(param, dict) and param.get("in") == "path" and param.get("name")
                ]
                path_params: List[str] = list(dict.fromkeys(raw_path_params))

                # Also inspect route_path for unlisted {id} templates
                path_templates = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", route_path)
                for t_name in path_templates:
                    if t_name not in path_params:
                        path_params.append(t_name)
                    sample_val = cls._synthesize_sample_value(t_name)
                    resolved_path = resolved_path.replace(f"{{{t_name}}}", sample_val)

                # Construct full URL
                full_endpoint_url = f"{clean_base}{base_path}{resolved_path}"

                # 2. Extract query parameters
                query_params: List[Tuple[str, str]] = []
                for param in (op.get("parameters", []) + path_item.get("parameters", [])):
                    if isinstance(param, dict) and param.get("in") == "query":
                        q_name = param.get("name", "param")
                        q_val = cls._synthesize_sample_value(q_name, param.get("schema") or param)
                        query_params.append((q_name, q_val))

                # 3. Extract request body schema (OpenAPI 3.0 requestBody or Swagger 2.0 body param)
                req_body = None
                req_headers: Dict[str, str] = {}

                # Swagger 2.0
                body_params = [
                    p for p in (op.get("parameters", []) + path_item.get("parameters", []))
                    if isinstance(p, dict) and p.get("in") == "body"
                ]
                if body_params:
                    schema = body_params[0].get("schema", {})
                    req_body = cls._synthesize_json_body(schema, spec)
                    req_headers["Content-Type"] = "application/json"

                # OpenAPI 3.0
                if not req_body and "requestBody" in op:
                    rb = op["requestBody"]
                    content = rb.get("content", {})
                    if "application/json" in content:
                        schema = content["application/json"].get("schema", {})
                        req_body = cls._synthesize_json_body(schema, spec)
                        req_headers["Content-Type"] = "application/json"
                    elif "application/x-www-form-urlencoded" in content:
                        schema = content["application/x-www-form-urlencoded"].get("schema", {})
                        form_data = cls._synthesize_json_body(schema, spec)
                        if isinstance(form_data, dict):
                            req_body = urllib.parse.urlencode([(k, str(v)) for k, v in form_data.items()])
                        req_headers["Content-Type"] = "application/x-www-form-urlencoded"

                final_url = full_endpoint_url
                if method == "GET" and query_params:
                    final_url = f"{full_endpoint_url}?{urllib.parse.urlencode(query_params)}"

                all_extracted_param_names = list(dict.fromkeys(
                    path_params + [qp[0] for qp in query_params] + (list(req_body.keys()) if isinstance(req_body, dict) else [])
                ))

                synthesized_targets.append({
                    "method": method,
                    "url": final_url,
                    "raw_url": full_endpoint_url,
                    "path_template": route_path,
                    "path_params": path_params,
                    "query_params": query_params,
                    "parameters": all_extracted_param_names,
                    "body": req_body,
                    "body_schema": req_body,
                    "headers": req_headers,
                    "summary": op.get("summary", ""),
                    "description": op.get("description", ""),
                    "tags": op.get("tags", []),
                })

        return synthesized_targets

    @classmethod
    def extract_endpoints_from_postman(
        cls,
        collection: Dict[str, Any],
        base_url_override: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Parse Postman Collection v2.1 and extract executable endpoints."""
        synthesized_targets = []
        items = collection.get("item", [])

        def recurse_items(item_list):
            for it in item_list:
                if "item" in it:
                    recurse_items(it["item"])
                elif "request" in it:
                    req_obj = it["request"]
                    method = req_obj.get("method", "GET").upper()
                    url_obj = req_obj.get("url", {})

                    if isinstance(url_obj, str):
                        raw_url = url_obj
                    else:
                        raw_url = url_obj.get("raw", "")

                    if base_url_override and "://" in raw_url:
                        p_over = urllib.parse.urlparse(base_url_override)
                        p_orig = urllib.parse.urlparse(raw_url)
                        raw_url = f"{p_over.scheme}://{p_over.netloc}{p_orig.path}"
                        if p_orig.query:
                            raw_url += f"?{p_orig.query}"

                    body_str = None
                    req_headers = {}
                    body_obj = req_obj.get("body", {})
                    if body_obj.get("mode") == "raw":
                        body_str = body_obj.get("raw")
                        req_headers["Content-Type"] = "application/json"
                    elif body_obj.get("mode") == "urlencoded":
                        pairs = [(p.get("key"), p.get("value", "1")) for p in body_obj.get("urlencoded", [])]
                        body_str = urllib.parse.urlencode(pairs)
                        req_headers["Content-Type"] = "application/x-www-form-urlencoded"

                    if raw_url:
                        synthesized_targets.append({
                            "method": method,
                            "url": raw_url.split("?")[0],
                            "query_params": urllib.parse.parse_qsl(urllib.parse.urlparse(raw_url).query),
                            "body": body_str,
                            "headers": req_headers,
                            "name": it.get("name", ""),
                        })

        recurse_items(items)
        return synthesized_targets

    @classmethod
    def _synthesize_sample_value(cls, name: str, schema: Optional[Dict[str, Any]] = None) -> str:
        """Produce meaningful synthetic values based on parameter name heuristics."""
        nl = name.lower()
        if "id" in nl:
            return "1"
        elif any(k in nl for k in ("user", "author", "creator", "owner")):
            return "admin"
        elif any(k in nl for k in ("email", "mail")):
            return "test@target.local"
        elif any(k in nl for k in ("uuid", "guid")):
            return "550e8400-e29b-41d4-a716-446655440000"
        elif any(k in nl for k in ("page", "offset", "limit", "count")):
            return "10"
        elif any(k in nl for k in ("query", "search", "keyword", "q")):
            return "test"
        return "sample"

    @classmethod
    def _synthesize_json_body(cls, schema: Dict[str, Any], full_spec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Synthesize a valid JSON payload matching the given schema."""
        if not isinstance(schema, dict):
            return None

        # Resolve $ref pointers (e.g. #/definitions/User or #/components/schemas/User)
        if "$ref" in schema:
            ref_path = schema["$ref"].lstrip("#/").split("/")
            curr = full_spec
            for part in ref_path:
                curr = curr.get(part, {}) if isinstance(curr, dict) else {}
            schema = curr

        props = schema.get("properties", {})
        if not props:
            return None

        synthetic_body = {}
        for prop_name, prop_def in props.items():
            p_type = prop_def.get("type", "string") if isinstance(prop_def, dict) else "string"
            if p_type == "integer" or p_type == "number":
                synthetic_body[prop_name] = 1
            elif p_type == "boolean":
                synthetic_body[prop_name] = True
            elif p_type == "array":
                synthetic_body[prop_name] = [1]
            else:
                synthetic_body[prop_name] = cls._synthesize_sample_value(prop_name, prop_def)

        return synthetic_body

    @classmethod
    def synthesize_from_js_content(
        cls,
        js_code: str,
        base_url: str,
        source_url: str = "",
    ) -> List[Dict[str, Any]]:
        """
        Synthesizes structured API endpoints directly from client-side JavaScript content using AST extraction.
        Generates an in-memory OpenAPI 3.0 contract and converts it to typed target endpoints.
        """
        try:
            from core.js_ast_extractor import JSASTExtractor, SchemaNormalizer
            extractor = JSASTExtractor()
            parse_res = extractor.parse_code(js_code, source_url=source_url)
            if not parse_res.endpoints:
                return []

            openapi_spec = SchemaNormalizer.to_openapi(
                parse_res.endpoints,
                title=f"Extracted JS Contract: {source_url or base_url}"
            )
            return cls.extract_endpoints_from_openapi(openapi_spec, base_url)
        except Exception as e:
            logger.debug(f"Error synthesizing OpenAPI from JS content: {e}")
            return []

