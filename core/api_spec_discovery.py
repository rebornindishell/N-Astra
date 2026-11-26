"""
APISpecDiscoveryEngine: Target-Agnostic, Multi-Style Dynamic API Specification Discovery & Ingestion
=====================================================================================================
Discovers, extracts, and normalizes API specifications across modern application architectures:
- OpenAPI 3.0 / 3.1 & Swagger 2.0 (JSON & YAML)
- Postman Collections v2 / v2.1
- GraphQL Schema Introspection
- WSDL / SOAP Service Definitions
- Dynamic HTML/JS Link Extraction (Swagger UI, Redoc, RapiDoc, Stoplight Elements)
- RFC 8631 / RFC 5988 Link Header Parsing
- Data-driven external wordlist ingestion without hardcoded in-code path tuples.
"""

import os
import re
import json
import logging
import urllib.parse
from pathlib import Path
from typing import Dict, Any, Optional, Tuple, List, Set, Union

logger = logging.getLogger(__name__)


def load_spec_wordlist(
    custom_path: Optional[Union[str, Path]] = None,
    seclists_path: Optional[Union[str, Path]] = None,
) -> List[str]:
    """
    Loads API specification discovery path candidates dynamically from external wordlist files.
    Ensures zero in-code hardcoded path tuples and full configurability.
    """
    paths: List[str] = []
    seen: Set[str] = set()

    candidate_files: List[Path] = []
    if custom_path:
        candidate_files.append(Path(custom_path))

    # Standard repository data wordlist
    repo_data_file = Path(__file__).resolve().parent.parent / "data" / "api_spec_paths.txt"
    candidate_files.append(repo_data_file)

    # Optional SecLists path if configured
    if seclists_path:
        sp = Path(seclists_path)
        candidate_files.extend([
            sp / "Discovery" / "Web-Content" / "api" / "api-endpoints.txt",
            sp / "Discovery" / "Web-Content" / "swagger.txt",
        ])

    for fpath in candidate_files:
        if fpath.exists() and fpath.is_file():
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        # Normalize leading slash
                        norm = line.lstrip("/")
                        if norm not in seen:
                            seen.add(norm)
                            paths.append(norm)
            except Exception as e:
                logger.debug(f"[APISpecDiscovery] Notice reading wordlist {fpath}: {e}")

    return paths


def extract_spec_links_from_html(html_text: str, current_url: str) -> List[str]:
    """
    Passively extracts embedded API specification URLs from HTML documentation wrappers:
    - Swagger UI bundle scripts: url: '...', urls: [{url: '...'}]
    - Redoc: <redoc spec-url="...">
    - RapiDoc: <rapi-doc spec-url="...">
    - Stoplight Elements: <elements-api apiDescriptionUrl="...">
    - RFC Link elements: <link rel="service-desc" href="...">
    - Direct documentation links: <a href="...spec.json">
    """
    discovered: List[str] = []
    seen: Set[str] = set()

    def _add_url(raw_u: str):
        if not raw_u or raw_u.startswith("javascript:") or raw_u.startswith("data:"):
            return
        # Resolve relative to current URL
        full_u = urllib.parse.urljoin(current_url, raw_u.strip())
        if full_u not in seen:
            seen.add(full_u)
            discovered.append(full_u)

    # 1. Swagger UI configuration parameters in inline scripts or HTML
    for m in re.finditer(r"""\burl\s*:\s*["']([^"']+\.(?:json|ya?ml|wsdl))["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    for m in re.finditer(r"""\burl\s*:\s*["']([^"']*(?:api-docs|swagger|openapi)[^"']*)["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    # SwaggerUI urls array
    urls_array_match = re.search(r"""urls\s*:\s*\[([^\]]+)\]""", html_text, re.DOTALL | re.IGNORECASE)
    if urls_array_match:
        for m in re.finditer(r"""["']?url["']?\s*:\s*["']([^"']+)["']""", urls_array_match.group(1)):
            _add_url(m.group(1))

    # 2. Modern API Documentation custom element tags
    for m in re.finditer(r"""<(?:redoc|rapi-doc)[^>]*\bspec-url=["']([^"']+)["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    for m in re.finditer(r"""<elements-api[^>]*\bapiDescriptionUrl=["']([^"']+)["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    # 3. HTML Link headers/elements
    for m in re.finditer(r"""<link[^>]*\brel=["'](?:service-desc|describedby|alternate)["'][^>]*\bhref=["']([^"']+)["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))
    for m in re.finditer(r"""<link[^>]*\bhref=["']([^"']+)["'][^>]*\brel=["'](?:service-desc|describedby|alternate)["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    # 4. Direct anchor tags pointing to API specifications
    for m in re.finditer(r"""<a[^>]*\bhref=["']([^"']+\.(?:json|ya?ml|wsdl))["']""", html_text, re.IGNORECASE):
        _add_url(m.group(1))

    return discovered


def extract_spec_links_from_headers(headers: Dict[str, str], current_url: str) -> List[str]:
    """
    Extracts RFC 8631 / RFC 5988 service-desc or describedby Link headers.
    """
    discovered: List[str] = []
    link_header = headers.get("link") or headers.get("Link") or ""
    if not link_header:
        return discovered

    for part in link_header.split(","):
        part = part.strip()
        m = re.match(r"""<([^>]+)>;\s*rel=["']?(?:service-desc|describedby|alternate)["']?""", part, re.IGNORECASE)
        if m:
            discovered.append(urllib.parse.urljoin(current_url, m.group(1).strip()))
    return discovered


def extract_spec_links_from_json_config(json_data: Any, current_url: str) -> List[str]:
    """
    Extracts underlying spec URLs from Swagger UI configuration responses
    (e.g., /v3/api-docs/swagger-config or /swagger-resources).
    """
    discovered: List[str] = []
    if isinstance(json_data, dict):
        if "url" in json_data and isinstance(json_data["url"], str):
            discovered.append(urllib.parse.urljoin(current_url, json_data["url"]))
        if "urls" in json_data and isinstance(json_data["urls"], list):
            for item in json_data["urls"]:
                if isinstance(item, dict) and "url" in item:
                    discovered.append(urllib.parse.urljoin(current_url, str(item["url"])))
    elif isinstance(json_data, list):
        for item in json_data:
            if isinstance(item, dict):
                for k in ("url", "location"):
                    if k in item and isinstance(item[k], str):
                        discovered.append(urllib.parse.urljoin(current_url, item[k]))
    return discovered


def _synthesize_property_value(b_prop: str, b_meta: Any) -> Any:
    """Synthesizes representative sample values based on schema type and format."""
    if not isinstance(b_meta, dict):
        return f"test_{b_prop}"
    if b_meta.get("example") is not None:
        return b_meta["example"]
    if b_meta.get("default") is not None:
        return b_meta["default"]
    fmt = str(b_meta.get("format", "")).lower()
    p_name_low = str(b_prop).lower()
    if fmt == "email" or "email" in p_name_low:
        return "test@example.com"
    if "pass" in p_name_low or fmt == "password":
        return "password123"
    if p_name_low == "username" or p_name_low.endswith("_username"):
        return "test_username"
    if fmt == "uri":
        return "https://domain.local"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "uuid":
        return "00000000-0000-0000-0000-000000000001"
    p_type = str(b_meta.get("type", "string")).lower()
    if p_type == "integer":
        return 1
    if p_type == "number":
        return 1.0
    if p_type == "boolean":
        return False
    if p_type == "array":
        return []
    if p_type == "object":
        return {}
    return f"test_{b_prop}"


def parse_openapi_swagger(spec_data: Dict[str, Any], base_url: str) -> List[Dict[str, Any]]:
    """
    Parses OpenAPI 3.0 / 3.1 & Swagger 2.0 specifications into normalized candidate operations.
    """
    paths = spec_data.get("paths", {})
    if not isinstance(paths, dict):
        return []

    # Handle Swagger 2.0 basePath or OpenAPI 3 servers
    base_prefix = ""
    if "basePath" in spec_data and isinstance(spec_data["basePath"], str):
        bp = spec_data["basePath"].strip()
        if bp and bp != "/":
            base_prefix = bp.rstrip("/")

    candidates: List[Dict[str, Any]] = []

    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        effective_path = f"{base_prefix}/{path_key.lstrip('/')}" if base_prefix else path_key
        path_params = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", effective_path)

        for method_name, method_obj in path_item.items():
            if method_name.lower() not in ("get", "post", "put", "delete", "patch", "options", "head"):
                continue
            m_upper = method_name.upper()
            full_url = urllib.parse.urljoin(base_url, effective_path)
            parsed = urllib.parse.urlparse(full_url)

            params: List[str] = []
            sample_body: Dict[str, Any] = {}
            path_defaults: Dict[str, Any] = {}

            if isinstance(method_obj, dict):
                # 1. Standard query, path, and header parameters
                raw_params = method_obj.get("parameters", [])
                if isinstance(raw_params, list):
                    for p in raw_params:
                        if isinstance(p, dict) and p.get("name"):
                            p_name = p.get("name")
                            params.append(p_name)
                            p_in = p.get("in")
                            p_schema = p.get("schema") or {}
                            if p_in == "path":
                                p_ex = p.get("example") or p_schema.get("example") or p_schema.get("default")
                                if p_ex is not None:
                                    path_defaults[p_name] = p_ex
                                elif p_schema.get("type") == "integer":
                                    path_defaults[p_name] = 1
                                elif p_schema.get("format") == "uuid":
                                    path_defaults[p_name] = "00000000-0000-0000-0000-000000000001"

                            # Swagger 2.0 in: body schema
                            if p_in == "body" and isinstance(p.get("schema"), dict):
                                body_schema = p["schema"]
                                if "$ref" in body_schema and "definitions" in spec_data:
                                    ref_key = body_schema["$ref"].split("/")[-1]
                                    body_schema = spec_data.get("definitions", {}).get(ref_key, {})
                                for b_prop, b_meta in (body_schema.get("properties") or {}).items():
                                    if b_prop not in params:
                                        params.append(b_prop)
                                    sample_body[b_prop] = _synthesize_property_value(b_prop, b_meta)

                # 2. OpenAPI 3.0+ requestBody content schemas
                req_body = method_obj.get("requestBody", {})
                if isinstance(req_body, dict):
                    content = req_body.get("content", {})
                    json_media = content.get("application/json", {}) or content.get("*/*", {})
                    schema = json_media.get("schema", {})
                    if isinstance(schema, dict):
                        if "$ref" in schema and "components" in spec_data:
                            ref_key = schema["$ref"].split("/")[-1]
                            schema = spec_data.get("components", {}).get("schemas", {}).get(ref_key, {})
                        for b_prop, b_meta in (schema.get("properties") or {}).items():
                            if b_prop not in params:
                                params.append(b_prop)
                            sample_body[b_prop] = _synthesize_property_value(b_prop, b_meta)

            candidates.append({
                "url": full_url,
                "raw_path": effective_path,
                "path": parsed.path or "/",
                "method": m_upper,
                "parameters": params,
                "path_parameters": path_params,
                "path_defaults": path_defaults,
                "sample_body": sample_body,
                "score": 85 if params or sample_body else 50,
                "priority": "HIGH" if params or sample_body else "NORMAL",
                "reason": f"OpenAPI {m_upper} operation: {effective_path}",
                "source": "openapi",
            })

    return candidates


def parse_postman_collection(spec_data: Dict[str, Any], base_url: str) -> List[Dict[str, Any]]:
    """
    Parses Postman Collection v2 / v2.1 specifications into normalized candidate operations.
    Target-agnostic: anchors all routes onto base_url, cleans misparsed host:port segments,
    and strips template variables.
    """
    candidates: List[Dict[str, Any]] = []
    p_base = urllib.parse.urlparse(base_url)
    base_origin = f"{p_base.scheme}://{p_base.netloc}"

    def _traverse_items(items: List[Any]):
        for item in items:
            if not isinstance(item, dict):
                continue
            if "item" in item and isinstance(item["item"], list):
                _traverse_items(item["item"])
                continue

            req = item.get("request")
            if not isinstance(req, dict):
                continue

            method = str(req.get("method", "GET")).upper()
            url_obj = req.get("url")
            raw_url = ""
            query_params: List[str] = []
            path_str = ""
            query_str = ""

            if isinstance(url_obj, str):
                raw_url = url_obj
            elif isinstance(url_obj, dict):
                raw_url = url_obj.get("raw", "")
                if "path" in url_obj:
                    raw_path_segments = url_obj.get("path", [])
                    if isinstance(raw_path_segments, list):
                        clean_segments = []
                        for p in raw_path_segments:
                            s = str(p).strip().lstrip("/")
                            if not s:
                                continue
                            # Filter out misparsed host/port segments (e.g. "localhost:5000", "127.0.0.1:8080", "example.com:80")
                            if re.match(r"^([a-zA-Z0-9_\.\-]+:\d+|localhost|127\.0\.0\.1)$", s, re.IGNORECASE):
                                continue
                            clean_segments.append(s)
                        path_str = "/" + "/".join(clean_segments)
                    elif isinstance(raw_path_segments, str):
                        path_str = "/" + raw_path_segments.lstrip("/")
                for q in url_obj.get("query", []):
                    if isinstance(q, dict) and "key" in q:
                        query_params.append(str(q["key"]))

            if not path_str and raw_url:
                cleaned_url = re.sub(r"\{\{[^}]+\}\}", "", raw_url)
                if not cleaned_url.startswith(("http://", "https://")) and "://" not in cleaned_url:
                    if "/" in cleaned_url:
                        first_seg, rest = cleaned_url.split("/", 1)
                        if ":" in first_seg or "." in first_seg or first_seg.lower() == "localhost":
                            cleaned_url = "http://" + cleaned_url
                p_temp = urllib.parse.urlparse(cleaned_url)
                path_str = p_temp.path or "/"
                if p_temp.query:
                    query_str = p_temp.query
            elif not query_str and raw_url and "?" in raw_url:
                query_str = raw_url.split("?", 1)[1]

            if not path_str:
                path_str = "/"

            full_url = urllib.parse.urljoin(base_origin, path_str)
            if query_str:
                full_url = f"{full_url}?{query_str}"

            parsed = urllib.parse.urlparse(full_url)
            params = list(query_params)
            sample_body: Dict[str, Any] = {}

            # Request body extraction
            body_obj = req.get("body", {})
            if isinstance(body_obj, dict):
                mode = body_obj.get("mode")
                if mode == "raw":
                    raw_content = body_obj.get("raw", "")
                    try:
                        parsed_json = json.loads(raw_content)
                        if isinstance(parsed_json, dict):
                            sample_body = parsed_json
                            for k in parsed_json.keys():
                                if k not in params:
                                    params.append(str(k))
                    except Exception:
                        pass
                elif mode in ("urlencoded", "formdata"):
                    for entry in body_obj.get(mode, []):
                        if isinstance(entry, dict) and "key" in entry:
                            k = str(entry["key"])
                            params.append(k)
                            sample_body[k] = entry.get("value", "test_val")

            candidates.append({
                "url": full_url,
                "raw_path": parsed.path or "/",
                "path": parsed.path or "/",
                "method": method,
                "parameters": params,
                "path_parameters": [],
                "path_defaults": {},
                "sample_body": sample_body,
                "score": 85 if params or sample_body else 50,
                "priority": "HIGH" if params or sample_body else "NORMAL",
                "reason": f"Postman Collection operation: {item.get('name', parsed.path)}",
                "source": "postman",
            })

    top_items = spec_data.get("item", [])
    if isinstance(top_items, list):
        _traverse_items(top_items)

    return candidates


def parse_wsdl_spec(xml_text: str, base_url: str) -> List[Dict[str, Any]]:
    """
    Parses WSDL / SOAP XML service definitions into normalized candidate operations.
    Leverages deterministic, XXE-safe lxml schema introspection.
    """
    from core.browser.soap_contract import introspect_wsdl_operations
    candidates: List[Dict[str, Any]] = []
    try:
        ops = introspect_wsdl_operations(xml_text, base_url=base_url)
        for op in ops:
            parsed = urllib.parse.urlparse(op.url)
            contract = op.request_contract
            op_name = contract.get("operation_name", "Operation")
            candidates.append({
                "url": op.url,
                "raw_path": parsed.path or "/",
                "path": parsed.path or "/",
                "method": op.method,
                "parameters": [op_name],
                "path_parameters": [],
                "path_defaults": {},
                "headers": dict(op.headers),
                "score": 75,
                "priority": "HIGH",
                "reason": f"WSDL SOAP {contract.get('soap_version')} operation: {op_name}",
                "source": "wsdl",
                "request_contract": contract,
            })
    except Exception as e:
        logger.debug(f"[parse_wsdl_spec] WSDL parsing notice: {e}")
    return candidates


def parse_api_specification(raw_content: Union[str, Dict[str, Any]], base_url: str) -> List[Dict[str, Any]]:
    """
    Target-agnostic unified parser supporting OpenAPI, Swagger, Postman, GraphQL, and WSDL.
    """
    spec_data: Optional[Dict[str, Any]] = None
    if isinstance(raw_content, dict):
        spec_data = raw_content
    elif isinstance(raw_content, str):
        trimmed = raw_content.strip()
        # Check WSDL XML
        if trimmed.startswith("<") and any(kw in trimmed.lower() for kw in ("<wsdl:definitions", "<definitions", "http://schemas.xmlsoap.org/wsdl/")):
            return parse_wsdl_spec(trimmed, base_url)

        # Attempt JSON parsing
        try:
            spec_data = json.loads(trimmed)
        except Exception:
            # Attempt YAML parsing
            try:
                import yaml
                loaded = yaml.safe_load(trimmed)
                if isinstance(loaded, dict):
                    spec_data = loaded
            except Exception:
                pass

    if not isinstance(spec_data, dict):
        return []

    # 1. Postman Collection
    if ("info" in spec_data and ("_postman_id" in spec_data["info"] or "schema" in spec_data["info"])) or \
       ("item" in spec_data and isinstance(spec_data["item"], list)):
        return parse_postman_collection(spec_data, base_url)

    # 2. OpenAPI / Swagger
    if "paths" in spec_data and isinstance(spec_data["paths"], dict):
        return parse_openapi_swagger(spec_data, base_url)

    # 3. GraphQL Introspection Schema
    if "__schema" in spec_data or ("data" in spec_data and "__schema" in spec_data.get("data", {})):
        schema_obj = spec_data.get("__schema") or spec_data.get("data", {}).get("__schema", {})
        candidates = []
        types = schema_obj.get("types", [])
        for t in types:
            if isinstance(t, dict) and t.get("name") in ("Query", "Mutation"):
                for field in t.get("fields", []):
                    f_name = field.get("name")
                    candidates.append({
                        "url": urllib.parse.urljoin(base_url, "/graphql"),
                        "raw_path": "/graphql",
                        "path": "/graphql",
                        "method": "POST",
                        "parameters": [arg.get("name") for arg in field.get("args", []) if arg.get("name")],
                        "path_parameters": [],
                        "path_defaults": {},
                        "sample_body": {"query": f"query {{ {f_name} }}"},
                        "score": 75,
                        "priority": "HIGH",
                        "reason": f"GraphQL operation: {f_name}",
                        "source": "graphql",
                    })
        return candidates

    return []


class APISpecDiscoveryEngine:
    """
    Autonomous, multi-style API specification discovery engine.
    Probes external wordlists, crawls HTML wrappers, parses Link headers,
    and returns standardized candidate operations.
    """

    def __init__(
        self,
        base_url: str,
        custom_wordlist_path: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
    ):
        p = urllib.parse.urlparse(base_url)
        self.base_url = f"{p.scheme}://{p.netloc}"
        self.custom_wordlist_path = custom_wordlist_path
        self.auth_headers = dict(auth_headers or {})
        self.visited_urls: Set[str] = set()

    def discover_and_parse(
        self,
        candidate_endpoints: Optional[List[str]] = None,
        api_spec: Optional[Union[str, Dict[str, Any]]] = None,
        timeout: float = 5.0,
        circuit_breaker_threshold: int = 4,
        allow_wordlist_probing: bool = False,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Ingests tester-provided API specification directly without fuzzing, OR
        executes lean, circuit-broken black-box discovery across candidate endpoints,
        passive HTML/JS extraction, and Link headers.
        Wordlist probing is strictly opt-in (api_spec='auto' or allow_wordlist_probing=True).
        """
        # 1. Direct Ingestion Mode: Tester supplied the API spec directly (Credentialed / Grey-Box Scan)
        if api_spec and not (isinstance(api_spec, str) and api_spec.lower() in ("auto", "discover")):
            logger.info(f"[APISpecDiscovery 🎯] Ingesting tester-provided API specification directly: {api_spec}")
            content = api_spec
            spec_source_loc = str(api_spec) if isinstance(api_spec, str) else "tester_provided_spec"
            if isinstance(api_spec, str):
                s_str = api_spec.strip()
                if s_str.startswith(("http://", "https://")):
                    try:
                        import httpx
                        with httpx.Client(verify=False, timeout=timeout) as client:
                            resp = client.get(
                                s_str,
                                headers={
                                    "User-Agent": "N-Astra-LogicAuditor/2.0",
                                    "Accept": "application/json, application/yaml, text/yaml, application/xml, */*",
                                    **self.auth_headers,
                                },
                            )
                            if resp.status_code == 200:
                                content = resp.text
                            else:
                                logger.warning(f"[APISpecDiscovery] HTTP {resp.status_code} fetching tester-provided spec from {s_str}")
                    except Exception as e:
                        logger.warning(f"[APISpecDiscovery] Failed to fetch tester-provided API spec from {s_str}: {e}")
                elif os.path.exists(s_str):
                    try:
                        with open(s_str, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                    except Exception as e:
                        logger.warning(f"[APISpecDiscovery] Failed to read tester-provided API spec file {s_str}: {e}")

            parsed_ops = parse_api_specification(content, base_url=self.base_url)
            if parsed_ops:
                logger.info(f"[APISpecDiscovery 🚀] Successfully ingested {len(parsed_ops)} operations from tester-supplied spec: {spec_source_loc}")
                return parsed_ops, spec_source_loc
            logger.warning(f"[APISpecDiscovery] Could not parse operations from provided spec '{spec_source_loc}'.")
            return [], None

        # 2. Black-Box Mode: Discovery via passive signals, Link headers, and convention queue
        import httpx

        candidates_queue: List[str] = []

        # High-priority caller candidate endpoints (Katana, seeds, proxy)
        if candidate_endpoints:
            for ep in candidate_endpoints:
                if any(kw in ep.lower() for kw in ("openapi", "swagger", "api-docs", "postman", "graphql", "wsdl", "schema")):
                    target = urllib.parse.urljoin(self.base_url, ep)
                    if target not in candidates_queue:
                        candidates_queue.append(target)

        # Standard convention paths from wordlist (data/api_spec_paths.txt) ONLY when explicitly enabled
        allow_probing = allow_wordlist_probing or (isinstance(api_spec, str) and api_spec.lower() in ("auto", "discover"))
        if allow_probing:
            wordlist_paths = load_spec_wordlist(self.custom_wordlist_path)
            for wp in wordlist_paths[:35]:
                target = urllib.parse.urljoin(self.base_url, wp)
                if target not in candidates_queue:
                    candidates_queue.append(target)

        if not candidates_queue:
            return [], None

        client = httpx.Client(verify=False, timeout=timeout, follow_redirects=True)
        consecutive_misses = 0

        try:
            while candidates_queue:
                # Circuit breaker: if consecutive misses hit threshold and no passive links found, stop probing
                if consecutive_misses >= circuit_breaker_threshold:
                    logger.debug(f"[APISpecDiscovery] Black-box circuit breaker triggered ({circuit_breaker_threshold} consecutive misses); halting spec probing.")
                    break

                cand_url = candidates_queue.pop(0)
                if cand_url in self.visited_urls:
                    continue
                self.visited_urls.add(cand_url)

                try:
                    resp = client.get(
                        cand_url,
                        headers={
                            "User-Agent": "N-Astra-LogicAuditor/2.0",
                            "Accept": "application/json, application/yaml, text/yaml, application/xml, text/html, */*",
                            **self.auth_headers,
                        },
                    )
                    if resp.status_code != 200:
                        consecutive_misses += 1
                        continue

                    ct = (resp.headers.get("content-type") or "").lower()

                    # Check RFC Link headers for service-desc
                    link_urls = extract_spec_links_from_headers(dict(resp.headers), cand_url)
                    for lu in link_urls:
                        if lu not in self.visited_urls and lu not in candidates_queue:
                            candidates_queue.insert(0, lu)

                    # A) If HTML response, extract embedded documentation references
                    if "text/html" in ct or "<html" in resp.text[:500].lower():
                        html_links = extract_spec_links_from_html(resp.text, cand_url)
                        if html_links:
                            consecutive_misses = 0
                            for hu in html_links:
                                if hu not in self.visited_urls and hu not in candidates_queue:
                                    candidates_queue.insert(0, hu)
                        else:
                            consecutive_misses += 1
                        continue

                    # B) If JSON / YAML / XML response, test for swagger-config or full spec
                    resp_text = resp.text
                    if resp_text.strip().startswith("{") or resp_text.strip().startswith("["):
                        try:
                            json_obj = json.loads(resp_text)
                            config_links = extract_spec_links_from_json_config(json_obj, cand_url)
                            if config_links:
                                consecutive_misses = 0
                                for cl in config_links:
                                    if cl not in self.visited_urls and cl not in candidates_queue:
                                        candidates_queue.insert(0, cl)
                        except Exception:
                            pass

                    # Parse candidate specification
                    parsed_ops = parse_api_specification(resp_text, base_url=self.base_url)
                    if parsed_ops:
                        logger.info(f"[APISpecDiscovery 🚀] Auto-discovered API specification contract ({parsed_ops[0].get('source')}) at: {cand_url}")
                        return parsed_ops, cand_url

                    consecutive_misses += 1

                except Exception as e:
                    consecutive_misses += 1
                    logger.debug(f"[APISpecDiscovery] Notice probing {cand_url}: {e}")
                    continue

        finally:
            client.close()

        return [], None
