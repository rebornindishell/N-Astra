"""
Stateful API Specification & Collection Ingestion Engine
Parses OpenAPI 2.0 / 3.0 (Swagger) specifications and Postman Collections v2.1.
Extracts path templates, methods, parameters, and request body schemas to synthesize
fully parameterized, typed endpoints for deep DAST fuzzing and BOLA/BFLA matrix auditing.
"""

import json
import hashlib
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

    @staticmethod
    def document_hash(spec: Dict[str, Any]) -> str:
        return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=False).encode("utf-8")).hexdigest()

    @staticmethod
    def local_reference(spec: Dict[str, Any], value: Any) -> Any:
        """Resolve reference objects locally; never retrieve a linked document."""
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012
        resource = Resource.from_contents(spec, default_specification=DRAFT202012)
        resolver = Registry().with_resource("urn:n-astra:openapi", resource).resolver("urn:n-astra:openapi")
        visited = set()
        while isinstance(value, dict) and "$ref" in value:
            ref = value["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#") or ref in visited:
                raise ValueError("Unresolved, external or cyclic contract reference")
            visited.add(ref)
            value = resolver.lookup(ref).contents
        return value

    @classmethod
    def documented_operations(cls, spec: Dict[str, Any], base_url: str,
                              source_url: str = "", server_url: Optional[str] = None) -> List[Any]:
        """One OpenAPI/Swagger normalizer. Preserve requirements, not sample values.

        Legacy endpoint/envelope views are derived from these same Operations.
        Request validation is delegated to the maintained OAS schema validator.
        """
        from core.domain.models import Operation, InputVector, InputLocation, StructuralType
        version = str(spec.get("openapi") or spec.get("swagger") or "")
        if not version.startswith(("2.0", "3.0", "3.1", "3.2")) or not isinstance(spec.get("paths"), dict):
            raise ValueError("An OpenAPI/Swagger document with paths is required")
        target = urllib.parse.urlparse(base_url)
        if target.scheme not in {"http", "https"} or not target.netloc:
            raise ValueError("Contract normalization requires an explicit HTTP(S) base URL")
        origin = f"{target.scheme}://{target.netloc}"
        digest = cls.document_hash(spec)
        schemes = spec.get("securityDefinitions", {}) if version.startswith("2.") else spec.get("components", {}).get("securitySchemes", {})
        result = []
        structural = {"integer": StructuralType.INTEGER, "boolean": StructuralType.BOOLEAN,
                      "array": StructuralType.ARRAY, "object": StructuralType.OBJECT}
        def structural_type(schema):
            schema = cls.local_reference(spec, schema)
            declared = schema.get("type") if isinstance(schema, dict) else None
            if isinstance(declared, list):
                declared = next((kind for kind in declared if kind != "null"), None)
            return structural.get(declared, StructuralType.STRING_TEXT)
        locations = {"path": InputLocation.PATH_SEGMENT, "query": InputLocation.QUERY,
                     "header": InputLocation.HEADER, "cookie": InputLocation.COOKIE}
        for route, path_item in spec["paths"].items():
            if not isinstance(route, str) or not route.startswith("/") or not isinstance(path_item, dict):
                raise ValueError("Invalid documented path item")
            path_item = cls.local_reference(spec, path_item)
            for verb, definition in path_item.items():
                method = verb.upper()
                if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}:
                    continue
                if not isinstance(definition, dict):
                    raise ValueError("Invalid documented operation")
                if version.startswith("2."):
                    base_path = spec.get('basePath', '')
                    if base_path and not base_path.startswith("/"):
                        base_path = f"/{base_path}"
                    base = f"{origin}{base_path}".rstrip("/")
                else:
                    servers = definition.get("servers", path_item.get("servers", spec.get("servers", []))) or [{"url": "/"}]
                    raw_server_url = servers[0].get("url", "/")
                    if "://" in raw_server_url:
                        server_path = urllib.parse.urlparse(raw_server_url).path
                    else:
                        server_path = raw_server_url
                    base = urllib.parse.urljoin(f"{origin}/", server_path.lstrip("/")).rstrip("/")
                declared_server = base
                if server_url is not None:
                    override = urllib.parse.urlparse(server_url)
                    if override.scheme not in {"http", "https"} or not override.netloc or override.query or override.fragment or override.username or override.password:
                        raise ValueError("Server override must be an explicit HTTP(S) base URL")
                    base = server_url.rstrip("/")
                url = base + route
                # Strict Scope Invariant: Ensure normalized operation URL never leaves target origin
                p_norm = urllib.parse.urlparse(url)
                if p_norm.netloc != target.netloc:
                    url = f"{origin}{p_norm.path}"
                    if p_norm.query:
                        url += f"?{p_norm.query}"
                parameters = {}
                body_content = {}
                body_required = False
                form_properties, form_required = {}, []
                for raw in [*path_item.get("parameters", []), *definition.get("parameters", [])]:
                    parameter = cls.local_reference(spec, raw)
                    if not isinstance(parameter, dict) or not parameter.get("name") or not parameter.get("in"):
                        raise ValueError("Invalid documented parameter")
                    name, location = parameter["name"], parameter["in"]
                    schema = parameter["schema"] if "schema" in parameter else {k:v for k,v in parameter.items() if k in {"type","format","items","enum","minimum","maximum","pattern","minLength","maxLength"}}
                    if location == "body":
                        for media in definition.get("consumes", spec.get("consumes", ["application/json"])):
                            body_content[media] = {"schema": schema}
                        body_required = bool(parameter.get("required"))
                    elif location == "formData":
                        form_properties[name] = schema
                        if parameter.get("required"):
                            form_required.append(name)
                    elif location in locations:
                        if version.startswith("2.") and isinstance(schema, dict) and schema.get("type") == "array":
                            # Swagger defaults to CSV, unlike OAS form/explode.
                            style = "form" if location == "query" and parameter.get("collectionFormat") == "multi" else "unsupported_swagger_array"
                        else:
                            style = parameter.get("style", "form" if location in {"query","cookie"} else "simple")
                        parameters[(location, name)] = {"name":name, "in":location, "schema":schema,
                            "required":location == "path" or bool(parameter.get("required")),
                            "style":style,
                            "explode":parameter.get("explode", location in {"query","cookie"})}
                    else:
                        raise ValueError("Unsupported documented parameter location")
                if form_properties:
                    for media in definition.get("consumes", spec.get("consumes", ["application/x-www-form-urlencoded"])):
                        body_content[media] = {"schema":{"type":"object","properties":form_properties,"required":form_required}}
                    body_required = bool(form_required)
                if "requestBody" in definition:
                    request_body = cls.local_reference(spec, definition["requestBody"])
                    body_content = request_body.get("content", {})
                    body_required = bool(request_body.get("required"))
                vectors = [InputVector(name=p["name"], location=locations[p["in"]], key_path=[p["name"]],
                    structural_type=structural_type(p["schema"]),
                    baseline_value=None, is_required=p["required"]) for p in parameters.values()]
                for media, data in body_content.items():
                    try:
                        body_schema = cls.local_reference(spec, data.get("schema", {}))
                    except ValueError:
                        continue
                    for name, child in (body_schema.get("properties", {}) if isinstance(body_schema, dict) else {}).items():
                        vectors.append(InputVector(name=name, location=InputLocation.FORM_BODY if media == "application/x-www-form-urlencoded" else InputLocation.JSON_BODY,
                            key_path=[name], structural_type=structural_type(child),
                            baseline_value=None, is_required=name in body_schema.get("required", [])))
                security = definition.get("security", spec.get("security", []))
                used_schemes = {name:cls.local_reference(spec, schemes[name]) for requirement in security for name in requirement if name in schemes}
                contract = {"kind":"openapi", "document_sha256":digest, "source_url":source_url or base_url,
                    "version":version, "operation_path":["paths",route,verb],
                    "declared_server":declared_server, "server_override":server_url,
                    "summary":definition.get("summary", ""), "description":definition.get("description", ""),
                    "parameters":list(parameters.values()), "body_required":body_required,
                    "content":body_content, "security":security, "security_schemes":used_schemes}
                media = "application/json" if "application/json" in body_content else next(iter(body_content), None)
                result.append(Operation(id="contract:"+hashlib.sha256(f"{digest}:{method}:{url}".encode()).hexdigest()[:20],
                    method=method, url=url, path_template=urllib.parse.urlparse(base).path.rstrip("/")+route,
                    headers={"content-type":media} if media else {}, input_vectors=vectors,
                    request_contract=contract, is_state_mutating=method in {"POST","PUT","PATCH","DELETE"}))
        return result

    @classmethod
    def prepare_documented_request(cls, operation, spec, *, body=None,
                                   headers=None, path_params=None, query_params=None,
                                   media_type=None):
        """Validate explicit values locally before the browser sends any bytes.

        Scalar path/header and scalar or repeated query parameters are supported.
        Other serialization contracts fail explicitly rather than being guessed.
        """
        from openapi_schema_validator import OAS30WriteValidator, OAS31Validator, OAS32Validator
        from referencing import Registry
        contract = operation.request_contract
        if cls.document_hash(spec) != contract["document_sha256"]:
            raise ValueError("Contract document integrity check failed")
        version = contract["version"]
        validator_class = OAS32Validator if version.startswith("3.2") else OAS31Validator if version.startswith("3.1") else OAS30WriteValidator
        validator = validator_class(spec, registry=Registry(), format_checker=validator_class.FORMAT_CHECKER)
        def validate(value, schema):
            try:
                validator.evolve(schema=schema).validate(value)
            except Exception:
                # Validation errors may embed credentials; keep public errors value-free.
                raise ValueError("Supplied value does not satisfy the local documented schema") from None
        supplied = {"path": dict(path_params or {}), "query": dict(query_params or {}),
                    "header": {k.lower():v for k,v in (headers or {}).items()}}
        declared = {location:{} for location in supplied}
        for parameter in contract["parameters"]:
            location = parameter["in"]
            if location == "cookie":
                if parameter["required"]:
                    raise ValueError("Required documented cookie parameters are not supported")
                continue
            name = parameter["name"].lower() if location == "header" else parameter["name"]
            declared[location][name] = parameter
        allowed_headers = set(declared["header"])
        for scheme in contract["security_schemes"].values():
            if scheme.get("type") in {"http", "oauth2", "openIdConnect", "basic"}:
                allowed_headers.add("authorization")
            elif scheme.get("type") == "apiKey" and scheme.get("in") == "header":
                allowed_headers.add(scheme["name"].lower())
        if any(set(supplied[loc]) - set(declared[loc]) for loc in ("path", "query")):
            raise ValueError("Undocumented path or query parameter")
        if set(supplied["header"]) - allowed_headers:
            raise ValueError("Undocumented API header")
        request_headers = dict(operation.headers)
        for name, value in supplied["header"].items():
            if name in {"cookie", "host", "content-length", "connection", "transfer-encoding"} or name.startswith(":") or not isinstance(value, str) or "\r" in value or "\n" in value:
                raise ValueError("Invalid or transport-managed API header")
            request_headers[name] = value
        url = operation.url
        query = []
        def scalar(value):
            if value is None or isinstance(value, (dict,list)):
                raise ValueError("Unsupported non-scalar parameter serialization")
            return str(value).lower() if isinstance(value, bool) else str(value)
        for location, parameters in declared.items():
            for name, parameter in parameters.items():
                if name not in supplied[location]:
                    if parameter["required"]:
                        raise ValueError("Required documented parameter is missing")
                    continue
                value = supplied[location][name]
                validate(value, parameter["schema"])
                style = parameter["style"]
                if location == "path":
                    if style != "simple":
                        raise ValueError("Unsupported path parameter style")
                    text = scalar(value)
                    if text in {".", ".."}:
                        raise ValueError("Dot-segment path values cannot be serialized safely")
                    url = url.replace("{"+name+"}", urllib.parse.quote(text, safe=""))
                elif location == "query":
                    if style != "form":
                        raise ValueError("Unsupported query parameter style")
                    if isinstance(value, list):
                        if not parameter["explode"]:
                            raise ValueError("Non-exploded query arrays are unsupported")
                        query.extend((name,scalar(item)) for item in value)
                    else:
                        query.append((name,scalar(value)))
                elif style != "simple" or isinstance(value, (dict,list)):
                    raise ValueError("Unsupported header parameter serialization")
        if "{" in url or "}" in url:
            raise ValueError("Unresolved documented path parameter or server variable")
        if query:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(query)
        content = contract["content"]
        if body is None:
            if contract["body_required"]:
                raise ValueError("Required documented request body is missing")
            if media_type is not None:
                raise ValueError("Media type supplied without a request body")
            request_headers.pop("content-type", None)
        else:
            media_type = media_type or request_headers.get("content-type")
            if media_type not in content:
                raise ValueError("Undocumented request media type")
            definition = content[media_type]
            if definition.get("encoding"):
                raise ValueError("Custom request-body encoding is unsupported")
            validate(body, definition.get("schema", {}))
            if media_type == "application/x-www-form-urlencoded":
                if not isinstance(body, dict) or any(isinstance(v,(dict,list)) or v is None for v in body.values()):
                    raise ValueError("Only scalar form body properties are supported")
            elif media_type != "application/json" and not media_type.endswith("+json"):
                raise ValueError("Documented request media type is unsupported")
            request_headers["content-type"] = media_type
        return url, request_headers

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
    @classmethod
    def _parse_embedded_js_spec(cls, js_code: str) -> Optional[Dict[str, Any]]:
        """
        Extracts embedded OpenAPI/Swagger JSON specifications from client-side JS bundles
        (e.g., swagger-ui-init.js used by swagger-ui-express).
        """
        if not js_code or ("swaggerDoc" not in js_code and "openapi" not in js_code and "swagger" not in js_code):
            return None

        patterns = [
            r'let\s+swaggerDoc\s*=\s*(\{)',
            r'var\s+swaggerDoc\s*=\s*(\{)',
            r'const\s+swaggerDoc\s*=\s*(\{)',
            r'["\']swaggerDoc["\']\s*:\s*(\{)',
            r'swaggerDoc\s*=\s*(\{)',
            r'options\s*=\s*(\{)',
            r'SwaggerUIBundle\(\{\s*spec:\s*(\{)',
        ]
        for pat in patterns:
            m = re.search(pat, js_code)
            if m:
                start_idx = m.start(1)
                depth = 0
                end_idx = -1
                for i in range(start_idx, len(js_code)):
                    c = js_code[i]
                    if c == '{':
                        depth += 1
                    elif c == '}':
                        depth -= 1
                        if depth == 0:
                            end_idx = i + 1
                            break
                if end_idx != -1:
                    json_str = js_code[start_idx:end_idx]
                    try:
                        spec = json.loads(json_str)
                        if isinstance(spec, dict) and ("paths" in spec or "openapi" in spec or "swagger" in spec):
                            return spec
                    except Exception:
                        pass
        return None

    @classmethod
    def _extract_spec_url_from_html(cls, html_content: str, source_url: str) -> Optional[str]:
        """Inspect HTML/JS documentation pages for client-side OpenAPI/Swagger specification URLs."""
        # 1. Check for scripts specifically loading swagger-ui-init or embedded specs
        script_matches = re.findall(
            r'<script[^>]+src=["\']([^"\']*(?:swagger-ui-init|swaggerDoc|openapi|api-docs)[^"\']*\.js)["\']',
            html_content,
            re.IGNORECASE,
        )
        for sm in script_matches:
            return urllib.parse.urljoin(source_url, sm.strip())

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
        base_path = p.path.rstrip("/")

        probe_targets = []
        if base_path and base_path != "/":
            probe_targets.extend([f"{clean_base}{base_path}{path}" for path in cls.COMMON_SPEC_PATHS])
            probe_targets.extend([f"{clean_base}{base_path}/{path.lstrip('/')}" for path in cls.COMMON_SPEC_PATHS])
            probe_targets.append(f"{clean_base}{base_path}.json")
            probe_targets.append(f"{clean_base}{base_path}/swagger-ui-init.js")

        probe_targets.extend([f"{clean_base}{path}" for path in cls.COMMON_SPEC_PATHS])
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

                            # Check if embedded in JavaScript bundle
                            js_spec = cls._parse_embedded_js_spec(body)
                            if js_spec:
                                logger.info(f"[API Ingestor] Discovered embedded JS API specification at: {target_url}")
                                return {"url": target_url, "spec": js_spec, "type": "openapi"}

                        # Case B: HTML/JS Documentation Page (e.g. Swagger UI client loading properties.json or swagger-ui-init.js)
                        if "<html" in body.lower() or "swagger" in body.lower() or "swaggeruibundle" in body.lower():
                            spec_url = cls._extract_spec_url_from_html(body, target_url)
                            if spec_url and spec_url not in seen_probes:
                                seen_probes.add(spec_url)
                                try:
                                    s_req = urllib.request.Request(
                                        spec_url,
                                        headers={"Accept": "application/json, application/javascript, */*", "User-Agent": "Mozilla/5.0"}
                                    )
                                    with urllib.request.urlopen(s_req, timeout=timeout) as s_resp:
                                        if s_resp.status == 200:
                                            s_body = s_resp.read().decode("utf-8", errors="ignore")
                                            try:
                                                s_data = json.loads(s_body)
                                                if isinstance(s_data, dict) and ("paths" in s_data or "openapi" in s_data or "swagger" in s_data):
                                                    logger.info(f"[API Ingestor] Discovered client-side resolved API spec: {spec_url} (via {target_url})")
                                                    return {"url": spec_url, "spec": s_data, "type": "openapi"}
                                            except Exception:
                                                pass
                                            js_spec = cls._parse_embedded_js_spec(s_body)
                                            if js_spec:
                                                logger.info(f"[API Ingestor] Discovered embedded JS API spec: {spec_url} (via {target_url})")
                                                return {"url": spec_url, "spec": js_spec, "type": "openapi"}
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
        """Compatibility view of canonical contracts; never fabricate values."""
        result = []
        for operation in cls.documented_operations(spec, base_url):
            contract = operation.request_contract
            content = contract["content"]
            media = operation.headers.get("content-type")
            result.append({
                "method": operation.method, "url": operation.url, "raw_url": operation.url,
                "path_template": operation.path_template,
                "path_params": [p["name"] for p in contract["parameters"] if p["in"] == "path"],
                "query_params": [(p["name"], None) for p in contract["parameters"] if p["in"] == "query"],
                "parameters": list(dict.fromkeys(v.name for v in operation.input_vectors)),
                "body": None, "body_schema": content.get(media, {}).get("schema"),
                "headers": dict(operation.headers), "summary": contract["summary"],
                "description": contract["description"], "tags": [],
                "request_contract": contract,
            })
        return result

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

