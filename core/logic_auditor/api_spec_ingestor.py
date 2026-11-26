"""
Autonomous API Spec Ingestion & Typed Route Discovery Engine (DARPA SHERPA Pattern).
===================================================================================
Automatically discovers, fetches, and parses OpenAPI / Swagger definitions and
GraphQL introspection schemas, transforming discovered operations into typed
ContextEnvelope records for autonomous cognitive pentesting.

Strictly adheres to AGENTS.md Invariants:
- Zero target-specific hardcoding (paths and parameters derived dynamically from specs)
- Zero closed vulnerability taxonomies
- Pure technical wire input modeling
"""

import json
import logging
import os
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import uuid

import yaml

from .models import ContextEnvelope

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.api_spec_ingestor")


class APISpecIngestor:
    """
    Autonomous API Spec Ingestor & Schema Normalizer.
    
    Supports two clean modalities:
    1. Greybox Mode: User/tester supplies OpenAPI/Swagger/GraphQL specification file or URL directly.
    2. Blackbox Mode: Fuzzes endpoints dynamically from external wordlist (data/api_spec_paths.txt)
       and harvests spec pointers dynamically from HTML/JS/Link headers.
    """

    DEFAULT_WORDLIST_PATH = Path("data/api_spec_paths.txt")

    @classmethod
    def load_spec_wordlist(cls, wordlist_path: Optional[str] = None) -> List[str]:
        """
        Loads API specification paths dynamically from an external wordlist file.
        Strictly target-agnostic and avoids hardcoded path tuples in source code.
        """
        target_path = Path(wordlist_path) if wordlist_path else cls.DEFAULT_WORDLIST_PATH
        paths: List[str] = []
        if target_path.is_file():
            try:
                with open(target_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            paths.append("/" + line.lstrip("/"))
            except Exception as e:
                logger.warning(f"[APISpecIngestor] Failed to load wordlist from {target_path}: {e}")
        return paths

    @classmethod
    def extract_spec_pointers_from_wire(cls, body: str, headers: Dict[str, Any], current_url: str) -> List[str]:
        """
        Extracts dynamic API specification endpoints discovered passively from HTTP responses:
        - Link headers: Link: <...>; rel="service-desc"
        - HTML <link rel="alternate" ... href="..."> or swagger-ui index.html
        - JS bundles referencing swagger/openapi/graphql JSON/YAML endpoints
        """
        discovered: List[str] = []
        if not body and not headers:
            return discovered

        # 0. Direct Spec Response or URL identification
        clean_url = current_url.split("?")[0].split("#")[0].lower()
        if clean_url.endswith((".json", ".yaml", ".yml")) and any(k in clean_url for k in ("openapi", "swagger", "api-docs", "spec")):
            discovered.append(current_url)
        elif body and isinstance(body, str) and ('"openapi":' in body or '"swagger":' in body or "'openapi':" in body):
            discovered.append(current_url)

        # 1. HTTP Link headers
        for h_k, h_v in (headers or {}).items():
            if h_k.lower() == "link" and isinstance(h_v, str):
                match = re.search(r'<([^>]+)>;\s*rel=["\']?(?:service-desc|swagger|openapi)["\']?', h_v, re.IGNORECASE)
                if match:
                    discovered.append(urllib.parse.urljoin(current_url, match.group(1)))

        # 2. HTML / JavaScript content inspection
        if body and isinstance(body, str):
            # Swagger-UI JS bundle configuration: url: "/api/swagger.json"
            for match in re.finditer(r"""(?:url|urls)\s*:\s*['"]([^'"]+\.(?:json|yaml|yml))['"]""", body, re.IGNORECASE):
                discovered.append(urllib.parse.urljoin(current_url, match.group(1)))

            # HTML link tag: <link rel="swagger" href="/swagger.json">
            for match in re.finditer(r"""<link\s+[^>]*href=['"]([^'"]+\.(?:json|yaml|yml))['"][^>]*>""", body, re.IGNORECASE):
                discovered.append(urllib.parse.urljoin(current_url, match.group(1)))

            # Direct GraphQL endpoint reference
            if "/graphql" in body or "graphql" in current_url:
                for match in re.finditer(r"""['"](/[^'"]*graphql[^'"]*)['"]""", body, re.IGNORECASE):
                    discovered.append(urllib.parse.urljoin(current_url, match.group(1)))

            # Swagger-UI Init / Bundle scripts: <script src="./swagger-ui-init.js">
            for match in re.finditer(r"""<script\s+[^>]*src=['"]([^'"]*(?:swagger-ui-init|swagger-ui-bundle|api-docs)[^'"]*)['"][^>]*>""", body, re.IGNORECASE):
                discovered.append(urllib.parse.urljoin(current_url, match.group(1)))

        return list(dict.fromkeys(discovered))

    @classmethod
    def fetch_graphql_introspection(cls, endpoint_url: str) -> Optional[Dict[str, Any]]:
        """
        Attempts GraphQL schema introspection via HTTP POST.
        """
        try:
            payload_bytes = json.dumps(cls.GRAPHQL_INTROSPECTION_QUERY).encode("utf-8")
            req = urllib.request.Request(
                endpoint_url,
                data=payload_bytes,
                headers={
                    "User-Agent": "SecAssessmentAgent/1.0",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp_text = resp.read().decode("utf-8")
                res_data = json.loads(resp_text)
                if isinstance(res_data, dict) and ("__schema" in res_data or ("data" in res_data and "__schema" in res_data.get("data", {}))):
                    return res_data
        except Exception as e:
            logger.debug(f"[APISpecIngestor] GraphQL POST introspection query to {endpoint_url} notice: {e}")
        return None

    @classmethod
    def ingest_from_file_or_url(cls, spec_source: str, base_url: str = "") -> List[ContextEnvelope]:
        """
        Greybox API Ingestion: Reads user-supplied OpenAPI/Swagger/GraphQL specification directly
        from a local file path (JSON or YAML) or direct URL without speculative fuzzing.
        """
        raw_text = ""
        source_clean = spec_source.strip()
        effective_base = base_url or source_clean

        if source_clean.startswith("http://") or source_clean.startswith("https://"):
            is_graphql = "graphql" in source_clean.lower()
            try:
                req = urllib.request.Request(source_clean, headers={"User-Agent": "SecAssessmentAgent/1.0", "Accept": "application/json, application/yaml, */*"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    raw_text = resp.read().decode("utf-8")
            except urllib.error.HTTPError as he:
                if he.code in (400, 405) or is_graphql:
                    logger.info(f"[APISpecIngestor] Spec GET {source_clean} returned HTTP {he.code}; retrying via POST GraphQL introspection...")
                    gql_data = cls.fetch_graphql_introspection(source_clean)
                    if gql_data:
                        return cls.parse_graphql_schema(gql_data, effective_base)
                logger.error(f"[APISpecIngestor] Failed to fetch spec URL {source_clean}: {he}")
                return []
            except Exception as e:
                if is_graphql:
                    gql_data = cls.fetch_graphql_introspection(source_clean)
                    if gql_data:
                        return cls.parse_graphql_schema(gql_data, effective_base)
                logger.error(f"[APISpecIngestor] Failed to fetch spec URL {source_clean}: {e}")
                return []
        else:
            p = Path(source_clean)
            if not p.is_file():
                logger.error(f"[APISpecIngestor] Spec file not found at {source_clean}")
                return []
            raw_text = p.read_text(encoding="utf-8")
            effective_base = base_url or "http://target.local"

        # Handle HTML responses containing embedded Swagger UI (e.g. /api-docs/ or /api-docs)
        if ("<html" in raw_text.lower() or "swagger-ui" in raw_text.lower()) and ("http://" in source_clean or "https://" in source_clean):
            sub_pointers = cls.extract_spec_pointers_from_wire(raw_text, {}, source_clean)
            for sub_p in sub_pointers:
                if sub_p != source_clean:
                    sub_envs = cls.ingest_from_file_or_url(sub_p, effective_base)
                    if sub_envs:
                        return sub_envs

        # Attempt JSON parse then YAML parse
        data = None
        try:
            data = json.loads(raw_text)
        except Exception:
            try:
                data = yaml.safe_load(raw_text)
            except Exception as ye:
                # Embedded JavaScript Swagger-UI bundle extraction (e.g. swagger-ui-init.js)
                if "swaggerDoc" in raw_text:
                    m_js = re.search(r'["\']swaggerDoc["\']\s*:\s*(\{.+?\})\s*,\s*["\']customOptions["\']', raw_text, re.DOTALL) or \
                           re.search(r'["\']swaggerDoc["\']\s*:\s*(\{.+?\})\s*[,;\}]', raw_text, re.DOTALL)
                    if m_js:
                        try:
                            data = json.loads(m_js.group(1))
                        except Exception:
                            pass
                if not data and ((source_clean.startswith("http://") or source_clean.startswith("https://")) and "graphql" in source_clean.lower()):
                    gql_data = cls.fetch_graphql_introspection(source_clean)
                    if gql_data:
                        return cls.parse_graphql_schema(gql_data, effective_base)
                if not data:
                    logger.error(f"[APISpecIngestor] Unable to parse spec file as JSON or YAML: {ye}")
                    return []

        if not isinstance(data, dict):
            if (source_clean.startswith("http://") or source_clean.startswith("https://")) and "graphql" in source_clean.lower():
                gql_data = cls.fetch_graphql_introspection(source_clean)
                if gql_data:
                    return cls.parse_graphql_schema(gql_data, effective_base)
            return []

        # OpenAPI / Swagger
        if "openapi" in data or "swagger" in data or "paths" in data:
            return cls.parse_openapi_spec(data, effective_base)

        # Postman Collection
        if ("info" in data and ("_postman_id" in data["info"] or "schema" in data["info"])) or \
           ("item" in data and isinstance(data["item"], list)):
            return cls.parse_postman_collection(data, effective_base)

        # GraphQL Introspection
        if "__schema" in data or "data" in data and "__schema" in data.get("data", {}):
            return cls.parse_graphql_schema(data, effective_base)

        if (source_clean.startswith("http://") or source_clean.startswith("https://")) and "graphql" in source_clean.lower():
            gql_data = cls.fetch_graphql_introspection(source_clean)
            if gql_data:
                return cls.parse_graphql_schema(gql_data, effective_base)

        return []

    GRAPHQL_INTROSPECTION_QUERY = {
        "query": """
        query IntrospectionQuery {
          __schema {
            queryType { name }
            mutationType { name }
            types {
              name
              kind
              fields {
                name
                args {
                  name
                  type {
                    name
                    kind
                    ofType { name kind }
                  }
                }
                type {
                  name
                  kind
                  ofType { name kind }
                }
              }
            }
          }
        }
        """
    }

    @classmethod
    def synthesize_sample_value(cls, schema: Dict[str, Any], param_name: str = "") -> Any:
        """
        Synthesizes realistic baseline parameter value conforming to technical schema types.
        """
        p_type = str(schema.get("type", "string")).lower()
        p_format = str(schema.get("format", "")).lower()

        if "enum" in schema and schema["enum"]:
            return schema["enum"][0]

        if p_type in ("integer", "int"):
            return schema.get("default", 1)
        elif p_type in ("number", "float", "double"):
            return schema.get("default", 1.0)
        elif p_type in ("boolean", "bool"):
            return schema.get("default", False)
        elif p_type == "array":
            items_schema = schema.get("items", {})
            return [cls.synthesize_sample_value(items_schema, param_name)]
        elif p_type == "object":
            props = schema.get("properties", {})
            return {k: cls.synthesize_sample_value(v, k) for k, v in props.items()}
        else:
            # String variants
            if p_format == "uuid":
                return str(uuid.uuid4())
            elif p_format == "email":
                return "auditor@test.local"
            elif p_format in ("date", "date-time"):
                return "2026-01-01T00:00:00Z"
            default_val = schema.get("default")
            if default_val is not None:
                return default_val
            example = schema.get("example")
            if example is not None:
                return example
            return "test_value"

    @classmethod
    def parse_openapi_spec(cls, spec_data: Dict[str, Any], base_target_url: str) -> List[ContextEnvelope]:
        """Derived contract envelopes, explicitly without execution observations."""
        from core.api_spec_ingestor import APISpecIngestor as CanonicalIngestor
        envelopes = []
        for operation in CanonicalIngestor.documented_operations(spec_data, base_target_url):
            contract = operation.request_contract
            envelopes.append(ContextEnvelope(
                envelope_id=operation.id, source="api_spec",
                business_action=contract["summary"] or contract["description"] or operation.path_template,
                request={
                    "method": operation.method, "url": operation.url,
                    "path": operation.path_template, "path_template": operation.path_template,
                    "headers": dict(operation.headers), "query_params": {},
                    "body_params": {}, "path_params": {}, "raw_body": "",
                    "request_contract": contract,
                },
                response={}, semantic_variables={},
                triage_classification="api_contract",
                triage_reasons=["Documented contract; no executed request or response"],
                priority_score=50.0,
            ))
        return envelopes

    @classmethod
    def parse_graphql_schema(cls, schema_res: Dict[str, Any], endpoint_url: str) -> List[ContextEnvelope]:
        """
        Parses GraphQL schema introspection into typed ContextEnvelope records for each query/mutation.
        """
        envelopes: List[ContextEnvelope] = []
        if not isinstance(schema_res, dict):
            return envelopes

        schema = schema_res.get("data", {}).get("__schema") or schema_res.get("__schema")
        if not isinstance(schema, dict):
            return envelopes

        types_list = schema.get("types", [])
        type_map = {t.get("name"): t for t in types_list if isinstance(t, dict) and t.get("name")}

        query_type_name = (schema.get("queryType") or {}).get("name") or "Query"
        mutation_type_name = (schema.get("mutationType") or {}).get("name") or "Mutation"

        for op_category, root_name, priority in (("query", query_type_name, 65.0), ("mutation", mutation_type_name, 82.0)):
            root_obj = type_map.get(root_name)
            if not root_obj or not isinstance(root_obj.get("fields"), list):
                continue

            for field in root_obj["fields"]:
                field_name = field.get("name")
                if not field_name or field_name.startswith("__"):
                    continue

                args = field.get("args") or []
                arg_declarations = []
                arg_usages = []
                sample_variables: Dict[str, Any] = {}

                for arg in args:
                    a_name = arg.get("name")
                    a_type_obj = arg.get("type") or {}
                    t_name = a_type_obj.get("name") or (a_type_obj.get("ofType") or {}).get("name") or "String"

                    arg_declarations.append(f"${a_name}: {t_name}")
                    arg_usages.append(f"{a_name}: ${a_name}")

                    if t_name in ("Int", "Integer"):
                        sample_variables[a_name] = 1
                    elif t_name in ("Float", "Double"):
                        sample_variables[a_name] = 1.0
                    elif t_name == "Boolean":
                        sample_variables[a_name] = False
                    elif t_name in ("ID", "UUID"):
                        sample_variables[a_name] = "1"
                    else:
                        sample_variables[a_name] = "test_val"

                decl_str = f"({', '.join(arg_declarations)})" if arg_declarations else ""
                usage_str = f"({', '.join(arg_usages)})" if arg_usages else ""

                gql_query = f"{op_category} {field_name}{decl_str} {{ {field_name}{usage_str} }}"
                gql_body = {
                    "query": gql_query,
                    "variables": sample_variables,
                    "operationName": field_name,
                }

                envelope = ContextEnvelope(
                    envelope_id=f"env_gql_{field_name}_{uuid.uuid4().hex[:6]}",
                    source="api_spec",
                    business_action=f"GraphQL {op_category.title()}: {field_name}",
                    request={
                        "method": "POST",
                        "url": endpoint_url,
                        "path": urllib.parse.urlparse(endpoint_url).path,
                        "headers": {"Content-Type": "application/json"},
                        "query_params": {},
                        "body_params": sample_variables,
                        "raw_body": json.dumps(gql_body),
                    },
                    response={
                        "status_code": 200,
                        "headers": {"content-type": "application/json"},
                        "body_sample": '{"data": {}}',
                        "latency_ms": 60.0,
                    },
                    semantic_variables={k: "graphql_field_argument" for k in sample_variables},
                    triage_classification="security_candidate",
                    triage_reasons=[f"Discovered via GraphQL Introspection: {op_category} {field_name}"],
                    priority_score=priority,
                )
                envelopes.append(envelope)

        logger.info(f"[APISpecIngestor] Ingested {len(envelopes)} typed operations from GraphQL schema")
        return envelopes

    @classmethod
    def parse_postman_collection(cls, spec_data: Dict[str, Any], base_target_url: str) -> List[ContextEnvelope]:
        """
        Converts Postman Collection v2 / v2.1 specifications into typed ContextEnvelope records.
        """
        from core.api_spec_discovery import parse_postman_collection
        candidates = parse_postman_collection(spec_data, base_target_url)
        envelopes: List[ContextEnvelope] = []
        for c in candidates:
            method = c.get("method", "GET").upper()
            full_url = c.get("url", "")
            raw_path = c.get("path", "/")
            params = c.get("parameters", [])
            sample_body = c.get("sample_body", {})

            body_str = json.dumps(sample_body) if sample_body and method in ("POST", "PUT", "PATCH") else ""
            headers = {"Content-Type": "application/json"} if body_str else {}

            env = ContextEnvelope(
                envelope_id=f"spec_pm_{method}_{raw_path.replace('/', '_')}_{uuid.uuid4().hex[:6]}",
                request={
                    "method": method,
                    "url": full_url,
                    "path": urllib.parse.urlparse(full_url).path,
                    "headers": headers,
                    "query_params": {p: "test_val" for p in params if method == "GET"},
                    "body_params": sample_body if isinstance(sample_body, dict) else {},
                    "raw_body": body_str,
                },
                response={"status_code": 200, "headers": {"content-type": "application/json"}, "body_sample": "{}"},
                semantic_variables={p: "unknown_input" for p in params},
                triage_classification="security_candidate" if (params or sample_body) else "info_candidate",
                triage_reasons=[c.get("reason", f"Postman operation: {raw_path}")],
                priority_score=c.get("score", 70.0),
            )
            envelopes.append(env)
        logger.info(f"[APISpecIngestor] Ingested {len(envelopes)} typed operations from Postman Collection")
        return envelopes
