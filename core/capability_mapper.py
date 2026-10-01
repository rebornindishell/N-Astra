"""
core/capability_mapper.py
Dynamic Endpoint Capability Model & Semantic Classifier.

Transforms raw discovered endpoints (from OpenAPI, Katana, and Arjun)
into structured EndpointItem capability models without any target-specific hardcoding.
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

from models.endpoint import AuthProfile, EndpointItem, SemanticRole, StateEffect

logger = logging.getLogger("ai_asset_discovery.core.capability_mapper")


class CapabilityMapper:
    """
    Infers semantic roles, authentication profiles, and state effects
    for discovered application endpoints.
    """

    # Generic parameter semantic patterns (target-agnostic)
    _CREDENTIAL_FIELDS = {"password", "pass", "pwd", "secret", "token", "auth"}
    _IDENTITY_FIELDS = {"username", "user", "email", "login", "account"}
    _PRIVILEGE_FIELDS = {"role", "admin", "is_admin", "isadmin", "group", "permissions", "access_level", "privilege"}
    _SEARCH_FIELDS = {"q", "query", "search", "keyword", "term", "filter", "find", "s"}
    _ID_FIELDS = {"id", "uuid", "uid", "user_id", "item_id", "order_id", "basket_id", "account_id"}

    @staticmethod
    def classify_parameter_type(param_name: str, sample_value: Any = None) -> str:
        """
        Classifies a parameter into its structural data type for target-agnostic fuzzing:
        - INTEGER: SQLi, IDOR, Integer overflow, BOLA
        - URL_PATH: SSRF, Path Traversal / LFI, Open Redirect
        - STRING_TEXT: XSS, SSTI, Command Injection
        - STRUCTURED_OBJECT: JSON mutations, Mass Assignment, NoSQL
        """
        p_low = param_name.lower()
        val_str = str(sample_value) if sample_value is not None else ""

        if sample_value is not None and isinstance(sample_value, (int, float)):
            return "INTEGER"
        if val_str and val_str.isdigit():
            return "INTEGER"
        if any(k in p_low for k in ("id", "page", "limit", "offset", "count", "num", "year", "month", "day", "size", "sort")):
            return "INTEGER"

        if val_str.startswith(("http://", "https://", "/", "./", "../")) or any(k in p_low for k in ("url", "link", "file", "path", "dest", "redirect", "src", "uri", "domain", "host")):
            return "URL_PATH"

        if isinstance(sample_value, (dict, list)) or val_str.startswith(("{", "[")):
            return "STRUCTURED_OBJECT"

        return "STRING_TEXT"

    @classmethod
    def classify_endpoint(
        cls,
        url: str,
        method: str = "GET",
        parameters: Optional[List[str]] = None,
        path_params: Optional[List[str]] = None,
        path_template: Optional[str] = None,
        request_body: Optional[Dict[str, Any]] = None,
        headers: Optional[List[str]] = None,
        spec_summary: str = "",
        spec_description: str = "",
        observed_status_unauth: Optional[int] = None,
        observed_status_auth: Optional[int] = None,
        response_sample: Optional[str] = None,
    ) -> EndpointItem:
        """
        Classifies a single endpoint based on URL structure, parameters,
        request body schema, and observed empirical behaviors.
        """
        method_upper = method.upper()
        parsed = urlparse(url)
        path = parsed.path.rstrip("/")
        query_params = list(parse_qs(parsed.query).keys())
        
        all_params = list(parameters or [])
        for qp in query_params:
            if qp not in all_params:
                all_params.append(qp)
        if path_params:
            for pp in path_params:
                if pp not in all_params:
                    all_params.append(pp)

        # 1. Parameter Locations Partitioning
        param_locations: Dict[str, List[str]] = {
            "query": list(query_params),
            "path": list(path_params or []),
            "header": list(headers or []),
            "body": [],
        }

        # Detect path variables like /item/123 or /item/{id} or path templates
        path_segments = [seg for seg in path.split("/") if seg]
        for seg in path_segments:
            if re.match(r"^(\d+|[0-9a-fA-F-]{8,}|{[a-zA-Z0-9_]+})$", seg):
                if seg not in param_locations["path"]:
                    param_locations["path"].append(seg)
        if path_template:
            for seg in re.findall(r"\{([a-zA-Z0-9_\-]+)\}", path_template):
                if seg not in param_locations["path"]:
                    param_locations["path"].append(seg)

        # Body parameters from schema / request body
        body_keys: List[str] = []
        if request_body and isinstance(request_body, dict):
            body_keys = [str(k) for k in request_body.keys()]
            param_locations["body"].extend(body_keys)

        all_param_keys_lower = {p.lower() for p in (all_params + body_keys + param_locations["path"])}
        text_context = f"{path} {spec_summary} {spec_description}".lower()

        # 2. Semantic Role Classification
        role = SemanticRole.UNKNOWN
        has_cred = bool(all_param_keys_lower & cls._CREDENTIAL_FIELDS)
        has_ident = bool(all_param_keys_lower & cls._IDENTITY_FIELDS)
        has_priv = bool(all_param_keys_lower & cls._PRIVILEGE_FIELDS)
        has_search = bool(all_param_keys_lower & cls._SEARCH_FIELDS)

        # Disambiguate account subresources vs registration/login
        is_subresource_mutation = any(k in path.lower() for k in ("/password", "/email", "/reset", "/token", "/avatar", "/status", "/role"))
        is_auth_intent = any(k in text_context for k in ("login", "signin", "authenticate", "token", "session", "auth"))
        is_reg_intent = any(k in text_context for k in ("register", "signup", "create user", "sign up", "registration"))

        if method_upper in ("POST", "PUT"):
            if is_auth_intent and not is_reg_intent:
                role = SemanticRole.AUTHENTICATION
            elif is_subresource_mutation or method_upper == "PUT" and ("{" in (path_template or "") or param_locations["path"]):
                role = SemanticRole.STATE_MUTATING
            elif is_reg_intent:
                role = SemanticRole.REGISTRATION
            elif has_cred:
                if (has_priv or any(k in text_context for k in ("user", "account", "member"))) and method_upper == "POST":
                    role = SemanticRole.REGISTRATION
                else:
                    role = SemanticRole.AUTHENTICATION
            elif method_upper == "POST" and any(k in path.lower() for k in ("/register", "/signup")):
                role = SemanticRole.REGISTRATION

        # C. Profile / Current Identity (use word boundary to avoid 'Customer' matching 'me')
        if role == SemanticRole.UNKNOWN and method_upper == "GET":
            if re.search(r"\b(whoami|me|profile|current|self)\b", text_context) or "account/user" in text_context:
                role = SemanticRole.PROFILE_SELF

        # D. Search / Filter
        if role == SemanticRole.UNKNOWN and (has_search or any(k in text_context for k in ("search", "filter", "find", "query"))):
            role = SemanticRole.SEARCH

        # E. Entity Singleton vs Collection
        if role == SemanticRole.UNKNOWN:
            if method_upper == "DELETE":
                role = SemanticRole.SUBRESOURCE_MUTATION if is_subresource_mutation else SemanticRole.STATE_MUTATING
            elif param_locations["path"] or any(k in all_param_keys_lower for k in cls._ID_FIELDS):
                # Check if this is a subresource mutation endpoint (nested path with path params)
                if method_upper in ("PUT", "PATCH") and is_subresource_mutation:
                    role = SemanticRole.SUBRESOURCE_MUTATION
                else:
                    role = SemanticRole.ENTITY_SINGLETON
            elif method_upper == "GET" and any(k in text_context for k in ("users", "accounts", "members", "identities")):
                # Identity/user list — high priority for entity exposure testing
                role = SemanticRole.USER_COLLECTION
            elif method_upper == "GET" and any(k in text_context for k in ("products", "items", "orders", "baskets", "feedbacks", "list", "all", "books")):
                role = SemanticRole.ENTITY_COLLECTION

        # Fallback state mutating
        if role == SemanticRole.UNKNOWN and method_upper in ("POST", "PUT", "PATCH", "DELETE"):
            if is_subresource_mutation and method_upper in ("PUT", "PATCH", "DELETE"):
                role = SemanticRole.SUBRESOURCE_MUTATION
            else:
                role = SemanticRole.STATE_MUTATING

        # 3. State Effect Classification
        state_effect = StateEffect.READ_ONLY
        if method_upper in ("POST", "PUT") and role == SemanticRole.REGISTRATION:
            state_effect = StateEffect.STATE_CREATING
        elif method_upper in ("PUT", "PATCH", "DELETE") or (method_upper == "POST" and role == SemanticRole.STATE_MUTATING):
            state_effect = StateEffect.STATE_MUTATING

        # 4. Auth Profile Classification
        auth_profile = AuthProfile.UNKNOWN
        if observed_status_unauth is not None and observed_status_auth is not None:
            if observed_status_unauth in (401, 403) and observed_status_auth in (200, 201, 204):
                auth_profile = AuthProfile.AUTH_REQUIRED
            elif observed_status_unauth == 200 and observed_status_auth == 200:
                auth_profile = AuthProfile.PUBLIC
            elif observed_status_unauth == 404 and observed_status_auth in (200, 201):
                auth_profile = AuthProfile.AUTHORIZATION_SENSITIVE
        elif observed_status_unauth is not None:
            if observed_status_unauth in (401, 403):
                auth_profile = AuthProfile.AUTH_REQUIRED
            elif observed_status_unauth == 200:
                auth_profile = AuthProfile.PUBLIC

        is_bola = (role == SemanticRole.ENTITY_SINGLETON) and bool(param_locations["path"])

        parsed_sample = None
        if response_sample:
            try:
                parsed_sample = json.loads(response_sample)
            except Exception:
                pass

        # Resolved path param names (template-extracted, not raw numeric values)
        resolved_path_params = []
        if path_template:
            resolved_path_params = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", path_template)
        elif path_params:
            # Only include named params (skip raw numeric values like "1", "123")
            resolved_path_params = [p for p in path_params if not re.match(r"^\d+$", str(p))]
        else:
            # Auto-extract {param} style names directly from the URL path segments
            resolved_path_params = re.findall(r"\{([a-zA-Z0-9_\-]+)\}", path)
        
        # If path_template is unset but URL contains {param} segments, derive it
        if not path_template and resolved_path_params:
            path_template = url

        # Ensure path_template is always a full URL
        if path_template and not path_template.startswith("http"):
            parsed_base = urlparse(url)
            base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
            path_template = base_origin + path_template

        # Detect protocol category dynamically without hardcoding target names
        protocol_category = "REST"
        path_low = path.lower()
        if "/graphql" in path_low or (headers and any("graphql" in h.lower() for h in headers)):
            protocol_category = "GRAPHQL"
        elif any(k in path_low for k in ("/soap", "/xxe", "/xml")) or (headers and any("xml" in h.lower() for h in headers)):
            protocol_category = "XML_SOAP"
        elif any(k in path_low for k in ("/v1/chat/completions", "/v1/models", "/mcp/", "/ai/")):
            protocol_category = "AI_LLM"

        return EndpointItem(
            url=url,
            source_url=url,
            method=method_upper,
            status_code=observed_status_unauth,
            parameters=all_params,
            headers=headers or [],
            request_body=request_body or {},
            category=protocol_category,
            is_bola_candidate=is_bola,
            semantic_role=role.value,
            auth_profile=auth_profile.value,
            state_effect=state_effect.value,
            path_template=path_template,
            path_params=resolved_path_params,
            parameter_locations=param_locations,
            response_schema_sample=parsed_sample,
        )

    @classmethod
    def build_capability_map(
        cls,
        discovered_urls: List[str],
        api_structured_endpoints: Optional[List[Dict[str, Any]]] = None,
        crawl_endpoints: Optional[List[Dict[str, Any]]] = None,
    ) -> List[EndpointItem]:
        """
        Synthesizes OpenAPI specs, crawled endpoints, and raw discovered URLs
        into a unified, deduplicated list of EndpointItem capability objects.
        """
        items: Dict[str, EndpointItem] = {}

        # 1. Ingest OpenAPI structured endpoints (highest fidelity metadata)
        for api_ep in (api_structured_endpoints or []):
            url = api_ep.get("url")
            if not url:
                continue
            meth = api_ep.get("method", "GET").upper()
            key = f"{meth} {url}"

            raw_params = api_ep.get("parameters") or []
            if raw_params and isinstance(raw_params[0], dict):
                extracted_params = [p.get("name") for p in raw_params if isinstance(p, dict) and p.get("name")]
            else:
                extracted_params = list(raw_params)

            # Auto-derive path_template from URL if it contains {param} segments
            pt = api_ep.get("path_template")
            if not pt and "{" in url:
                pt = url
            elif pt and not pt.startswith("http"):
                # path_template is a bare path like /users/v1/{username} — prefix with base URL
                from urllib.parse import urlparse as _urlparse
                parsed_base = _urlparse(url)
                base_origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
                pt = base_origin + pt

            item = cls.classify_endpoint(
                url=url,
                method=meth,
                parameters=extracted_params,
                path_params=api_ep.get("path_params"),
                path_template=pt,
                request_body=api_ep.get("body_schema") or api_ep.get("sample_body") or (api_ep.get("body") if isinstance(api_ep.get("body"), dict) else None),
                spec_summary=api_ep.get("summary", ""),
                spec_description=api_ep.get("description", ""),
            )
            items[key] = item

        # 2. Ingest Crawled Endpoints
        for cr in (crawl_endpoints or []):
            url = cr.get("url")
            if not url:
                continue
            meth = cr.get("method", "GET").upper()
            key = f"{meth} {url}"
            if key not in items:
                items[key] = cls.classify_endpoint(
                    url=url,
                    method=meth,
                    parameters=cr.get("parameters", []),
                    request_body=cr.get("request_body"),
                    headers=cr.get("headers"),
                    observed_status_unauth=cr.get("status_code"),
                )

        # 3. Ingest bare discovered URLs
        for u in discovered_urls:
            key = f"GET {u}"
            if key not in items:
                items[key] = cls.classify_endpoint(url=u, method="GET")

        logger.info(f"[Capability Mapper] Built capability model for {len(items)} application endpoints.")
        return list(items.values())

    @classmethod
    def find_proving_grounds(
        cls,
        capabilities: List[EndpointItem],
    ) -> List[EndpointItem]:
        """
        Identifies candidate endpoints where identity or authentication
        is known or expected to alter the response state.
        (e.g., PROFILE_SELF, AUTH_REQUIRED endpoints, or endpoints containing user identity context).
        """
        proving_grounds = []
        for item in capabilities:
            # Explicit profile endpoints
            if item.semantic_role == SemanticRole.PROFILE_SELF.value:
                proving_grounds.insert(0, item)
            # Authenticated-required read endpoints
            elif item.auth_profile == AuthProfile.AUTH_REQUIRED.value and item.method == "GET":
                proving_grounds.append(item)
            elif item.method == "GET" and any(k in item.url.lower() for k in ("user", "profile", "account", "me", "whoami")):
                proving_grounds.append(item)

        return proving_grounds
