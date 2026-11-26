"""
AST-Driven Client-Side JavaScript Reverse Engineering & API Contract Mapping Engine
Parses client-side JavaScript bundles (Angular, React, Vue, Next.js) using Esprima AST.
Extracts REST/GraphQL/WebSocket endpoints, true HTTP methods, request body schemas,
path parameters, BOLA/IDOR candidates, client-side secrets, and feature flags.
Can be invoked in-process or executed standalone as a CLI script.
"""

import argparse
import json
import logging
import os
import re
import sys
import urllib.request
import urllib.parse
from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel, Field

try:
    import esprima
except ImportError:
    esprima = None

logger = logging.getLogger("ai_asset_discovery.core.js_ast_extractor")


class ExtractedEndpoint(BaseModel):
    method: str
    path: str
    source_url: str = ""
    parameters: List[str] = Field(default_factory=list)
    headers: List[str] = Field(default_factory=list)
    request_body: Dict[str, Any] = Field(default_factory=dict)
    auth_mechanisms: List[str] = Field(default_factory=list)
    raw_snippet: str = ""
    category: str = "REST"  # REST, UI Route, Angular Route, GraphQL, WebSocket, Service Method
    is_bola_candidate: bool = False


class ExtractedSecret(BaseModel):
    secret_type: str
    key_name: str
    value: str
    source_url: str = ""


class ExtractedFlag(BaseModel):
    flag_type: str
    name: str
    snippet: str
    source_url: str = ""


class ParseResult(BaseModel):
    endpoints: List[ExtractedEndpoint] = Field(default_factory=list)
    secrets: List[ExtractedSecret] = Field(default_factory=list)
    flags: List[ExtractedFlag] = Field(default_factory=list)


class JSASTExtractor:
    """
    Target-agnostic AST and syntactic extractor for JavaScript applications.
    Extracts API endpoints, verbs, payloads, secrets, and auth boundaries.
    """

    def __init__(self):
        self.verbs = {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}

        # Strict exclusion sets to eliminate false positives (W3C namespaces, CDN assets, language keywords)
        self.ignored_namespaces = {
            "w3.org", "schemas.xmlsoap.org", "schema.org", "schemas.microsoft.com",
            "ns.adobe.com", "purl.org", "github.com", "apache.org", "facebook.com",
            "google.com", "googleapis.com", "gstatic.com", "twitter.com", "schema.management"
        }

        self.ignored_extensions = (
            ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".eot", ".map", ".scss", ".less"
        )

        self.reserved_keywords = {
            "of", "in", "for", "the", "and", "or", "not", "is", "it", "to", "a", "an",
            "if", "else", "function", "return", "var", "let", "const", "true", "false",
            "null", "undefined", "object", "string", "number", "boolean", "array", "data"
        }

        # Secret discovery patterns
        self.secret_patterns = [
            ("API Key", r'(?i)(?:api_?key|apikey|secret_?key|client_?secret|access_?token)\s*[:=]\s*["\']([a-zA-Z0-9_\-\.]{16,64})["\']'),
            ("AWS Key", r'(?i)(AKIA[0-9A-Z]{16})'),
            ("Firebase URL", r'https://[a-z0-9\-]+\.firebaseio\.com'),
            ("Stripe Key", r'pk_(?:live|test)_[0-9a-zA-Z]{24,99}'),
            ("JWT Storage", r'(?:localStorage|sessionStorage)\.setItem\(["\']([a-zA-Z0-9_\-]+(?:token|jwt|auth)[a-zA-Z0-9_\-]*)["\']'),
            ("Internal Host", r'["\'](http://(?:127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|localhost)[^\s"\'\`]*)["\']')
        ]

        # Feature flag & role guard patterns
        self.flag_patterns = [
            ("Role Guard", r'(?i)(?:isAdmin|is_admin|hasRole|hasPermission|user\.role|permissions\.includes)\s*\([^)]*\)'),
            ("Permission String", r'["\']([A-Z0-9_]{3,30}_(?:READ|WRITE|DELETE|MANAGE|CREATE|UPDATE|ADMIN))["\']'),
            ("Feature Toggle", r'(?i)(?:feature_?flags?|enable_[a-zA-Z0-9_]+|is_?enabled)\s*[:=]\s*(?:true|false)')
        ]

    def parse_code(self, code: str, source_url: str = "") -> ParseResult:
        """
        Main extraction pipeline:
        1. Esprima AST traversal for CallExpressions, TemplateLiterals, ObjectExpressions
        2. Framework router definitions (Angular $stateProvider, Vue/React routes)
        3. Regex fallback for REST, GraphQL, and WebSockets
        4. Client secrets & feature flags
        """
        if not code or not isinstance(code, str):
            return ParseResult()

        endpoints: List[ExtractedEndpoint] = []
        seen_ep: Set[str] = set()

        # Phase 1: AST Parsing (Bounded to 1.5MB to prevent parser stack overflow on massive minified libraries)
        if esprima:
            try:
                ast_code = code[:1_500_000] if len(code) > 1_500_000 else code
                tree = esprima.parseScript(ast_code, tolerant=True, loc=False)
                ast_endpoints = self._walk_ast(tree, source_url)
                for ep in ast_endpoints:
                    if self._is_valid_endpoint(ep):
                        key = f"{ep.method}:{ep.path}"
                        if key not in seen_ep:
                            seen_ep.add(key)
                            endpoints.append(ep)
            except Exception as ast_err:
                logger.debug(f"AST parse notice for {source_url}: {ast_err}")

        # Phase 2: Router & Route Fallback
        router_endpoints = self._extract_router_definitions(code, source_url)
        for ep in router_endpoints:
            if self._is_valid_endpoint(ep):
                key = f"{ep.method}:{ep.path}"
                if key not in seen_ep:
                    seen_ep.add(key)
                    endpoints.append(ep)

        # Phase 3: Regex Fallback for REST & GraphQL
        regex_endpoints = self._regex_fallback(code, source_url)
        for ep in regex_endpoints:
            if self._is_valid_endpoint(ep):
                key = f"{ep.method}:{ep.path}"
                if key not in seen_ep:
                    seen_ep.add(key)
                    endpoints.append(ep)

        # Phase 4: Secrets
        secrets = self._extract_secrets(code, source_url)

        # Phase 5: Feature Flags
        flags = self._extract_flags(code, source_url)

        return ParseResult(
            endpoints=endpoints,
            secrets=secrets,
            flags=flags
        )

    def _is_valid_endpoint(self, ep: ExtractedEndpoint) -> bool:
        """Filters out XML namespaces, static asset scripts, empty paths, and keyword false positives."""
        path = ep.path.strip()

        # 1. Ignore empty, root single slash, or tiny fragment strings
        if not path or path == "/" or len(path) < 2 or path == ".html" or path == ".js":
            return False

        # 2. Ignore XML namespaces & web standards URLs
        if any(ns in path.lower() for ns in self.ignored_namespaces):
            return False

        # 3. Ignore external JS script tags & static asset files (.js, .css, .png, etc.)
        if path.lower().endswith(self.ignored_extensions) and ep.category != "Template View":
            return False

        # 4. GraphQL operation keyword filtering
        if ep.category == "GraphQL":
            if "?" in path:
                op_val = path.split("=")[-1].lower()
                if op_val in self.reserved_keywords or len(op_val) < 3:
                    return False

        return True

    def _walk_ast(self, tree: Any, source_url: str) -> List[ExtractedEndpoint]:
        endpoints = []

        def traverse(node):
            if not isinstance(node, dict) and not hasattr(node, "type"):
                return

            node_type = getattr(node, "type", None) or (node.get("type") if isinstance(node, dict) else None)

            if node_type == "CallExpression":
                ep = self._extract_from_callexpression(node, source_url)
                if ep:
                    endpoints.append(ep)

            if node_type == "Property":
                key_node = getattr(node, "key", None)
                val_node = getattr(node, "value", None)
                key_name = getattr(key_node, "name", "") or getattr(key_node, "value", "")
                if key_name in {"url", "path", "templateUrl"} and getattr(val_node, "type", "") == "Literal":
                    path_val = getattr(val_node, "value", "")
                    if isinstance(path_val, str):
                        if path_val.startswith("/") or path_val.endswith(".html"):
                            category = "Angular Route" if key_name != "templateUrl" else "Template View"
                            params = self._extract_params_from_path(path_val)
                            is_bola = self._is_bola_path(path_val)
                            endpoints.append(ExtractedEndpoint(
                                method="GET",
                                path=path_val,
                                source_url=source_url,
                                parameters=params,
                                category=category,
                                is_bola_candidate=is_bola
                            ))
                        elif key_name == "path" and path_val and not any(c in path_val for c in " \t\r\n{}()<>\"'"):
                            p_clean = path_val.strip()
                            if p_clean and p_clean not in {"**", "*"} and p_clean.lower() not in self.reserved_keywords:
                                normalized_path = f"/{p_clean.lstrip('/')}"
                                normalized_path = re.sub(r':([A-Za-z0-9_]+)', r'{\1}', normalized_path)
                                category = "Angular Route"
                                params = self._extract_params_from_path(normalized_path)
                                is_bola = self._is_bola_path(normalized_path)
                                endpoints.append(ExtractedEndpoint(
                                    method="GET",
                                    path=normalized_path,
                                    source_url=source_url,
                                    parameters=params,
                                    category=category,
                                    is_bola_candidate=is_bola
                                ))

            for key, val in (node.__dict__.items() if hasattr(node, "__dict__") else node.items()):
                if isinstance(val, list):
                    for item in val:
                        traverse(item)
                elif isinstance(val, (dict, object)) and (hasattr(val, "type") or (isinstance(val, dict) and "type" in val)):
                    traverse(val)

        traverse(tree)
        return endpoints

    def _extract_from_callexpression(self, node: Any, source_url: str) -> Optional[ExtractedEndpoint]:
        callee = getattr(node, "callee", None)
        args = getattr(node, "arguments", [])
        if not callee or not args:
            return None

        method = "GET"
        path = ""
        category = "REST"
        req_body: Dict[str, Any] = {}

        if getattr(callee, "type", "") == "MemberExpression":
            prop = getattr(callee, "property", None)
            if prop and hasattr(prop, "name"):
                prop_name = prop.name.lower()
                if prop_name in {"get", "post", "put", "patch", "delete"}:
                    method = prop_name.upper()
                    if method in {"POST", "PUT", "PATCH"} and len(args) > 1:
                        req_body = self._extract_object_structure(args[1])
                elif prop_name == "state" and len(args) > 1:
                    state_obj = args[1]
                    if getattr(state_obj, "type", "") == "ObjectExpression":
                        for p in getattr(state_obj, "properties", []):
                            p_key = getattr(getattr(p, "key", None), "name", "") or getattr(getattr(p, "key", None), "value", "")
                            p_val = getattr(getattr(p, "value", None), "value", "")
                            if p_key == "url" and isinstance(p_val, str):
                                category = "Angular Route"
                                path = p_val
                                break

        elif getattr(callee, "type", "") == "Identifier" and getattr(callee, "name", "") == "fetch":
            method = "GET"
            if len(args) > 1 and getattr(args[1], "type", "") == "ObjectExpression":
                for p in getattr(args[1], "properties", []):
                    key_name = getattr(getattr(p, "key", None), "name", "") or getattr(getattr(p, "key", None), "value", "")
                    if str(key_name).lower() == "method":
                        method_val = getattr(getattr(p, "value", None), "value", "")
                        if isinstance(method_val, str):
                            method = method_val.upper()
                    elif str(key_name).lower() == "body":
                        body_val_node = getattr(p, "value", None)
                        if getattr(body_val_node, "type", "") == "CallExpression":
                            body_args = getattr(body_val_node, "arguments", [])
                            if body_args:
                                req_body = self._extract_object_structure(body_args[0])
                        else:
                            req_body = self._extract_object_structure(body_val_node)

        elif getattr(callee, "type", "") == "Identifier" and getattr(callee, "name", "") == "WebSocket":
            category = "WebSocket"
            method = "WS"

        if not path and args:
            first_arg = args[0]
            if getattr(first_arg, "type", "") == "Literal":
                val = getattr(first_arg, "value", "")
                if isinstance(val, str):
                    path = val
            elif getattr(first_arg, "type", "") == "TemplateLiteral":
                path = self._reconstruct_template_literal(first_arg)

        if path and (path.startswith("/") or path.startswith("http") or path.startswith("ws") or path.endswith(".html")):
            params = self._extract_params_from_path(path)
            is_bola = self._is_bola_path(path)
            return ExtractedEndpoint(
                method=method,
                path=path,
                source_url=source_url,
                parameters=params,
                request_body=req_body,
                category=category,
                is_bola_candidate=is_bola
            )

        return None

    def _extract_router_definitions(self, code: str, source_url: str) -> List[ExtractedEndpoint]:
        endpoints = []
        # 1. AngularJS url: "..."
        url_matches = re.findall(r'url\s*:\s*["\']([^"\'\s]+)["\']', code)
        for u in set(url_matches):
            if u.startswith("/") or u.startswith("http"):
                params = self._extract_params_from_path(u)
                is_bola = self._is_bola_path(u)
                endpoints.append(ExtractedEndpoint(
                    method="GET",
                    path=u,
                    source_url=source_url,
                    parameters=params,
                    category="Angular Route",
                    is_bola_candidate=is_bola
                ))

        # 2. Modern Angular / React Router / Vue Router: path: "..." or redirectTo: "..."
        path_matches = re.findall(r'\b(?:path|redirectTo)\s*:\s*["\']([a-zA-Z0-9_\-/:*]+)["\']', code)
        for p in set(path_matches):
            p_clean = p.strip()
            if not p_clean or p_clean in {"**", "*", "/"}:
                continue
            if p_clean.lower() in self.reserved_keywords or p_clean.lower() in {"default", "none", "auto"}:
                continue
            normalized_path = f"/{p_clean.lstrip('/')}"
            normalized_path = re.sub(r':([A-Za-z0-9_]+)', r'{\1}', normalized_path)
            params = self._extract_params_from_path(normalized_path)
            is_bola = self._is_bola_path(normalized_path)
            endpoints.append(ExtractedEndpoint(
                method="GET",
                path=normalized_path,
                source_url=source_url,
                parameters=params,
                category="UI Route",
                is_bola_candidate=is_bola
            ))

        # 3. Angular routerLink="..." or routerLink="['/...']" and Ivy compiled ["routerLink", "/..."]
        router_links = re.findall(r'routerLink\s*=\s*["\'](?:\[\s*[\'"])?([a-zA-Z0-9_\-/:*]+)', code)
        ivy_links = re.findall(r'["\'](?:routerLink|router-link)["\']\s*,\s*["\']([a-zA-Z0-9_\-/:*]+)["\']', code)
        nav_calls = re.findall(r'(?:navigateByUrl|navigate|push|replace)\s*\(\s*(?:\[\s*)?["\'](?:/)?([a-zA-Z0-9_\-/:*]+)["\']', code)

        for rl in set(router_links + ivy_links + nav_calls):
            rl_clean = rl.strip()
            if not rl_clean or rl_clean.lower() in self.reserved_keywords or rl_clean in {"/", "**", "*"}:
                continue
            normalized_path = f"/{rl_clean.lstrip('/')}"
            params = self._extract_params_from_path(normalized_path)
            endpoints.append(ExtractedEndpoint(
                method="GET",
                path=normalized_path,
                source_url=source_url,
                parameters=params,
                category="UI Route",
                is_bola_candidate=self._is_bola_path(normalized_path)
            ))

        tpl_matches = re.findall(r'templateUrl\s*:\s*["\']([^"\'\s]+)["\']', code)
        for t in set(tpl_matches):
            endpoints.append(ExtractedEndpoint(
                method="GET",
                path=t,
                source_url=source_url,
                category="Template View",
                is_bola_candidate=False
            ))

        svc_matches = re.findall(r'([a-zA-Z0-9_]+Service|[a-zA-Z0-9_]+AccountService)\.([a-zA-Z0-9_]+)\(', code)
        for svc, fn in set(svc_matches):
            endpoints.append(ExtractedEndpoint(
                method="GET/POST",
                path=f"ServiceCall: {svc}.{fn}()",
                source_url=source_url,
                category="Service Method",
                is_bola_candidate=False
            ))

        return endpoints

    def _extract_object_structure(self, node: Any) -> Dict[str, Any]:
        res: Dict[str, Any] = {}
        if not node:
            return res

        node_type = getattr(node, "type", "")
        if node_type == "ObjectExpression":
            for p in getattr(node, "properties", []):
                key = getattr(p, "key", None)
                val = getattr(p, "value", None)
                key_name = getattr(key, "name", "") or getattr(key, "value", "")
                if key_name:
                    val_type = getattr(val, "type", "")
                    if val_type == "Literal":
                        res[str(key_name)] = getattr(val, "value", "EXAMPLE_VALUE")
                    elif val_type == "Identifier":
                        res[str(key_name)] = f"<{getattr(val, 'name', 'string')}>"
                    elif val_type == "ObjectExpression":
                        res[str(key_name)] = self._extract_object_structure(val)
                    else:
                        res[str(key_name)] = "<string>"
        elif node_type == "Identifier":
            res["payload"] = f"<{getattr(node, 'name', 'data_object')}>"
        return res

    def _is_bola_path(self, path: str) -> bool:
        """Detects path parameters or identifiers that represent dynamic object/resource keys."""
        p_lower = path.lower()
        params = re.findall(r'\{([^}]+)\}|:([a-zA-Z0-9_]+)', p_lower)
        return bool(params)

    def _reconstruct_template_literal(self, node: Any) -> str:
        quasis = getattr(node, "quasis", [])
        expressions = getattr(node, "expressions", [])
        result = ""
        for i, q in enumerate(quasis):
            raw = getattr(getattr(q, "value", None), "raw", "")
            result += raw
            if not getattr(q, "tail", True) and i < len(expressions):
                expr = expressions[i]
                expr_name = getattr(expr, "name", None) or getattr(getattr(expr, "property", None), "name", None)
                if not expr_name and getattr(expr, "type", "") == "CallExpression":
                    callee_args = getattr(expr, "arguments", [])
                    if callee_args and hasattr(callee_args[0], "name"):
                        expr_name = callee_args[0].name
                if not expr_name:
                    expr_name = "id"
                result += f"{{{expr_name}}}"
            elif not getattr(q, "tail", True):
                result += "{id}"
        return result

    def _regex_fallback(self, code: str, source_url: str) -> List[ExtractedEndpoint]:
        endpoints = []
        rest_matches = re.findall(
            r'["\'`](/(?:api|v[0-9]+|graphql|rest|auth|v1|v2|users|admin|documents|reports|user|search|resume|myspace|candidate|organization|definition|student|language)[^\s"\'\`]*)["\'`]',
            code
        )
        for match in set(rest_matches):
            clean_path = re.sub(r'\$\{([^}]+)\}', r'{\1}', match)
            params = self._extract_params_from_path(clean_path)

            method = "GET"
            req_body: Dict[str, Any] = {}
            if "delete" in clean_path.lower():
                method = "DELETE"
            elif "update" in clean_path.lower() or "edit" in clean_path.lower():
                method = "PUT"
                req_body = {"id": "<id>", "data": "<update_payload>"}
            elif "create" in clean_path.lower() or "add" in clean_path.lower() or "post" in clean_path.lower():
                method = "POST"
                req_body = {"name": "<string>", "description": "<string>"}

            is_bola = self._is_bola_path(clean_path)
            endpoints.append(ExtractedEndpoint(
                method=method,
                path=clean_path,
                source_url=source_url,
                parameters=params,
                request_body=req_body,
                category="REST",
                is_bola_candidate=is_bola
            ))

        # --- API-Hunter Augmented SPA Route Extraction ---
        # 1. Discover runtime API base URLs declared in bundle environment configs
        base_urls = re.findall(
            r'(?i)(?:api_?base_?url|api_?url|base_?url|api_?endpoint|api_?host|server_?url)\s*[:=]\s*["\'`]\s*(https?://[^"\'`\s]+)',
            code
        )
        discovered_base = base_urls[0] if base_urls else ""

        # 2. Variable concatenation: apiUrl + "/Clients/ByUser" or endpoint + "Order"
        concat_matches = re.findall(
            r'(?i)(?:api_?url|api_?base_?url|base_?url|api_?endpoint|endpoint|api_?host|server_?url)\s*\+\s*["\'`]([A-Za-z0-9][A-Za-z0-9_/.-]*)',
            code
        )
        # 3. Template string: `${apiUrl}Clients/ByUser/${id}`
        template_matches = re.findall(
            r'(?i)(?:api_?url|api_?base_?url|base_?url|api_?endpoint|endpoint|api_?host|server_?url)\}([A-Za-z0-9][A-Za-z0-9_/.-]*)',
            code
        )
        # 4. Property API configs: forgotPasswordApiUrl: "SignIn/ForgotPassword"
        prop_matches = re.findall(
            r'(?i)[A-Za-z0-9_]*(?:api_?url|api_?path|endpoint)\s*:\s*["\']([A-Za-z0-9][A-Za-z0-9_/.-]+)["\']',
            code
        )
        # 5. .NET / Java PascalCase Controller/Action literals: "Clients/ByUser" or "Order/Submit"
        ctrl_action_matches = re.findall(
            r'["\']([A-Z][A-Za-z0-9]+(?:/[A-Za-z0-9_-]+)+)["\']',
            code
        )
        date_format_regex = re.compile(r'(?i)^(d{1,4}|m{1,4}|y{2,4}|h{1,2}|s{1,2}|a)(/(d{1,4}|m{1,4}|y{2,4}|h{1,2}|s{1,2}|a))+$')

        extended_candidates = set()
        for c in concat_matches + template_matches + prop_matches:
            c_clean = c.strip().lstrip("/")
            if c_clean and len(c_clean) > 2 and not c_clean.endswith(self.ignored_extensions):
                extended_candidates.add(f"/{c_clean}")

        for ca in ctrl_action_matches:
            if not date_format_regex.match(ca) and not ca.endswith(self.ignored_extensions):
                extended_candidates.add(f"/{ca}")

        for ec in extended_candidates:
            params = self._extract_params_from_path(ec)
            method = "GET"
            ec_lower = ec.lower()
            if any(k in ec_lower for k in ("save", "add", "insert", "create", "submit", "login", "register")):
                method = "POST"
            elif any(k in ec_lower for k in ("edit", "update", "modify")):
                method = "PUT"
            elif any(k in ec_lower for k in ("delete", "remove", "destroy")):
                method = "DELETE"

            is_bola = self._is_bola_path(ec)
            endpoints.append(ExtractedEndpoint(
                method=method,
                path=ec,
                source_url=discovered_base or source_url,
                parameters=params,
                category="SPA Concatenated API",
                is_bola_candidate=is_bola
            ))
        # --- End API-Hunter Augmented SPA Route Extraction ---

        gql_matches = re.findall(r'(?:mutation|query)\s+([A-Za-z0-9_]+)', code)
        for op in set(gql_matches):
            if op.lower() not in self.reserved_keywords and len(op) > 2:
                endpoints.append(ExtractedEndpoint(
                    method="POST",
                    path=f"/graphql?op={op}",
                    source_url=source_url,
                    parameters=[op],
                    request_body={"query": f"query {op} {{ ... }}", "variables": {}},
                    category="GraphQL",
                    is_bola_candidate=False
                ))

        ws_matches = re.findall(r'["\'`](wss?://[^\s"\'\`]+)["\'`]', code)
        for ws in set(ws_matches):
            endpoints.append(ExtractedEndpoint(
                method="WS",
                path=ws,
                source_url=source_url,
                category="WebSocket",
                is_bola_candidate=False
            ))

        return endpoints

    def extract_lazy_chunks(self, code: str, base_url: str = "") -> List[str]:
        """
        Discovers lazy-loaded chunk references (e.g. 'chunk-12ab.js', 'app.runtime.js')
        so downstream crawlers can queue and reverse-engineer split Webpack/Vite bundles.
        """
        chunk_matches = re.findall(r'["\']([A-Za-z0-9_./-]+\.js)["\']', code)
        results = []
        for ch in set(chunk_matches):
            ch_clean = ch.strip()
            if ch_clean and not any(ign in ch_clean for ign in ("node_modules", "vendor", "jquery", "bootstrap")):
                if base_url:
                    from urllib.parse import urljoin
                    results.append(urljoin(base_url, ch_clean))
                else:
                    results.append(ch_clean)
        return results

    def _extract_secrets(self, code: str, source_url: str) -> List[ExtractedSecret]:
        secrets: List[ExtractedSecret] = []
        seen = set()
        for label, pattern in self.secret_patterns:
            matches = re.findall(pattern, code)
            for m in matches:
                val = m if isinstance(m, str) else m[0]
                key = f"{label}:{val}"
                if key not in seen:
                    seen.add(key)
                    secrets.append(ExtractedSecret(
                        secret_type=label,
                        key_name=label,
                        value=val,
                        source_url=source_url
                    ))
        return secrets

    def _extract_flags(self, code: str, source_url: str) -> List[ExtractedFlag]:
        flags: List[ExtractedFlag] = []
        seen = set()
        for label, pattern in self.flag_patterns:
            matches = re.finditer(pattern, code)
            for m in matches:
                snippet = m.group(0)
                val = m.group(1) if m.groups() else snippet
                key = f"{label}:{val}"
                if key not in seen:
                    seen.add(key)
                    flags.append(ExtractedFlag(
                        flag_type=label,
                        name=val,
                        snippet=snippet,
                        source_url=source_url
                    ))
        return flags

    def _extract_params_from_path(self, path: str) -> List[str]:
        path_params = re.findall(r'\{([^}]+)\}|:([A-Za-z0-9_]+)', path)
        flattened = [p[0] or p[1] for p in path_params if p[0] or p[1]]
        if "?" in path:
            query_str = path.split("?")[1]
            query_params = [q.split("=")[0] for q in query_str.split("&") if "=" in q]
            flattened.extend(query_params)
        return list(set(flattened))


class SchemaNormalizer:
    """
    Synthesizes OpenAPI 3.0.3 specifications and Postman Collections from extracted endpoints.
    """

    @classmethod
    def to_openapi(cls, endpoints: List[ExtractedEndpoint], title: str = "Extracted JS API Inventory") -> Dict[str, Any]:
        paths: Dict[str, Any] = {}

        for ep in endpoints:
            path_key = ep.path.split("?")[0]
            if not path_key.startswith("/"):
                path_key = "/" + path_key

            if path_key not in paths:
                paths[path_key] = {}

            method_key = ep.method.lower()
            if method_key == "ws":
                method_key = "get"

            parameters = []
            for param in ep.parameters:
                is_path = f"{{{param}}}" in path_key or f":{param}" in path_key
                parameters.append({
                    "name": param,
                    "in": "path" if is_path else "query",
                    "required": True if is_path else False,
                    "schema": {"type": "string"}
                })

            req_spec: Dict[str, Any] = {
                "summary": f"Discovered endpoint via JS bundle ({ep.category})",
                "description": f"Source asset: {ep.source_url}",
                "parameters": parameters,
                "responses": {
                    "200": {"description": "Successful response"},
                    "401": {"description": "Unauthorized access"},
                    "403": {"description": "Forbidden access"}
                }
            }

            if ep.request_body and method_key in ("post", "put", "patch"):
                req_spec["requestBody"] = {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "example": ep.request_body
                            }
                        }
                    }
                }

            paths[path_key][method_key] = req_spec

        return {
            "openapi": "3.0.3",
            "info": {
                "title": title,
                "version": "1.0.0",
                "description": "API Schema automatically reverse-engineered from client-side JavaScript bundles."
            },
            "paths": paths
        }

    @classmethod
    def to_postman(cls, endpoints: List[ExtractedEndpoint], title: str = "JS Extracted API Collection") -> Dict[str, Any]:
        items = []

        for ep in endpoints:
            clean_path = ep.path.split("?")[0]
            path_parts = [p for p in clean_path.split("/") if p]

            query_items = []
            if "?" in ep.path:
                query_str = ep.path.split("?")[1]
                for pair in query_str.split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        query_items.append({"key": k, "value": v})

            req_obj: Dict[str, Any] = {
                "method": ep.method if ep.method != "WS" else "GET",
                "header": [],
                "url": {
                    "raw": "{{baseUrl}}" + clean_path,
                    "host": ["{{baseUrl}}"],
                    "path": path_parts,
                    "query": query_items
                }
            }

            if ep.request_body and ep.method.upper() in ("POST", "PUT", "PATCH"):
                req_obj["header"].append({"key": "Content-Type", "value": "application/json"})
                req_obj["body"] = {
                    "mode": "raw",
                    "raw": json.dumps(ep.request_body, indent=2)
                }

            items.append({
                "name": f"{ep.method} {ep.path}",
                "request": req_obj,
                "response": []
            })

        return {
            "info": {
                "name": title,
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "item": items
        }


def run_cli():
    """CLI script entrypoint for directly running AST extraction on a file or URL."""
    parser = argparse.ArgumentParser(
        description="Target-agnostic Client-Side JavaScript API & Contract Extractor"
    )
    parser.add_argument("target", nargs="?", default=None, help="Local file path or remote HTTP(S) URL of JavaScript asset")
    parser.add_argument("--file", help="Local file path of JavaScript asset")
    parser.add_argument("--url", help="Remote HTTP(S) URL of JavaScript asset")
    parser.add_argument("--openapi", help="Path to save synthesized OpenAPI 3.0 specification JSON")
    parser.add_argument("--postman", help="Path to save synthesized Postman Collection JSON")
    parser.add_argument("--json", action="store_true", help="Output raw JSON extraction results to stdout")
    parser.add_argument("--output-format", choices=["json", "table", "summary"], default="table", help="Output format (json, table, summary)")

    args = parser.parse_args()

    target = args.file or args.url or args.target
    if not target:
        parser.error("Please provide a target file or URL either positionally or with --file/--url")

    if args.output_format == "json":
        args.json = True

    content = ""
    source_url = target

    if target.startswith("http://") or target.startswith("https://"):
        req = urllib.request.Request(
            target,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                content = resp.read().decode("utf-8", errors="ignore")
        except Exception as e:
            sys.stderr.write(f"[-] Failed to fetch {target}: {e}\n")
            sys.exit(1)
    else:
        if not os.path.exists(target):
            sys.stderr.write(f"[-] Target file not found: {target}\n")
            sys.exit(1)
        with open(target, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

    extractor = JSASTExtractor()
    result = extractor.parse_code(content, source_url=source_url)

    if args.json:
        print(result.model_dump_json(indent=2))
        return

    print(f"\n[+] JS AST Extractor Results for: {source_url}")
    print(f"    Discovered Endpoints: {len(result.endpoints)}")
    print(f"    Discovered Secrets:   {len(result.secrets)}")
    print(f"    Discovered Flags:     {len(result.flags)}\n")

    if result.endpoints:
        print("--- API Endpoints & Routes ---")
        for ep in result.endpoints:
            bola_tag = " [BOLA CANDIDATE]" if ep.is_bola_candidate else ""
            body_tag = f" | Body: {json.dumps(ep.request_body)}" if ep.request_body else ""
            print(f"  [{ep.method:<6}] {ep.path:<35} ({ep.category}){bola_tag}{body_tag}")

    if result.secrets:
        print("\n--- Discovered Secrets ---")
        for sec in result.secrets:
            print(f"  [{sec.secret_type}] {sec.value}")

    if result.flags:
        print("\n--- Role Guards & Feature Flags ---")
        for flg in result.flags:
            print(f"  [{flg.flag_type}] {flg.name}")

    if args.openapi:
        spec = SchemaNormalizer.to_openapi(result.endpoints, title=f"Extracted API: {source_url}")
        with open(args.openapi, "w", encoding="utf-8") as f:
            json.dump(spec, f, indent=2)
        print(f"\n[+] Saved OpenAPI 3.0 specification to: {args.openapi}")

    if args.postman:
        collection = SchemaNormalizer.to_postman(result.endpoints, title=f"Extracted API: {source_url}")
        with open(args.postman, "w", encoding="utf-8") as f:
            json.dump(collection, f, indent=2)
        print(f"[+] Saved Postman Collection to: {args.postman}")


if __name__ == "__main__":
    run_cli()
