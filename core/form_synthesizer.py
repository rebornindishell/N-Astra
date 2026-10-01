import concurrent.futures
import html
import json
import logging
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple
import urllib.parse
import urllib.request
import uuid

logger = logging.getLogger("ai_asset_discovery.core.form_synthesizer")


class FormSynthesizer:
    """
    Parses HTML documents to detect web forms and synthesize fully-parameterized
    endpoints with realistic default values for DAST parameter fuzzing.
    """

    DEFAULT_PARAM_VALUES = {
        "id": "1",
        "user": "admin",
        "username": "admin",
        "uid": "1",
        "page": "index.php",
        "file": "index.php",
        "ip": "127.0.0.1",
        "host": "127.0.0.1",
        "target": "127.0.0.1",
        "domain": "127.0.0.1",
        "ping": "127.0.0.1",
        "lookup": "127.0.0.1",
        "addr": "127.0.0.1",
        "address": "127.0.0.1",
        "url": "http://127.0.0.1",
        "name": "test",
        "search": "test",
        "q": "test",
        "query": "test",
        "email": "admin@example.com",
        "password": "password",
        "pass": "password",
        "cmd": "test",
        "exec": "test",
        "dir": ".",
        "path": ".",
        "lang": "en",
        "locale": "en",
        "cat": "1",
        "category": "1",
        "item": "1",
        "title": "test",
        "movie": "test",
        "actor": "test",
        "artist": "test",
        "book": "test",
        "author": "test",
        "firstname": "test",
        "lastname": "test",
        "fname": "test",
        "lname": "test",
        "first_name": "test",
        "last_name": "test",
        "comment": "test",
        "message": "test",
        "msg": "test",
        "text": "test",
        "action": "search",
        "form": "submit",
    }

    COMMAND_PARAM_NAMES = ("ip", "target", "host", "ping", "lookup", "addr", "address", "domain", "cmd", "exec")
    COMMAND_SEPARATOR_PROBES = ("127.0.0.1; id", "127.0.0.1 | id", "127.0.0.1 && id")

    CANARY_JSON_PROBES = [
        "' OR '1'='1",
        "1' UNION SELECT NULL--",
        "'; id",
        "| id",
        '<script>alert(1)</script>',
        "../../../../etc/passwd",
        999999999,
        {"$ne": None},
        {"$gt": ""},
    ]

    @classmethod
    def extract_forms_from_html(
        cls,
        html_content: str,
        source_url: str,
        allowed_host: Optional[str] = None,
        allowed_prefix: Optional[str] = None,
    ) -> List[Dict[str, any]]:
        """
        Extract form tags, actions, methods, and all input controls from raw HTML.
        Strictly enforces that form action targets do not escape target scope.
        """
        if not html_content or "<form" not in html_content.lower():
            return []

        forms: List[Dict[str, any]] = []
        # Match <form ...> ... </form>
        form_blocks = re.findall(r"(<form\b[^>]*>(.*?)</form>)", html_content, re.IGNORECASE | re.DOTALL)
        if not form_blocks:
            # Try matching unclosed form tags
            form_blocks = [(f, "") for f in re.findall(r"(<form\b[^>]*>)", html_content, re.IGNORECASE)]

        for full_form, body in form_blocks:
            # Extract form attributes
            action_match = re.search(r'\baction\s*=\s*[\'"]?([^\'" >]+)', full_form, re.IGNORECASE)
            method_match = re.search(r'\bmethod\s*=\s*[\'"]?([^\'" >]+)', full_form, re.IGNORECASE)
            enctype_match = re.search(r'\benctype\s*=\s*[\'"]?([^\'" >]+)', full_form, re.IGNORECASE)

            action = action_match.group(1).strip() if action_match else "#"
            method = method_match.group(1).strip().upper() if method_match else "GET"
            enctype = enctype_match.group(1).strip() if enctype_match else "application/x-www-form-urlencoded"

            # Resolve action URL and strictly enforce target scope
            if action in ("#", "", "./"):
                resolved_action = source_url.split("?")[0].split("#")[0]
            else:
                resolved_action = urllib.parse.urljoin(source_url, action).split("#")[0]

            # Scope Invariant Enforcement: Reject external form targets (e.g. FSF, paypal, external trackers)
            try:
                action_netloc = urllib.parse.urlparse(resolved_action).netloc.split(":")[0].lower()
                source_netloc = urllib.parse.urlparse(source_url).netloc.split(":")[0].lower() if source_url else ""
                expected_host = (allowed_host or source_netloc).split(":")[0].lower()
                if expected_host and action_netloc:
                    if action_netloc != expected_host and not action_netloc.endswith("." + expected_host):
                        logger.debug(f"[FormSynthesizer] Skipping external form action out-of-scope: {resolved_action}")
                        continue
                if allowed_prefix and not resolved_action.startswith(allowed_prefix):
                    logger.debug(f"[FormSynthesizer] Skipping form action outside app prefix: {resolved_action}")
                    continue
            except Exception as scope_err:
                logger.debug(f"[FormSynthesizer] Scope check error on {resolved_action}: {scope_err}")

            # Parse input elements inside form
            search_scope = full_form if not body else body
            inputs: List[Dict[str, Any]] = []

            # 1. <input ...>
            for inp in re.finditer(r'<input\b([^>]*)>', search_scope, re.IGNORECASE):
                attrs = inp.group(1)
                name_m = re.search(r'\bname\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)
                if not name_m:
                    continue
                name = name_m.group(1).strip()
                type_m = re.search(r'\btype\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)
                val_m = re.search(r'\bvalue\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)

                inp_type = type_m.group(1).strip().lower() if type_m else "text"
                val = val_m.group(1).strip() if val_m else ""
                inputs.append({"name": name, "type": inp_type, "value": val})

            # 2. <textarea ...>
            for txt in re.finditer(r'<textarea\b[^>]*\bname\s*=\s*[\'"]?([^\'" >]+)[^>]*>(.*?)</textarea>', search_scope, re.IGNORECASE | re.DOTALL):
                name = txt.group(1).strip()
                inner_val = txt.group(2).strip()
                inputs.append({"name": name, "type": "textarea", "value": inner_val or cls.DEFAULT_PARAM_VALUES.get(name.lower(), "test")})
            if not any(i["type"] == "textarea" for i in inputs):
                for txt in re.finditer(r'<textarea\b[^>]*\bname\s*=\s*[\'"]?([^\'" >]+)[^>]*>', search_scope, re.IGNORECASE):
                    name = txt.group(1).strip()
                    inputs.append({"name": name, "type": "textarea", "value": cls.DEFAULT_PARAM_VALUES.get(name.lower(), "test")})

            # 3. <select ...>
            for sel in re.finditer(r'<select\b[^>]*\bname\s*=\s*[\'"]?([^\'" >]+)[^>]*>(.*?)</select>', search_scope, re.IGNORECASE | re.DOTALL):
                name = sel.group(1).strip()
                sel_body = sel.group(2)
                opt_values = []
                for om in re.finditer(r'<option[^>]*value\s*=\s*[\'"]?([^\'" >]+)', sel_body, re.IGNORECASE):
                    val_str = om.group(1).strip()
                    if val_str and val_str not in opt_values:
                        opt_values.append(val_str)
                if not opt_values:
                    for om in re.finditer(r'<option[^>]*>([^<]+)</option>', sel_body, re.IGNORECASE):
                        val_str = om.group(1).strip()
                        if val_str and val_str not in opt_values:
                            opt_values.append(val_str)
                first_val = opt_values[0] if opt_values else ""
                inputs.append({"name": name, "type": "select", "value": first_val, "options": opt_values})
            if not any(i["type"] == "select" for i in inputs):
                for sel in re.finditer(r'<select\b[^>]*\bname\s*=\s*[\'"]?([^\'" >]+)[^>]*>', search_scope, re.IGNORECASE):
                    name = sel.group(1).strip()
                    inputs.append({"name": name, "type": "select", "value": "", "options": []})

            # 4. <button ...>
            for btn in re.finditer(r'<button\b([^>]*)>(.*?)</button>', search_scope, re.IGNORECASE | re.DOTALL):
                attrs = btn.group(1)
                name_m = re.search(r'\bname\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)
                if not name_m:
                    continue
                name = name_m.group(1).strip()
                type_m = re.search(r'\btype\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)
                btn_type = type_m.group(1).strip().lower() if type_m else "submit"
                if btn_type in ("submit", "button"):
                    val_m = re.search(r'\bvalue\s*=\s*[\'"]?([^\'" >]+)', attrs, re.IGNORECASE)
                    val = val_m.group(1).strip() if val_m else (btn.group(2).strip() or "submit")
                    inputs.append({"name": name, "type": "submit", "value": val})

            if inputs:
                forms.append({
                    "action": action,
                    "method": method,
                    "enctype": enctype,
                    "inputs": inputs,
                    "source_url": source_url,
                })

        return forms

    @classmethod
    def synthesize_parameterized_urls(cls, forms: List[Dict[str, any]], include_canary_probes: bool = False) -> List[str]:
        """
        Convert extracted forms into actionable parameterized URLs for fuzzing.
        When include_canary_probes=True, also synthesizes command separators and select options.
        """
        synthesized: List[str] = []
        seen: Set[str] = set()

        for form in forms:
            source_url = form.get("source_url", "")
            action = form.get("action", "") or "#"
            inputs = form.get("inputs", [])

            if not inputs:
                continue

            # Resolve absolute URL for the form action
            if action in ("#", "", "./"):
                base_target = source_url.split("?")[0].split("#")[0]
            else:
                base_target = urllib.parse.urljoin(source_url, action).split("#")[0]

            # Invariant: base_target host must match source_url host
            if source_url and base_target:
                b_host = urllib.parse.urlparse(base_target).netloc.split(":")[0].lower()
                s_host = urllib.parse.urlparse(source_url).netloc.split(":")[0].lower()
                if b_host and s_host and b_host != s_host and not b_host.endswith("." + s_host):
                    continue

            # Build parameter query pairs
            params: List[Tuple[str, str]] = []
            command_inputs: List[str] = []
            select_options: Dict[str, List[str]] = {}

            for inp in inputs:
                name = inp.get("name", "").strip()
                if not name:
                    continue
                inp_type = inp.get("type", "text").lower()
                existing_val = inp.get("value", "")

                # Assign meaningful default value if empty
                if existing_val:
                    val = existing_val
                elif inp_type == "submit":
                    val = "Submit"
                else:
                    val = cls.DEFAULT_PARAM_VALUES.get(name.lower(), "test")

                params.append((name, val))

                if name.lower() in cls.COMMAND_PARAM_NAMES:
                    command_inputs.append(name)
                if inp_type == "select" and inp.get("options") and len(inp["options"]) > 1:
                    select_options[name] = inp["options"][:150]

            def _add_url(p_list: List[Tuple[str, str]]):
                if not p_list:
                    return
                qs = urllib.parse.urlencode(p_list)
                delim = "&" if "?" in base_target else "?"
                full_u = f"{base_target}{delim}{qs}"
                if full_u not in seen:
                    seen.add(full_u)
                    synthesized.append(full_u)

            # 1. Baseline URL
            _add_url(params)

            # 2. Command separator probe variations (when requested)
            if include_canary_probes:
                for cmd_param in command_inputs:
                    for probe in cls.COMMAND_SEPARATOR_PROBES:
                        cmd_params = [(k, probe if k == cmd_param else v) for k, v in params]
                        _add_url(cmd_params)

                # 3. Select option branch permutations
                for sel_name, opts in select_options.items():
                    for opt_v in opts[1:]:
                        sel_params = [(k, opt_v if k == sel_name else v) for k, v in params]
                        _add_url(sel_params)

        return synthesized

    _last_structured_requests: List[Dict[str, Any]] = []
    _last_discovered_forms: List[Dict[str, Any]] = []

    @classmethod
    def get_last_structured_requests(cls) -> List[Dict[str, Any]]:
        """Returns structured request dictionaries (method, url, headers, body) from the last crawl."""
        return list(cls._last_structured_requests)

    @classmethod
    def get_last_discovered_forms(cls) -> List[Dict[str, Any]]:
        """Returns raw discovered form dictionaries from the last crawl."""
        return list(cls._last_discovered_forms)

    @classmethod
    def synthesize_structured_requests(cls, forms: List[Dict[str, any]]) -> List[Dict[str, Any]]:
        """
        Convert extracted forms into actionable structured HTTP requests for DAST fuzzing,
        preserving method (POST vs GET), Content-Type, inputs, bodies, and command separators.
        """
        requests: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str, str]] = set()

        for form in forms:
            source_url = form.get("source_url", "")
            action = form.get("action", "") or "#"
            method = form.get("method", "GET").upper()
            inputs = form.get("inputs", [])
            enctype = form.get("enctype", "application/x-www-form-urlencoded")

            if not inputs:
                continue

            if action in ("#", "", "./"):
                base_target = source_url.split("?")[0].split("#")[0]
            else:
                base_target = urllib.parse.urljoin(source_url, action).split("#")[0]

            # Invariant: base_target host must match source_url host
            if source_url and base_target:
                b_host = urllib.parse.urlparse(base_target).netloc.split(":")[0].lower()
                s_host = urllib.parse.urlparse(source_url).netloc.split(":")[0].lower()
                if b_host and s_host and b_host != s_host and not b_host.endswith("." + s_host):
                    continue

            params: List[Tuple[str, str]] = []
            command_inputs: List[str] = []
            select_options: Dict[str, List[str]] = {}

            for inp in inputs:
                name = inp.get("name", "").strip()
                if not name:
                    continue
                inp_type = inp.get("type", "text").lower()
                existing_val = inp.get("value", "")
                if existing_val:
                    val = existing_val
                elif inp_type == "submit":
                    val = "Submit"
                else:
                    val = cls.DEFAULT_PARAM_VALUES.get(name.lower(), "test")
                params.append((name, val))

                if name.lower() in cls.COMMAND_PARAM_NAMES:
                    command_inputs.append(name)
                if inp_type == "select" and inp.get("options") and len(inp["options"]) > 1:
                    select_options[name] = inp["options"][:150]

            is_multipart = enctype.lower().startswith("multipart/form-data") or any(
                i.get("type") == "file" for i in inputs
            )

            if is_multipart:
                boundary = f"----WebKitFormBoundary{uuid.uuid4().hex[:16]}"
                parts = []
                file_field_name = None
                for name, val in params:
                    inp_obj = next((i for i in inputs if i.get("name") == name), {})
                    if inp_obj.get("type") == "file":
                        file_field_name = name
                        parts.append(
                            f"--{boundary}\r\n"
                            f'Content-Disposition: form-data; name="{name}"; filename="test.php"\r\n'
                            f"Content-Type: application/x-php\r\n\r\n"
                            f'<?php echo "CANARY_EXEC_133742"; ?>\r\n'
                        )
                    else:
                        parts.append(
                            f"--{boundary}\r\n"
                            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                            f"{val}\r\n"
                        )
                parts.append(f"--{boundary}--\r\n")
                multipart_body = "".join(parts)
                headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}

                key = ("POST", base_target, "multipart")
                if key not in seen:
                    seen.add(key)
                    requests.append({
                        "method": "POST",
                        "url": base_target,
                        "base_url": base_target,
                        "params": params,
                        "body": multipart_body,
                        "headers": headers,
                        "source_url": source_url,
                        "is_multipart": True,
                        "file_param": file_field_name,
                    })
            else:
                def _add_request(p_list: List[Tuple[str, str]]):
                    if not p_list:
                        return
                    query_str = urllib.parse.urlencode(p_list)
                    is_post = method in ("POST", "PUT", "PATCH")
                    req_body = query_str if is_post else None
                    req_url = base_target if is_post else (
                        f"{base_target}{'&' if '?' in base_target else '?'}{query_str}"
                    )
                    headers = {}
                    if req_body:
                        headers["Content-Type"] = enctype

                    key = (method, base_target, query_str)
                    if key not in seen:
                        seen.add(key)
                        requests.append({
                            "method": method,
                            "url": req_url,
                            "base_url": base_target,
                            "params": p_list,
                            "body": req_body,
                            "headers": headers,
                            "source_url": source_url,
                        })

                # 1. Baseline Request
                _add_request(params)

                # 2. Command separator variations
                for cmd_param in command_inputs:
                    for probe in cls.COMMAND_SEPARATOR_PROBES:
                        cmd_params = [(k, probe if k == cmd_param else v) for k, v in params]
                        _add_request(cmd_params)

                # 3. Select option branch variations
                for sel_name, opts in select_options.items():
                    for opt_v in opts[1:]:
                        sel_params = [(k, opt_v if k == sel_name else v) for k, v in params]
                        _add_request(sel_params)

        return requests

    @classmethod
    def synthesize_json_mutations(
        cls,
        template: Any,
        method: str = "POST",
        url: str = "",
        headers: Optional[Dict[str, str]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Recursively traverses a JSON template dictionary, identifies leaf keys,
        and generates structured requests injecting canonical security probe payloads:
        SQLi, Command Injection, XSS, Path Traversal, and Type Confusion.
        Preserves valid JSON structure and Content-Type: application/json.
        """
        import copy
        import json

        parsed_template = template
        if isinstance(template, str):
            try:
                parsed_template = json.loads(template)
            except Exception:
                return []

        if not isinstance(parsed_template, dict) or not parsed_template:
            return []

        def get_leaf_paths(obj, curr=()):
            leaves = []
            if isinstance(obj, dict):
                for k, v in obj.items():
                    leaves.extend(get_leaf_paths(v, curr + (k,)))
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    leaves.extend(get_leaf_paths(item, curr + (idx,)))
            else:
                if curr:
                    leaves.append(curr)
            return leaves

        def set_val_at_path(obj, path, val):
            curr = obj
            for p in path[:-1]:
                curr = curr[p]
            curr[path[-1]] = val

        leaf_paths = get_leaf_paths(parsed_template)
        if not leaf_paths:
            return []

        mutated_requests = []
        seen_bodies = set()
        base_headers = {"Content-Type": "application/json"}
        if headers:
            base_headers.update(headers)

        for path in leaf_paths:
            key_name = str(path[-1])
            if key_name.lower() in ("date", "created_at", "updated_at", "timestamp"):
                continue

            for probe in cls.CANARY_JSON_PROBES:
                mut_obj = copy.deepcopy(parsed_template)
                try:
                    set_val_at_path(mut_obj, path, probe)
                    body_json = json.dumps(mut_obj)
                    if body_json not in seen_bodies:
                        seen_bodies.add(body_json)
                        mutated_requests.append({
                            "method": method.upper(),
                            "url": url,
                            "base_url": url.split("?")[0] if url else "",
                            "body": body_json,
                            "headers": dict(base_headers),
                            "mutation_param": key_name,
                            "probe": str(probe),
                        })
                except Exception:
                    continue

        return mutated_requests

    @classmethod
    def ingest_apidocjs_schema(
        cls,
        doc_base_url: str,
        req_headers: Optional[Dict[str, str]] = None,
        allowed_host: Optional[str] = None,
        allowed_prefix: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Target-agnostic ingestion of apidoc.js schemas (api_data.json).
        Converts route definitions with path & query parameters into structured form definitions.
        """
        discovered_forms: List[Dict[str, Any]] = []
        clean_base = doc_base_url.rstrip("/")
        if clean_base.endswith(".json") or clean_base.endswith(".html"):
            clean_base = clean_base.rsplit("/", 1)[0]

        schema_url = f"{clean_base}/api_data.json"
        try:
            req = urllib.request.Request(schema_url, headers=req_headers or {"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                if resp.status == 200:
                    raw_data = resp.read().decode("utf-8", errors="ignore")
                    operations = json.loads(raw_data)
                    if isinstance(operations, list):
                        parsed_base = urllib.parse.urlparse(doc_base_url)
                        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
                        for op in operations:
                            m_type = op.get("type", "GET").upper()
                            op_path = op.get("url", "").lstrip("/")
                            # Substitute path variables {id} -> 1, {auth_type} -> none, etc.
                            resolved_path = re.sub(
                                r'\{([^}]+)\}',
                                lambda m: "1" if any(k in m.group(1).lower() for k in ("id", "num", "page", "count")) else "none" if "auth" in m.group(1).lower() else "admin" if "user" in m.group(1).lower() else "test",
                                op_path
                            )
                            full_url = f"{origin}/{resolved_path}"
                            params = op.get("parameter", {}).get("fields", {}).get("Parameter", [])
                            inputs = []
                            for p in params:
                                p_field = p.get("field")
                                if p_field and "{" + p_field + "}" not in op_path:
                                    inputs.append({"name": p_field, "type": "text", "value": "test"})

                            discovered_forms.append({
                                "action": full_url,
                                "method": m_type,
                                "inputs": inputs,
                                "source_url": schema_url,
                            })
        except Exception:
            pass
        return discovered_forms

    @classmethod
    def extract_and_parameterize_from_crawl_artifacts(
        cls,
        katana_jsonl_path: str,
        live_urls: List[str],
        active_headers: Optional[Dict[str, str]] = None,
        pre_extracted_forms: Optional[List[Dict[str, any]]] = None,
        dynamic_endpoints: Optional[List[str]] = None,
        app_scope_prefix: Optional[str] = None,
        target_host: Optional[str] = None,
    ) -> List[str]:
        """
        Extracts forms from katana output, pre-extracted SPA crawler forms, or dynamically fetches
        candidate endpoints to synthesize parameterized targets. Confined strictly to target scope.
        """
        if not target_host and app_scope_prefix:
            target_host = urllib.parse.urlparse(app_scope_prefix).netloc.split(":")[0].lower()
        elif not target_host and live_urls:
            target_host = urllib.parse.urlparse(live_urls[0]).netloc.split(":")[0].lower()

        def _is_url_in_scope(u_check: str) -> bool:
            if not u_check or not isinstance(u_check, str):
                return False
            try:
                p_u = urllib.parse.urlparse(u_check)
                h_u = p_u.netloc.split(":")[0].lower()
                if not h_u:
                    return False
                if target_host:
                    if h_u != target_host and not h_u.endswith("." + target_host):
                        return False
                if app_scope_prefix:
                    clean_prefix = app_scope_prefix.rstrip("/")
                    if not (u_check.startswith(clean_prefix) or (clean_prefix + "/").startswith(u_check)):
                        p_sc = urllib.parse.urlparse(app_scope_prefix)
                        is_api = p_u.netloc == p_sc.netloc and any(p_u.path.startswith(pfx) for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth"))
                        if not is_api:
                            return False
                return True
            except Exception:
                return False

        discovered_forms: List[Dict[str, any]] = []

        if pre_extracted_forms:
            discovered_forms.extend([f for f in pre_extracted_forms if _is_url_in_scope(f.get("source_url", ""))])

        katana_bare_endpoints: List[str] = []
        p = Path(katana_jsonl_path)
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            data = json.loads(line)
                            resp_body = data.get("response", {}).get("body", "")
                            req_endpoint = data.get("request", {}).get("endpoint", "") or data.get("endpoint", "")
                            if req_endpoint and _is_url_in_scope(req_endpoint):
                                if resp_body:
                                    forms = cls.extract_forms_from_html(resp_body, req_endpoint, allowed_host=target_host, allowed_prefix=app_scope_prefix)
                                    discovered_forms.extend(forms)
                                elif "?" not in req_endpoint:
                                    u_low = req_endpoint.lower()
                                    if not any(u_low.endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map")):
                                        if not any(k in u_low for k in ("logout", "logoff", "signout", "destroy", "invalidate", "exit")):
                                            if req_endpoint not in katana_bare_endpoints:
                                                katana_bare_endpoints.append(req_endpoint)
                        except Exception:
                            continue
            except Exception as err:
                logger.debug(f"Error reading katana artifact for forms: {err}")

        # Inspect dynamic endpoints and bare script endpoints that might contain unextracted forms
        existing_form_sources = {f.get("source_url") for f in discovered_forms if f.get("source_url")}
        unparsed_endpoints = [
            u for u in (dynamic_endpoints or []) + katana_bare_endpoints
            if u not in existing_form_sources
            and _is_url_in_scope(u)
            and not any(u.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2"))
            and not any(k in u.lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate", "exit"))
        ][:80]

        fallback_live = [
            u for u in live_urls
            if u not in existing_form_sources
            and _is_url_in_scope(u)
            and not any(u.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2"))
            and not any(k in u.lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate", "exit"))
        ][:30]

        candidate_urls = [u for u in list(dict.fromkeys(unparsed_endpoints + fallback_live)) if _is_url_in_scope(u)]

        if candidate_urls:
            req_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            if active_headers:
                req_headers.update(active_headers)

            def _fetch_page(u: str) -> Optional[Tuple[str, str]]:
                if not _is_url_in_scope(u):
                    return None
                if any(k in u.lower() for k in ("logout", "logoff", "signout", "destroy", "invalidate", "exit")):
                    return None
                try:
                    req = urllib.request.Request(u, headers=req_headers)
                    with urllib.request.urlopen(req, timeout=4) as resp:
                        final_url = resp.geturl() or u
                        if not _is_url_in_scope(final_url):
                            return None
                        final_url_low = final_url.lower()
                        if any(k in final_url_low for k in ("login", "signin", "auth", "session", "logout", "logoff")) and not any(k in u.lower() for k in ("login", "signin", "auth")):
                            return None
                        content_type = resp.headers.get("Content-Type", "")
                        if not content_type or "text/html" in content_type:
                            html_text = resp.read().decode("utf-8", errors="ignore")
                            return (final_url, html_text)
                except Exception:
                    return None
                return None

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
                fetch_results = list(executor.map(_fetch_page, candidate_urls))
                for res in fetch_results:
                    if res:
                        final_url, html_text = res
                        forms = cls.extract_forms_from_html(html_text, final_url, allowed_host=target_host, allowed_prefix=app_scope_prefix)
                        discovered_forms.extend(forms)

                        # Follow JavaScript client-side redirects (window.location, location.href)
                        js_redirects = re.findall(r'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\'\r\n]+)["\']', html_text, re.I)
                        for jr in js_redirects:
                            jr_clean = jr.strip()
                            if jr_clean and not jr_clean.startswith("javascript:"):
                                jr_url = urllib.parse.urljoin(final_url, jr_clean)
                                if jr_url not in candidate_urls and len(candidate_urls) < 140 and _is_url_in_scope(jr_url):
                                    candidate_urls.append(jr_url)

                        # Dynamic API Doc Ingestion (apidocjs / api_data.json)
                        if any(k in final_url.lower() for k in ("/doc", "/api-doc", "swagger", "openapi")):
                            api_forms = cls.ingest_apidocjs_schema(final_url, req_headers=req_headers, allowed_host=target_host, allowed_prefix=app_scope_prefix)
                            discovered_forms.extend(api_forms)

                        # Dynamic in-app route & sub-module exploration for candidate parameterized links
                        sub_links = re.findall(r'<a\s+href=["\']([a-zA-Z0-9_\-\./]+\?[a-zA-Z0-9_=&;%\-]+)["\']', html_text, re.I)
                        if sub_links:
                            base_dir = final_url.rsplit("/", 1)[0]
                            for sl in sub_links:
                                sl_clean = sl.replace("&amp;", "&")
                                sl_url = f"{base_dir}/{sl_clean}" if not sl_clean.startswith("http") else sl_clean
                                if sl_url not in candidate_urls and len(candidate_urls) < 140 and _is_url_in_scope(sl_url):
                                    candidate_urls.append(sl_url)

        cls._last_structured_requests = [
            r for r in cls.synthesize_structured_requests(discovered_forms)
            if _is_url_in_scope(r.get("url") or r.get("base_url") or "")
        ]
        cls._last_discovered_forms = list(discovered_forms)
        synthesized = [u for u in cls.synthesize_parameterized_urls(discovered_forms) if _is_url_in_scope(u)]

        # Ingest pre-existing parameterized URLs from crawl output (e.g. ?page=include.php, ?name=test)
        for u in (dynamic_endpoints or []) + live_urls:
            if "?" in u and "=" in u and _is_url_in_scope(u):
                if not any(u.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff")):
                    if u not in synthesized:
                        synthesized.append(u)

        return [u for u in synthesized if _is_url_in_scope(u)]
