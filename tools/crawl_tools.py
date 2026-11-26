import json
import logging
import re
from typing import List, Optional, Dict, Any
from config import config
from models.endpoint import EndpointItem, CrawlResult
from models.observation import EndpointObservation
from services.command_runner import run_command_safe
from core.js_ast_extractor import JSASTExtractor

logger = logging.getLogger("ai_asset_discovery.tools.crawl_tools")


def sanitize_pseudo_script_path(u: str) -> str:
    """
    Strips crawler resolution traps where relative links were joined against
    script basenames or root index routes:
    e.g. http://host:8091/index.php/vulnerabilities/sqli/ -> http://host:8091/vulnerabilities/sqli/
    e.g. http://host:8098/index/sqli1 -> http://host:8098/sqli1
    e.g. http://host/default.aspx/admin -> http://host/admin
    """
    if not u or "://" not in u:
        return u
    try:
        import urllib.parse
        p = urllib.parse.urlparse(u)
        if p.path:
            cleaned_path = re.sub(
                r"^/(?:index\.php|default\.aspx|index\.html|index)/(?=[a-zA-Z0-9_\-])",
                "/",
                p.path,
                flags=re.IGNORECASE,
            )
            if cleaned_path != p.path:
                return urllib.parse.urlunparse(p._replace(path=cleaned_path))
    except Exception:
        pass
    return u


def crawl_endpoints_raw(
    urls: List[str],
    depth: int = 2,
    root_domain: str = "",
    proxy: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 300,
    app_scope_prefix: Optional[str] = None,
    headless: bool = False,
) -> CrawlResult:
    """
    Run Katana web crawling against seed URLs and return typed CrawlResult.
    Features automated path climbing, JavaScript endpoint mining, form extraction,
    headless browser execution for SPAs, and authenticated session header injection.
    Resolves binary executable strictly via PATH (shutil.which).
    """
    if not urls:
        return CrawlResult(root_domain=root_domain, total_seeds_crawled=0, endpoints=[])

    # 1. Expand seed URLs: include origin root, parent directories and index files
    expanded_seeds = list(urls)
    for u in urls:
        from urllib.parse import urlparse
        parsed = urlparse(u)
        path = parsed.path

        if parsed.scheme and parsed.netloc:
            # Only add origin root if not constrained by a sub-path app_scope_prefix
            if not (app_scope_prefix and not app_scope_prefix.rstrip("/").endswith(parsed.netloc)):
                origin_root = f"{parsed.scheme}://{parsed.netloc}/"
                if origin_root not in expanded_seeds:
                    expanded_seeds.append(origin_root)

        if path and path not in ("/", ""):
            dir_path = path.rsplit("/", 1)[0]
            if dir_path:
                base_dir_url = f"{parsed.scheme}://{parsed.netloc}{dir_path}/"
                if base_dir_url not in expanded_seeds:
                    expanded_seeds.append(base_dir_url)
            else:
                origin_root = f"{parsed.scheme}://{parsed.netloc}/"
                if origin_root not in expanded_seeds:
                    expanded_seeds.append(origin_root)

        # Also auto-expand generic API specification and REST documentation seeds
        for api_cand in ("/openapi.json", "/swagger.json", "/api-docs", "/api/v1", "/api"):
            cand_url = f"{parsed.scheme}://{parsed.netloc}{api_cand}"
            if cand_url not in expanded_seeds:
                expanded_seeds.append(cand_url)
            if path and path not in ("/", ""):
                sub_cand_url = f"{parsed.scheme}://{parsed.netloc}{path.rstrip('/')}{api_cand}"
                if sub_cand_url not in expanded_seeds:
                    expanded_seeds.append(sub_cand_url)

    if app_scope_prefix:
        expanded_seeds = [u for u in expanded_seeds if u.startswith(app_scope_prefix)] or list(urls)

    # Strictly filter out session-terminating endpoints so the active crawl session is not invalidated
    from urllib.parse import urlparse
    def _is_session_destroy_path(u: str) -> bool:
        p_low = urlparse(u).path.lower()
        return any(s in p_low for s in ("logout", "logoff", "signout", "destroy", "invalidate", "exit"))

    expanded_seeds = [u for u in expanded_seeds if not _is_session_destroy_path(u)]

    import re
    is_local_target = any(re.match(r"^https?://(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|localhost)", str(u)) for u in urls)
    crawl_concurrency = "6" if is_local_target else "20"

    logout_regex = r"(?i).*(?:ba_|_ba|admin_)?(?:logout|logoff|signout|exit|destroy|invalidate).*"
    # Exclude script/asset combo loaders and recursive concatenation loops (e.g., Liferay AUI, YUI, Webpack chunk loops)
    combo_loop_regex = r"(?i).*(?:/combo\?|aui-min\.js&|frontend-js-aui-web|frontend-js-web|/combo/|&/o/|load_balancer_status).*"
    out_of_scope_regex = f"{logout_regex}|{combo_loop_regex}"

    stdin_data = "\n".join(expanded_seeds) + "\n"
    cmd = [
        config.katana_path,
        "-jsonl",
        "-silent",
        "-d", str(min(max(depth, 2), 3)),
        "-timeout", "15",
        "-crawl-duration", "10m",
        "-concurrency", crawl_concurrency,
        "-fx",                     # Enable form, input & parameter extraction
        "-jc",                     # Enable endpoint parsing in JavaScript files
        "-xhr",                    # Extract dynamic XHR and Fetch requests
        "-fs", "fqdn",             # Restrict scope to full target FQDN
        "-cos", out_of_scope_regex, # Strictly exclude logout and asset combo loops
        "-fr", out_of_scope_regex,
        "-fsu",                    # Filter similar URLs to prevent infinite pagination/calendar loops
        "-iqp",                    # Ignore query params on identical paths to kill combo loader accumulation
        "-ef", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,mp4,mp3,wav,avi,mov,pdf,zip,tar,gz,docx,xlsx,pptx,dmg,iso,map",
    ]

    if headless:
        cmd.extend(["-hl", "-sc", "-nos"])

    import re
    from urllib.parse import urlparse
    first_seed = expanded_seeds[0] if expanded_seeds else ""
    p_ref = urlparse(app_scope_prefix if app_scope_prefix else first_seed)
    ref_netloc = p_ref.netloc

    if app_scope_prefix:
        sc_path = p_ref.path.rstrip("/")
        if sc_path and sc_path not in ("/", ""):
            # Strictly confine Katana to the application directory (e.g. /dvwa/) OR common API paths on that host
            scope_regex = f"^https?://{re.escape(ref_netloc)}(?:{re.escape(sc_path)}/|/(?:api|rest|v[0-9]+|graphql|auth|static|assets|services)/).*"
            cmd.extend(["-cs", scope_regex])
        else:
            scope_regex = f"^https?://{re.escape(ref_netloc)}/.*"
            cmd.extend(["-cs", scope_regex, "-pc"])
    elif ref_netloc:
        scope_regex = f"^https?://{re.escape(ref_netloc)}/.*"
        cmd.extend(["-cs", scope_regex, "-pc"])
    else:
        cmd.append("-pc")

    from services.command_runner import get_system_resolvers_file
    res_file = get_system_resolvers_file()
    if res_file:
        cmd.extend(["-r", res_file])

    if headers:
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

    effective_proxy = proxy or config.proxy
    if effective_proxy:
        proxy_url = str(effective_proxy).strip()
        if not (proxy_url.startswith("http://") or proxy_url.startswith("https://") or proxy_url.startswith("socks5://")):
            proxy_url = f"http://{proxy_url}"
        cmd.extend(["-proxy", proxy_url])
        logger.info(f"Katana routing traffic through proxy: {proxy_url}")

    effective_timeout = max(timeout, int(len(expanded_seeds) * 45) + 120)
    live_log_file = str((config.output_dir / root_domain / "live_scanners.log") if root_domain else (config.output_dir / "live_scanners.log"))
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data, live_log_path=live_log_file, stream_output=False)

    if not result.is_success and not result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"katana crawling failed: {err_detail}")
        return CrawlResult(
            root_domain=root_domain,
            total_seeds_crawled=len(urls),
            endpoints=[],
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )
    elif not result.is_success and result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.warning(f"katana crawling finished with warning/timeout ({err_detail}); parsing recovered partial output.")

    # Save raw artifact
    if root_domain and result.stdout:
        try:
            from pathlib import Path
            raw_dir = config.output_dir / root_domain / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "katana.jsonl").write_text(result.stdout, encoding="utf-8")
        except Exception:
            pass

    endpoint_items: List[EndpointItem] = []
    endpoint_bodies: Dict[str, str] = {}
    discovered_secrets: List[Dict[str, Any]] = []
    discovered_flags: List[Dict[str, Any]] = []
    ast_extractor = JSASTExtractor()

    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            req = data.get("request", {})
            endpoint_url = req.get("endpoint") or data.get("endpoint") or data.get("url") or ""
            endpoint_url = sanitize_pseudo_script_path(endpoint_url)
            source_url = req.get("source") or data.get("source") or ""
            method = str(req.get("method") or "GET").upper()
            req_body_raw = req.get("body") or data.get("body") or ""
            req_headers = req.get("headers") or {}

            resp = data.get("response", {})
            status_code = resp.get("status_code")
            body = resp.get("body", "")

            if endpoint_url:
                # Discard pathological crawler loops (> 512 chars, excessive query delimiters, or combo loaders)
                if (
                    len(endpoint_url) > 512
                    or endpoint_url.count("&/o/") > 1
                    or endpoint_url.count("aui-min.js") > 1
                    or endpoint_url.count("&") > 15
                    or any(loop_token in endpoint_url for loop_token in ("/combo?", "aui-min.js&", "/combo/", "&/o/"))
                ):
                    continue

                if any(kw in endpoint_url.lower() for kw in ("logout", "logoff", "signout", "exit")):
                    continue
                # Strictly enforce in-scope root domain filtering to exclude external third-party anchors
                if root_domain and (endpoint_url.startswith("http://") or endpoint_url.startswith("https://")):
                    from urllib.parse import urlparse
                    p_ep_host = (urlparse(endpoint_url).hostname or "").lower()
                    rd_clean = root_domain.strip().lower()
                    if "/" in rd_clean:
                        rd_clean = rd_clean.split("/")[0]
                    if ":" in rd_clean:
                        rd_clean = rd_clean.split(":")[0]
                    if p_ep_host and not (p_ep_host == rd_clean or p_ep_host.endswith("." + rd_clean)):
                        continue
                if app_scope_prefix and not endpoint_url.startswith(app_scope_prefix):
                    from urllib.parse import urlparse
                    p_ep = urlparse(endpoint_url)
                    p_sc = urlparse(app_scope_prefix)
                    is_api = p_ep.netloc == p_sc.netloc and any(p_ep.path.startswith(pfx) for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth"))
                    if not is_api:
                        continue

                # Parse parameters and bodies from Katana request data
                import urllib.parse
                req_body_dict: Dict[str, Any] = {}
                body_params: List[str] = []
                if req_body_raw and isinstance(req_body_raw, str):
                    trimmed_body = req_body_raw.strip()
                    if (trimmed_body.startswith("{") and trimmed_body.endswith("}")) or (trimmed_body.startswith("[") and trimmed_body.endswith("]")):
                        try:
                            p_json = json.loads(trimmed_body)
                            if isinstance(p_json, dict):
                                req_body_dict = p_json
                                body_params = list(p_json.keys())
                        except Exception:
                            pass
                    elif "=" in trimmed_body:
                        try:
                            qs = urllib.parse.parse_qs(trimmed_body)
                            req_body_dict = {k: v[0] if len(v) == 1 else v for k, v in qs.items()}
                            body_params = list(qs.keys())
                        except Exception:
                            pass

                query_params = list(urllib.parse.parse_qs(urllib.parse.urlparse(endpoint_url).query).keys())
                combined_params = list(dict.fromkeys(query_params + body_params))

                header_list = []
                if isinstance(req_headers, dict):
                    header_list = [f"{k}: {v}" for k, v in req_headers.items()]
                elif isinstance(req_headers, list):
                    header_list = [str(h) for h in req_headers]

                item = EndpointItem(
                    url=endpoint_url,
                    source_url=source_url,
                    method=str(method),
                    status_code=status_code,
                    parameters=combined_params,
                    headers=header_list,
                    request_body=req_body_dict,
                    parameter_locations={
                        "query": query_params,
                        "path": [],
                        "header": [],
                        "body": body_params,
                    },
                )
                static_asset_exts = (
                    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                    ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip"
                )
                ep_path_clean = urllib.parse.urlparse(endpoint_url).path.lower()
                if not any(ep_path_clean.endswith(ext) for ext in static_asset_exts):
                    endpoint_items.append(item)
                if body:
                    endpoint_bodies[endpoint_url] = body

            # Mine embedded API paths, verbs, and payload contracts from JavaScript or embedded scripts
            is_js_asset = endpoint_url.lower().endswith(".js") or ".js?" in endpoint_url.lower()
            if is_js_asset and (not body or len(body) < 50):
                try:
                    import urllib.request
                    js_req = urllib.request.Request(endpoint_url, headers=headers or {"User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(js_req, timeout=8) as js_resp:
                        if js_resp.status == 200:
                            body = js_resp.read(2 * 1024 * 1024).decode("utf-8", errors="ignore")
                            endpoint_bodies[endpoint_url] = body
                except Exception as js_fetch_err:
                    logger.debug(f"JS fetch notice for {endpoint_url}: {js_fetch_err}")

            if body and isinstance(body, str) and endpoint_url:
                from urllib.parse import urlparse, urljoin
                p_base = urlparse(endpoint_url)
                base_origin = f"{p_base.scheme}://{p_base.netloc}"

                # Trigger AST parsing if JavaScript file or response with client logic
                has_script_logic = any(kw in body for kw in ("axios", "fetch(", "$stateProvider", "templateUrl", "/api/", "/rest/", "function"))
                if is_js_asset or has_script_logic:
                    try:
                        ast_res = ast_extractor.parse_code(body, source_url=endpoint_url)
                        for ep in ast_res.endpoints:
                            full_api_url = ep.path if ep.path.startswith("http") else urljoin(base_origin, ep.path)
                            full_api_url = sanitize_pseudo_script_path(full_api_url)
                            if app_scope_prefix and not full_api_url.startswith(app_scope_prefix):
                                p_ep = urlparse(full_api_url)
                                p_sc = urlparse(app_scope_prefix)
                                is_api = p_ep.netloc == p_sc.netloc and any(p_ep.path.startswith(pfx) for pfx in ("/api", "/rest", "/graphql", "/v1", "/v2", "/auth"))
                                if not is_api:
                                    continue

                            existing = next((e for e in endpoint_items if e.url == full_api_url and e.method == ep.method), None)
                            if not existing:
                                endpoint_items.append(EndpointItem(
                                    url=full_api_url,
                                    source_url=endpoint_url,
                                    method=ep.method,
                                    status_code=None,
                                    parameters=ep.parameters,
                                    headers=ep.headers,
                                    request_body=ep.request_body,
                                    category=ep.category,
                                    is_bola_candidate=ep.is_bola_candidate,
                                ))
                            elif ep.request_body and not existing.request_body:
                                existing.request_body = ep.request_body
                                existing.is_bola_candidate = existing.is_bola_candidate or ep.is_bola_candidate

                        for s in ast_res.secrets:
                            s_dict = s.model_dump()
                            if s_dict not in discovered_secrets:
                                discovered_secrets.append(s_dict)

                        for f in ast_res.flags:
                            f_dict = f.model_dump()
                            if f_dict not in discovered_flags:
                                discovered_flags.append(f_dict)
                    except Exception as ast_err:
                        logger.debug(f"AST extraction notice for {endpoint_url}: {ast_err}")

                # General regex fallback for arbitrary URI paths
                found_apis = re.findall(r'["\'](/(?:api|rest|v[0-9]+|graphql)/[a-zA-Z0-9_\-/\?=&]+)["\']', body)
                for api_path in set(found_apis):
                    full_api_url = f"{base_origin}{api_path}"
                    if not any(e.url == full_api_url for e in endpoint_items):
                        endpoint_items.append(EndpointItem(
                            url=full_api_url,
                            source_url=endpoint_url,
                            method="GET",
                            status_code=None,
                        ))

                # HTML Navigation Link Extraction from crawled response bodies
                # Captures standard anchors (<a>), image-map area links (<area>), frames, and data-urls
                # that binary crawlers (e.g. Katana) omit from stdout streams
                if any(tag in body.lower() for tag in ("<html", "<body", "<area", "<map", "<a ")):
                    html_links = re.findall(r'<(?:a|area|frame|iframe)\s+[^>]*?href=["\']([^"\'#][^"\']*)["\']', body, re.IGNORECASE)
                    for raw_link in set(html_links):
                        raw_link_clean = raw_link.strip()
                        if any(raw_link_clean.lower().startswith(pfx) for pfx in ("javascript:", "mailto:", "tel:", "data:", "#")):
                            continue
                        full_nav_url = raw_link_clean if raw_link_clean.startswith("http") else urljoin(endpoint_url, raw_link_clean)
                        full_nav_url = sanitize_pseudo_script_path(full_nav_url)
                        p_nav = urlparse(full_nav_url)
                        if root_domain:
                            rd_clean = root_domain.strip().lower().split("/")[0].split(":")[0]
                            p_nav_host = (p_nav.hostname or "").lower()
                            if p_nav_host and not (p_nav_host == rd_clean or p_nav_host.endswith("." + rd_clean)):
                                continue
                        nav_path_clean = p_nav.path.lower()
                        if not any(nav_path_clean.endswith(ext) for ext in static_asset_exts) and not any(kw in nav_path_clean for kw in ("logout", "logoff", "signout", "exit")):
                            existing = next((e for e in endpoint_items if e.url == full_nav_url), None)
                            if not existing:
                                q_params = list(urllib.parse.parse_qs(p_nav.query).keys())
                                endpoint_items.append(EndpointItem(
                                    url=full_nav_url,
                                    source_url=endpoint_url,
                                    method="GET",
                                    status_code=None,
                                    parameters=q_params,
                                    headers=[],
                                    request_body={},
                                    parameter_locations={"query": q_params, "path": [], "header": [], "body": []},
                                ))

                # HTML Form parameter synthesis and dropdown option expansion
                if "<form" in body.lower():
                    try:
                        from core.form_synthesizer import FormSynthesizer
                        import urllib.parse
                        forms = FormSynthesizer.extract_forms_from_html(body, endpoint_url)
                        if forms:
                            # 1. Synthesize structured HTTP requests (POST bodies, multi-part, and GET queries)
                            structured_requests = FormSynthesizer.synthesize_structured_requests(forms)
                            for req_dict in structured_requests:
                                req_m = req_dict.get("method", "GET").upper()
                                req_u = req_dict.get("url") or req_dict.get("base_url")
                                if not req_u:
                                    continue
                                if app_scope_prefix and not req_u.startswith(app_scope_prefix):
                                    continue

                                p_pairs = req_dict.get("params", [])
                                p_names = [p[0] for p in p_pairs if p and len(p) >= 1]
                                h_dict = req_dict.get("headers", {})
                                h_list = [f"{k}: {v}" for k, v in h_dict.items()]

                                if req_m in ("POST", "PUT", "PATCH"):
                                    b_dict = {p[0]: p[1] for p in p_pairs if len(p) >= 2}
                                    existing = next((e for e in endpoint_items if e.url == req_u and e.method == req_m), None)
                                    if not existing:
                                        endpoint_items.append(EndpointItem(
                                            url=req_u,
                                            source_url=endpoint_url,
                                            method=req_m,
                                            parameters=p_names,
                                            headers=h_list,
                                            request_body=b_dict,
                                            parameter_locations={
                                                "query": [],
                                                "path": [],
                                                "header": [],
                                                "body": p_names,
                                            },
                                        ))
                                    elif not existing.request_body and b_dict:
                                        existing.request_body = b_dict
                                        existing.parameters = list(dict.fromkeys(existing.parameters + p_names))
                                        if "body" in existing.parameter_locations:
                                            existing.parameter_locations["body"] = list(dict.fromkeys(existing.parameter_locations["body"] + p_names))
                                else:
                                    q_params = list(urllib.parse.parse_qs(urllib.parse.urlparse(req_u).query).keys())
                                    if not any(e.url == req_u and e.method == "GET" for e in endpoint_items):
                                        endpoint_items.append(EndpointItem(
                                            url=req_u,
                                            source_url=endpoint_url,
                                            method="GET",
                                            parameters=q_params,
                                            parameter_locations={
                                                "query": q_params,
                                                "path": [],
                                                "header": [],
                                                "body": [],
                                            },
                                        ))

                            # 2. Synthesize parameterized GET URLs for option permutations
                            get_forms = [f for f in forms if f.get("method", "GET").upper() == "GET"]
                            if get_forms:
                                synth_urls = FormSynthesizer.synthesize_parameterized_urls(get_forms, include_canary_probes=True)
                                for s_url in synth_urls:
                                    if app_scope_prefix and not s_url.startswith(app_scope_prefix):
                                        continue
                                    if not any(e.url == s_url for e in endpoint_items):
                                        q_keys = list(urllib.parse.parse_qs(urllib.parse.urlparse(s_url).query).keys())
                                        endpoint_items.append(EndpointItem(
                                            url=s_url,
                                            source_url=endpoint_url,
                                            method="GET",
                                            parameters=q_keys,
                                            parameter_locations={
                                                "query": q_keys,
                                                "path": [],
                                                "header": [],
                                                "body": [],
                                            },
                                        ))

                            # Enumerate select dropdown options that trigger server-side redirects (e.g. bWAPP portal.php)
                            for f in forms:
                                select_inputs = [inp for inp in f.get("inputs", []) if inp.get("type") == "select" and inp.get("options")]
                                if select_inputs and headers and any(k.lower() in ("cookie", "authorization") for k in headers):
                                    action = f.get("action", "") or "#"
                                    target_post_url = urllib.parse.urljoin(endpoint_url, action) if action != "#" else endpoint_url
                                    if app_scope_prefix and not target_post_url.startswith(app_scope_prefix):
                                        continue
                                    try:
                                        import requests
                                        s_probe = requests.Session()
                                        if effective_proxy:
                                            s_probe.proxies = {"http": effective_proxy, "https": effective_proxy}
                                        for h_k, h_v in headers.items():
                                            s_probe.headers[h_k] = h_v

                                        for sel in select_inputs:
                                            s_name = sel.get("name")
                                            for opt_v in sel.get("options", [])[:60]:
                                                if opt_v and str(opt_v) != "0":
                                                    try:
                                                        probe_data = {s_name: str(opt_v), "form": "submit"}
                                                        for h_inp in f.get("inputs", []):
                                                            if h_inp.get("type") == "hidden" and h_inp.get("name"):
                                                                probe_data[h_inp["name"]] = h_inp.get("value", "")
                                                        r_probe = s_probe.post(target_post_url, data=probe_data, allow_redirects=False, timeout=3)
                                                        loc = r_probe.headers.get("Location")
                                                        if loc:
                                                            resolved_u = urllib.parse.urljoin(target_post_url, loc)
                                                            if not any(e.url == resolved_u for e in endpoint_items):
                                                                target_body = ""
                                                                try:
                                                                    r_get = s_probe.get(resolved_u, timeout=4)
                                                                    target_body = r_get.text or ""
                                                                    status_code = r_get.status_code
                                                                except Exception:
                                                                    status_code = r_probe.status_code

                                                                endpoint_items.append(EndpointItem(
                                                                    url=resolved_u,
                                                                    source_url=endpoint_url,
                                                                    method="GET",
                                                                    status_code=status_code,
                                                                ))
                                                                if target_body:
                                                                    endpoint_bodies[resolved_u] = target_body
                                                                    if "<form" in target_body.lower():
                                                                        try:
                                                                            sub_forms = FormSynthesizer.extract_forms_from_html(target_body, resolved_u)
                                                                            if sub_forms:
                                                                                sub_synths = FormSynthesizer.synthesize_parameterized_urls(sub_forms, include_canary_probes=True)
                                                                                for s_sub in sub_synths:
                                                                                    if app_scope_prefix and not s_sub.startswith(app_scope_prefix):
                                                                                        continue
                                                                                    if not any(e.url == s_sub for e in endpoint_items):
                                                                                        endpoint_items.append(EndpointItem(
                                                                                            url=s_sub,
                                                                                            source_url=resolved_u,
                                                                                            method="GET",
                                                                                            parameters=list(urllib.parse.parse_qs(urllib.parse.urlparse(s_sub).query).keys()),
                                                                                        ))
                                                                        except Exception as sf_err:
                                                                            logger.debug(f"Sub-form extraction notice for {resolved_u}: {sf_err}")
                                                    except Exception:
                                                        continue
                                    except Exception as s_err:
                                        logger.debug(f"Select redirect probe notice: {s_err}")
                    except Exception as form_err:
                        logger.debug(f"Form parsing notice for {endpoint_url}: {form_err}")
        except json.JSONDecodeError:
            continue

    # Proactively inspect seed URLs for client-side SPA script tags (Angular/React/Vue/Juice Shop)
    for s_url in expanded_seeds[:5]:
        try:
            import urllib.request
            from urllib.parse import urljoin, urlparse
            h_req = urllib.request.Request(s_url, headers=headers or {"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(h_req, timeout=5) as s_resp:
                root_html = s_resp.read(512 * 1024).decode("utf-8", errors="ignore")
            # Extract script tags
            script_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', root_html, re.I)
            p_s = urlparse(s_url)
            base_origin = f"{p_s.scheme}://{p_s.netloc}"
            for sc in script_srcs:
                # Skip Liferay/YUI combo scripts from AST inspection recursion
                if any(combo_t in sc for combo_t in ("/combo?", "aui-min.js&", "/combo/", "&/o/")):
                    continue
                full_js_url = urljoin(s_url, sc)
                p_js = urlparse(full_js_url)
                if p_js.netloc == p_s.netloc and not any(e.url == full_js_url for e in endpoint_items):
                    endpoint_items.append(EndpointItem(url=full_js_url, source_url=s_url, method="GET", status_code=200))
                    try:
                        with urllib.request.urlopen(urllib.request.Request(full_js_url, headers=headers or {"User-Agent": "Mozilla/5.0"}), timeout=8) as j_r:
                            js_code = j_r.read(2 * 1024 * 1024).decode("utf-8", errors="ignore")
                            endpoint_bodies[full_js_url] = js_code
                            ast_res = ast_extractor.parse_code(js_code, source_url=full_js_url)
                            for ep in ast_res.endpoints:
                                full_api_url = ep.path if ep.path.startswith("http") else urljoin(base_origin, ep.path)
                                if not any(e.url == full_api_url and e.method == ep.method for e in endpoint_items):
                                    endpoint_items.append(EndpointItem(
                                        url=full_api_url,
                                        source_url=full_js_url,
                                        method=ep.method,
                                        status_code=None,
                                        parameters=ep.parameters,
                                        headers=ep.headers,
                                        request_body=ep.request_body,
                                        category=ep.category,
                                        is_bola_candidate=ep.is_bola_candidate,
                                    ))
                            # Enhanced ES Module & Template Literal route extraction (detects backticks, quotes, and ${...} interpolations)
                            found_apis = set()
                            # 1. Standard quoted and backtick string literals
                            for m_path in re.findall(r'[`"\'\(\,\s](/(?:api|rest|v[0-9]+|graphql)/[a-zA-Z0-9_\-/\?=&]+)[`"\'\)\,\s\$\{]', js_code):
                                found_apis.add(m_path)
                            # 2. Template strings with host variables (e.g. `${this.hostServer}/rest/products/search?q=${e}`)
                            for tr in re.findall(r'(?:this\.hostServer|this\.host|L\$\.hostServer|window\.origin|baseUrl)?(/(?:rest|api|v[0-9]+)/[^\`"\'\s\)]+)', js_code):
                                clean_tr = re.sub(r'\$\{[a-zA-Z0-9_]+\}', lambda m: 'test' if 'q=' in tr or 'search' in tr else '1', tr)
                                clean_tr = clean_tr.split('`')[0].split('"')[0].split("'")[0]
                                if clean_tr and "/" in clean_tr:
                                    found_apis.add(clean_tr)

                            for api_path in found_apis:
                                full_api_url = f"{base_origin}{api_path}"
                                if not any(e.url == full_api_url for e in endpoint_items):
                                    endpoint_items.append(EndpointItem(url=full_api_url, source_url=full_js_url, method="GET", status_code=None))
                    except Exception as s_err:
                        logger.debug(f"Direct script inspection notice for {full_js_url}: {s_err}")
        except Exception as seed_err:
            logger.debug(f"Seed SPA inspection notice for {s_url}: {seed_err}")

    # Update katana.jsonl artifact with all discovered AST, synthesized form, and dropdown endpoints
    if root_domain and endpoint_items:
        try:
            from pathlib import Path
            raw_dir = config.output_dir / root_domain / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            k_file = raw_dir / "katana.jsonl"
            existing_urls = set()
            if k_file.exists():
                with open(k_file, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                kd = json.loads(line)
                                u = kd.get("request", {}).get("endpoint") or kd.get("response", {}).get("url")
                                if u:
                                    existing_urls.add(u)
                            except Exception:
                                pass
            new_lines = []
            for ep in endpoint_items:
                if ep.url and ep.url not in existing_urls:
                    existing_urls.add(ep.url)
                    record = {
                        "timestamp": "",
                        "request": {
                            "method": ep.method or "GET",
                            "endpoint": ep.url,
                        },
                        "response": {
                            "status_code": ep.status_code or 200,
                            "url": ep.url,
                            "body": endpoint_bodies.get(ep.url, ""),
                        }
                    }
                    new_lines.append(json.dumps(record))
            if new_lines:
                with open(k_file, "a", encoding="utf-8") as kf:
                    for nl in new_lines:
                        kf.write(nl + "\n")
        except Exception as k_write_err:
            logger.debug(f"Error persisting endpoints to katana.jsonl: {k_write_err}")

    logger.info(f"katana discovered {len(endpoint_items)} endpoints across {len(urls)} seed URLs")

    return CrawlResult(
        root_domain=root_domain,
        total_seeds_crawled=len(urls),
        endpoints=endpoint_items,
        secrets=discovered_secrets,
        flags=discovered_flags,
        duration_seconds=result.duration_seconds,
    )


def crawl_endpoints(urls_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs Katana web crawling against seed URLs.
    
    Args:
        urls_json: JSON array or newline-separated seed URLs.
        root_domain: Root target domain.
        
    Returns:
        JSON string containing the structured CrawlResult.
    """
    urls: List[str] = []
    try:
        parsed = json.loads(urls_json)
        if isinstance(parsed, list):
            urls = [str(x) for x in parsed]
        else:
            urls = [s.strip() for s in str(urls_json).splitlines() if s.strip()]
    except Exception:
        urls = [s.strip() for s in str(urls_json).splitlines() if s.strip()]

    res = crawl_endpoints_raw(urls, root_domain=root_domain)
    return res.model_dump_json()
