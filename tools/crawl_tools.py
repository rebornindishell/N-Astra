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
        if parsed.scheme and parsed.netloc:
            origin_root = f"{parsed.scheme}://{parsed.netloc}/"
            if origin_root not in expanded_seeds:
                expanded_seeds.append(origin_root)

        path = parsed.path
        if path and path not in ("/", ""):
            dir_path = path.rsplit("/", 1)[0]
            if dir_path:
                base_dir_url = f"{parsed.scheme}://{parsed.netloc}{dir_path}/"
                index_url = f"{parsed.scheme}://{parsed.netloc}{dir_path}/index.php"
                if base_dir_url not in expanded_seeds:
                    expanded_seeds.append(base_dir_url)
                if index_url not in expanded_seeds:
                    expanded_seeds.append(index_url)
            else:
                index_url = f"{parsed.scheme}://{parsed.netloc}/index.php"
                if index_url not in expanded_seeds:
                    expanded_seeds.append(index_url)

        # Also auto-expand generic API specification and REST documentation seeds
        for api_cand in ("/openapi.json", "/swagger.json", "/api-docs", "/api/v1", "/api"):
            cand_url = f"{parsed.scheme}://{parsed.netloc}{api_cand}"
            if cand_url not in expanded_seeds:
                expanded_seeds.append(cand_url)

    if app_scope_prefix:
        expanded_seeds = [u for u in expanded_seeds if u.startswith(app_scope_prefix)] or list(urls)

    if headers and any(k.lower() in ("cookie", "authorization") for k in headers):
        from urllib.parse import urlparse
        def _is_login_path(u: str) -> bool:
            p_low = urlparse(u).path.lower()
            return any(p_low.endswith(s) for s in ("/login.php", "/login", "/signin", "/user_new.php", "/register"))
        def _is_session_destroy_path(u: str) -> bool:
            p_low = urlparse(u).path.lower()
            return any(s in p_low for s in ("logout", "logoff", "signout", "destroy", "invalidate", "exit"))
        filtered = [u for u in expanded_seeds if not _is_login_path(u) and not _is_session_destroy_path(u)]
        if filtered:
            expanded_seeds = filtered

    # Explicitly ensure no expanded seeds contain session-terminating endpoints regardless of auth header state
    from urllib.parse import urlparse
    expanded_seeds = [
        u for u in expanded_seeds
        if not any(s in urlparse(u).path.lower() for s in ("logout", "logoff", "signout", "destroy", "invalidate", "exit"))
    ]

    import re
    is_local_target = any(re.match(r"^https?://(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|localhost)", str(u)) for u in urls)
    crawl_concurrency = "6" if is_local_target else "20"

    logout_regex = r"(?i).*(?:ba_|_ba|admin_)?(?:logout|logoff|signout|exit|destroy|invalidate).*"

    stdin_data = "\n".join(expanded_seeds) + "\n"
    cmd = [
        config.katana_path,
        "-jsonl",
        "-silent",
        "-duc",
        "-d", str(max(depth, 3)),
        "-ct", "2m",
        "-concurrency", crawl_concurrency,
        "-fx",                     # Enable form, input & parameter extraction
        "-jc",                     # Enable endpoint parsing in JavaScript files
        "-xhr",                    # Extract dynamic XHR and Fetch requests
        "-fs", "fqdn",             # Restrict scope to full target FQDN
        "-cos", logout_regex,      # Strictly exclude logout URLs from crawling
        "-fr", logout_regex,
        "-fsu",                    # Filter similar URLs to prevent infinite pagination/calendar loops
        "-ef", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,mp4,mp3,wav,avi,mov,pdf,zip,tar,gz,docx,xlsx,pptx,dmg,iso",
    ]

    if headless:
        cmd.extend(["-hl", "-sc", "-nos"])

    import re
    if app_scope_prefix:
        from urllib.parse import urlparse
        p_sc = urlparse(app_scope_prefix)
        sc_path = p_sc.path.rstrip("/")
        if sc_path and sc_path not in ("/", ""):
            # Strictly confine Katana to the application directory (e.g. /dvwa/) OR common API paths on that host
            scope_regex = f"^{re.escape(p_sc.scheme)}://{re.escape(p_sc.netloc)}(?:{re.escape(sc_path)}/|/(?:api|rest|v[0-9]+|graphql|auth|static|assets|services)/).*"
            cmd.extend(["-cs", scope_regex])
        else:
            cmd.append("-pc")
    else:
        cmd.append("-pc")          # Only climb paths if no explicit subpath was targeted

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
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data, live_log_path=live_log_file, stream_output=True)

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
            source_url = req.get("source") or data.get("source") or ""
            method = req.get("method") or "GET"

            resp = data.get("response", {})
            status_code = resp.get("status_code")
            body = resp.get("body", "")

            if endpoint_url:
                if any(kw in endpoint_url.lower() for kw in ("logout", "logoff", "signout", "exit")):
                    continue
                # Strictly enforce in-scope root domain filtering to exclude external third-party anchors
                if root_domain and (endpoint_url.startswith("http://") or endpoint_url.startswith("https://")):
                    from urllib.parse import urlparse
                    p_ep_host = (urlparse(endpoint_url).hostname or "").lower()
                    rd_clean = root_domain.strip().lower()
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
                item = EndpointItem(
                    url=endpoint_url,
                    source_url=source_url,
                    method=str(method),
                    status_code=status_code,
                )
                endpoint_items.append(item)
                if body:
                    endpoint_bodies[endpoint_url] = body

            # Mine embedded API paths, verbs, and payload contracts from JavaScript or embedded scripts
            if body and isinstance(body, str) and endpoint_url:
                from urllib.parse import urlparse, urljoin
                p_base = urlparse(endpoint_url)
                base_origin = f"{p_base.scheme}://{p_base.netloc}"

                # Trigger AST parsing if JavaScript file or response with client logic
                is_js_asset = endpoint_url.lower().endswith(".js") or ".js?" in endpoint_url.lower()
                has_script_logic = any(kw in body for kw in ("axios", "fetch(", "$stateProvider", "templateUrl", "/api/", "/rest/", "function"))
                if is_js_asset or has_script_logic:
                    try:
                        ast_res = ast_extractor.parse_code(body, source_url=endpoint_url)
                        for ep in ast_res.endpoints:
                            full_api_url = ep.path if ep.path.startswith("http") else urljoin(base_origin, ep.path)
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

                # HTML Form parameter synthesis and dropdown option expansion
                if "<form" in body.lower():
                    try:
                        from core.form_synthesizer import FormSynthesizer
                        import urllib.parse
                        forms = FormSynthesizer.extract_forms_from_html(body, endpoint_url)
                        if forms:
                            synth_urls = FormSynthesizer.synthesize_parameterized_urls(forms, include_canary_probes=True)
                            for s_url in synth_urls:
                                if app_scope_prefix and not s_url.startswith(app_scope_prefix):
                                    continue
                                if not any(e.url == s_url for e in endpoint_items):
                                    endpoint_items.append(EndpointItem(
                                        url=s_url,
                                        source_url=endpoint_url,
                                        method="GET",
                                        parameters=list(urllib.parse.parse_qs(urllib.parse.urlparse(s_url).query).keys()),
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
            # Ignore multiline body fragments or non-JSON output silently
            continue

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
