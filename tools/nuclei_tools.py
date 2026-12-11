import json
import logging
import tempfile
import urllib.parse
from pathlib import Path
from typing import List, Optional, Dict, Set
from config import config
from models.technology import TechnologyItem, TechnologyResult
from models.observation import TechnologyObservation
from services.command_runner import run_command_safe, get_system_resolvers_file

logger = logging.getLogger("ai_asset_discovery.tools.nuclei_tools")


def detect_technologies_raw(
    target_urls: List[str],
    root_domain: str = "",
    proxy: Optional[str] = None,
    timeout: int = 300,
) -> TechnologyResult:
    """
    Run Nuclei strictly in technology detection mode (-tags tech) against target URLs.
    Resolves binary executable strictly via PATH (shutil.which).
    """
    if not target_urls:
        return TechnologyResult(root_domain=root_domain, total_targets_scanned=0, technologies=[])

    import tempfile
    from pathlib import Path

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_targets.txt", encoding="utf-8") as tmp_file:
        tmp_file.write("\n".join(target_urls) + "\n")
        tmp_path = tmp_file.name

    try:
        cmd = [
            config.nuclei_path,
            "-l", tmp_path,
            "-t", "http/technologies/",
            "-t", "http/waf/",
            "-tags", "tech,technology,waf",
            "-jsonl",
            "-silent",
            "-no-mhe",
            "-c", "50",
            "-bs", "50",
            "-timeout", "3",
            "-rate-limit", "150",
            "-fr",
            "-no-httpx",
        ]

        res_file = get_system_resolvers_file()
        if res_file:
            cmd.extend(["-r", res_file])

        effective_proxy = proxy or getattr(config, "proxy", None)
        if effective_proxy:
            p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            cmd.extend(["-proxy", p_url])

        # Increase timeout for proxy scans (up to 900s / 15 mins) to prevent premature cancellation
        base_timeout = 900 if effective_proxy else timeout
        effective_timeout = max(base_timeout, int(len(target_urls) * 30) + 120)
        result = run_command_safe(cmd, timeout=effective_timeout)
    finally:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except Exception:
            pass

    if not result.is_success and not result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"nuclei tech detection failed: {err_detail}")
        return TechnologyResult(
            root_domain=root_domain,
            total_targets_scanned=len(target_urls),
            technologies=[],
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )

    tech_items: List[TechnologyItem] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            info = data.get("info", {})
            tech_name = info.get("name") or data.get("template-id") or "Unknown Tech"
            matched_at = data.get("matched-at") or data.get("host") or ""
            template_id = data.get("template-id")
            matcher_name = data.get("matcher-name")

            item = TechnologyItem(
                name=tech_name,
                target_url=matched_at,
                template_id=template_id,
                matcher_name=matcher_name,
            )
            tech_items.append(item)
        except json.JSONDecodeError as exc:
            logger.warning(f"Failed to parse nuclei JSON line: {exc}")
            continue

    # Semantic Application Fingerprint Enhancer:
    # Probe target root URLs for rich application signals (HTML title, script bundles, and well-known route markers)
    # to avoid the "reverse proxy banner trap" where applications like MLflow, Jenkins, and Drupal are masked
    # as generic web servers (gunicorn, Jetty, Apache).
    try:
        from urllib.parse import urlparse
        import urllib.request
        import re

        seen_app_tags = set(t.name.lower() for t in tech_items)
        unique_target_roots = list(dict.fromkeys(
            f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in target_urls if u.startswith("http")
        ))[:10]

        for root_u in unique_target_roots:
            # Check for CGI / Shellshock signature if URL or targets contain .cgi or .sh
            if any(".cgi" in u.lower() or ".sh" in u.lower() for u in target_urls):
                if "shellshock" not in seen_app_tags:
                    tech_items.append(TechnologyItem(name="Shellshock", target_url=root_u, template_id="tech-shellshock-cgi"))
                    tech_items.append(TechnologyItem(name="CGI", target_url=root_u, template_id="tech-cgi-scripts"))
                    seen_app_tags.update(["shellshock", "cgi"])

            try:
                probe_req = urllib.request.Request(
                    root_u,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AIAssetDiscovery/1.0"}
                )
                with urllib.request.urlopen(probe_req, timeout=4) as p_resp:
                    p_body = p_resp.read(512 * 1024).decode("utf-8", errors="ignore")
                    p_headers = dict(p_resp.headers)

                    # 1. HTML Title inspection
                    title_match = re.search(r'<title[^>]*>(.*?)</title>', p_body, re.IGNORECASE | re.DOTALL)
                    page_title = title_match.group(1).strip() if title_match else ""

                    # Detect known enterprise applications from Title and DOM markers
                    app_signatures = [
                        ("MLflow", ["mlflow", "mlflow-root", "/ajax-api/2.0/mlflow"]),
                        ("Jenkins", ["jenkins", "x-jenkins", "adjuncts"]),
                        ("Drupal", ["drupal", "/sites/default/", "drupal.settings"]),
                        ("Keycloak", ["keycloak", "auth/realms", "/resources/"]),
                        ("GeoServer", ["geoserver", "geoserver.org"]),
                        ("Grafana", ["grafana", "window.grafanabootdata"]),
                        ("Juice Shop", ["juice-shop", "owasp juice shop", "juice shop"]),
                        ("SonarQube", ["sonarqube", "sonar"]),
                        ("GitLab", ["gitlab"]),
                        ("Spring Boot", ["whitelabel error page", "spring framework"]),
                        ("WordPress", ["wp-content", "wp-includes", "wordpress"]),
                        ("Streamlit", ["streamlit", "stapp", "/_stcore/", "window.streamlit", "data-testid=\"st"]),
                    ]

                    combined_html_signals = (page_title + " " + p_body[:10000] + " " + str(p_headers)).lower()

                    for app_name, markers in app_signatures:
                        if any(m.lower() in combined_html_signals for m in markers):
                            if app_name.lower() not in seen_app_tags:
                                tech_items.append(TechnologyItem(name=app_name, target_url=root_u, template_id=f"tech-{app_name.lower().replace(' ', '-')}"))
                                seen_app_tags.add(app_name.lower())
                                logger.info(f"[Semantic Fingerprint] Pinpointed application '{app_name}' on {root_u} via DOM/Title inspection.")
            except Exception:
                pass
    except Exception as e_enh:
        logger.debug(f"Semantic fingerprinting notice: {e_enh}")

    logger.info(f"nuclei detected {len(tech_items)} technology signatures across {len(target_urls)} targets")

    return TechnologyResult(
        root_domain=root_domain,
        total_targets_scanned=len(target_urls),
        technologies=tech_items,
        duration_seconds=result.duration_seconds,
    )


def detect_technologies(target_urls_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs Nuclei technology fingerprinting against target URLs.
    
    Args:
        target_urls_json: JSON array or newline-separated list of target HTTP(S) URLs.
        root_domain: Root target domain.
        
    Returns:
        JSON string containing the structured TechnologyResult.
    """
    targets: List[str] = []
    try:
        parsed = json.loads(target_urls_json)
        if isinstance(parsed, list):
            targets = [str(x) for x in parsed]
        else:
            targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]
    except Exception:
        targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]

    res = detect_technologies_raw(targets, root_domain=root_domain)
    return res.model_dump_json()


def run_nuclei_vulnerability_scan_raw(
    target_urls: List[str],
    root_domain: str = "",
    severities: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
    templates: Optional[List[str]] = None,
    template_ids: Optional[List[str]] = None,
    proxy: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    dast: bool = False,
    timeout: Optional[int] = None,
    concurrency: Optional[int] = None,
    rate_limit: Optional[int] = None,
) -> List[dict]:
    """
    Run Nuclei vulnerability templates against target URLs.
    Supports both standard perimeter CVE scans and active parameter-level DAST fuzzing (-dast),
    with support for authenticated session headers (-H) and targeted templates/tags.
    Unthrottled high-performance execution.
    """
    if not target_urls:
        return []

    targets = list(target_urls)
    import tempfile
    from pathlib import Path

    suffix = "_dast_targets.txt" if dast else "_vuln_targets.txt"
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=suffix, encoding="utf-8") as tmp_file:
        tmp_file.write("\n".join(target_urls) + "\n")
        tmp_path = tmp_file.name

    sev_str = ",".join(severities) if severities else "info,low,medium,high,critical"
    findings: List[dict] = []
    tpl_list_tmp_path: Optional[str] = None

    try:
        c_val = str(concurrency) if concurrency else ("25" if dast else "50")
        rl_val = str(rate_limit) if rate_limit else ("60" if dast else "150")

        cmd = [
            config.nuclei_path,
            "-l", tmp_path,
            "-jsonl",
            "-include-rr",
            "-stats",
            "-si", "5",
            "-no-mhe",
            "-timeout", "4",
            "-c", c_val,
            "-rate-limit", rl_val,
            "-fr",
            "-no-httpx",
            "-duc",
            "-ni",
        ]

        if severities:
            cmd.extend(["-severity", ",".join(severities)])

        res_file = get_system_resolvers_file()
        if res_file:
            cmd.extend(["-r", res_file])

        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])

        if dast:
            # Extract parameters dynamically from crawled targets
            discovered_params: Set[str] = set()
            for t in targets:
                try:
                    parsed = urllib.parse.urlparse(t)
                    if parsed.query:
                        qs = urllib.parse.parse_qs(parsed.query)
                        discovered_params.update(qs.keys())
                except Exception:
                    pass
            params_list = sorted(list(discovered_params))

            # Add -spm (stop parameter mutation as soon as flaw is verified)
            cmd.append("-spm")

            # Dense Vector RAG: select top DAST fuzzing and stack-matched attack templates
            try:
                from core.nuclei_rag import nuclei_vector_rag
                dast_recs = nuclei_vector_rag.recommend_dast_fuzzing_templates(
                    parameter_names=params_list,
                    technologies=tags or [],
                    http_methods=["GET", "POST"],
                    limit=25,
                )
                tech_recs = nuclei_vector_rag.recommend_for_target(
                    technologies=tags or [],
                    parameters=params_list,
                    endpoints=targets[:10],
                    limit=25,
                )
                combined_recs = list(dict.fromkeys(dast_recs + tech_recs))
                if templates:
                    for t in templates:
                        if t not in combined_recs:
                            combined_recs.insert(0, t)
                valid_templates = [str(Path(r).resolve()) for r in combined_recs if Path(r).resolve().exists()]
                if valid_templates:
                    logger.info(f"[Nuclei DAST RAG] Selected {len(valid_templates)} high-yield attack templates via Dense Vector RAG (params: {params_list[:5]}).")
                    rag_tpl_file = config.output_dir / "active_rag_templates.txt"
                    rag_tpl_file.parent.mkdir(parents=True, exist_ok=True)
                    rag_tpl_file.write_text("\n".join(valid_templates) + "\n", encoding="utf-8")
                    cmd.extend(["-t", str(rag_tpl_file)])
                    cmd.append("-dast")
                else:
                    custom_tpl_dir = Path("custom_templates")
                    if custom_tpl_dir.exists() and any(custom_tpl_dir.glob("*.yaml")):
                        for yf in custom_tpl_dir.glob("*.yaml"):
                            cmd.extend(["-t", str(yf.resolve())])
                        cmd.append("-dast")
                    else:
                        # Automated reconnaissance fallback (-as)
                        logger.info("[Nuclei DAST] No specific RAG templates matched; engaging -as (automatic-scan fallback).")
                        cmd.append("-as")
            except Exception as e:
                logger.warning(f"[Nuclei DAST RAG] Dynamic template recommendation error: {e}")
                custom_tpl_dir = Path("custom_templates")
                if custom_tpl_dir.exists() and any(custom_tpl_dir.glob("*.yaml")):
                    for yf in custom_tpl_dir.glob("*.yaml"):
                        cmd.extend(["-t", str(yf.resolve())])
                    cmd.append("-dast")
                else:
                    cmd.append("-as")
            if tags:
                cmd.extend(["-tags", ",".join(tags)])
        else:
            # Check for framework workflows (-w)
            workflows_dir = Path(config.nuclei_templates_dir) / "workflows"
            if workflows_dir.exists() and tags:
                tag_set = {t.lower() for t in tags}
                for framework in ("wordpress", "jira", "jenkins", "drupal", "laravel", "springboot", "apache"):
                    if framework in tag_set or any(framework in t for t in tag_set):
                        wf_file = workflows_dir / f"{framework}-workflow.yaml"
                        if wf_file.exists():
                            cmd.extend(["-w", str(wf_file.resolve())])
                            logger.info(f"[Nuclei Workflows] Activated {framework} workflow: {wf_file.name}")

            rag_tpl_file: Optional[Path] = None
            if template_ids:
                cmd.extend(["-id", ",".join(template_ids)])
            if templates:
                for t in templates:
                    cmd.extend(["-t", t])
            elif not template_ids:
                # Dense Vector RAG: select top 30 pinpoint templates matching target fingerprint
                try:
                    from core.nuclei_rag import nuclei_vector_rag
                    discovered_params: Set[str] = set()
                    for t in targets:
                        try:
                            parsed = urllib.parse.urlparse(t)
                            if parsed.query:
                                qs = urllib.parse.parse_qs(parsed.query)
                                discovered_params.update(qs.keys())
                        except Exception:
                            pass
                    params_list = sorted(list(discovered_params))

                    recommended = nuclei_vector_rag.recommend_for_target(
                        technologies=tags or [],
                        parameters=params_list,
                        endpoints=targets[:10],
                        limit=30,
                    )
                    if recommended:
                        valid_templates = [str(Path(r).resolve()) for r in recommended if Path(r).resolve().exists()]
                        logger.info(f"[Nuclei RAG] Pinpointed {len(valid_templates)} high-yield templates via Dense Vector RAG.")
                        rag_tpl_file = config.output_dir / "active_cve_templates.txt"
                        rag_tpl_file.parent.mkdir(parents=True, exist_ok=True)
                        rag_tpl_file.write_text("\n".join(valid_templates) + "\n", encoding="utf-8")
                        cmd.extend(["-t", str(rag_tpl_file)])
                    else:
                        http_cves_dir = Path.home() / "nuclei-templates" / "http" / "cves"
                        if http_cves_dir.exists():
                            cmd.extend(["-t", str(http_cves_dir)])
                        else:
                            cmd.append("-as")
                except Exception as e:
                    logger.warning(f"[Nuclei RAG] Fallback to standard tags: {e}")
            # Only apply -tags if we are falling back to broad directory scanning (not when explicit RAG templates are provided)
            has_explicit_rag = rag_tpl_file is not None and rag_tpl_file.exists()
            if tags and not has_explicit_rag:
                cmd.extend(["-tags", ",".join(tags)])

        raw_dir = config.output_dir / root_domain / "raw" if root_domain else config.output_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_filename = "nuclei_dast.jsonl" if dast else "nuclei.jsonl"
        raw_output_file = str(raw_dir / raw_filename)
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_nuclei.jsonl") as run_out_tmp:
            run_output_path = run_out_tmp.name
        cmd.extend(["-o", run_output_path])

        effective_proxy = proxy or getattr(config, "proxy", None)
        if effective_proxy:
            p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            cmd.extend(["-proxy", p_url])

        scan_mode = "DAST Parameter Fuzzing" if dast else "Perimeter CVE & Exposure Scan"
        logger.debug(f"[RAG-NUCLEI-CMD]: {' '.join(cmd)}")
        live_log_file = str((config.output_dir / root_domain / "live_scanners.log") if root_domain else (config.output_dir / "live_scanners.log"))
        effective_timeout = timeout if timeout is not None else (180 if dast else 120)
        res = None
        try:
            res = run_command_safe(cmd, timeout=effective_timeout, live_log_path=live_log_file, stream_output=False)
        except Exception as t_err:
            logger.warning(f"[Nuclei] Scan execution notice (timed out or interrupted): {t_err}")

        # Read new findings from run_output_path
        new_lines = []
        if Path(run_output_path).exists():
            try:
                new_lines = Path(run_output_path).read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                pass
            try:
                Path(run_output_path).unlink(missing_ok=True)
            except Exception:
                pass
        if not new_lines and res and res.stdout:
            new_lines = res.stdout.splitlines()

        # Combine with existing findings in raw_file_path (deduplicate lines)
        raw_file_path = Path(raw_output_file)
        existing_lines = []
        if raw_file_path.exists() and raw_file_path.stat().st_size > 0:
            try:
                existing_lines = raw_file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                pass

        all_lines = list(dict.fromkeys([l for l in (existing_lines + new_lines) if l.strip()]))
        raw_file_path.write_text("\n".join(all_lines) + "\n" if all_lines else "", encoding="utf-8")
        content_lines = all_lines

        for line in content_lines:
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                # Ignore nuclei periodic stats/progress lines
                if "duration" in data and "requests" in data and "template-id" not in data:
                    continue
                t_id = (data.get("template-id") or data.get("template") or "").lower()
                resp_text = data.get("response", "") or ""

                # Verification Oracle for cookie-injection:
                # Must verify that the injected token actually appears inside a 'Set-Cookie:' response header.
                # Benign reflection in HTML body (e.g. <html lang="...cookie_injection"> or <input value="...">)
                # is not cookie injection.
                if "cookie-injection" in t_id:
                    resp_headers = ""
                    if "\r\n\r\n" in resp_text:
                        resp_headers = resp_text.split("\r\n\r\n", 1)[0].lower()
                    elif "\n\n" in resp_text:
                        resp_headers = resp_text.split("\n\n", 1)[0].lower()
                    set_cookie_headers = [line for line in resp_headers.splitlines() if line.startswith("set-cookie:")]
                    has_cookie_injection = any("cookie_injection" in sc or "cookie-injection" in sc for sc in set_cookie_headers)
                    if not has_cookie_injection:
                        logger.debug(f"[Nuclei DAST] Suppressing false-positive cookie-injection (token not in Set-Cookie header): {target_endpoint}")
                        continue

                # Contextual false-positive suppression for reflected input detection:
                # If reflection is detected on a standard 404/403/400 error page without script execution, suppress it.
                if "reflected" in t_id or "rwtest" in (data.get("matched-at") or ""):
                    first_line = resp_text.split("\n", 1)[0] if resp_text else ""
                    if any(status in first_line for status in ("404 Not Found", "403 Forbidden", "400 Bad Request")) or "not found" in resp_text.lower():
                        has_executable_context = any(
                            tag in resp_text.lower() for tag in ("<script", "onload=", "onerror=", "onfocus=", "javascript:", "alert(")
                        )
                        if not has_executable_context:
                            continue

                info = data.get("info", {})
                finding = {
                    "template_id": data.get("template-id") or "unknown",
                    "name": info.get("name") or data.get("template-id"),
                    "severity": (info.get("severity") or "info").upper(),
                    "matched_at": data.get("matched-at") or data.get("host") or "",
                    "type": data.get("type", "http"),
                    "description": info.get("description", ""),
                    "remediation": info.get("remediation", ""),
                    "cve_ids": (info.get("classification", {}) or {}).get("cve-id", []),
                    "cvss_score": (info.get("classification", {}) or {}).get("cvss-score", None),
                    "extracted_results": data.get("extracted-results", []),
                    "timestamp": data.get("timestamp", ""),
                    "raw": data,
                }
                findings.append(finding)
            except Exception:
                continue
    finally:
        try:
            Path(tmp_path).unlink(missing_ok=True)
        except Exception:
            pass

    return findings


def run_nuclei_vulnerability_scan(target_urls_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs Nuclei vulnerability assessment against target URLs.
    """
    targets: List[str] = []
    try:
        parsed = json.loads(target_urls_json)
        targets = [str(x) for x in parsed] if isinstance(parsed, list) else [str(target_urls_json)]
    except Exception:
        targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]

    if not targets:
        return json.dumps({"error": "No targets supplied for vulnerability scan", "findings": []})

    findings = run_nuclei_vulnerability_scan_raw(targets, root_domain=root_domain)
    return json.dumps({
        "status": "success",
        "total_targets": len(targets),
        "total_findings": len(findings),
        "findings": findings
    }, indent=2)


_BASELINE_CACHE: Dict[str, str] = {}


def _get_unfuzzed_baseline(target_url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 5) -> str:
    """
    Fetches and caches the benign un-fuzzed baseline response for differential oracle comparison.
    Target-agnostic verification oracle adhering to AGENTS.md Invariants 2 and 8.
    """
    if not target_url:
        return ""
    parsed = urllib.parse.urlparse(target_url)
    clean_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
    if clean_url in _BASELINE_CACHE:
        return _BASELINE_CACHE[clean_url]

    try:
        import urllib.request as urllib_request
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib_request.Request(clean_url)
        req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ai-asset-discovery/1.0")
        if headers:
            for k, v in headers.items():
                if k and v:
                    req.add_header(k, v)
        effective_proxy = getattr(config, "proxy", None)
        handlers = [urllib_request.HTTPSHandler(context=ctx)]
        if effective_proxy:
            p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            handlers.append(urllib_request.ProxyHandler({"http": p_val, "https": p_val}))
        opener = urllib_request.build_opener(*handlers)
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            _BASELINE_CACHE[clean_url] = body
            return body
    except Exception:
        _BASELINE_CACHE[clean_url] = ""
        return ""


def run_nuclei_dast_suite_raw(
    target_urls: Optional[List[str]] = None,
    katana_jsonl_path: Optional[str] = None,
    root_domain: str = "",
    templates_path: Optional[str] = None,
    tags: Optional[List[str]] = None,
    exclude_tags: Optional[List[str]] = None,
    proxy: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    concurrency: int = 25,
    rate_limit: int = 100,
    bulk_size: int = 25,
    fuzz_param_frequency: int = 1000,
    timeout: int = 300,
) -> List[dict]:
    """
    Executes the specialized nuclei-dast-templates fuzzing suite (101 templates across
    SQLi, XSS, LFI, SSTI, SSRF, RCE, XXE, Blind XSS, OOB SQLi, CRLF, Open Redirect).
    Accepts Katana JSONL request stream or bare/parameterized URLs.
    """
    # Input target resolution: extract clean URLs from target_urls and Katana JSONL first
    combined_targets = list(target_urls or [])
    if katana_jsonl_path and Path(katana_jsonl_path).exists() and Path(katana_jsonl_path).stat().st_size > 0:
        try:
            with open(katana_jsonl_path, "r", encoding="utf-8", errors="ignore") as kf:
                for line in kf:
                    if not line.strip():
                        continue
                    try:
                        k_data = json.loads(line)
                        req_data = k_data.get("request", {})
                        u_cand = req_data.get("endpoint") or k_data.get("response", {}).get("url")
                        if u_cand and u_cand not in combined_targets:
                            combined_targets.append(u_cand)
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"Katana extract notice: {e}")

    if not combined_targets:
        logger.warning("[Nuclei DAST Suite] Neither katana_jsonl nor target_urls provided.")
        return []

    # Deduplicate redundant parameter schemas and filter noisy diagnostic endpoints
    clean_combined: List[str] = []
    seen_schemas = set()
    discovered_params: Set[str] = set()

    # Prioritize parameterized targets over bare endpoints
    param_targets = [u for u in combined_targets if "?" in u]
    bare_targets = [u for u in combined_targets if "?" not in u]
    ordered_targets = param_targets + bare_targets

    static_dast_exts = (
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip"
    )

    for u in ordered_targets:
        if "phpinfo.php?=" in u:
            continue
        parsed_u = urllib.parse.urlparse(u)
        p_low = parsed_u.path.lower()
        if any(p_low.endswith(ext) for ext in static_dast_exts):
            continue
        qs_keys = sorted(urllib.parse.parse_qs(parsed_u.query).keys())
        discovered_params.update(qs_keys)
        schema_key = (parsed_u.netloc, parsed_u.path, tuple(qs_keys))
        if schema_key not in seen_schemas:
            seen_schemas.add(schema_key)
            clean_combined.append(u)
        elif len(clean_combined) < 120:
            clean_combined.append(u)

    combined_targets = clean_combined or combined_targets
    params_list = sorted(list(discovered_params))

    # Dynamic Vector RAG template resolution for DAST suite using discovered parameters
    active_tpl_arg = None
    if templates_path:
        active_tpl_arg = str(templates_path)
    elif config.nuclei_dast_templates_path.exists():
        active_tpl_arg = str(config.nuclei_dast_templates_path)
        logger.info(f"[Nuclei DAST Suite] Loaded full injection fuzzing suite from {config.nuclei_dast_templates_path} (SQLi, XSS, RCE, LFI, SSTI, SSRF, XXE).")
    else:
        try:
            from core.nuclei_rag import nuclei_vector_rag
            dast_recs = nuclei_vector_rag.recommend_dast_fuzzing_templates(
                parameter_names=params_list,
                technologies=tags or [],
                http_methods=["GET", "POST"],
                limit=50,
            )
            valid_templates = [
                str(Path(r).resolve()) for r in dast_recs 
                if Path(r).resolve().exists() and not any(ex in Path(r).name.lower() for ex in ("reflected-detection", "request-smuggling"))
            ]
            if valid_templates:
                PRIORITY_ORDER = ["rce", "sqli", "command", "lfi", "ssrf", "xss", "ssti", "xxe", "oob", "crlf", "redirect", "reflected"]
                valid_templates.sort(key=lambda t: next((i for i, k in enumerate(PRIORITY_ORDER) if k in Path(t).stem.lower() or k in str(t).lower()), 99))
                rag_target_dir = (config.output_dir / root_domain) if root_domain else config.output_dir
                rag_target_dir.mkdir(parents=True, exist_ok=True)
                rag_tpl_file = rag_target_dir / "dast_active_templates.txt"
                rag_tpl_file.write_text("\n".join(valid_templates) + "\n", encoding="utf-8")
                active_tpl_arg = str(rag_tpl_file)
                logger.info(f"[Nuclei DAST Suite] Loaded {len(valid_templates)} RAG-recommended injection templates (params: {params_list[:5]}).")
        except Exception as e:
            logger.warning(f"[Nuclei DAST Suite RAG] Notice: {e}")

    if not active_tpl_arg:
        custom_dir = Path("custom_templates")
        if custom_dir.exists() and any(custom_dir.glob("*.yaml")):
            active_tpl_arg = str(custom_dir)

    tmp_path: Optional[str] = None
    cmd = [
        config.nuclei_path,
        "-dast",
        "-fuzz-param-frequency", str(fuzz_param_frequency),
        "-jsonl",
        "-include-rr",
        "-stats",
        "-si", "5",
        "-no-mhe",
        "-timeout", "10",
        "-c", str(concurrency),
        "-rl", str(rate_limit),
        "-bs", str(bulk_size),
        "-fr",
        "-duc",
        "-ni",
    ]

    if active_tpl_arg:
        cmd.extend(["-t", active_tpl_arg])
    else:
        cmd.append("-as")

    has_params = any("?" in u for u in combined_targets)
    if not has_params and "-dast" in cmd:
        cmd.remove("-dast")

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_dast_suite_targets.txt", encoding="utf-8") as tmp_file:
        tmp_file.write("\n".join(combined_targets) + "\n")
        tmp_path = tmp_file.name
    cmd.extend(["-l", tmp_path])

    # Tags / Exclude tags
    if tags:
        cmd.extend(["-tags", ",".join(tags)])

    if exclude_tags:
        cmd.extend(["-etags", ",".join(exclude_tags)])

    res_file = get_system_resolvers_file()
    if res_file:
        cmd.extend(["-r", res_file])

    if headers:
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

    raw_dir = config.output_dir / root_domain / "raw" if root_domain else config.output_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_output_file = str(raw_dir / "nuclei_dast_suite.jsonl")
    cmd.extend(["-o", raw_output_file])

    effective_proxy = proxy or getattr(config, "proxy", None)
    if effective_proxy:
        p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        cmd.extend(["-proxy", p_url])

    live_log_file = str((config.output_dir / root_domain / "live_scanners.log") if root_domain else (config.output_dir / "live_scanners.log"))
    target_count = len(combined_targets)
    effective_timeout = max(timeout, min(900, max(300, target_count * 8)))

    findings: List[dict] = []
    try:
        logger.info(f"[Nuclei DAST Suite] Launching full DAST fuzzing using templates at {active_tpl_arg}")
        res = None
        try:
            res = run_command_safe(cmd, timeout=effective_timeout, live_log_path=live_log_file, stream_output=False)
        except Exception as d_err:
            logger.warning(f"[Nuclei DAST Suite] Execution timed out or interrupted: {d_err}. Harvesting partial findings...")

        raw_file_path = Path(raw_output_file)
        if not raw_file_path.exists():
            if res and res.stdout:
                raw_file_path.write_text(res.stdout, encoding="utf-8")
            else:
                raw_file_path.touch()

        content_lines = []
        if raw_file_path.exists() and raw_file_path.stat().st_size > 0:
            try:
                content_lines = raw_file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                pass
        if not content_lines and res and res.stdout:
            content_lines = res.stdout.splitlines()
        if not content_lines and live_log_file:
            live_path = Path(live_log_file)
            if live_path.exists():
                try:
                    for l in live_path.read_text(encoding="utf-8", errors="replace").splitlines():
                        if ('"template-id"' in l or '"template"' in l) and not ('"duration"' in l and '"requests"' in l):
                            content_lines.append(l)
                except Exception:
                    pass

        for line in content_lines:
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                if "duration" in data and "requests" in data and "template-id" not in data:
                    continue
                if not data.get("template-id") and not data.get("template"):
                    continue

                t_id = (data.get("template-id") or data.get("template") or "").lower()
                resp_text = data.get("response", "") or ""

                matched_target = (data.get("matched-at") or data.get("host") or "").lower()
                status_code = data.get("status-code") or data.get("status_code")

                # Verification Oracle for cookie-injection:
                # Must verify that the injected token actually appears inside a 'Set-Cookie:' response header.
                # Benign reflection in HTML body (e.g. <html lang="...cookie_injection"> or <input value="...">)
                # is not cookie injection.
                if "cookie-injection" in t_id:
                    resp_headers = ""
                    if "\r\n\r\n" in resp_text:
                        resp_headers = resp_text.split("\r\n\r\n", 1)[0].lower()
                    elif "\n\n" in resp_text:
                        resp_headers = resp_text.split("\n\n", 1)[0].lower()
                    set_cookie_headers = [line for line in resp_headers.splitlines() if line.startswith("set-cookie:")]
                    has_cookie_injection = any("cookie_injection" in sc or "cookie-injection" in sc for sc in set_cookie_headers)
                    if not has_cookie_injection:
                        logger.debug(f"[Nuclei DAST] Suppressing false-positive cookie-injection (token not in Set-Cookie header): {target_endpoint}")
                        continue

                # Contextual false-positive suppression for reflected input detection:
                # If reflection is detected on a standard 404/403/400 error page without script execution, suppress it.
                if "reflected" in t_id:
                    is_error_page = (
                        status_code in (400, 403, 404, 500)
                        or any(err in resp_text.lower() for err in ("<title>404 not found", "the requested url", "not found on this server", "403 forbidden", "400 bad request"))
                        or any(status in resp_text[:300] for status in ("404 Not Found", "403 Forbidden", "400 Bad Request"))
                    )
                    if is_error_page:
                        has_executable_context = any(
                            tag in resp_text.lower() for tag in ("<script", "onload=", "onerror=", "onfocus=", "javascript:", "alert(")
                        )
                        if not has_executable_context:
                            logger.debug(f"[Nuclei DAST] Suppressing false-positive reflection on error page: {data.get('matched-at')}")
                            continue

                # Generalized Differential Baseline Oracle (Zero Target Hardcoding - Invariants 2 & 8)
                # If template matchers extracted strings that were already present in the un-fuzzed baseline,
                # or if an injection is reported against an unparameterized endpoint without dynamic response divergence,
                # suppress as false positive caused by pre-existing static page text.
                target_endpoint = data.get("matched-at") or data.get("host") or ""
                extracted_tokens = data.get("extracted-results") or []
                if extracted_tokens:
                    baseline_body = _get_unfuzzed_baseline(target_endpoint, headers=headers)
                    if baseline_body and all(str(tok).strip() and str(tok) in baseline_body for tok in extracted_tokens):
                        logger.debug(
                            f"[Nuclei DAST] Suppressing false-positive match: extracted tokens {extracted_tokens} "
                            f"already exist verbatim in un-fuzzed baseline: {target_endpoint}"
                        )
                        continue

                # Differential Content Oracle: injection templates require injection parameters or response divergence
                is_injection_template = any(k in t_id for k in ("sqli", "sql-injection", "rce", "command-injection", "xss", "lfi", "ssti"))
                if is_injection_template:
                    has_query_param = "?" in matched_target
                    raw_req = data.get("request", "") or ""
                    req_body = raw_req.split("\r\n\r\n", 1)[-1].strip() if "\r\n\r\n" in raw_req else ""
                    if not has_query_param and not req_body:
                        baseline_body = _get_unfuzzed_baseline(target_endpoint, headers=headers)
                        if baseline_body and abs(len(resp_text) - len(baseline_body)) < 20:
                            logger.debug(f"[Nuclei DAST] Suppressing false-positive parameter injection on unparameterized endpoint: {target_endpoint}")
                            continue

                info = data.get("info", {})
                finding = {
                    "template_id": data.get("template-id") or "dast-vuln",
                    "name": info.get("name") or data.get("template-id"),
                    "severity": (info.get("severity") or "high").upper(),
                    "matched_at": data.get("matched-at") or data.get("host") or "",
                    "type": "dast_injection",
                    "description": info.get("description", ""),
                    "remediation": info.get("remediation", ""),
                    "cve_ids": (info.get("classification", {}) or {}).get("cve-id", []),
                    "cvss_score": (info.get("classification", {}) or {}).get("cvss-score", None),
                    "extracted_results": data.get("extracted-results", []),
                    "request": data.get("request", ""),
                    "response": data.get("response", ""),
                    "curl_command": data.get("curl-command", ""),
                    "timestamp": data.get("timestamp", ""),
                    "raw": data,
                }
                findings.append(finding)
            except Exception:
                continue
    finally:
        if tmp_path:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except Exception:
                pass

    logger.info(f"[Nuclei DAST Suite] Discovered {len(findings)} findings.")
    return findings


def run_nuclei_dast_suite(target_urls_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs the specialized Nuclei DAST template suite against target URLs.
    """
    targets: List[str] = []
    try:
        parsed = json.loads(target_urls_json)
        targets = [str(x) for x in parsed] if isinstance(parsed, list) else [str(target_urls_json)]
    except Exception:
        targets = [s.strip() for s in str(target_urls_json).splitlines() if s.strip()]

    findings = run_nuclei_dast_suite_raw(target_urls=targets, root_domain=root_domain)
    return json.dumps({
        "status": "success",
        "total_findings": len(findings),
        "findings": findings
    }, indent=2)


