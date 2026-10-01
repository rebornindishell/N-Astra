import json
import logging
import re
from typing import List, Optional, Dict
from config import config
from models.asset import Asset, LiveURLResult
from models.observation import HTTPObservation
from services.command_runner import run_command_safe, get_system_resolvers_file

logger = logging.getLogger("ai_asset_discovery.tools.http_tools")


def _detect_in_memory_technologies(headers: dict, html_body: str) -> List[str]:
    """
    In-memory technology signature detection from HTTP response headers & HTML body.
    """
    techs = set()
    server = headers.get("Server", "") or headers.get("server", "")
    powered = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    cookies = headers.get("Set-Cookie", "") or headers.get("set-cookie", "")

    # Server Banner Matching
    if "nginx" in server.lower():
        techs.add(server.strip() if "/" in server else "nginx")
    elif "microsoft-iis" in server.lower() or "iis" in server.lower():
        techs.add(server.strip() if "/" in server else "Microsoft-IIS")
    elif "apache" in server.lower():
        techs.add(server.strip() if "/" in server else "Apache")
    elif "cloudflare" in server.lower():
        techs.add("Cloudflare")

    # X-Powered-By & Cookie Matching
    if "php" in powered.lower() or "phpsessid" in cookies.lower():
        techs.add(powered.strip() if "/" in powered else "PHP")
    if "asp.net" in powered.lower() or "aspsessionid" in cookies.lower() or "asp.net_sessionid" in cookies.lower():
        techs.add("ASP.NET")
    if "jsessionid" in cookies.lower():
        techs.add("Java / Servlet")
    if "laravel" in cookies.lower():
        techs.add("Laravel")

    # HTML Body Regex Fingerprinting
    meta_gen = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']', html_body, re.IGNORECASE)
    if meta_gen:
        techs.add(meta_gen.group(1).strip())

    if "wp-includes" in html_body or "wp-content" in html_body:
        techs.add("WordPress")
    if "Drupal" in html_body or "sites/all/" in html_body:
        techs.add("Drupal")
    if "_next/static" in html_body:
        techs.add("Next.js")
        techs.add("React")
    elif "react" in html_body.lower() or "data-reactroot" in html_body:
        techs.add("React")
    if "vue" in html_body.lower() or "data-v-" in html_body:
        techs.add("Vue.js")
    if "ng-version" in html_body or "angular" in html_body.lower():
        techs.add("Angular")
    if "bootstrap" in html_body.lower():
        techs.add("Bootstrap")
    if "jquery" in html_body.lower():
        techs.add("jQuery")

    return list(techs)


def discover_live_urls_raw(
    subdomains: List[str],
    root_domain: str = "",
    scan_id: str = "",
    proxy: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 300,
    **kwargs,
) -> LiveURLResult:
    """
    Run ProjectDiscovery httpx (v1.10.0+) against subdomains list and return typed LiveURLResult.
    Supports authenticated session headers (-H) and proxy.
    Resolves binary executable strictly via PATH (shutil.which).
    """
    if not subdomains:
        return LiveURLResult(
            root_domain=root_domain,
            total_subdomains_scanned=0,
            total_live_assets=0,
            assets=[],
        )

    stdin_data = "\n".join(subdomains) + "\n"
    cmd = [
        config.httpx_path,
        "-json",
        "-silent",
        "-status-code",
        "-title",
        "-ip",
        "-server",
        "-tech-detect",
        "-location",
        "-content-type",
        "-random-agent",
        "-follow-redirects",
        "-mc", "200,301,302,307,308,401,403,405,500",
        "-fs", "Burp Suite",
        "-threads", "100",
        "-rate-limit", "500",
        "-timeout", "5",
    ]

    res_file = get_system_resolvers_file()
    if res_file:
        cmd.extend(["-r", res_file])

    if headers:
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

    effective_proxy = proxy or config.proxy
    if effective_proxy:
        p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        cmd.extend(["-http-proxy", p_url])

    effective_timeout = max(timeout, int(len(subdomains) / 50) + 60)
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data)

    # Save raw artifact
    if root_domain and result.stdout:
        try:
            raw_dir = config.output_dir / root_domain / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "httpx.jsonl").write_text(result.stdout, encoding="utf-8")
        except Exception:
            pass

    assets: List[Asset] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()] if result.is_success and result.stdout else []

    for line in lines:
        try:
            data = json.loads(line)
            hostname = data.get("host") or data.get("input") or ""
            title_val = data.get("title")
            if title_val and "Burp Suite" in str(title_val):
                continue

            url = data.get("url") or data.get("location") or f"https://{hostname}"
            scheme = "https" if url.startswith("https") else "http"
            
            ip_val = data.get("host_ip") or data.get("ip") or ""
            ips = [ip_val] if ip_val else []

            techs = data.get("technologies") or data.get("tech") or []
            if isinstance(techs, str):
                techs = [techs]

            asset = Asset(
                asset_id=f"asset_{root_domain}_{hostname}",
                root_domain=root_domain,
                hostname=hostname,
                ips=ips,
                urls=[url] if url else [f"https://{hostname}"],
                scheme=scheme,
                port=data.get("port"),
                status_code=data.get("status_code"),
                title=title_val,
                webserver=data.get("webserver") or data.get("server"),
                content_type=data.get("content_type"),
                response_time=str(data.get("response_time", "")),
                technologies=techs,
                sources=["subfinder", "httpx"],
            )
            assets.append(asset)
        except json.JSONDecodeError as exc:
            logger.warning(f"Failed to parse httpx JSON line: {exc}")
            continue

    # Fallback to Python standard prober if httpx yielded 0 assets
    if not assets and subdomains:
        logger.info("httpx yielded 0 live assets, executing Python fallback prober...")
        import urllib.request
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        handlers = [urllib.request.HTTPSHandler(context=ctx)]
        if effective_proxy:
            p_clean = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            handlers.append(urllib.request.ProxyHandler({"http": p_clean, "https": p_clean}))
        opener = urllib.request.build_opener(*handlers)

        for host in subdomains[:50]:
            for scheme in ("https", "http"):
                target_url = f"{scheme}://{host}"
                try:
                    req = urllib.request.Request(target_url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})
                    with opener.open(req, timeout=5) as resp:
                        body_bytes = resp.read(20480)
                        body_str = body_bytes.decode("utf-8", errors="replace")
                        if "Burp Suite" in body_str:
                            continue

                        title_match = re.search(r"<title>(.*?)</title>", body_str, re.IGNORECASE | re.DOTALL)
                        extracted_title = title_match.group(1).strip() if title_match else None
                        headers_dict = dict(resp.headers)
                        detected_techs = _detect_in_memory_technologies(headers_dict, body_str)

                        asset = Asset(
                            asset_id=f"asset_{root_domain}_{host}",
                            root_domain=root_domain,
                            hostname=host,
                            urls=[target_url],
                            scheme=scheme,
                            status_code=resp.status,
                            title=extracted_title,
                            webserver=resp.headers.get("Server"),
                            content_type=resp.headers.get("Content-Type"),
                            technologies=detected_techs,
                            sources=["python_prober"],
                        )
                        assets.append(asset)
                        break
                except urllib.error.HTTPError as exc:
                    headers_dict = dict(exc.headers) if hasattr(exc, "headers") else {}
                    detected_techs = _detect_in_memory_technologies(headers_dict, "")
                    asset = Asset(
                        asset_id=f"asset_{root_domain}_{host}",
                        root_domain=root_domain,
                        hostname=host,
                        urls=[target_url],
                        scheme=scheme,
                        status_code=exc.code,
                        webserver=exc.headers.get("Server") if hasattr(exc, "headers") else None,
                        technologies=detected_techs,
                        sources=["python_prober"],
                    )
                    assets.append(asset)
                    break
                except Exception:
                    continue

    logger.info(f"Probed {len(subdomains)} subdomains and found {len(assets)} live HTTP assets")

    return LiveURLResult(
        root_domain=root_domain,
        total_subdomains_scanned=len(subdomains),
        total_live_assets=len(assets),
        assets=assets,
        duration_seconds=result.duration_seconds if hasattr(result, 'duration_seconds') else 0.0,
    )


def discover_live_urls(subdomains_list_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Probes subdomains for live HTTP/HTTPS services using ProjectDiscovery httpx.
    
    Args:
        subdomains_list_json: JSON string or newline-separated list of hostnames/subdomains.
        root_domain: Root target domain.
        
    Returns:
        JSON string containing the structured LiveURLResult asset inventory.
    """
    subdomains: List[str] = []
    try:
        parsed = json.loads(subdomains_list_json)
        if isinstance(parsed, list):
            subdomains = [str(x) for x in parsed]
        elif isinstance(parsed, dict) and "subdomains" in parsed:
            subdomains = [item.get("hostname", "") for item in parsed["subdomains"] if item.get("hostname")]
        else:
            subdomains = [s.strip() for s in str(subdomains_list_json).splitlines() if s.strip()]
    except Exception:
        subdomains = [s.strip() for s in str(subdomains_list_json).splitlines() if s.strip()]

    res = discover_live_urls_raw(subdomains, root_domain=root_domain)
    return res.model_dump_json()


def merge_cookie_headers(base_cookie_str: str, override_cookie_str: str) -> str:
    """
    RFC 6265 compliant cookie header merging.
    Trims leading/trailing whitespace around names and values to prevent duplicate keys.
    Cookies from override_cookie_str overwrite those in base_cookie_str.
    """
    jar: Dict[str, str] = {}
    if base_cookie_str:
        for part in base_cookie_str.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                jar[k.strip()] = v.strip()
    if override_cookie_str:
        for part in override_cookie_str.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                jar[k.strip()] = v.strip()
    return "; ".join(f"{k}={v}" for k, v in jar.items())


def merge_authenticated_cookies(caller_cookie_str: str, server_cookie_str: str) -> str:
    """
    Intelligently merges caller-supplied cookies with fresh server session cookies.
    1. Server's fresh session tokens (e.g. PHPSESSID, JSESSIONID, session, token) take precedence over stale caller tokens.
    2. Caller's explicitly configured preference cookies (e.g. security=low, security_level=0, role, user) take precedence over server defaults.
    """
    SESSION_TOKEN_NAMES = {
        "phpsessid", "jsessionid", "aspsessionid", "asp.net_sessionid",
        "session", "session_id", "sessionid", "sid", "connect.sid",
        "token", "access_token", "jwt", "auth_token", "csrf_token", "_csrf",
    }
    caller_jar: Dict[str, str] = {}
    if caller_cookie_str:
        for part in caller_cookie_str.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                caller_jar[k.strip()] = v.strip()

    server_jar: Dict[str, str] = {}
    if server_cookie_str:
        for part in server_cookie_str.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                server_jar[k.strip()] = v.strip()

    merged = dict(server_jar)
    for k, v in caller_jar.items():
        if k.lower() in SESSION_TOKEN_NAMES and k in server_jar:
            continue
        merged[k] = v

    return "; ".join(f"{k}={v}" for k, v in merged.items())


def extract_line_bounded_credentials(text: str) -> Optional[Dict[str, str]]:
    """
    Extracts high-confidence administrative/user credentials leaked within a document.
    Enforces strict single-line boundaries and assignment delimiters to avoid parsing
    multi-line path directories (e.g. robots.txt Disallow: lists).
    """
    if not text:
        return None
    for line in text.splitlines():
        l_strip = line.strip()
        if not l_strip or l_strip.lower().startswith(("disallow:", "allow:", "user-agent:")):
            continue
        m = re.search(
            r'(?i)(?:username|user)\s+is\s+["\']?([a-zA-Z0-9_\-\.@]+)["\']?\s+with\s+password\s+["\']?([^\s"\'<>]+)["\']?',
            l_strip
        )
        if not m:
            m = re.search(
                r'(?i)\b(?:admin|user|username)[ \t]*[:=][ \t]*["\']?([a-zA-Z0-9_\-\.@]+)["\']?[ \t]*[,;][ \t]*(?:password|pass)[ \t]*[:=][ \t]*["\']?([^\s"\'<>]+)["\']?',
                l_strip
            )
        if m:
            user, pwd = m.group(1), m.group(2)
            if pwd.lower() not in ("words", "passwords", "password", "null", "none"):
                return {"user": user, "pass": pwd}
    return None

