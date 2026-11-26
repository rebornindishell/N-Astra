import json
import logging
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.arjun")


def run_arjun_parameter_discovery(
    target_url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 45,
    method: Optional[str] = None,
    methods: Optional[List[str]] = None,
    passive: bool = False,
    proxy: Optional[str] = None,
) -> List[str]:
    """
    Run Arjun to discover hidden parameters across HTTP request methods (GET, POST, JSON body).
    Actively probes the target using fast chunked parameter fuzzing across all specified methods.
    Returns list of newly discovered parameterized query URLs and endpoints.
    """
    arjun_bin = config.arjun_path
    cmd_prefix: List[str] = []

    if arjun_bin and Path(arjun_bin).exists():
        cmd_prefix = [str(arjun_bin)]
    elif arjun_bin and arjun_bin != "arjun":
        cmd_prefix = [str(arjun_bin)]
    else:
        # Fallback to current python environment module execution
        cmd_prefix = [sys.executable, "-m", "arjun"]

    from urllib.parse import urlparse
    parsed = urlparse(target_url)
    path_lower = parsed.path.lower()

    # 1. Skip endpoints that already have query parameters
    if "?" in target_url:
        logger.debug(f"[Arjun] URL already has query parameters: {target_url}")
        return [target_url]

    # 2. Reject dotfiles and config files (e.g. /.git/HEAD, /.env, /.gitignore)
    if any(seg.startswith(".") for seg in parsed.path.split("/") if seg):
        logger.debug(f"[Arjun] Skipping static/config dotfile path: {target_url}")
        return []

    # 3. Reject non-parameterizable document/data file extensions
    non_param_exts = (
        ".json", ".xml", ".yaml", ".yml", ".txt", ".csv", ".pdf", ".zip",
        ".tar", ".gz", ".wsdl", ".xsd", ".sql", ".log", ".bak", ".swp",
        ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp"
    )
    if any(path_lower.endswith(ext) for ext in non_param_exts):
        logger.debug(f"[Arjun] Skipping static data/media file: {target_url}")
        return []

    # 4. Fast pre-flight check (5s timeout) to verify reachability and discard WAF block pages
    import urllib.request
    import ssl
    effective_proxy = proxy or getattr(config, "proxy", None)
    req_headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    if headers:
        req_headers.update({k: v for k, v in headers.items() if k and v})
    try:
        pre_req = urllib.request.Request(target_url, headers=req_headers)
        handlers = []
        if effective_proxy:
            p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            handlers.append(urllib.request.ProxyHandler({"http": p_val, "https": p_val}))
        ssl_ctx = ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = urllib.request.build_opener(*handlers)
        with opener.open(pre_req, timeout=5) as p_resp:
            p_sample = p_resp.read(2048).decode("utf-8", errors="ignore").lower()
            waf_block_signatures = (
                "the requested url was rejected",
                "<title>request rejected</title>",
                "your support id is:",
                "access denied (403)",
                "incident id:",
                "cloudflare ray id:",
            )
            if any(sig in p_sample for sig in waf_block_signatures):
                logger.info(f"[Arjun] Skipping soft-404 / WAF rejection page: {target_url}")
                return []
    except Exception as pre_err:
        logger.debug(f"[Arjun] Pre-flight check notice on {target_url}: {pre_err}")

    # 5. Smart Method Selection:
    # - API endpoints: GET, POST, JSON
    # - Interactive form/action routes: GET, POST
    # - General content/read routes (/strategy, /about-us): GET only
    if methods:
        active_methods = [m.upper() for m in methods]
    elif method:
        active_methods = [method.upper()]
    else:
        is_api = any(kw in path_lower for kw in ("/api/", "/rest/", "/graphql", "/v1/", "/v2/", "/v3/", "/json"))
        is_action = any(kw in path_lower for kw in ("login", "search", "submit", "contact", "register", "cart", "checkout", "feedback", "post"))
        if is_api:
            active_methods = ["GET", "POST", "JSON"]
        elif is_action:
            active_methods = ["GET", "POST"]
        else:
            active_methods = ["GET"]

    all_found_urls: List[str] = []

    for active_m in active_methods:
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json") as tmp:
            out_json = tmp.name

        cmd = list(cmd_prefix) + [
            "-u", target_url,
            "-m", active_m,
            "-oJ", out_json,
            "-t", "4",
            "-c", "250",
            "-T", "10",
            "--disable-redirects",
        ]

        if passive:
            cmd.append("--passive")

        if headers:
            header_lines = [f"{k}: {v}" for k, v in headers.items() if k and v]
            if header_lines:
                cmd.extend(["--headers", "\n".join(header_lines)])

        if effective_proxy:
            # Extract host:port for Arjun's -oB export flag
            from urllib.parse import urlparse
            p_parsed = urlparse(effective_proxy if "://" in effective_proxy else f"http://{effective_proxy}")
            if p_parsed.netloc:
                cmd.extend(["-oB", p_parsed.netloc])

        sub_env = dict(os.environ)
        if effective_proxy:
            p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            sub_env["HTTP_PROXY"] = p_val
            sub_env["HTTPS_PROXY"] = p_val
            sub_env["ALL_PROXY"] = p_val
            if "NO_PROXY" in sub_env:
                del sub_env["NO_PROXY"]

        try:
            mode_str = "passive" if passive else f"active {active_m}"
            logger.info(f"[*] Running Arjun parameter discovery ({mode_str}) on {target_url} (proxy: {effective_proxy or 'direct'})...")
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout,
                shell=False,
                env=sub_env,
            )

            out_path = Path(out_json)
            if out_path.exists() and out_path.stat().st_size > 0:
                try:
                    data = json.loads(out_path.read_text(encoding="utf-8"))
                    for u, raw_val in data.items():
                        param_list = []
                        if isinstance(raw_val, list):
                            param_list = [str(p) for p in raw_val if p]
                        elif isinstance(raw_val, dict):
                            for k, v in raw_val.items():
                                if isinstance(v, list):
                                    param_list.extend([str(p) for p in v if p])
                                elif k not in ("method", "headers", "code"):
                                    param_list.append(str(k))
                        
                        if param_list:
                            qs = "&".join(f"{p}=test" for p in param_list)
                            sep = "&" if "?" in u else "?"
                            p_url = f"{u}{sep}{qs}"
                            if p_url not in all_found_urls:
                                all_found_urls.append(p_url)
                except Exception as parse_err:
                    logger.debug(f"Arjun JSON parse error ({active_m}): {parse_err}")
        except subprocess.TimeoutExpired:
            logger.warning(f"Arjun timed out on {target_url} ({active_m}) - aborting remaining methods for this URL")
            break
        except Exception as exc:
            logger.warning(f"Arjun execution notice ({active_m}): {exc}")
        finally:
            try:
                Path(out_json).unlink(missing_ok=True)
            except Exception:
                pass

    if all_found_urls:
        logger.info(f"[+] Arjun discovered {len(all_found_urls)} parameterized endpoints across {active_methods} on {target_url}!")

    return all_found_urls
