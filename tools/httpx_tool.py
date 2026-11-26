import json
import logging
from typing import List, Optional
from config import config
from models.asset import Asset, LiveURLResult
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.httpx_tool")


def probe_live_urls_raw(
    subdomains: List[str],
    root_domain: str = "",
    scan_id: str = "",
    timeout: int = 300,
    proxy: Optional[str] = None,
) -> LiveURLResult:
    """
    Run ProjectDiscovery httpx against subdomains list and return typed LiveURLResult.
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
        "-tech-detect",
        "-follow-redirects",
        "-ip",
        "-content-type",
        "-web-server",
        "-threads", "100",
        "-timeout", "5",
    ]

    effective_proxy = proxy or getattr(config, "proxy", None)
    if effective_proxy:
        p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        cmd.extend(["-http-proxy", p_url])

    effective_timeout = max(timeout, int(len(subdomains) / 50) + 60)
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data)
    if not result.is_success and not result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"httpx failed: {err_detail}")
        return LiveURLResult(
            root_domain=root_domain,
            total_subdomains_scanned=len(subdomains),
            total_live_assets=0,
            assets=[],
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )

    assets: List[Asset] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            hostname = data.get("host") or data.get("input") or ""
            url = data.get("url") or data.get("final_url") or ""
            scheme = "https" if url.startswith("https") else "http"
            
            # Extract IP addresses
            ip_val = data.get("host_ip") or data.get("ip") or ""
            ips = [ip_val] if ip_val else []

            # Extract technologies
            techs = data.get("technologies") or data.get("tech") or []
            if isinstance(techs, str):
                techs = [techs]

            asset = Asset(
                scan_id=scan_id or f"scan_{root_domain}",
                root_domain=root_domain,
                hostname=hostname,
                ip_addresses=ips,
                url=url,
                scheme=scheme,
                port=data.get("port"),
                status_code=data.get("status_code"),
                title=data.get("title"),
                webserver=data.get("webserver") or data.get("server"),
                content_type=data.get("content_type"),
                response_time=str(data.get("response_time", "")),
                technologies=techs,
                source_tools=["subfinder", "httpx"],
                raw_metadata=data,
            )
            assets.append(asset)
        except json.JSONDecodeError as exc:
            logger.warning(f"Failed to parse httpx JSON line: {exc}")
            continue

    logger.info(f"httpx probed {len(subdomains)} subdomains and found {len(assets)} live HTTP assets")

    return LiveURLResult(
        root_domain=root_domain,
        total_subdomains_scanned=len(subdomains),
        total_live_assets=len(assets),
        assets=assets,
        duration_seconds=result.duration_seconds,
    )


def probe_live_urls(subdomains_list_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Probes subdomains for live HTTP/HTTPS services using httpx.
    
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

    res = probe_live_urls_raw(subdomains, root_domain=root_domain)
    return res.model_dump_json()
