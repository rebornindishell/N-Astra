import json
import logging
import socket
from typing import List, Optional
from config import config
from models.observation import DNSObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.dns_tools")


def discover_dns_raw(subdomains: List[str], root_domain: str = "", proxy: Optional[str] = None, timeout: int = 120) -> List[DNSObservation]:
    """
    Perform DNS resolution using dnsx binary if available in PATH, or python socket fallback.
    """
    if not subdomains:
        return []

    observations: List[DNSObservation] = []

    # Check if dnsx is available in PATH
    if config.dnsx_path and config.dnsx_path != "dnsx":
        stdin_data = "\n".join(subdomains) + "\n"
        cmd = [config.dnsx_path, "-json", "-silent", "-a", "-cname", "-resp", "-auto-wildcard"]
        effective_proxy = proxy or getattr(config, "proxy", None)
        if effective_proxy and "socks" in effective_proxy.lower():
            p_val = effective_proxy.replace("socks5://", "").replace("socks4://", "")
            cmd.extend(["-proxy", f"socks5://{p_val}"])
        res = run_command_safe(cmd, timeout=timeout, stdin_input=stdin_data)
        if res.is_success and res.stdout:
            if root_domain:
                try:
                    from pathlib import Path
                    raw_dir = config.output_dir / root_domain / "raw"
                    raw_dir.mkdir(parents=True, exist_ok=True)
                    (raw_dir / "dnsx.jsonl").write_text(res.stdout, encoding="utf-8")
                except Exception:
                    pass
            for line in res.stdout.splitlines():
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    host = data.get("host") or data.get("input") or ""
                    for ip in data.get("a", []):
                        observations.append(DNSObservation(target=host, hostname=host, record_type="A", value=ip, source_tool="dnsx"))
                    for cname in data.get("cname", []):
                        observations.append(DNSObservation(target=host, hostname=host, record_type="CNAME", value=cname, source_tool="dnsx"))
                except Exception:
                    continue
            return observations

    # Fallback to python standard library resolution
    for host in subdomains:
        try:
            name, aliases, ip_list = socket.gethostbyname_ex(host)
            for alias in aliases:
                observations.append(DNSObservation(target=host, hostname=host, record_type="CNAME", value=alias, source_tool="socket"))
            for ip in ip_list:
                observations.append(DNSObservation(target=host, hostname=host, record_type="A", value=ip, source_tool="socket"))
        except (socket.gaierror, socket.herror, TimeoutError):
            continue

    return observations


def discover_dns(subdomains_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Resolves DNS records (A, CNAME) for target subdomains.
    """
    subdomains: List[str] = []
    try:
        parsed = json.loads(subdomains_json)
        if isinstance(parsed, list):
            subdomains = [str(x) for x in parsed]
        else:
            subdomains = [s.strip() for s in str(subdomains_json).splitlines() if s.strip()]
    except Exception:
        subdomains = [s.strip() for s in str(subdomains_json).splitlines() if s.strip()]

    obs = discover_dns_raw(subdomains, root_domain=root_domain)
    return json.dumps([o.model_dump() for o in obs])
