import json
import logging
from typing import List, Optional
from config import config
from models.port import PortItem, PortScanResult
from models.observation import PortObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.port_tools")


def discover_ports_raw(
    hosts: List[str],
    ports: str = "top-100",
    root_domain: str = "",
    proxy: Optional[str] = None,
    timeout: int = 300,
) -> PortScanResult:
    """
    Run Naabu port discovery against resolved IPv4 hosts list and return typed PortScanResult.
    Resolves subdomains to valid IPv4 addresses via socket DNS/nslookup before execution.
    """
    import tempfile
    import socket
    import ipaddress
    from pathlib import Path

    clean_hosts = [h.strip() for h in hosts if h.strip()]
    if not clean_hosts:
        return PortScanResult(root_domain=root_domain, total_hosts_scanned=0, open_ports=[])

    # 1. Resolve subdomains to IPv4 addresses
    target_ips: List[str] = []
    ip_to_host: dict = {}

    for host in clean_hosts:
        # Check if already an IP
        try:
            ipaddress.ip_address(host)
            if host not in target_ips:
                target_ips.append(host)
                ip_to_host[host] = host
            continue
        except ValueError:
            pass

        # Perform DNS nslookup resolution
        try:
            _, _, ip_list = socket.gethostbyname_ex(host)
            for ip in ip_list:
                if ip not in target_ips:
                    target_ips.append(ip)
                if ip not in ip_to_host:
                    ip_to_host[ip] = host
        except Exception:
            # If resolution fails, keep hostname as fallback
            if host not in target_ips:
                target_ips.append(host)

    if not target_ips:
        target_ips = clean_hosts

    # Save target list to tempfile and raw artifact
    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix="_naabu_targets.txt", encoding="utf-8") as tf:
        tf.write("\n".join(target_ips) + "\n")
        targets_file = tf.name

    if root_domain:
        try:
            raw_dir = config.output_dir / root_domain / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "naabu_targets.txt").write_text("\n".join(target_ips) + "\n", encoding="utf-8")
        except Exception:
            pass

    cmd = [
        config.naabu_path,
        "-l", targets_file,
        "-json",
        "-silent",
        "-rate", "1000",
    ]
    if ports:
        if str(ports).startswith("top-"):
            cmd.extend(["-top-ports", str(ports).replace("top-", "")])
        elif "," in str(ports) or str(ports).isdigit():
            cmd.extend(["-p", str(ports)])
        else:
            cmd.extend(["-top-ports", str(ports)])

    effective_proxy = proxy or getattr(config, "proxy", None)
    if effective_proxy and "socks" in str(effective_proxy).lower():
        p_val = str(effective_proxy).replace("socks5://", "").replace("socks4://", "")
        cmd.extend(["-proxy", f"socks5://{p_val}"])

    effective_timeout = max(timeout, int(len(target_ips) * 3) + 60)
    result = run_command_safe(cmd, timeout=effective_timeout)

    if not result.is_success and not result.stdout:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"naabu port scan failed: {err_detail}")
        return PortScanResult(
            root_domain=root_domain,
            total_hosts_scanned=len(hosts),
            open_ports=[],
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )

    # Save raw artifact
    if root_domain and result.stdout:
        try:
            from pathlib import Path
            raw_dir = config.output_dir / root_domain / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "naabu.jsonl").write_text(result.stdout, encoding="utf-8")
        except Exception:
            pass

    port_items: List[PortItem] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            ip = data.get("ip") or data.get("host") or ""
            port_val = data.get("port")
            protocol = data.get("protocol") or "tcp"
            host = data.get("host") or ip_to_host.get(ip, ip)

            if ip and port_val:
                item = PortItem(
                    ip=ip,
                    port=int(port_val),
                    protocol=str(protocol),
                    host=host,
                )
                port_items.append(item)
        except json.JSONDecodeError as exc:
            logger.warning(f"Failed to parse naabu JSON line: {exc}")
            continue

    logger.info(f"naabu discovered {len(port_items)} open ports across {len(hosts)} hosts")

    return PortScanResult(
        root_domain=root_domain,
        total_hosts_scanned=len(hosts),
        open_ports=port_items,
        duration_seconds=result.duration_seconds,
    )


def discover_ports(hosts_json: str, root_domain: str = "") -> str:
    """
    MAF Tool function: Runs Naabu port scanning against host targets.
    
    Args:
        hosts_json: JSON array or newline-separated hostnames/IPs.
        root_domain: Root target domain.
        
    Returns:
        JSON string containing the structured PortScanResult.
    """
    hosts: List[str] = []
    try:
        parsed = json.loads(hosts_json)
        if isinstance(parsed, list):
            hosts = [str(x) for x in parsed]
        else:
            hosts = [s.strip() for s in str(hosts_json).splitlines() if s.strip()]
    except Exception:
        hosts = [s.strip() for s in str(hosts_json).splitlines() if s.strip()]

    res = discover_ports_raw(hosts, root_domain=root_domain)
    return res.model_dump_json()
