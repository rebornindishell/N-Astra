import json
import logging
from typing import List
from config import config
from models.port import PortItem, PortScanResult
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.naabu_tool")


def scan_ports_raw(
    hosts: List[str],
    ports: str = "top-100",
    root_domain: str = "",
    timeout: int = 300,
) -> PortScanResult:
    """
    Run Naabu port discovery against hosts list and return typed PortScanResult.
    """
    if not hosts:
        return PortScanResult(root_domain=root_domain, total_hosts_scanned=0, open_ports=[])

    stdin_data = "\n".join(hosts) + "\n"
    cmd = [
        config.naabu_path,
        "-json",
        "-silent",
        "-rate", "1000",
    ]
    if ports:
        cmd.extend(["-top-ports", "100" if ports == "top-100" else ports])

    effective_timeout = max(timeout, int(len(hosts) * 3) + 60)
    result = run_command_safe(cmd, timeout=effective_timeout, stdin_input=stdin_data)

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

    port_items: List[PortItem] = []
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]

    for line in lines:
        try:
            data = json.loads(line)
            ip = data.get("ip") or data.get("host") or ""
            port_val = data.get("port")
            protocol = data.get("protocol") or "tcp"
            host = data.get("host")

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


def scan_ports(hosts_json: str, root_domain: str = "") -> str:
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

    res = scan_ports_raw(hosts, root_domain=root_domain)
    return res.model_dump_json()
