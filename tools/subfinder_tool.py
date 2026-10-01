import json
import logging
from typing import Dict, Any, List
from config import config
from models.domain import validate_domain, SubdomainDiscoveryResult, SubdomainItem
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.subfinder_tool")


def discover_subdomains_raw(domain: str, timeout: int = 300) -> SubdomainDiscoveryResult:
    """
    Run subfinder against domain and return typed SubdomainDiscoveryResult.
    """
    try:
        clean_domain = validate_domain(domain)
    except ValueError as exc:
        logger.error(f"Domain validation failed: {exc}")
        return SubdomainDiscoveryResult(
            root_domain=domain,
            count=0,
            error=str(exc),
        )

    cmd = [config.subfinder_path, "-d", clean_domain, "-all", "-silent"]
    result = run_command_safe(cmd, timeout=timeout)

    if not result.is_success:
        err_detail = result.error or result.stderr.strip() or f"Exit code {result.exit_code}"
        logger.error(f"subfinder failed for {clean_domain}: {err_detail}")
        return SubdomainDiscoveryResult(
            root_domain=clean_domain,
            count=0,
            exit_code=result.exit_code,
            duration_seconds=result.duration_seconds,
            error=err_detail,
        )

    raw_lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    unique_hostnames = sorted(set(raw_lines))

    subdomain_items = [
        SubdomainItem(hostname=host, source="subfinder")
        for host in unique_hostnames
    ]

    logger.info(f"subfinder discovered {len(subdomain_items)} subdomains for {clean_domain}")

    return SubdomainDiscoveryResult(
        root_domain=clean_domain,
        subdomains=subdomain_items,
        count=len(subdomain_items),
        duration_seconds=result.duration_seconds,
        exit_code=result.exit_code,
    )


def discover_subdomains(domain: str) -> str:
    """
    MAF Tool function: Discovers subdomains for an authorized domain using subfinder.
    
    Args:
        domain: The authorized target domain (e.g., example.com)
        
    Returns:
        JSON string containing the structured subdomain discovery result.
    """
    res = discover_subdomains_raw(domain)
    return res.model_dump_json()
