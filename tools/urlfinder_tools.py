import json
import logging
import shutil
from typing import List, Optional
from config import config, resolve_binary
from models.observation import EndpointObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.urlfinder_tools")


def discover_urls_passive_raw(domain: str, timeout: int = 60, proxy: Optional[str] = None) -> List[EndpointObservation]:
    """
    Run urlfinder CLI to discover passive archive endpoints for domain.
    """
    observations: List[EndpointObservation] = []
    if not shutil.which("urlfinder"):
        logger.debug("urlfinder binary not found in PATH, skipping passive archive endpoint discovery")
        return observations

    urlfinder_bin = resolve_binary("urlfinder")
    cmd = [urlfinder_bin, "-d", domain, "-silent"]
    effective_proxy = proxy or getattr(config, "proxy", None)
    if effective_proxy:
        p_clean = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        cmd.extend(["-proxy", p_clean])
    res = run_command_safe(cmd, timeout=timeout)
    if res.is_success and res.stdout:
        for line in res.stdout.splitlines():
            url = line.strip()
            if url and url.startswith("http"):
                obs = EndpointObservation(
                    target=domain,
                    url=url,
                    source_url=domain,
                    method="GET",
                    source_tool="urlfinder",
                )
                observations.append(obs)

    return observations
