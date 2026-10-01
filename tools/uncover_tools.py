import json
import logging
import os
import shutil
from typing import List, Optional
import yaml
from config import config, resolve_binary
from models.observation import SubdomainObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.uncover_tools")


def get_configured_uncover_engines() -> List[str]:
    """
    Read uncover provider-config.yaml and return all engines that have non-empty API keys configured.
    """
    candidate_paths = [
        os.path.expandvars(r"%APPDATA%\uncover\provider-config.yaml"),
        os.path.expanduser("~/.config/uncover/provider-config.yaml"),
    ]
    configured: List[str] = []
    for p in candidate_paths:
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                for engine, keys in data.items():
                    if keys and isinstance(keys, list) and len(keys) > 0 and keys[0]:
                        configured.append(engine)
                if configured:
                    break
            except Exception as e:
                logger.debug(f"Error reading uncover provider config at {p}: {e}")
    return configured


def discover_uncover_raw(domain: str, proxy: Optional[str] = None, timeout: int = 25, root_domain: str = "") -> List[SubdomainObservation]:
    """
    Run uncover CLI to discover domain assets from internet threat search engines across all configured providers.
    """
    observations: List[SubdomainObservation] = []
    if not shutil.which("uncover"):
        logger.debug("uncover binary not found in PATH, skipping uncover search engine discovery")
        return observations

    uncover_bin = resolve_binary("uncover")
    engines = get_configured_uncover_engines()

    cmd = [uncover_bin, "-q", domain, "-silent", "-f", "host", "-timeout", "15"]
    if engines:
        cmd.extend(["-e", ",".join(engines)])
    if proxy:
        cmd.extend(["-proxy", proxy])

    res = run_command_safe(cmd, timeout=timeout)
    target_root = root_domain or domain
    if res.stdout and target_root:
        try:
            from pathlib import Path
            raw_dir = config.output_dir / target_root / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "uncover.txt").write_text(res.stdout, encoding="utf-8")
        except Exception:
            pass

    seen_hosts = set()
    if res.is_success and res.stdout:
        for line in res.stdout.splitlines():
            raw_entry = line.strip().lower()
            if not raw_entry:
                continue
            if "://" in raw_entry:
                raw_entry = raw_entry.split("://", 1)[1]
            host_clean = raw_entry.split(":")[0].split("/")[0].strip()
            if host_clean and host_clean not in seen_hosts:
                seen_hosts.add(host_clean)
                obs = SubdomainObservation(
                    run_id="uncover",
                    source_tool="uncover",
                    target=domain,
                    hostname=host_clean,
                    root_domain=target_root,
                )
                observations.append(obs)

    logger.info(f"Uncover discovered {len(observations)} domain assets across engines: {engines or ['shodan']}")
    return observations

