import json
import logging
import shutil
from typing import List
from config import config, resolve_binary
from models.observation import TechnologyObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.wappalyzer_tools")


def detect_wappalyzer_raw(target_urls: List[str], timeout: int = 60) -> List[TechnologyObservation]:
    """
    Run wappalyzergo CLI to fingerprint technology stack signatures.
    """
    observations: List[TechnologyObservation] = []
    if not shutil.which("wappalyzergo"):
        logger.debug("wappalyzergo binary not found in PATH, skipping dedicated wappalyzer fingerprinting")
        return observations

    wapp_bin = resolve_binary("wappalyzergo")
    for url in target_urls[:15]:
        cmd = [wapp_bin, "-target", url]
        res = run_command_safe(cmd, timeout=timeout)
        if res.is_success and res.stdout:
            for line in res.stdout.splitlines():
                tech = line.strip()
                if tech:
                    obs = TechnologyObservation(
                        run_id="wappalyzer",
                        source_tool="wappalyzergo",
                        target=url,
                        name=tech,
                        target_url=url,
                    )
                    observations.append(obs)

    return observations
