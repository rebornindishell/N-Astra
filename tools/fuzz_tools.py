import json
import logging
import shutil
import urllib.request
from pathlib import Path
from typing import List, Dict, Any, Optional
from config import config, resolve_binary
from models.observation import EndpointObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.fuzz_tools")


def fuzz_paths_raw(
    target_urls: List[str],
    root_domain: str = "",
    wordlist_path: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: int = 10,
) -> List[EndpointObservation]:
    """
    Perform targeted path fuzzing using gobuster or python urllib fallback.
    """
    if not target_urls:
        return []

    observations: List[EndpointObservation] = []
    wl_file = Path(wordlist_path) if wordlist_path else Path(__file__).parent.parent / "data" / "curated_paths.txt"
    effective_proxy = proxy or getattr(config, "proxy", None)

    # 1. Gobuster if available in PATH
    if shutil.which("gobuster") and wl_file.is_file():
        gobuster_bin = resolve_binary("gobuster")
        for target in target_urls[:10]:
            cmd = [
                gobuster_bin, "dir",
                "-u", target,
                "-w", str(wl_file),
                "-q",
                "--no-error",
                "-b", "404",
            ]
            if effective_proxy:
                p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
                cmd.extend(["--proxy", p_url])
            res = run_command_safe(cmd, timeout=30)
            if res.is_success and res.stdout:
                for line in res.stdout.splitlines():
                    parts = line.strip().split()
                    if parts and parts[0].startswith("/"):
                        path = parts[0]
                        full_url = f"{target.rstrip('/')}{path}"
                        obs = EndpointObservation(
                            target=target,
                            url=full_url,
                            source_url=target,
                            method="GET",
                            status_code=200,
                            source_tool="gobuster",
                        )
                        observations.append(obs)
        return observations

    # 2. Python urllib fallback for curated high-value paths
    paths: List[str] = []
    if wl_file.is_file():
        with open(wl_file, "r", encoding="utf-8") as f:
            paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        paths = [".env", ".git/HEAD", "swagger-ui.html", "config.json", "admin/"]

    for target in target_urls[:10]:
        base_url = target.rstrip("/")
        # Soft 404 test
        try:
            req_test = urllib.request.Request(f"{base_url}/nonexistent_random_path_12389", headers={"User-Agent": "N-Astra/1.0"})
            with urllib.request.urlopen(req_test, timeout=3) as resp_test:
                if resp_test.status == 200:
                    # Target returns 200 for everything (wildcard / soft 404), skip fuzzing
                    continue
        except Exception:
            pass

        for p in paths:
            rel_path = p if p.startswith("/") else f"/{p}"
            test_url = f"{base_url}{rel_path}"
            try:
                req = urllib.request.Request(test_url, headers={"User-Agent": "N-Astra/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status in (200, 301, 302, 403):
                        obs = EndpointObservation(
                            target=target,
                            url=test_url,
                            source_url=target,
                            method="GET",
                            status_code=resp.status,
                            source_tool="path_prober",
                        )
                        observations.append(obs)
            except urllib.error.HTTPError as exc:
                if exc.code in (301, 302, 403):
                    obs = EndpointObservation(
                        target=target,
                        url=test_url,
                        source_url=target,
                        method="GET",
                        status_code=exc.code,
                        source_tool="path_prober",
                    )
                    observations.append(obs)
            except Exception:
                continue

    return observations
