import json
import logging
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.arjun")


def run_arjun_parameter_discovery(
    target_url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 45,
    method: str = "GET",
) -> List[str]:
    """
    Run Arjun to discover hidden GET/POST parameters on a target URL.
    Returns list of newly discovered parameterized query URLs.
    """
    arjun_bin = config.arjun_path
    if not arjun_bin or not Path(arjun_bin).exists():
        logger.debug(f"Arjun binary not found at '{arjun_bin}'. Skipping Arjun discovery.")
        return []

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json") as tmp:
        out_json = tmp.name

    cmd = [
        arjun_bin,
        "-u", target_url,
        "-m", method,
        "-oJ", out_json,
        "--passive",
    ]

    if headers:
        for k, v in headers.items():
            cmd.extend(["--headers", f"{k}: {v}"])

    try:
        logger.info(f"[*] Running Arjun parameter discovery on {target_url}...")
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            shell=False,
        )

        out_path = Path(out_json)
        if out_path.exists() and out_path.stat().st_size > 0:
            try:
                data = json.loads(out_path.read_text(encoding="utf-8"))
                # Arjun format: { "url": [ "param1", "param2" ] }
                found_params = []
                for u, params in data.items():
                    if isinstance(params, list) and params:
                        qs = "&".join(f"{p}=test" for p in params)
                        sep = "&" if "?" in u else "?"
                        found_params.append(f"{u}{sep}{qs}")
                if found_params:
                    logger.info(f"[+] Arjun discovered {len(found_params)} parameterized URLs on {target_url}!")
                return found_params
            except Exception as parse_err:
                logger.debug(f"Arjun JSON parse error: {parse_err}")
    except subprocess.TimeoutExpired:
        logger.warning(f"Arjun timed out on {target_url}")
    except Exception as exc:
        logger.warning(f"Arjun execution notice: {exc}")
    finally:
        try:
            Path(out_json).unlink(missing_ok=True)
        except Exception:
            pass

    return []
