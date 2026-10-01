import json
import logging
import urllib.request
from typing import List, Dict, Any, Optional
from config import config
from models.observation import BaseObservation
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.asn_tools")


class ASNObservation(BaseObservation):
    ip: str
    asn: Optional[str] = None
    org: Optional[str] = None


def discover_asn_raw(ips: List[str], timeout: int = 10) -> List[ASNObservation]:
    """
    Perform ASN/Organization lookup for IP addresses using RDAP API.
    """
    observations: List[ASNObservation] = []
    unique_ips = list(set(ips))[:15]

    for ip in unique_ips:
        if not ip or ":" in ip:  # Skip empty or IPv6 for quick RDAP
            continue
        try:
            url = f"https://rdap.arin.net/registry/ip/{ip}"
            req = urllib.request.Request(url, headers={"User-Agent": "N-Astra/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                name = data.get("name") or data.get("handle") or ""
                obs = ASNObservation(
                    target=ip,
                    ip=ip,
                    source_tool="rdap",
                    org=str(name),
                )
                observations.append(obs)
        except Exception:
            continue

    return observations


def discover_asn(ips_json: str) -> str:
    """
    MAF Tool function: Discovers ASN and organization ownership for target IP addresses.
    """
    ips: List[str] = []
    try:
        parsed = json.loads(ips_json)
        ips = [str(x) for x in parsed] if isinstance(parsed, list) else [str(ips_json)]
    except Exception:
        ips = [str(ips_json)]

    obs = discover_asn_raw(ips)
    return json.dumps([o.model_dump() for o in obs])
