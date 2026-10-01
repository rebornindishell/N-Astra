import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.services.change_detector")


class AssetDiff(BaseModel):
    root_domain: str
    previous_scan_time: Optional[str] = None
    current_scan_time: Optional[str] = None
    new_hostnames: List[str] = Field(default_factory=list)
    removed_hostnames: List[str] = Field(default_factory=list)
    new_open_ports: Dict[str, List[int]] = Field(default_factory=dict)  # hostname -> ports
    new_technologies: Dict[str, List[str]] = Field(default_factory=dict)  # hostname -> tech


class ChangeDetector:
    """
    Compares current scan results against previous assets.json inventory runs.
    """

    @staticmethod
    def compute_diff(domain_output_dir: Path, current_assets: List[Dict[str, Any]]) -> Optional[AssetDiff]:
        assets_file = domain_output_dir / "assets.json"
        if not assets_file.is_file():
            return None

        try:
            with open(assets_file, "r", encoding="utf-8") as f:
                prev_assets_list = json.load(f)
        except Exception:
            return None

        prev_by_host = {a.get("hostname"): a for a in prev_assets_list if a.get("hostname")}
        curr_by_host = {a.get("hostname"): a for a in current_assets if a.get("hostname")}

        prev_hosts = set(prev_by_host.keys())
        curr_hosts = set(curr_by_host.keys())

        new_hosts = sorted(list(curr_hosts - prev_hosts))
        removed_hosts = sorted(list(prev_hosts - curr_hosts))

        new_ports_map: Dict[str, List[int]] = {}
        new_tech_map: Dict[str, List[str]] = {}

        for host in curr_hosts.intersection(prev_hosts):
            p_ports = set(prev_by_host[host].get("ports", []))
            c_ports = set(curr_by_host[host].get("ports", []))
            added_ports = sorted(list(c_ports - p_ports))
            if added_ports:
                new_ports_map[host] = added_ports

            p_tech = set(prev_by_host[host].get("technologies", []))
            c_tech = set(curr_by_host[host].get("technologies", []))
            added_tech = sorted(list(c_tech - p_tech))
            if added_tech:
                new_tech_map[host] = added_tech

        diff = AssetDiff(
            root_domain=domain_output_dir.name,
            new_hostnames=new_hosts,
            removed_hostnames=removed_hosts,
            new_open_ports=new_ports_map,
            new_technologies=new_tech_map,
        )

        diff_file = domain_output_dir / "diff.json"
        with open(diff_file, "w", encoding="utf-8") as f:
            f.write(diff.model_dump_json(indent=2))

        return diff
