import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config
from models.asset import Asset, LiveURLResult

logger = logging.getLogger("ai_asset_discovery.inventory_store")


class InventoryStore:
    """
    Persistence service for asset inventory.
    Saves structured JSON per scan and target domain.
    """

    def __init__(self, base_output_dir: Optional[Path] = None):
        self.base_output_dir = base_output_dir or config.output_dir

    def save_inventory(
        self,
        root_domain: str,
        live_result: LiveURLResult,
        subdomains_count: int = 0,
    ) -> Path:
        """
        Saves normalized assets to output/<root_domain>/assets.json
        and scan summary to output/<root_domain>/summary.json.
        """
        target_dir = self.base_output_dir / root_domain
        target_dir.mkdir(parents=True, exist_ok=True)

        assets_file = target_dir / "assets.json"
        summary_file = target_dir / "summary.json"

        # Serialize assets
        if hasattr(live_result, "assets"):
            raw_assets = live_result.assets
            total_live = getattr(live_result, "total_live_assets", len(raw_assets))
            duration = getattr(live_result, "duration_seconds", 0)
            err = getattr(live_result, "error", None)
        elif isinstance(live_result, list):
            raw_assets = live_result
            total_live = len(raw_assets)
            duration = 0
            err = None
        else:
            raw_assets = []
            total_live = 0
            duration = 0
            err = None

        assets_data = []
        from tools.search_tools import parse_tech_and_version
        for asset in raw_assets:
            if hasattr(asset, "model_dump"):
                d = asset.model_dump()
            elif isinstance(asset, dict):
                d = dict(asset)
            else:
                try:
                    d = dict(asset)
                except Exception:
                    d = {"raw": str(asset)}

            # Explicitly parse and enrich version information associated with reported software
            components = []
            for t in d.get("technologies", []):
                s_name, s_ver = parse_tech_and_version(t)
                components.append({
                    "name": s_name,
                    "version": s_ver,
                    "version_status": "disclosed" if s_ver else "masked",
                    "signature": t,
                })
            d["software_components"] = components
            assets_data.append(d)

        with open(assets_file, "w", encoding="utf-8") as f:
            json.dump(assets_data, f, indent=2)

        # Summary
        summary_data: Dict[str, Any] = {
            "root_domain": root_domain,
            "total_subdomains_discovered": subdomains_count,
            "total_live_assets": total_live,
            "assets_file": str(assets_file),
            "scan_duration_seconds": duration,
            "error": err,
        }

        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(summary_data, f, indent=2)

        logger.info(f"Inventory stored successfully at {assets_file}")
        return assets_file

    def save_raw_output(
        self,
        root_domain: str,
        tool_name: str,
        extension: str,
        content: str,
    ) -> Path:
        """
        Saves raw, unmodified tool output file to output/<root_domain>/raw/<tool_name>.<extension>
        """
        raw_dir = self.base_output_dir / root_domain / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)

        clean_ext = extension.lstrip(".")
        raw_file = raw_dir / f"{tool_name}.{clean_ext}"

        with open(raw_file, "w", encoding="utf-8") as f:
            f.write(content)

        logger.debug(f"Saved raw tool output for {tool_name} at {raw_file}")
        return raw_file
