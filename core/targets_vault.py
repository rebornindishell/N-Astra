import json
import logging
import time
from pathlib import Path
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field
from config import config

logger = logging.getLogger("ai_asset_discovery.core.targets_vault")


class TargetScopeItem(BaseModel):
    id: str = Field(default_factory=lambda: f"tgt_{int(time.time()*1000)}")
    name: str = Field(..., description="Human-readable target name")
    domain: str = Field(..., description="Primary root domain or host (e.g. example.com)")
    scope_type: str = Field(default="domain", description="domain, wildcard, cidr, url")
    inclusion_rules: List[str] = Field(default_factory=list, description="Whitelisted domains/CIDRs")
    exclusion_rules: List[str] = Field(default_factory=list, description="Blacklisted subdomains/IPs")
    auth_vault: Dict[str, Any] = Field(default_factory=dict, description="Session cookies, Bearer tokens, headers")
    environment: str = Field(default="production", description="production, staging, development, cloud")
    description: str = Field(default="")
    created_at: float = Field(default_factory=time.time)
    last_scanned: Optional[float] = None
    assets_count: int = 0
    findings_count: int = 0
    chains_count: int = 0
    status: str = Field(default="idle", description="idle, running, completed, error")


class TargetsVaultManager:
    """
    CRUD Target Scope Manager with Inclusions, Exclusions, and Authentication Vault.
    Persists targets in output/targets_vault.json.
    """

    def __init__(self, vault_path: Optional[Path] = None):
        self.vault_file = vault_path or (config.output_dir / "targets_vault.json")
        self._targets: Dict[str, TargetScopeItem] = {}
        self._load_vault()

    def _load_vault(self):
        if self.vault_file.is_file():
            try:
                with open(self.vault_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for item_data in data:
                        target = TargetScopeItem(**item_data)
                        self._targets[target.id] = target
                logger.info(f"Loaded {len(self._targets)} targets from vault: {self.vault_file}")
            except Exception as e:
                logger.error(f"Failed to load targets vault: {e}")
        else:
            # Seed with existing output folders if any
            self._seed_from_output_dirs()

    def _seed_from_output_dirs(self):
        if config.output_dir.is_dir():
            for d in config.output_dir.iterdir():
                if d.is_dir() and not d.name.startswith("."):
                    target = TargetScopeItem(
                        name=d.name,
                        domain=d.name,
                        inclusion_rules=[d.name, f"*.{d.name}"],
                        description="Auto-discovered target from previous assessments",
                    )
                    self._targets[target.id] = target
            self._save_vault()

    def _save_vault(self):
        try:
            self.vault_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.vault_file, "w", encoding="utf-8") as f:
                json.dump([t.model_dump() for t in self._targets.values()], f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save targets vault: {e}")

    def list_targets(self) -> List[TargetScopeItem]:
        # Refresh metrics dynamically from output dirs
        for target in self._targets.values():
            target_dir = config.output_dir / target.domain
            if target_dir.is_dir():
                for fname, attr in [("assets.json", "assets_count"), ("findings.json", "findings_count"), ("attack_chains.json", "chains_count")]:
                    p = target_dir / fname
                    if p.is_file():
                        try:
                            with open(p, "r", encoding="utf-8") as f:
                                setattr(target, attr, len(json.load(f)))
                        except Exception:
                            pass
                target.last_scanned = target_dir.stat().st_mtime
        return list(self._targets.values())

    def get_target(self, target_id_or_domain: str) -> Optional[TargetScopeItem]:
        # Match by ID or Domain
        if target_id_or_domain in self._targets:
            return self._targets[target_id_or_domain]
        for t in self._targets.values():
            if t.domain.lower() == target_id_or_domain.lower() or t.name.lower() == target_id_or_domain.lower():
                return t
        return None

    def add_target(self, target_data: Dict[str, Any]) -> TargetScopeItem:
        domain = target_data.get("domain", "").strip().lower()
        # Ensure inclusion rule includes primary domain
        inclusions = target_data.get("inclusion_rules", [])
        if domain and domain not in inclusions:
            inclusions.append(domain)
            inclusions.append(f"*.{domain}")
        target_data["inclusion_rules"] = inclusions

        target = TargetScopeItem(**target_data)
        self._targets[target.id] = target
        self._save_vault()
        logger.info(f"Added target {target.name} ({target.domain}) to vault.")
        return target

    def update_target(self, target_id: str, updates: Dict[str, Any]) -> Optional[TargetScopeItem]:
        target = self._targets.get(target_id)
        if not target:
            return None
        
        for k, v in updates.items():
            if hasattr(target, k):
                setattr(target, k, v)
        
        self._save_vault()
        logger.info(f"Updated target {target.name} ({target_id}).")
        return target

    def delete_target(self, target_id: str, purge_data: bool = False) -> bool:
        target = self._targets.pop(target_id, None)
        if not target:
            return False
        
        self._save_vault()
        if purge_data:
            import shutil
            target_dir = config.output_dir / target.domain
            if target_dir.is_dir():
                shutil.rmtree(target_dir, ignore_errors=True)
                logger.info(f"Purged target directory: {target_dir}")
        return True


# Global Targets Vault Singleton
targets_vault = TargetsVaultManager()
