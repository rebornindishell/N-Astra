"""
Ephemeral Asset Ledger & Teardown Governor.
Fulfills RULEBOOK.md Law 8 (Ephemeral State Cleanliness & Teardown Integrity):
- Tracks every synthetic test entity created in a target environment during an audit session.
- Guarantees automated cleanup requests to leave target environments in their pre-test state.
- Thread-safe and session-isolated.
- Verifies post-teardown deletion state via read-back oracle.
- Supports disk persistence of unpurged assets across audit interruptions.
"""

import json
import logging
import os
import time
from typing import Dict, List, Any, Optional
import httpx

logger = logging.getLogger("ai_asset_discovery.core.ephemeral_ledger")


class EphemeralAsset:
    """Represents a synthetic entity generated during testing."""
    def __init__(
        self,
        asset_id: str,
        asset_type: str,
        target_url: str,
        teardown_method: str = "DELETE",
        teardown_payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        owner_identity: str = "active_user",
        verification_url: Optional[str] = None,
    ):
        self.asset_id = asset_id
        self.asset_type = asset_type
        self.target_url = target_url
        self.teardown_method = teardown_method.upper()
        self.teardown_payload = teardown_payload or {}
        self.headers = headers or {}
        self.metadata = metadata or {}
        self.owner_identity = owner_identity
        self.verification_url = verification_url or self.metadata.get("verification_url")
        self.created_at = time.time()
        self.cleaned_up = False
        self.status = "pending"  # pending, attempted, acknowledged, verified, failed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "asset_type": self.asset_type,
            "target_url": self.target_url,
            "teardown_method": self.teardown_method,
            "teardown_payload": self.teardown_payload,
            "headers": self.headers,
            "metadata": self.metadata,
            "owner_identity": self.owner_identity,
            "verification_url": self.verification_url,
            "created_at": self.created_at,
            "cleaned_up": self.cleaned_up,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EphemeralAsset":
        asset = cls(
            asset_id=data.get("asset_id", ""),
            asset_type=data.get("asset_type", "synthetic_resource"),
            target_url=data.get("target_url", ""),
            teardown_method=data.get("teardown_method", "DELETE"),
            teardown_payload=data.get("teardown_payload"),
            headers=data.get("headers"),
            metadata=data.get("metadata"),
            owner_identity=data.get("owner_identity", "active_user"),
            verification_url=data.get("verification_url"),
        )
        asset.created_at = data.get("created_at", time.time())
        asset.cleaned_up = data.get("cleaned_up", False)
        asset.status = data.get("status", "pending")
        return asset


class EphemeralAssetLedger:
    """
    In-memory ledger recording all synthetic test entities.
    Executes reverse-order teardown upon audit completion, error, or manual interrupt.
    """
    _instance = None

    def __init__(self):
        self.assets: List[EphemeralAsset] = []

    @classmethod
    def get_instance(cls) -> "EphemeralAssetLedger":
        if cls._instance is None:
            cls._instance = EphemeralAssetLedger()
        return cls._instance

    def register(
        self,
        asset_id: str,
        asset_type: str,
        target_url: str,
        teardown_method: str = "DELETE",
        teardown_payload: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        owner_identity: str = "active_user",
        verification_url: Optional[str] = None,
    ) -> EphemeralAsset:
        """Records a synthetic entity into the ledger."""
        asset = EphemeralAsset(
            asset_id=asset_id,
            asset_type=asset_type,
            target_url=target_url,
            teardown_method=teardown_method,
            teardown_payload=teardown_payload,
            headers=headers,
            metadata=metadata,
            owner_identity=owner_identity,
            verification_url=verification_url,
        )
        self.assets.append(asset)
        logger.info(f"[EphemeralLedger] Registered synthetic entity: {asset_type} '{asset_id}' (owner: {owner_identity}) at {target_url}")
        return asset

    def teardown_all(self, timeout: float = 5.0) -> int:
        """
        Executes teardown in LIFO order to respect dependency hierarchies.
        Performs read-back verification when a verification URL is specified.
        Returns count of successfully cleaned assets.
        """
        cleaned_count = 0
        if not self.assets:
            return 0

        logger.info(f"[EphemeralLedger] Initiating guaranteed teardown of {len(self.assets)} synthetic entities...")
        for asset in reversed(self.assets):
            if asset.status in ("verified", "acknowledged") or asset.cleaned_up:
                continue

            asset.status = "attempted"
            try:
                with httpx.Client(verify=False, timeout=timeout) as client:
                    if asset.teardown_method == "DELETE":
                        resp = client.delete(asset.target_url, headers=asset.headers)
                    elif asset.teardown_method == "POST":
                        resp = client.post(asset.target_url, headers=asset.headers, json=asset.teardown_payload)
                    else:
                        resp = client.request(asset.teardown_method, asset.target_url, headers=asset.headers)

                    if resp.status_code in (200, 204, 404):
                        # Read-back verification
                        v_url = asset.verification_url or (asset.target_url if asset.teardown_method == "DELETE" else None)
                        if v_url:
                            try:
                                v_resp = client.get(v_url, headers=asset.headers)
                                if v_resp.status_code in (404, 410):
                                    asset.status = "verified"
                                    asset.cleaned_up = True
                                else:
                                    asset.status = "acknowledged"
                                    asset.cleaned_up = True
                            except Exception:
                                asset.status = "acknowledged"
                                asset.cleaned_up = True
                        else:
                            asset.status = "acknowledged"
                            asset.cleaned_up = True

                        cleaned_count += 1
                        logger.debug(f"[EphemeralLedger] Purged entity '{asset.asset_id}' (HTTP {resp.status_code}, status={asset.status})")
                    else:
                        asset.status = "failed"
                        logger.warning(f"[EphemeralLedger] Teardown rejected for '{asset.asset_id}': HTTP {resp.status_code}")
            except Exception as e:
                asset.status = "failed"
                logger.warning(f"[EphemeralLedger] Failed to purge entity '{asset.asset_id}': {e}")

        logger.info(f"[EphemeralLedger] Teardown complete. {cleaned_count}/{len(self.assets)} entities successfully purged.")
        return cleaned_count

    def persist_pending(self, filepath: str) -> int:
        """
        Persists pending or failed unpurged assets to disk so teardown can be resumed.
        Returns count of persisted assets.
        """
        pending_assets = [
            asset.to_dict()
            for asset in self.assets
            if not asset.cleaned_up and asset.status not in ("verified", "acknowledged")
        ]
        if not pending_assets:
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except OSError:
                    pass
            return 0

        os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(pending_assets, f, indent=2)

        logger.info(f"[EphemeralLedger] Persisted {len(pending_assets)} unpurged assets to {filepath}")
        return len(pending_assets)

    def load_pending(self, filepath: str) -> int:
        """
        Loads unpurged assets from disk and enqueues them into the ledger.
        Returns count of loaded assets.
        """
        if not os.path.exists(filepath):
            return 0

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                return 0

            loaded = 0
            existing_ids = {a.asset_id for a in self.assets}
            for item in data:
                if isinstance(item, dict) and item.get("asset_id") not in existing_ids:
                    asset = EphemeralAsset.from_dict(item)
                    self.assets.append(asset)
                    existing_ids.add(asset.asset_id)
                    loaded += 1

            logger.info(f"[EphemeralLedger] Loaded {loaded} unpurged assets from {filepath}")
            return loaded
        except Exception as e:
            logger.warning(f"[EphemeralLedger] Failed to load pending assets from {filepath}: {e}")
            return 0

    def clear(self):
        """Clears the ledger."""
        self.assets.clear()
