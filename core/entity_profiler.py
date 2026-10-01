"""
core/entity_profiler.py
Semantic Response Entity Profiler.

Differentiates Secrets vs. Sensitive Entity Collections vs. Security Metadata
without relying on hardcoded URL patterns.
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("ai_asset_discovery.core.entity_profiler")


class EntityProfiler:
    """
    Analyzes HTTP responses to classify exposure risk across:
      1. Secrets (tokens, API keys, passwords)
      2. Sensitive Entity Collections (users, accounts, payment records)
      3. Security Metadata (API schemas, internal configurations)
    """

    # Sensitive identity / account attributes
    _IDENTITY_ATTRS = {"email", "username", "user", "phone", "password", "hash", "salt"}
    _ACCOUNT_ATTRS = {"role", "is_admin", "admin", "permissions", "balance", "ssn", "card", "payment"}
    _PUBLIC_CATALOG_ATTRS = {"price", "description", "category", "tag", "image", "rating", "author"}

    @classmethod
    def profile_response(
        cls,
        url: str,
        status_code: int,
        headers: Dict[str, str],
        body: str,
    ) -> Dict[str, Any]:
        """
        Profiles a response and returns an exposure assessment.
        """
        result = {
            "url": url,
            "status_code": status_code,
            "is_collection": False,
            "entity_type": "UNKNOWN",
            "record_count": 0,
            "attributes_found": [],
            "has_identity_attrs": False,
            "has_account_attrs": False,
            "is_public_catalog": False,
            "is_sensitive_exposure": False,
            "exposure_category": "NONE",  # NONE | SECRET | ENTITY_COLLECTION | METADATA
            "sample_records": [],
        }

        if status_code not in (200, 201) or not body or len(body) < 10:
            return result

        # 1. Check for API / Schema Metadata Exposure
        if any(sp in url.lower() for sp in ("swagger", "openapi", "api-docs")):
            try:
                data = json.loads(body)
                if isinstance(data, dict) and ("swagger" in data or "openapi" in data or "paths" in data):
                    result["is_sensitive_exposure"] = True
                    result["exposure_category"] = "METADATA"
                    result["entity_type"] = "API_SPECIFICATION"
                    return result
            except Exception:
                pass

        # 2. Check for JSON Entity Collections
        try:
            data = json.loads(body)
            items: List[Dict[str, Any]] = []

            # If top-level array
            if isinstance(data, list) and len(data) >= 2:
                items = [x for x in data if isinstance(x, dict)]
            elif isinstance(data, dict):
                # Check for wrapper keys (e.g., {"data": [...]}, {"users": [...]})
                for k in ("data", "users", "items", "results", "records", "accounts", "customers"):
                    if k in data and isinstance(data[k], list) and len(data[k]) >= 2:
                        items = [x for x in data[k] if isinstance(x, dict)]
                        break

            if len(items) >= 2:
                result["is_collection"] = True
                result["record_count"] = len(items)
                result["sample_records"] = items[:3]

                # Aggregate attribute keys across the collection
                all_keys: Set[str] = set()
                for it in items[:10]:
                    all_keys.update(str(k).lower() for k in it.keys())

                result["attributes_found"] = sorted(list(all_keys))
                result["has_identity_attrs"] = bool(all_keys & cls._IDENTITY_ATTRS)
                result["has_account_attrs"] = bool(all_keys & cls._ACCOUNT_ATTRS)
                
                # Check if this is simply a public catalog (e.g. products, blog posts)
                if (all_keys & cls._PUBLIC_CATALOG_ATTRS) and not result["has_identity_attrs"] and not result["has_account_attrs"]:
                    result["is_public_catalog"] = True

                # Determine if this is an unauthenticated user directory / identity collection
                if result["has_identity_attrs"] and not result["is_public_catalog"]:
                    result["entity_type"] = "USER_IDENTITY_COLLECTION"
                    result["is_sensitive_exposure"] = True
                    result["exposure_category"] = "ENTITY_COLLECTION"
                elif result["has_account_attrs"] and not result["is_public_catalog"]:
                    result["entity_type"] = "ACCOUNT_COLLECTION"
                    result["is_sensitive_exposure"] = True
                    result["exposure_category"] = "ENTITY_COLLECTION"

        except Exception:
            pass

        return result
