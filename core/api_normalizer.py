"""
N-Astra Platform — REST Parameter Normalizer & Semantic Inferrer
Ported and adapted from API-Hunter analyzer modules (normalizer.go, inferrer.go, tagger.go).
Normalizes dynamic REST URLs, detects path parameters, infers HTTP methods, and classifies endpoint risk.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("ai_asset_discovery.core.api_normalizer")


# Dynamic parameter patterns
PARAM_PATTERNS = [
    # 1. Standard numeric IDs (e.g. /1234/ or /1234)
    (re.compile(r'/(\d+)(/|$|\?)'), "id", "integer"),
    # 2. Standard UUIDs (v1-v5)
    (re.compile(r'/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(/|$|\?)', re.I), "uuid", "string"),
    # 3. MongoDB ObjectIDs (24 hex characters)
    (re.compile(r'/([a-f0-9]{24})(/|$|\?)', re.I), "objectId", "string"),
    # 4. ISO Date format (YYYY-MM-DD)
    (re.compile(r'/(\d{4}-\d{2}-\d{2})(/|$|\?)'), "date", "string"),
    # 5. Prefixed entity IDs (e.g. usr_123, org_456, proj_789, cart_abc)
    (re.compile(r'/((?:usr|user|org|team|proj|cart|order|inv|txn|acc|cust)_[a-zA-Z0-9]+)(/|$|\?)', re.I), "prefixedId", "string"),
]

# Semantic method inference patterns
METHOD_PATTERNS = [
    (re.compile(r'/(?:login|signin|authenticate|auth)', re.I), ["POST"]),
    (re.compile(r'/(?:logout|signout)', re.I), ["POST"]),
    (re.compile(r'/(?:register|signup)', re.I), ["POST"]),
    (re.compile(r'/(?:upload|import)', re.I), ["POST"]),
    (re.compile(r'/(?:download)', re.I), ["GET"]),
    (re.compile(r'/(?:export)', re.I), ["GET", "POST"]),
    (re.compile(r'/(?:search|query|filter|find)', re.I), ["GET", "POST"]),
    (re.compile(r'/(?:delete|destroy|remove)', re.I), ["POST", "DELETE"]),
    (re.compile(r'/(?:create|insert|save|submit)', re.I), ["POST"]),
    (re.compile(r'/(?:update|modify|edit|patch)', re.I), ["POST", "PUT", "PATCH"]),
    (re.compile(r'/(?:activate|enable|disable|deactivate)', re.I), ["POST"]),
    (re.compile(r'/(?:verify|confirm|validate)', re.I), ["POST", "GET"]),
    (re.compile(r'/(?:reset|forgot)', re.I), ["POST"]),
    (re.compile(r'/(?:callback|webhook)', re.I), ["POST"]),
    # PascalCase / verb-suffixed actions common in .NET & Java APIs
    (re.compile(r'(?:^|/)(?:get|fetch|list|all|by[a-z]|view|report|download|export)', re.I), ["GET"]),
    (re.compile(r'(?:^|/)(?:save|add|insert|new|submit|bulk)', re.I), ["POST"]),
    (re.compile(r'(?:^|/)(?:edit|modify|change)', re.I), ["PUT", "PATCH"]),
    (re.compile(r'(?:^|/)(?:remove|del)', re.I), ["DELETE", "POST"]),
]

# Domain classification patterns
DOMAIN_TAG_PATTERNS = [
    (re.compile(r'/(?:auth|login|signin|oauth|token|sso|session|jwt|keycloak)', re.I), "Authentication"),
    (re.compile(r'/(?:user|account|profile|member|customer|client)', re.I), "Users & Accounts"),
    (re.compile(r'/(?:admin|manage|dashboard|config|system|setting)', re.I), "Administration"),
    (re.compile(r'/(?:order|billing|payment|invoice|checkout|cart|stripe|paypal)', re.I), "Billing & Commerce"),
    (re.compile(r'/(?:file|upload|document|attachment|media|image|download)', re.I), "Files & Storage"),
    (re.compile(r'/(?:api/v[0-9]+|rest|graphql|v1|v2)', re.I), "API Core"),
]


class RESTParameterNormalizer:
    """
    Normalizes raw URLs into generalized REST routes by detecting dynamic path variables,
    inferring HTTP methods from semantic keywords, and classifying risk levels.
    """

    def __init__(self):
        pass

    def normalize_path(self, path: str) -> Tuple[str, List[Dict[str, str]]]:
        """
        Detects dynamic path parameters (numeric IDs, UUIDs, ObjectIDs, dates)
        and normalizes them into OpenAPI/REST template syntax (e.g. /{userId}/profile).
        Returns (normalized_path, parameters_list).
        """
        if not path:
            return "/", []

        # Strip query strings and fragment
        parsed = urlparse(path) if (path.startswith("http://") or path.startswith("https://")) else None
        clean_path = parsed.path if parsed else path.split("?")[0].split("#")[0]
        if not clean_path.startswith("/"):
            clean_path = "/" + clean_path

        params: List[Dict[str, str]] = []
        normalized_path = clean_path
        parts = clean_path.strip("/").split("/")

        for pattern, default_name, ptype in PARAM_PATTERNS:
            match = pattern.search(normalized_path)
            while match:
                val = match.group(1)
                trailing = match.group(2) if len(match.groups()) > 1 else ""

                # Context-aware parameter naming: look at the preceding segment
                param_name = default_name
                for i, part in enumerate(parts):
                    if part == val and i > 0:
                        parent_resource = parts[i - 1]
                        # Singularize resource name (e.g. users -> user, baskets -> basket)
                        singular = parent_resource[:-1] if parent_resource.endswith("s") and len(parent_resource) > 2 else parent_resource
                        param_name = f"{singular}Id"
                        break

                placeholder = "{" + param_name + "}"
                # Replace specific instance
                target_str = f"/{val}{trailing}"
                replacement_str = f"/{placeholder}{trailing}"
                normalized_path = normalized_path.replace(target_str, replacement_str, 1)

                params.append({
                    "name": param_name,
                    "in": "path",
                    "type": ptype,
                    "example": val,
                    "required": True,
                })
                match = pattern.search(normalized_path)

        # Clean any double slashes
        normalized_path = re.sub(r'/+', '/', normalized_path)
        return normalized_path, params

    def infer_methods(self, path: str) -> List[str]:
        """
        Infers applicable HTTP methods based on URL path semantic patterns
        and REST conventions.
        """
        lower_path = path.lower()

        # Specific keyword match
        for pattern, methods in METHOD_PATTERNS:
            if pattern.search(lower_path):
                return list(methods)

        # Ends with an ID parameter (/resource/{id}) -> typically CRUD endpoint
        if re.search(r'\{[a-zA-Z0-9_]*id\}$', lower_path) or re.search(r'\{[a-zA-Z0-9_]*uuid\}$', lower_path):
            return ["GET", "PUT", "PATCH", "DELETE"]

        # Default collection endpoint
        return ["GET", "POST"]

    def classify_domain_tag(self, path: str) -> str:
        """Categorizes endpoint into a domain group for spec organization."""
        for pattern, tag in DOMAIN_TAG_PATTERNS:
            if pattern.search(path):
                return tag
        return "General API"

    def classify_risk(self, path: str, methods: Optional[List[str]] = None) -> str:
        """
        Scores endpoint risk level for prioritizing security testing.
        Returns: critical, high, medium, or low.
        """
        lower_path = path.lower()
        methods = [m.upper() for m in (methods or [])]

        # Critical: Admin, Auth bypass, Exec, Debug, Internal configs
        if any(k in lower_path for k in ("admin", "debug", "exec", "eval", "shell", "internal", "actuator", "config", "env", "dump", "backup")):
            return "critical"
        if any(k in lower_path for k in ("token", "jwt", "password", "secret", "reset-password", "auth", "login")):
            return "critical"

        # High: Write methods, uploads, financial, user data
        if any(k in lower_path for k in ("upload", "import", "billing", "payment", "card", "order", "checkout", "transfer")):
            return "high"
        if any(m in ("PUT", "PATCH", "DELETE") for m in methods):
            return "high"

        # Medium: Data queries, user profiles, documents
        if any(k in lower_path for k in ("user", "profile", "document", "report", "export", "search")):
            return "medium"

        return "low"

    def normalize_url(self, raw_url: str) -> Dict[str, Any]:
        """
        Full pipeline: parse, normalize path, extract path and query params, infer methods and risk.
        """
        parsed = urlparse(raw_url)
        path = parsed.path or "/"
        norm_path, path_params = self.normalize_path(path)
        methods = self.infer_methods(norm_path)
        tag = self.classify_domain_tag(norm_path)
        risk = self.classify_risk(norm_path, methods)

        query_params = []
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            for k, vals in qs.items():
                query_params.append({
                    "name": k,
                    "in": "query",
                    "type": "string",
                    "example": vals[0] if vals else "",
                    "required": False,
                })

        return {
            "original_url": raw_url,
            "host": parsed.netloc,
            "scheme": parsed.scheme or "http",
            "path": path,
            "normalized_path": norm_path,
            "path_parameters": path_params,
            "query_parameters": query_params,
            "inferred_methods": methods,
            "tag": tag,
            "risk": risk,
        }
