# Dynamic transport parameters to ignore when identifying operations and parameters
DYNAMIC_TRANSPORT_PARAMS = {
    "t", "sid", "eio", "transport", "_", "timestamp", "cache_buster",
    "cb", "time", "nocache", "rnd", "bust"
}

import re
import urllib.parse
from typing import Dict, List, Any, Optional, Tuple
from pydantic import BaseModel, Field

# Matches integer IDs: 1 to 12 digits
INTEGER_ID_PATTERN = re.compile(r"^\d{1,12}$")
# Matches standard UUIDs
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
# Matches 24-character MongoDB ObjectIDs or hex hashes (32/40/64 chars)
HEX_ID_PATTERN = re.compile(r"^(?:[0-9a-f]{24}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)

# Version segment patterns that must NEVER be normalized into an ID placeholder
VERSION_SEGMENT_PATTERN = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)

# Functional router query parameter names (e.g. index.php?page=user-info.php)
# These act as controller/route selectors, NOT generic data parameters!
FUNCTIONAL_ROUTE_PARAMS = {
    "page", "action", "cmd", "do", "view", "module", "controller",
    "sub", "op", "tab", "component", "target", "file", "sec"
}

# Known file extensions used in dynamic server-side dispatchers that must be protected
FUNCTIONAL_EXTENSIONS = (
    ".php", ".jsp", ".jspx", ".asp", ".aspx",
    ".do", ".action", ".cfm", ".cgi", ".pl"
)

# Common API prefixes
API_PREFIXES = ("/api/", "/rest/", "/graphql", "/ajax/", "/v1/", "/v2/", "/v3/", "/service/")

# Unrendered client-side template expression pattern (e.g. {{href}}, %7B%7BblueSky%7D%7D)
UNRENDERED_TEMPLATE_PATTERN = re.compile(r"(?:\{\{.*?\}\}|%7B%7B.*?%7D%7D)", re.IGNORECASE)


class NormalizedOperation(BaseModel):
    """
    Canonical representation of an HTTP operation.
    Preserves exact observations while grouping structurally identical REST targets.
    """
    operation_id: str                          # e.g. "GET /api/users/{id}" or "GET /index.php?page=user-info.php"
    method: str                                # e.g. "GET", "POST"
    canonical_path: str                        # e.g. "/api/users/{id}"
    raw_path: str                              # e.g. "/api/users/1"
    raw_url: str                               # e.g. "http://target/api/users/1"
    is_api: bool = False
    is_ui_route: bool = False
    is_transport: bool = False
    route_parameters: Dict[str, str] = Field(default_factory=dict)     # e.g. {"id": "1"}
    query_parameters: Dict[str, Any] = Field(default_factory=dict)
    dispatcher_param: Optional[Tuple[str, str]] = None                # e.g. ("page", "user-info.php")


class EndpointNormalizer:
    """
    Conservative endpoint and route normalizer.
    Guarantees:
    1. REST parameter grouping: /api/users/1 and /api/users/2 -> /api/users/{id}
    2. Legacy PHP dispatcher protection: index.php?page=user-info.php and index.php?page=dns-lookup.php remain distinct
    3. Versioned API protection: /api/v1/users and /api/v2/users remain distinct
    4. SPA hash route preservation: /#/basket and /#/search remain distinct UI routes
    5. UI Route vs API Endpoint classification
    """

    @classmethod
    def is_session_destructive_or_reset_route(cls, url_or_path: str) -> bool:
        """
        Safety Guard: Detects session-destroying endpoints (e.g. logout, signout, deauth)
        to preserve authenticated session continuity during autonomous exploration.
        """
        if not url_or_path:
            return False
        parsed = urllib.parse.urlparse(str(url_or_path))
        p_low = (parsed.path or "").lower()
        path_segments = [s.strip() for s in p_low.split("/") if s.strip()]
        destructive_segments = {
            "logout", "signout", "logoff", "deauth", "destroy_session"
        }
        return any(seg in destructive_segments for seg in path_segments)

    @classmethod
    def is_api_endpoint(cls, url_or_path: str) -> bool:
        """Determines if a URL or path is an API endpoint rather than a browser UI page."""
        parsed = urllib.parse.urlparse(url_or_path)
        path = parsed.path.lower()
        if parsed.fragment and parsed.fragment.startswith("/"):
            # Fragment-based SPA routes are UI views
            return False
        if any(path.startswith(prefix) or prefix in path for prefix in API_PREFIXES):
            return True
        if path.endswith(".json") or path.endswith(".xml") or path.endswith(".jsonl"):
            return True
        return False

    @classmethod
    def is_unrendered_template_route(cls, url_or_route: str) -> bool:
        """Determines if a URL or route contains unrendered client-side template expressions (e.g. {{href}})."""
        return bool(UNRENDERED_TEMPLATE_PATTERN.search(url_or_route or ""))

    CSS_PSEUDO_OR_POLYFILL_PATTERN = re.compile(
        r"(?:/:(?:enabled|disabled|checked|focus|hover|active|visited|link|first-child|last-child|nth-child|root|empty)\b|/-polyfill\b|/\[.*?\])",
        re.IGNORECASE
    )

    VENDOR_SDK_PATH_PATTERNS = [
        r"^/api/picker/1\.0/",
        r"^/google\.picker/",
        r"^/recaptcha/api/",
        r"^/cdn-cgi/",
        r"^/socket\.io/",
    ]

    @classmethod
    def is_invalid_or_pseudo_route(cls, url_or_path: str) -> bool:
        """
        Determines if a URL or path is a CSS pseudo-class, polyfill artifact,
        or third-party vendor SDK endpoint (Flaw #14, #15).
        """
        if not url_or_path:
            return True
        parsed = urllib.parse.urlparse(str(url_or_path))
        p = parsed.path or ""

        # 1. CSS pseudo-class or polyfill
        if cls.CSS_PSEUDO_OR_POLYFILL_PATTERN.search(p):
            return True

        # 2. Third-party vendor SDK path
        if any(re.search(pat, p, re.IGNORECASE) for pat in cls.VENDOR_SDK_PATH_PATTERNS):
            return True

        # 3. Client bundle artifacts / invalid path tokens
        p_low = p.lower()
        if any(tok in p_low for tok in ("webpack://", "[object%20object]", "/undefined/", "/null/")):
            return True

        return False

    @classmethod
    def is_valid_http_method(cls, method: str) -> bool:
        """Validates that HTTP method is an actionable wire method."""
        return (method or "").upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

    @classmethod
    def is_in_scope(cls, url_or_route: str, target_base_url: str) -> bool:
        """
        Determines if a URL or route belongs to the target application's origin/network scope.
        Strictly enforces AGENTS.md Section 6 Safety Boundary.
        """
        if not url_or_route or not target_base_url:
            return True
        parsed_target = urllib.parse.urlparse(target_base_url)
        parsed_cand = urllib.parse.urlparse(url_or_route)
        if not parsed_cand.netloc:
            # Relative paths belong to the target
            return True
        return parsed_cand.netloc.lower() == parsed_target.netloc.lower()

    @classmethod
    def is_spa_hash_route(cls, url_or_route: str) -> bool:
        """Determines if the route uses client-side SPA hash navigation (e.g. /#/basket)."""
        if "#" not in url_or_route:
            return False
        frag = url_or_route.split("#", 1)[1]
        return frag.startswith("/")

    @classmethod
    def extract_spa_route(cls, raw_url_or_route: str) -> str:
        """Extracts the clean SPA hash route, e.g. http://target:3000/#/basket -> /#/basket."""
        if "#/" in raw_url_or_route:
            frag = raw_url_or_route.split("#", 1)[1]
            return f"#{frag}"
        return raw_url_or_route

    @classmethod
    def normalize_ui_route(cls, url_or_route: str) -> str:
        """
        Normalizes a browser-navigable UI route without stripping SPA hash routes.
        Preserves /#/dashboard, /#/search, /app/endpoint/view/, etc.
        """
        cleaned = (url_or_route or "").strip()
        if not cleaned:
            return "/"

        parsed = urllib.parse.urlparse(cleaned)
        
        # Check for SPA hash route
        if parsed.fragment and parsed.fragment.startswith("/"):
            # In SPA HashLocationStrategy, client-side routes mount at the application root /#<fragment>.
            # Transient paths from prior pages (e.g. /photo-wall#/login or /about#/contact)
            # must normalize to their true canonical SPA routes (/#/login, /#/contact).
            frag = parsed.fragment
            if not frag.startswith("/"):
                frag = f"/{frag}"
            return f"/#{frag}"

        # Non-hash UI route: normalize trailing slash unless root
        path = parsed.path or "/"
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/")

        # Preserve functional query parameters if present
        if parsed.query:
            q_dict = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            functional_parts = []
            for k in sorted(q_dict.keys()):
                if k.lower() in FUNCTIONAL_ROUTE_PARAMS or any(
                    any(str(v).lower().endswith(ext) for ext in FUNCTIONAL_EXTENSIONS)
                    for v in q_dict[k]
                ):
                    val = q_dict[k][0] if q_dict[k] else ""
                    functional_parts.append(f"{k}={val}")
            if functional_parts:
                return f"{path}?{'&'.join(functional_parts)}"

        return path

    @classmethod
    def normalize_http_operation(
        cls,
        method: str,
        raw_url: str,
        query_params: Optional[Dict[str, Any]] = None,
    ) -> NormalizedOperation:
        """
        Calculates the canonical operation signature while preserving exact observations.
        """
        method = (method or "GET").upper()
        parsed = urllib.parse.urlparse(raw_url)
        raw_path = parsed.path or "/"

        # Parse query parameters from URL or argument
        merged_query = {}
        if parsed.query:
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            merged_query.update({k: v[0] if len(v) == 1 else v for k, v in qs.items()})
        if query_params:
            merged_query.update(query_params)

        # Check for transport polling endpoints (Socket.IO, SSE, WebSocket polling)
        raw_path_low = raw_path.lower()
        if "/socket.io" in raw_path_low:
            meaningful_query = {k: v for k, v in merged_query.items() if k.lower() not in DYNAMIC_TRANSPORT_PARAMS}
            return NormalizedOperation(
                operation_id=f"{method} /socket.io",
                method=method,
                canonical_path="/socket.io",
                raw_path=raw_path,
                raw_url=raw_url,
                is_api=True,
                is_ui_route=False,
                is_transport=True,
                route_parameters={},
                query_parameters=meaningful_query,
                dispatcher_param=None,
            )

        # 1. Check for legacy functional dispatcher (e.g. index.php?page=user-info.php)
        # Guard: never promote unbounded attack payloads (traversal, CRLF, whitespace, quotes, '//', raw HTTP)
        # into distinct dispatcher operations.
        dispatcher_param = None
        for k, v in merged_query.items():
            k_lower = k.lower()
            val_raw = str(v)
            val_str = val_raw.lower()
            is_clean_selector = (
                bool(re.match(r"^[a-zA-Z0-9_./-]{1,80}$", val_raw))
                and ".." not in val_raw
                and "//" not in val_raw
                and not val_raw.startswith("/")
            )
            if not is_clean_selector:
                continue
            has_functional_ext = any(val_str.endswith(ext) for ext in FUNCTIONAL_EXTENSIONS)
            is_route_like = ("/" in val_str or "\\" in val_str) and not val_str.startswith("http")
            is_functional_key = k_lower in FUNCTIONAL_ROUTE_PARAMS

            if is_functional_key or has_functional_ext or is_route_like:
                # This parameter selects the server-side controller/page. DO NOT NORMALIZE AWAY!
                dispatcher_param = (k, str(v))
                break

        # 2. Check for SPA Hash Route (e.g. /#/basket)
        is_spa = cls.is_spa_hash_route(raw_url)
        is_api = cls.is_api_endpoint(raw_url)

        # 3. Path Segment Normalization (Conservative REST matching)
        segments = [s for s in raw_path.split("/") if s]
        normalized_segments: List[str] = []
        route_params: Dict[str, str] = {}

        for idx, seg in enumerate(segments):
            # INVARIANT: Never normalize version strings like 'v1', 'v2'
            if VERSION_SEGMENT_PATTERN.match(seg):
                normalized_segments.append(seg)
                continue

            # Check if this segment represents an entity ID
            is_int_id = INTEGER_ID_PATTERN.match(seg) is not None
            is_uuid = UUID_PATTERN.match(seg) is not None
            is_hex_id = HEX_ID_PATTERN.match(seg) is not None

            if is_int_id or is_uuid or is_hex_id:
                # Derive parameter name from preceding segment if available (e.g. /users/1 -> user_id)
                preceding = segments[idx - 1] if idx > 0 else "entity"
                param_name = f"{preceding.rstrip('s')}_id" if preceding.endswith("s") else f"{preceding}_id"
                param_name = param_name.lstrip("/")
                route_params[param_name] = seg
                route_params[f"path_id_{seg}"] = seg
                route_params["id"] = seg

                if is_uuid:
                    normalized_segments.append("{uuid}")
                else:
                    normalized_segments.append("{id}")
            else:
                normalized_segments.append(seg)

        canonical_path = "/" + "/".join(normalized_segments) if normalized_segments else "/"

        # 4. Construct canonical operation ID
        if is_spa:
            # SPA hash route operation
            frag = cls.extract_spa_route(raw_url)
            operation_id = f"UI {frag}"
            is_ui = True
        elif dispatcher_param:
            # Legacy dispatcher operation: preserve functional query selector
            disp_k, disp_v = dispatcher_param
            canonical_path_disp = f"{canonical_path}?{disp_k}={disp_v}"
            operation_id = f"{method} {canonical_path_disp}"
            canonical_path = canonical_path_disp
            is_ui = not is_api
        else:
            operation_id = f"{method} {canonical_path}"
            is_ui = not is_api

        # Filter out dynamic transport noise from query parameters
        meaningful_query = {k: v for k, v in merged_query.items() if k.lower() not in DYNAMIC_TRANSPORT_PARAMS}
        return NormalizedOperation(
            operation_id=operation_id,
            method=method,
            canonical_path=canonical_path,
            raw_path=raw_path,
            raw_url=raw_url,
            is_api=is_api,
            is_ui_route=is_ui,
            is_transport=False,
            route_parameters=route_params,
            query_parameters=meaningful_query,
            dispatcher_param=dispatcher_param,
        )
