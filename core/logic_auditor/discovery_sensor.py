import json
import logging
import re
import urllib.parse
from typing import Dict, List, Any, Optional, Set, Tuple
from .normalizer import EndpointNormalizer

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.discovery_sensor")


class JavaScriptAssetMiner:
    """
    Client-side AST and script reversal miner (Pillar 5).
    Extracts hidden internal API endpoints, route definitions, query parameters,
    and dangerous client-side DOM execution sinks from JavaScript bundles,
    webpack chunks, and source maps.
    """

    API_PATH_REGEX = re.compile(
        r"""['"`](/(?:api|rest|v[0-9]|graphql|auth|oauth|user|admin|account|service|internal)[a-zA-Z0-9_\-\./\?=&%]*)['"`]""",
        re.IGNORECASE,
    )
    SPA_ROUTE_REGEX = re.compile(
        r"""['"`](/#/[a-zA-Z0-9_\-\./]*)['"`]|path:\s*['"`]([a-zA-Z0-9_\-\./]+)['"`]""",
        re.IGNORECASE,
    )
    DOM_SINK_REGEX = re.compile(
        r"""\b(innerHTML|outerHTML|document\.write|document\.writeln|eval|setTimeout\s*\([^,]+['"`]|location\.href\s*=|location\.replace|location\.assign|window\.postMessage)\b"""
    )
    PARAM_NAME_REGEX = re.compile(
        r"""(?:params|query|data|variables|body)\s*:\s*\{([^}]+)\}""",
        re.IGNORECASE,
    )

    @classmethod
    def mine_script_content(cls, js_content: str, base_url: str = "") -> Dict[str, Any]:
        """
        Parses raw frontend JavaScript text to harvest candidate attack surfaces.
        Returns:
            {
                "api_endpoints": List[str],
                "spa_routes": List[str],
                "parameters": List[str],
                "dom_sinks": List[str],
                "sourcemap_url": Optional[str],
            }
        """
        if not js_content:
            return {"api_endpoints": [], "spa_routes": [], "parameters": [], "dom_sinks": [], "sourcemap_url": None}

        api_endpoints: Set[str] = set()
        spa_routes: Set[str] = set()
        parameters: Set[str] = set()
        dom_sinks: Set[str] = set()
        sourcemap_url = None

        # 1. Harvest API endpoints
        for match in cls.API_PATH_REGEX.finditer(js_content):
            ep = match.group(1).strip()
            # Filter noise and file extensions that are not endpoints
            if ep and not ep.endswith((".png", ".jpg", ".jpeg", ".gif", ".css", ".svg", ".woff", ".woff2", ".ico")):
                if base_url:
                    full_ep = urllib.parse.urljoin(base_url, ep)
                    api_endpoints.add(full_ep)
                else:
                    api_endpoints.add(ep)

        # 2. Harvest SPA routes
        for match in cls.SPA_ROUTE_REGEX.finditer(js_content):
            r = match.group(1) or match.group(2)
            if r and len(r) > 1 and not r.startswith("//"):
                spa_routes.add(r.strip())

        # 3. Harvest dangerous DOM execution sinks
        for match in cls.DOM_SINK_REGEX.finditer(js_content):
            dom_sinks.add(match.group(1))

        # 4. Harvest parameter names
        for match in cls.PARAM_NAME_REGEX.finditer(js_content):
            block = match.group(1)
            for param_pair in block.split(","):
                if ":" in param_pair:
                    pk = param_pair.split(":", 1)[0].strip().strip('"\'')
                    if pk and len(pk) < 40 and re.match(r"^[a-zA-Z0-9_]+$", pk):
                        parameters.add(pk)

        # 5. Check for sourcemap reference
        sm_match = re.search(r"//#\s*sourceMappingURL=([^\s]+)", js_content)
        if sm_match:
            sm_raw = sm_match.group(1).strip()
            sourcemap_url = urllib.parse.urljoin(base_url, sm_raw) if base_url else sm_raw

        return {
            "api_endpoints": sorted(api_endpoints),
            "spa_routes": sorted(spa_routes),
            "parameters": sorted(parameters),
            "dom_sinks": sorted(dom_sinks),
            "sourcemap_url": sourcemap_url,
        }


class DiscoverySensor:
    """
    Continuous Discovery Sensor Feeder (Loop 3).
    Ingests background discovery findings (from Katana, Dirsearch, OpenAPI specs,
    JavaScript AST mining, or historical assets) and prioritizes high-value administrative
    and API routes to feed the Browser Driver's exploration frontier.
    """

    def __init__(self, target_domain: str):
        self.target_domain = target_domain.lower()
        self.ingested_urls: Set[str] = set()

    def ingest_urls(self, raw_urls: List[str]) -> List[Dict[str, Any]]:
        """
        Filters and scores in-scope URLs from discovery tools.
        Returns a list of scored route candidates: {url, priority, score, reason}.
        """
        candidates: List[Dict[str, Any]] = []

        for raw_u in raw_urls:
            cleaned = (raw_u or "").strip()
            if not cleaned or cleaned.startswith("javascript:"):
                continue
            # Ignore standard in-page scroll anchors, but preserve SPA hash routes (e.g. #/basket)
            if cleaned.startswith("#") and not cleaned.startswith("#/"):
                continue

            parsed = urllib.parse.urlparse(cleaned)
            # Ensure target domain scope if netloc present
            if parsed.netloc and self.target_domain not in parsed.netloc.lower():
                continue

            # Preserve SPA hash routes in normalized URL
            if parsed.fragment and parsed.fragment.startswith("/"):
                norm_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, parsed.query, parsed.fragment))
            else:
                norm_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.params, parsed.query, ""))

            if norm_url in self.ingested_urls:
                continue

            self.ingested_urls.add(norm_url)
            score, priority, reason = self._score_url(parsed)

            candidates.append({
                "url": norm_url,
                "path": parsed.path or "/",
                "score": score,
                "priority": priority,
                "reason": reason,
            })

        # Sort highest score first
        candidates.sort(key=lambda x: x["score"], reverse=True)
        return candidates

    def ingest_javascript_content(self, js_content: str, base_url: str = "") -> List[Dict[str, Any]]:
        """
        Mines JavaScript bundle content and ingests discovered API endpoints and SPA routes.
        Returns newly scored candidate endpoints.
        """
        mined = JavaScriptAssetMiner.mine_script_content(js_content, base_url=base_url)
        all_discovered = list(mined["api_endpoints"])
        for r in mined["spa_routes"]:
            if base_url:
                all_discovered.append(urllib.parse.urljoin(base_url, r))
        logger.info(
            f"[DiscoverySensor 📦 JS Miner] Extracted {len(mined['api_endpoints'])} API endpoints, "
            f"{len(mined['spa_routes'])} SPA routes, {len(mined['parameters'])} parameters, "
            f"{len(mined['dom_sinks'])} DOM sinks."
        )
        return self.ingest_urls(all_discovered)

    def ingest_openapi_spec(self, spec_data: Any, base_url: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Parses OpenAPI/Swagger JSON, YAML, Postman, GraphQL, WSDL, URL, file, or dict
        to extract standardized API endpoints and operations. Target-agnostic and multi-style.
        """
        import os
        from core.api_spec_discovery import parse_api_specification
        target_base = base_url or f"http://{self.target_domain}"

        content = spec_data
        if isinstance(spec_data, str):
            s_str = spec_data.strip()
            if s_str.startswith(("http://", "https://")):
                try:
                    import urllib.request
                    req = urllib.request.Request(s_str, headers={"User-Agent": "N-Astra-LogicAuditor/2.0"})
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        content = resp.read().decode("utf-8", errors="ignore")
                except Exception as e:
                    logger.warning(f"[DiscoverySensor] Could not fetch API spec from {s_str}: {e}")
                    return []
            elif os.path.exists(s_str):
                try:
                    with open(s_str, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except Exception as e:
                    logger.warning(f"[DiscoverySensor] Could not read API spec file {s_str}: {e}")
                    return []

        candidates = parse_api_specification(content, base_url=target_base)
        for c in candidates:
            if "url" in c:
                self.ingested_urls.add(c["url"])
        candidates.sort(key=lambda x: x["score"], reverse=True)
        return candidates

    def auto_discover_api_specs(
        self,
        base_url: str,
        candidate_endpoints: Optional[List[str]] = None,
        auth_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Dynamically discovers and ingests API specifications across candidate endpoints,
        external wordlists, Link headers, and passive HTML/JS extraction.
        Target-agnostic, multi-format (OpenAPI, Swagger, Postman, GraphQL, WSDL), and future-proof.
        """
        from core.api_spec_discovery import APISpecDiscoveryEngine
        engine = APISpecDiscoveryEngine(base_url, auth_headers=auth_headers)
        candidates, spec_url = engine.discover_and_parse(
            candidate_endpoints=candidate_endpoints,
            circuit_breaker_threshold=15,
        )
        for c in candidates:
            if "url" in c:
                self.ingested_urls.add(c["url"])
        return candidates, spec_url

    def _score_url(self, parsed: urllib.parse.ParseResult) -> Tuple[int, str, str]:
        """Calculates interest score and priority based on technical wire characteristics."""
        path_segs = [s for s in parsed.path.split("/") if s]

        # 1. Direct wire input controllability (Query parameters)
        if parsed.query:
            q_count = len(urllib.parse.parse_qs(parsed.query))
            if q_count >= 2:
                return 90, "HIGH", f"High input density ({q_count} query parameters)"
            return 75, "HIGH", "Contains controllable query parameters"

        # 2. Dynamic entity or parameterization in path (numeric ID, UUID, hex hash)
        if any(seg.isdigit() or len(seg) >= 24 or (len(seg) >= 8 and "-" in seg) for seg in path_segs):
            return 80, "HIGH", "Parameterized path segment (entity identifier)"

        # 3. Structural route depth (nested functional controllers)
        if len(path_segs) >= 3:
            return 60, "NORMAL", f"Deep application controller hierarchy (depth {len(path_segs)})"
        elif len(path_segs) == 2:
            return 50, "NORMAL", "Nested application route"

        return 30, "NORMAL", "Standard application endpoint"

    def ingest_katana_output(self, katana_data: Any) -> List[Dict[str, Any]]:
        """
        Parses Katana crawler outputs (JSON lines, list of dictionaries, or raw URLs)
        and scores the discovered endpoints for the exploration frontier.
        """
        extracted_urls: List[str] = []

        if isinstance(katana_data, str):
            for line in katana_data.strip().splitlines():
                line = line.strip()
                if not line:
                    continue
                if line.startswith("{") and line.endswith("}"):
                    try:
                        record = json.loads(line)
                        u = record.get("endpoint") or record.get("url") or (record.get("request", {}).get("url"))
                        if u:
                            extracted_urls.append(str(u))
                    except Exception:
                        pass
                else:
                    extracted_urls.append(line)
        elif isinstance(katana_data, list):
            for item in katana_data:
                if isinstance(item, dict):
                    u = item.get("endpoint") or item.get("url") or (item.get("request", {}).get("url"))
                    if u:
                        extracted_urls.append(str(u))
                elif isinstance(item, str):
                    extracted_urls.append(item)

        logger.info(f"[DiscoverySensor] Katana ingestion parsed {len(extracted_urls)} candidate URLs.")
        return self.ingest_urls(extracted_urls)


class LoopConvergenceDetector:
    """
    Loop 3: Autonomous Convergence & Safety Circuit Breaker.
    Monitors browser actions, DOM mutation hashes, and route traversal.
    Triggers graceful convergence when no new state transitions are discovered.
    """

    def __init__(self, loop_threshold: int = 3, safety_limit: int = 150):
        self.loop_threshold = loop_threshold
        self.safety_limit = safety_limit
        self.visited_state_signatures: Set[str] = set()
        self.action_history: List[Tuple[str, str]] = []
        self.consecutive_stale_actions = 0

    @classmethod
    def compute_state_signature(
        cls,
        url: str,
        num_interactive_elements: int,
        visible_forms: Optional[List[str]] = None,
    ) -> str:
        """Computes a structural DOM state hash invariant."""
        import hashlib
        parsed = urllib.parse.urlparse(url)
        norm_path = parsed.path.rstrip("/") or "/"
        forms_repr = ",".join(sorted(visible_forms or []))
        raw = f"{norm_path}|{parsed.query}|{num_interactive_elements}|{forms_repr}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def record_step(
        self,
        state_sig: str,
        action_sig: str,
        new_routes_discovered: int = 0,
        new_forms_discovered: int = 0,
    ) -> Tuple[bool, str]:
        """
        Records a step and evaluates loop convergence.
        Returns: (should_converge, reason)
        """
        self.action_history.append((state_sig, action_sig))
        is_new_state = state_sig not in self.visited_state_signatures
        self.visited_state_signatures.add(state_sig)

        if new_routes_discovered > 0 or new_forms_discovered > 0 or is_new_state:
            self.consecutive_stale_actions = 0
            return False, "Progress observed: new state or frontier routes discovered."

        self.consecutive_stale_actions += 1

        # Check for repetitive (state, action) cycles
        recent_occurrences = sum(1 for s, a in self.action_history[-10:] if s == state_sig and a == action_sig)
        if recent_occurrences >= self.loop_threshold:
            return True, f"Loop detected: (State {state_sig}, Action {action_sig}) repeated {recent_occurrences} times without state progress."

        if self.consecutive_stale_actions >= (self.loop_threshold * 4):
            return True, f"Stagnation detected: {self.consecutive_stale_actions} actions taken without discovering new routes or forms."

        if len(self.action_history) >= self.safety_limit:
            return True, f"Safety ceiling reached: {self.safety_limit} total actions executed."

        return False, "Exploration continuing."


# Canonical alias for LoopConvergenceDetector used across Auditor exploration loops
FrontierConvergenceTracker = LoopConvergenceDetector

