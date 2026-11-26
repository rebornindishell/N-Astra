"""
Security Observation Normalizer for N-Astra Phase 3A.
Transforms multi-source system signals (World Model nodes, wire intercepts, HAR entries,
and browser actions) into canonical, provenance-tracked SecurityObservation domain models.
"""

from collections import defaultdict
from enum import Enum
import hashlib
import json
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.observation_normalizer")


class ObservationType(str, Enum):
    HTTP_OPERATION = "http_operation"
    RESPONSE_ANOMALY = "response_anomaly"
    INPUT_REFLECTION = "input_reflection"
    AUTH_CHALLENGE = "auth_challenge"
    UI_STATE_TRANSITION = "ui_state_transition"
    DISCLOSED_PARAMETER = "disclosed_parameter"
    SCANNER_OBSERVATION = "scanner_observation"


class IdentityState(str, Enum):
    ANONYMOUS = "anonymous"          # Explicitly unauthenticated guest session
    AUTHENTICATED = "authenticated"  # Verified session with known active principal
    UNKNOWN = "unknown"              # Identity could not be deterministically established


class StimulusType(str, Enum):
    ROUTE_NAVIGATION = "route_navigation"            # Stimulated by visiting/rendering a route
    DISCRETE_UI_ACTION = "discrete_ui_action"        # Stimulated by user click, form fill, etc.
    BACKGROUND_INDEPENDENT = "background_independent"# Polling, heartbeat, or interval fetch
    UNKNOWN = "unknown"                              # Stimulus could not be determined


class SourceComponent(str, Enum):
    WIRE_INTERCEPTOR = "wire_interceptor"
    BROWSER_ENGINE = "browser_engine"
    WORLD_MODEL = "world_model"
    JS_AST_EXTRACTOR = "js_ast_extractor"
    PASSIVE_SENSOR = "passive_sensor"


class SecurityObservation(BaseModel):
    model_config = ConfigDict(frozen=False)

    observation_id: str = Field(
        default="",
        description="Deterministic identifier: obs_<sha256(canonical_wire_signature)>"
    )
    observation_type: ObservationType = Field(
        default=ObservationType.HTTP_OPERATION,
        description="Functional category of the security observation"
    )
    source_component: SourceComponent = Field(
        default=SourceComponent.WIRE_INTERCEPTOR,
        description="System component that generated this observation"
    )
    timestamp: float = Field(
        default_factory=time.time,
        description="UNIX epoch timestamp when observed"
    )
    target_url: str = Field(
        default="",
        description="Target base URL of the application"
    )
    route_path: str = Field(
        default="",
        description="Normalized URL path or route"
    )
    http_method: Optional[str] = Field(
        default="GET", description="HTTP method if applicable"
    )
    stimulus_type: StimulusType = Field(
        default=StimulusType.UNKNOWN,
        description="How this observation was triggered (explicitly UNKNOWN if unassigned)"
    )
    identity_state: IdentityState = Field(
        default=IdentityState.UNKNOWN,
        description="Identity status during observation (never defaults to anonymous)"
    )
    principal_id: Optional[str] = Field(
        default=None, description="Identifier of authenticated user if identity_state == AUTHENTICATED"
    )

    # Decoupled 4-Dimensional Metrics (None default to 1.0)
    source_reliability: float = Field(
        default=0.90, ge=0.0, le=1.0, description="Inherent component reliability"
    )
    attribution_confidence: float = Field(
        default=0.85, ge=0.0, le=1.0, description="Attribution to action/route"
    )
    observation_confidence: float = Field(
        default=0.88, ge=0.0, le=1.0, description="Confidence that event occurred as recorded"
    )
    evidence_strength: float = Field(
        default=0.80, ge=0.0, le=1.0, description="Inherent signal strength as security evidence"
    )

    # Provenance & Reference Graph
    correlation_type: str = Field(
        default="unknown",
        description="Original wire correlation: explicit_context, cdp_initiator, low_confidence_fallback, unassociated"
    )
    world_model_refs: Dict[str, str] = Field(
        default_factory=dict,
        description="Pointers to World Model nodes: {'operation_id': '...', 'action_id': '...', 'route_id': '...'}"
    )
    raw_evidence_ref: Dict[str, Any] = Field(
        default_factory=dict,
        description="Pointers to raw HAR entry, byte offsets, and response sample without duplicating large bodies"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Technical characteristics (status_code, content_type, parameter_name, reflection_context)"
    )

    def __init__(self, **data: Any):
        # Support convenience aliases
        if "id" in data and not data.get("observation_id"):
            data["observation_id"] = data.pop("id")
        if "route_or_url" in data:
            val = data.pop("route_or_url")
            if not data.get("target_url"):
                data["target_url"] = val
            if not data.get("route_path"):
                data["route_path"] = val
        if "status_code" in data:
            sc = data.pop("status_code")
            data.setdefault("metadata", {})["status_code"] = sc
        if "parameters" in data:
            params = data.pop("parameters")
            data.setdefault("metadata", {})["parameters"] = params
        if "raw_evidence" in data:
            ev = data.pop("raw_evidence")
            data["raw_evidence_ref"] = ev
        super().__init__(**data)

    @property
    def id(self) -> str:
        return self.observation_id

    @id.setter
    def id(self, val: str):
        self.observation_id = val

    @property
    def route_or_url(self) -> str:
        return self.target_url or self.route_path

    @property
    def status_code(self) -> int:
        return self.metadata.get("status_code", 200)

    @property
    def parameters(self) -> Dict[str, Any]:
        return self.metadata.get("parameters", {})

    @parameters.setter
    def parameters(self, val: Dict[str, Any]):
        self.metadata["parameters"] = val

    @property
    def raw_evidence(self) -> Dict[str, Any]:
        return self.raw_evidence_ref


class SecurityObservationNormalizer:
    """
    Normalizes multi-source operational observations from the World Model,
    WireInterceptor, and raw traffic envelopes into standardized SecurityObservation objects.
    """

    COMPONENT_RELIABILITY_MAP: Dict[SourceComponent, float] = {
        SourceComponent.WIRE_INTERCEPTOR: 0.95,
        SourceComponent.BROWSER_ENGINE: 0.90,
        SourceComponent.WORLD_MODEL: 0.85,
        SourceComponent.JS_AST_EXTRACTOR: 0.75,
        SourceComponent.PASSIVE_SENSOR: 0.70,
    }

    CORRELATION_ATTRIBUTION_MAP: Dict[str, float] = {
        "explicit_context": 0.95,
        "cdp_initiator": 0.90,
        "low_confidence_fallback": 0.35,
        "unassociated_background": 0.05,
        "unassociated": 0.05,
        "unknown": 0.10,
    }

    @classmethod
    def group_by_operation(cls, observations: List[SecurityObservation]) -> Dict[str, List[SecurityObservation]]:
        """Groups observations by their HTTP method and route/URL."""
        groups: Dict[str, List[SecurityObservation]] = defaultdict(list)
        for obs in observations:
            method = obs.http_method or "GET"
            target = obs.route_or_url
            key = f"{method}:{target}"
            groups[key].append(obs)
        return dict(groups)

    @classmethod
    def generate_observation_id(
        cls,
        method: str,
        url: str,
        status_code: int,
        timestamp_bucket: int,
        source: str = "wire",
    ) -> str:
        """
        Generates a collision-resistant, deterministic observation ID based on canonical wire features.
        timestamp_bucket groups events occurring in the same temporal window (e.g. 5-second bucket).
        """
        canonical_str = f"{method.upper()}|{url.strip().lower()}|{status_code}|{timestamp_bucket}|{source}"
        digest = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:24]
        return f"obs_{digest}"

    @classmethod
    def normalize_from_operation(
        cls,
        operation: Any,
        target_base_url: str = "",
        stimulus_type: StimulusType = StimulusType.UNKNOWN,
        identity_state: IdentityState = IdentityState.UNKNOWN,
        principal_id: Optional[str] = None,
        correlation_type: str = "unknown",
        source_component: SourceComponent = SourceComponent.WIRE_INTERCEPTOR,
        world_model_refs: Optional[Dict[str, str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> SecurityObservation:
        """
        Normalizes a core.domain.models.Operation or World Model HTTPOperation node.
        """
        now = timestamp or time.time()
        time_bucket = int(now // 5)  # 5-second bucket for stable hashing

        method = getattr(operation, "method", "GET") or "GET"
        url = getattr(operation, "url", "") or ""
        parsed_url = urlparse(url)
        route_path = getattr(operation, "path_template", None) or parsed_url.path or "/"

        target_url = target_base_url or f"{parsed_url.scheme}://{parsed_url.netloc}" if parsed_url.netloc else ""

        obs_id = cls.generate_observation_id(
            method=method,
            url=url or route_path,
            status_code=metadata.get("status_code", 200) if metadata else 200,
            timestamp_bucket=time_bucket,
            source=source_component.value,
        )

        s_rel = cls.COMPONENT_RELIABILITY_MAP.get(source_component, 0.80)
        a_conf = cls.CORRELATION_ATTRIBUTION_MAP.get(correlation_type.lower(), 0.10)
        o_conf = 0.98 if metadata and metadata.get("status_code", 0) < 500 else 0.88

        # Inherent signal strength
        evidence_strength = 0.25
        if metadata:
            status = metadata.get("status_code", 200)
            if status >= 500:
                evidence_strength = 0.60
            elif status in (401, 403):
                evidence_strength = 0.40
            elif metadata.get("reflected_parameters"):
                evidence_strength = 0.35

        wm_refs = dict(world_model_refs or {})
        op_id = getattr(operation, "id", None) or f"{method.upper()}:{route_path}"
        wm_refs.setdefault("operation_id", op_id)

        meta = dict(metadata or {})
        if hasattr(operation, "query_params") and operation.query_params:
            meta["query_params"] = dict(operation.query_params)
        if hasattr(operation, "body") and operation.body:
            meta["body_sample"] = str(operation.body)[:500]

        return SecurityObservation(
            observation_id=obs_id,
            observation_type=ObservationType.HTTP_OPERATION,
            source_component=source_component,
            timestamp=now,
            target_url=target_url,
            route_path=route_path,
            http_method=method.upper(),
            stimulus_type=stimulus_type,
            identity_state=identity_state,
            principal_id=principal_id,
            source_reliability=round(s_rel, 3),
            attribution_confidence=round(a_conf, 3),
            observation_confidence=round(o_conf, 3),
            evidence_strength=round(evidence_strength, 3),
            correlation_type=correlation_type,
            world_model_refs=wm_refs,
            raw_evidence_ref={"url": url, "method": method.upper()},
            metadata=meta,
        )

    @classmethod
    def normalize_from_har_entry(
        cls,
        har_entry: Dict[str, Any],
        target_base_url: str = "",
        stimulus_type: StimulusType = StimulusType.UNKNOWN,
        identity_state: IdentityState = IdentityState.UNKNOWN,
        principal_id: Optional[str] = None,
        correlation_type: str = "unknown",
        world_model_refs: Optional[Dict[str, str]] = None,
    ) -> SecurityObservation:
        """
        Normalizes a raw Playwright / HTTP Archive (HAR) log entry.
        """
        req = har_entry.get("request", {})
        resp = har_entry.get("response", {})
        method = req.get("method", "GET").upper()
        url = req.get("url", "")
        status = resp.get("status", 200)

        started_dt = har_entry.get("startedDateTime")
        ts = time.time()
        time_bucket = int(ts // 5)

        parsed = urlparse(url)
        route_path = parsed.path or "/"
        target_url = target_base_url or f"{parsed.scheme}://{parsed.netloc}"

        obs_id = cls.generate_observation_id(
            method=method,
            url=url,
            status_code=status,
            timestamp_bucket=time_bucket,
            source="har_entry",
        )

        s_rel = cls.COMPONENT_RELIABILITY_MAP[SourceComponent.WIRE_INTERCEPTOR]
        a_conf = cls.CORRELATION_ATTRIBUTION_MAP.get(correlation_type.lower(), 0.10)
        o_conf = 0.98 if status < 500 else 0.85

        evidence_strength = 0.25
        if status >= 500:
            evidence_strength = 0.55
        elif status in (401, 403):
            evidence_strength = 0.40

        meta = {
            "status_code": status,
            "content_type": resp.get("content", {}).get("mimeType", ""),
            "content_length": resp.get("content", {}).get("size", 0),
            "response_snippet": (resp.get("content", {}).get("text") or "")[:400],
        }

        wm_refs = dict(world_model_refs or {})
        wm_refs.setdefault("operation_id", f"{method}:{route_path}")

        return SecurityObservation(
            observation_id=obs_id,
            observation_type=ObservationType.HTTP_OPERATION,
            source_component=SourceComponent.WIRE_INTERCEPTOR,
            timestamp=ts,
            target_url=target_url,
            route_path=route_path,
            http_method=method,
            stimulus_type=stimulus_type,
            identity_state=identity_state,
            principal_id=principal_id,
            source_reliability=round(s_rel, 3),
            attribution_confidence=round(a_conf, 3),
            observation_confidence=round(o_conf, 3),
            evidence_strength=round(evidence_strength, 3),
            correlation_type=correlation_type,
            world_model_refs=wm_refs,
            raw_evidence_ref={"har_url": url, "har_status": status},
            metadata=meta,
        )

    @classmethod
    def from_world_model(
        cls,
        world_model_or_path: Any,
        active_identity: Optional[str] = None
    ) -> List[SecurityObservation]:
        """Ingests World Model HTTPOperation nodes and normalizes them into SecurityObservations."""
        import os
        from urllib.parse import parse_qs

        nodes = []
        if isinstance(world_model_or_path, str) and os.path.exists(world_model_or_path):
            with open(world_model_or_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                nodes = data.get("nodes", [])
        elif isinstance(world_model_or_path, dict):
            nodes = world_model_or_path.get("nodes", [])
        elif hasattr(world_model_or_path, "graph"):
            nodes = [data for _, data in world_model_or_path.graph.nodes(data=True)]

        observations: List[SecurityObservation] = []
        id_state = IdentityState.AUTHENTICATED if active_identity else IdentityState.ANONYMOUS

        for n in nodes:
            if n.get("node_type") != "HTTPOperation":
                continue
            method = n.get("method", "GET").upper()
            raw_url = n.get("raw_url", "")
            raw_path = n.get("raw_path") or n.get("canonical_path", "/")
            parsed = urlparse(raw_url)
            base_url = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else "http://target.local"

            params = {}
            if parsed.query:
                parsed_qs = parse_qs(parsed.query)
                for k, v in parsed_qs.items():
                    params[k] = v[0] if len(v) == 1 else v

            obs_id = cls.generate_observation_id(
                method=method,
                url=raw_url or raw_path,
                status_code=200,
                timestamp_bucket=int(time.time() // 5),
                source="world_model"
            )

            obs = SecurityObservation(
                observation_id=obs_id,
                observation_type=ObservationType.HTTP_OPERATION,
                source_component=SourceComponent.WORLD_MODEL,
                timestamp=n.get("created_at", time.time()),
                target_url=raw_url or f"{base_url}{raw_path}",
                route_path=raw_path,
                http_method=method,
                stimulus_type=StimulusType.DISCRETE_UI_ACTION,
                identity_state=id_state,
                principal_id=active_identity,
                source_reliability=0.90,
                attribution_confidence=0.85,
                observation_confidence=0.90,
                evidence_strength=0.75,
                world_model_refs={"operation_id": n.get("id") or n.get("operation_id", "")},
                raw_evidence_ref={"sample_body": n.get("sample_body", {})},
                metadata={"parameters": params, "status_code": 200}
            )
            observations.append(obs)

        return observations

    @classmethod
    def group_observations_by_operation(
        cls, observations: List[SecurityObservation]
    ) -> Dict[str, List[SecurityObservation]]:
        """
        Groups observations by underlying HTTP operation key to prevent multi-edge evidence multiplication.
        """
        grouped: Dict[str, List[SecurityObservation]] = {}
        for obs in observations:
            op_key = (
                obs.world_model_refs.get("operation_id")
                or f"{obs.http_method or 'GET'}:{obs.route_path}"
            )
            grouped.setdefault(op_key, []).append(obs)
        return grouped
