"""
Security Context & Relational Boundary Modeler for N-Astra Phase 3A.
Models application principals, roles, tenants, resources, trust boundaries, and execution sinks,
tracking relationship certainty explicitly without heuristic guessing.
"""

from enum import Enum
import hashlib
import logging
import re
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from core.logic_auditor.observation_normalizer import IdentityState, SecurityObservation

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.security_context")


class EntityType(str, Enum):
    PRINCIPAL = "principal"        # User account (e.g. 'alice', 'bob')
    ROLE = "role"                  # RBAC role (e.g. 'standard_user', 'admin')
    TENANT = "tenant"              # Organization or tenant identifier
    RESOURCE = "resource"          # Protected domain object (e.g. 'document_99', 'order_42')
    OPERATION = "operation"        # HTTP endpoint / API method (e.g. 'GET /api/documents/{id}')
    INPUT_SOURCE = "input_source"  # Parameter, header, or cookie
    EXECUTION_SINK = "sink"        # SQL interpreter, OS shell, template engine


class RelationshipType(str, Enum):
    OWNERSHIP = "ownership"                    # Principal owns Resource
    SHARING = "sharing"                        # Resource shared with Principal/Role
    DELEGATION = "delegation"                  # Principal delegates authority to Principal
    AUTHENTICATION = "authentication"          # Session authenticates Principal
    ROLE_MEMBERSHIP = "role_membership"        # Principal possesses Role
    ROLE_PERMISSION = "role_permission"        # Role is permitted to invoke Operation
    INPUT_FLOW = "input_flow"                  # InputSource flows to ExecutionSink
    TRUST_BOUNDARY = "trust_boundary"          # Client vs Server / Untrusted vs Trusted
    STATE_MUTATION = "state_mutation"          # Operation mutates Resource state
    CROSS_TENANT_READ = "cross_tenant_read"    # Principal accesses another tenant's resource
    UNAUTHENTICATED_ACCESS = "unauthenticated_access" # Anonymous access to protected endpoint


class RelationshipCertainty(str, Enum):
    OBSERVED = "observed"   # Empirically demonstrated by wire interaction
    INFERRED = "inferred"   # Derived from API schema, routing naming, or AST analysis
    ASSUMED = "assumed"     # Standard industry convention (e.g. /admin implies elevated role)
    UNKNOWN = "unknown"     # Specifically unknown (e.g. owner of /documents/99 is unverified)


class SecurityEntity(BaseModel):
    model_config = ConfigDict(frozen=True)

    entity_id: str = Field(description="Unique entity ID: e.g. 'principal:alice', 'resource:doc_99'")
    entity_type: EntityType
    identifier: str
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.identifier


class SecurityRelationship(BaseModel):
    model_config = ConfigDict(frozen=False)

    relationship_id: str = Field(default="", description="rel_<sha256(type + source + target)>")
    relationship_type: RelationshipType
    source_entity_id: str
    target_entity_id: str
    certainty: RelationshipCertainty = Field(default=RelationshipCertainty.UNKNOWN)
    supporting_observations: List[str] = Field(default_factory=list)
    certainty_rationale: str = Field(default="Inferred security relationship", description="Explanation of why this certainty was assigned")
    timestamp: float = Field(default_factory=time.time)

    def __init__(self, **data: Any):
        if not data.get("relationship_id") and "relationship_type" in data and "source_entity_id" in data and "target_entity_id" in data:
            r_type = data["relationship_type"]
            type_val = r_type.value if hasattr(r_type, "value") else str(r_type)
            digest = hashlib.sha256(f"{type_val}:{data['source_entity_id']}:{data['target_entity_id']}".encode("utf-8")).hexdigest()[:16]
            data["relationship_id"] = f"rel_{digest}"
        super().__init__(**data)


class SecurityContext(BaseModel):
    target_url: str
    active_identity_state: IdentityState = IdentityState.UNKNOWN
    active_principal_id: Optional[str] = None
    active_role: Optional[str] = None
    entities: Dict[str, SecurityEntity] = Field(default_factory=dict)
    relationships: List[SecurityRelationship] = Field(default_factory=list)
    trust_boundaries: List[Dict[str, Any]] = Field(default_factory=list)
    sensitive_operations: List[str] = Field(default_factory=list)
    state_changing_operations: List[str] = Field(default_factory=list)

    @property
    def active_identity(self) -> str:
        return self.active_identity_state.value

    def get_cross_boundary_relationships(self) -> List[str]:
        return [r.relationship_id for r in self.relationships if r.relationship_type in (RelationshipType.TRUST_BOUNDARY, RelationshipType.CROSS_TENANT_READ)]


class SecurityContextModeler:
    """
    Constructs the operational SecurityContext from normalized observations and World Model state.
    """

    STATE_CHANGING_METHODS: Set[str] = {"POST", "PUT", "PATCH", "DELETE"}

    @classmethod
    def generate_relationship_id(cls, rel_type: RelationshipType, src: str, tgt: str) -> str:
        digest = hashlib.sha256(f"{rel_type.value}:{src}:{tgt}".encode("utf-8")).hexdigest()[:16]
        return f"rel_{digest}"

    @classmethod
    def build_from_observations(
        cls,
        observations: List[SecurityObservation],
        active_identity_state: Optional[IdentityState] = None,
        active_principal_id: Optional[str] = None,
        active_role: Optional[str] = None,
    ) -> "SecurityContext":
        target = observations[0].target_url if observations else "http://target.local"
        id_state = active_identity_state or (observations[0].identity_state if observations else IdentityState.UNKNOWN)
        p_id = active_principal_id or (observations[0].principal_id if observations else None)
        return cls.build_context(
            target_url=target,
            observations=observations,
            active_identity_state=id_state,
            active_principal_id=p_id,
            active_role=active_role
        )

    @classmethod
    def build_context(
        cls,
        target_url: str,
        observations: List[SecurityObservation],
        active_identity_state: IdentityState = IdentityState.UNKNOWN,
        active_principal_id: Optional[str] = None,
        active_role: Optional[str] = None,
    ) -> SecurityContext:
        entities: Dict[str, SecurityEntity] = {}
        relationships: List[SecurityRelationship] = []
        sensitive_ops: List[str] = []
        state_changing_ops: List[str] = []

        # 1. Register active identity entity
        if active_principal_id:
            p_entity = SecurityEntity(
                entity_id=f"principal:{active_principal_id}",
                entity_type=EntityType.PRINCIPAL,
                identifier=active_principal_id,
            )
            entities[p_entity.entity_id] = p_entity
        elif active_identity_state == IdentityState.AUTHENTICATED:
            p_entity = SecurityEntity(
                entity_id="principal:authenticated_user",
                entity_type=EntityType.PRINCIPAL,
                identifier="authenticated_user",
            )
            entities[p_entity.entity_id] = p_entity

        if active_role:
            r_entity = SecurityEntity(
                entity_id=f"role:{active_role}",
                entity_type=EntityType.ROLE,
                identifier=active_role,
            )
            entities[r_entity.entity_id] = r_entity

            if active_principal_id:
                rel_id = cls.generate_relationship_id(
                    RelationshipType.ROLE_MEMBERSHIP,
                    f"principal:{active_principal_id}",
                    f"role:{active_role}",
                )
                relationships.append(
                    SecurityRelationship(
                        relationship_id=rel_id,
                        relationship_type=RelationshipType.ROLE_MEMBERSHIP,
                        source_entity_id=f"principal:{active_principal_id}",
                        target_entity_id=f"role:{active_role}",
                        certainty=RelationshipCertainty.OBSERVED,
                        certainty_rationale="Active session configured with role",
                        timestamp=time.time(),
                    )
                )

        # 2. Analyze observations for resources, operations, and boundaries
        for obs in observations:
            method = obs.http_method or "GET"
            path = obs.route_path
            op_id = obs.world_model_refs.get("operation_id") or f"{method}:{path}"

            # Track state-changing operations
            if method in cls.STATE_CHANGING_METHODS and op_id not in state_changing_ops:
                state_changing_ops.append(op_id)

            # Track sensitive operations (auth, admin, finance, user data)
            path_low = path.lower()
            if any(kw in path_low for kw in ("admin", "user", "auth", "login", "document", "account", "profile", "basket", "cart")):
                if op_id not in sensitive_ops:
                    sensitive_ops.append(op_id)

            # Extract resource entities from path segments (e.g. /api/documents/99 -> resource:document_99)
            segments = [s for s in path.split("/") if s]
            for i, seg in enumerate(segments):
                # Integer or UUID identifier segment
                if seg.isdigit() or re.match(r"^[0-9a-fA-F\-]{32,36}$", seg):
                    res_type = segments[i - 1] if i > 0 else "resource"
                    res_id = f"resource:{res_type}_{seg}"
                    if res_id not in entities:
                        entities[res_id] = SecurityEntity(
                            entity_id=res_id,
                            entity_type=EntityType.RESOURCE,
                            identifier=seg,
                            metadata={"parent_type": res_type, "path": path},
                        )

                    # Model ownership boundary
                    # INVARIANT: Ownership is UNKNOWN unless empirically proven by wire access check
                    src_principal = f"principal:{active_principal_id}" if active_principal_id else "principal:unknown"
                    rel_id = cls.generate_relationship_id(RelationshipType.OWNERSHIP, src_principal, res_id)
                    
                    # Avoid duplicate relationships
                    if not any(r.relationship_id == rel_id for r in relationships):
                        relationships.append(
                            SecurityRelationship(
                                relationship_id=rel_id,
                                relationship_type=RelationshipType.OWNERSHIP,
                                source_entity_id=src_principal,
                                target_entity_id=res_id,
                                certainty=RelationshipCertainty.UNKNOWN,
                                supporting_observations=[obs.observation_id],
                                certainty_rationale="Resource identifier present in path; owner is unverified without cross-tenant check",
                                timestamp=time.time(),
                            )
                        )

            # Also extract resource entities from parameters with numeric or uuid values
            for p_name, p_val in obs.parameters.items():
                p_val_str = str(p_val)
                if p_val_str.isdigit() or re.match(r"^[0-9a-fA-F\-]{32,36}$", p_val_str):
                    res_id = f"resource:{p_name}_{p_val_str}"
                    if res_id not in entities:
                        entities[res_id] = SecurityEntity(
                            entity_id=res_id,
                            entity_type=EntityType.RESOURCE,
                            identifier=p_val_str,
                            metadata={"parameter": p_name, "path": path},
                        )
                    src_principal = f"principal:{active_principal_id}" if active_principal_id else "principal:unknown"
                    rel_id = cls.generate_relationship_id(RelationshipType.OWNERSHIP, src_principal, res_id)
                    if not any(r.relationship_id == rel_id for r in relationships):
                        relationships.append(
                            SecurityRelationship(
                                relationship_id=rel_id,
                                relationship_type=RelationshipType.OWNERSHIP,
                                source_entity_id=src_principal,
                                target_entity_id=res_id,
                                certainty=RelationshipCertainty.UNKNOWN,
                                supporting_observations=[obs.observation_id],
                                certainty_rationale="Parameter value appears to reference an entity; ownership is unverified without cross-tenant check",
                                timestamp=time.time(),
                            )
                        )

            # Identify authentication challenges
            if obs.metadata.get("status_code") in (401, 403):
                auth_rel_id = cls.generate_relationship_id(
                    RelationshipType.AUTHENTICATION, "role:anonymous", f"operation:{op_id}"
                )
                if not any(r.relationship_id == auth_rel_id for r in relationships):
                    relationships.append(
                        SecurityRelationship(
                            relationship_id=auth_rel_id,
                            relationship_type=RelationshipType.AUTHENTICATION,
                            source_entity_id="role:anonymous",
                            target_entity_id=f"operation:{op_id}",
                            certainty=RelationshipCertainty.OBSERVED,
                            supporting_observations=[obs.observation_id],
                            certainty_rationale=f"Server returned HTTP {obs.metadata.get('status_code')} challenging unauthenticated access",
                            timestamp=time.time(),
                        )
                    )

        return SecurityContext(
            target_url=target_url,
            active_identity_state=active_identity_state,
            active_principal_id=active_principal_id,
            active_role=active_role,
            entities=entities,
            relationships=relationships,
            sensitive_operations=sensitive_ops,
            state_changing_operations=state_changing_ops,
        )
