from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class SemanticRole(str, Enum):
    AUTHENTICATION = "authentication"
    REGISTRATION = "registration"
    PROFILE_SELF = "profile_self"
    ENTITY_COLLECTION = "entity_collection"
    USER_COLLECTION = "user_collection"       # Identity/user list endpoints (entity exposure)
    ENTITY_SINGLETON = "entity_singleton"     # /resource/{id} — path-param SQLi target
    SEARCH = "search"
    STATE_MUTATING = "state_mutating"         # PUT/PATCH/DELETE on owned resources
    SUBRESOURCE_MUTATION = "subresource_mutation"  # Nested resource mutation (BFLA target)
    UNKNOWN = "unknown"


class AuthProfile(str, Enum):
    AUTH_REQUIRED = "auth_required"
    AUTH_OPTIONAL = "auth_optional"
    PUBLIC = "public"
    AUTHORIZATION_SENSITIVE = "authorization_sensitive"
    UNKNOWN = "unknown"


class StateEffect(str, Enum):
    READ_ONLY = "read_only"
    STATE_CREATING = "state_creating"
    STATE_MUTATING = "state_mutating"


class EndpointItem(BaseModel):
    url: str
    source_url: str
    method: str = "GET"
    status_code: Optional[int] = None
    parameters: List[str] = Field(default_factory=list)
    headers: List[str] = Field(default_factory=list)
    request_body: Dict[str, Any] = Field(default_factory=dict)
    category: str = "REST"  # REST, Angular Route, GraphQL, WebSocket, Service Method
    is_bola_candidate: bool = False
    auth_mechanisms: List[str] = Field(default_factory=list)
    
    # Behavioral Capability Modeling
    semantic_role: str = SemanticRole.UNKNOWN.value
    auth_profile: str = AuthProfile.UNKNOWN.value
    state_effect: str = StateEffect.READ_ONLY.value
    path_template: Optional[str] = None
    path_params: List[str] = Field(default_factory=list)  # Extracted path parameter names (e.g. ["username"])
    parameter_locations: Dict[str, List[str]] = Field(
        default_factory=lambda: {"query": [], "path": [], "header": [], "body": []}
    )
    response_schema_sample: Optional[Dict[str, Any]] = None


class CrawlResult(BaseModel):
    root_domain: str
    total_seeds_crawled: int = 0
    endpoints: List[EndpointItem] = Field(default_factory=list)
    secrets: List[Dict[str, Any]] = Field(default_factory=list)
    flags: List[Dict[str, Any]] = Field(default_factory=list)
    duration_seconds: float = 0.0
    error: Optional[str] = None


