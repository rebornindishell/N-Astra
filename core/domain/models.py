"""
Pure domain entities for target-agnostic autonomous security testing.
Contains zero external vendor dependencies, zero network dependencies, and zero heuristic dictionaries.
Strictly compliant with AGENTS.md invariant requirements.
"""

from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field, ConfigDict


class InputLocation(str, Enum):
    """Technical wire location of a controllable input."""
    QUERY = "query"
    PATH_SEGMENT = "path_segment"
    JSON_BODY = "json_body"
    FORM_BODY = "form_body"
    HEADER = "header"
    COOKIE = "cookie"
    MULTIPART_FIELD = "multipart_field"
    GRAPHQL_VARIABLE = "graphql_variable"


class StructuralType(str, Enum):
    """Strict structural/data serialization type."""
    INTEGER = "integer"          # 12345
    UUID = "uuid"                # 550e8400-e29b-41d4-a716-446655440000
    HEX_ID = "hex_id"            # 60d5ec49f1b2c8b1f8e4e1a1
    STRING_TEXT = "string_text"  # Alphanumeric free text
    BOOLEAN = "boolean"          # true / false
    ARRAY = "array"              # List of elements
    OBJECT = "object"            # Nested key-value dictionary


class InputVector(BaseModel):
    """
    Represents a discrete controllable wire input.
    Addresses nested structures via recursive key_path preserving surrounding schema.
    """
    name: str = Field(description="Parameter name or leaf dictionary key")
    location: InputLocation
    key_path: List[Union[str, int]] = Field(
        default_factory=list,
        description="Path to leaf element in nested structures, e.g. ['user', 'addresses', 0, 'zip']"
    )
    structural_type: StructuralType = StructuralType.STRING_TEXT
    baseline_value: Any = None
    is_required: bool = False

    def get_address_label(self) -> str:
        """Returns human-readable dot-notation or wire location address."""
        if self.key_path:
            return f"{self.location.value}:{'.'.join(str(p) for p in self.key_path)}"
        return f"{self.location.value}:{self.name}"


class Operation(BaseModel):
    """
    Represents an observed or discovered HTTP API operation.
    Completely target-agnostic and schema-driven.
    """
    id: str = Field(description="Unique deterministic operation hash or route id")
    method: str = Field(description="HTTP verb: GET, POST, PUT, DELETE, PATCH, etc.")
    url: str = Field(description="Full target endpoint URL")
    path_template: Optional[str] = Field(default=None, description="OpenAPI style template e.g. /api/users/{id}")
    headers: Dict[str, str] = Field(default_factory=dict)
    query_params: Dict[str, Any] = Field(default_factory=dict)
    body: Optional[Any] = None
    input_vectors: List[InputVector] = Field(default_factory=list)
    request_contract: Optional[Dict[str, Any]] = Field(
        default=None, description="Documented request requirements and source reference; never an execution observation")
    is_state_mutating: bool = False
    is_canary: bool = False

    def is_mutation(self) -> bool:
        return self.is_state_mutating or self.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}


class SessionIdentity(BaseModel):
    """
    Represents an isolated authenticated context (e.g. Tenant A vs Tenant B vs Anonymous).
    """
    context_id: str = Field(description="Identifier e.g. 'tenant_a', 'tenant_b', 'anonymous'")
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    is_active: bool = True
    token_expiry: Optional[float] = None
    refresh_token: Optional[str] = None
    csrf_token: Optional[str] = None
    client_storage: Dict[str, str] = Field(default_factory=dict)


class Observation(BaseModel):
    """
    Represents raw wire response metadata collected from an executed probe.
    """
    model_config = ConfigDict(extra="allow")

    operation_id: str
    status_code: int
    elapsed_seconds: float
    headers: Dict[str, str] = Field(default_factory=dict)
    body_text: str = ""
    body_json: Optional[Any] = None
    structural_hash: Optional[str] = None
    timestamp: float = 0.0
    action_context: Optional[Dict[str, Any]] = None
    correlation_confidence: float = 0.0
    correlation_type: Optional[str] = None


class BaselineProfile(BaseModel):
    """
    Empirical benign baseline calibrated across repeated probes of an unmutated operation.
    Provides reference ground truth for differential oracles and noise elimination.
    """
    operation_id: str
    status_code: int
    content_length: int
    headers: Dict[str, str] = Field(default_factory=dict)
    body_text_sample: str = ""
    body_json: Optional[Any] = None
    structural_hash: str = ""
    mean_latency_ms: float = 0.0
    latency_jitter_ms: float = 0.0
    reflected_parameters: List[str] = Field(
        default_factory=list,
        description="Names of inputs naturally echoed back in benign response"
    )
    session_context_id: Optional[str] = None
    sample_count: int = 1


class Finding(BaseModel):
    """
    Verified security finding with cryptographic/wire proof of concept.
    """
    id: str
    title: str
    severity: str = Field(description="CRITICAL, HIGH, MEDIUM, LOW, INFO")
    endpoint: str
    method: str
    target_vector: Optional[InputVector] = None
    rationale: str
    proof_of_concept: str
    request_dump: str
    response_dump: str
    verification_details: Dict[str, Any] = Field(default_factory=dict)

