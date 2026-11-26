"""
core/dast_intelligent/models.py

Pydantic and Enum data models for the Intelligent DAST Engine.
Features:
- Parameter data typing (LAYA)
- UCB1 Multi-Armed Bandit state tracking
- RESTler Operation Dependency modeling
- Universal Verification Oracle result structures
"""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ParameterDataType(str, Enum):
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"
    STRING = "string"
    UUID = "uuid"
    ARRAY = "array"
    OBJECT = "object"
    UNKNOWN = "unknown"


class ParameterLocation(str, Enum):
    QUERY = "query"
    PATH = "path"
    JSON_BODY = "json_body"
    FORM_BODY = "form_body"
    HEADER = "header"


class ParameterNode(BaseModel):
    """
    Represents an individual parameter on an endpoint, functioning as an Arm in the UCB1 Bandit.
    """
    name: str
    location: ParameterLocation
    data_type: ParameterDataType = ParameterDataType.UNKNOWN
    baseline_value: Any = None
    dot_path: Optional[str] = None  # e.g., 'user.address.zipcode'
    is_inert: bool = False
    visits: int = 0
    total_reward: float = 0.0
    average_reward: float = 0.0
    ucb1_score: float = 1000.0  # High initial score for optimistic unvisited exploration

    def record_observation(self, reward: float) -> None:
        """Update empirical reward statistics for this parameter arm."""
        self.visits += 1
        self.total_reward += reward
        self.average_reward = self.total_reward / self.visits


class DASTCandidateOperation(BaseModel):
    """
    Represents an API operation or web route to be evaluated by Intelligent DAST.
    """
    url: str
    method: str = "GET"
    parameters: List[ParameterNode] = Field(default_factory=list)
    headers: Dict[str, str] = Field(default_factory=dict)
    body: Optional[Any] = None
    consumes: str = "application/json"
    path_template: Optional[str] = None
    path_params: List[str] = Field(default_factory=list)
    producer_endpoints: List[str] = Field(default_factory=list)
    cleanup_endpoint: Optional[str] = None
    baseline_status: int = 200
    baseline_body: str = ""
    baseline_hash: str = ""
    baseline_latency_ms: float = 0.0


class SurgicalProbePlan(BaseModel):
    """
    Plan for a targeted, type-specific probe against a specific parameter.
    """
    candidate_url: str
    method: str
    target_parameter: str
    parameter_location: ParameterLocation
    dot_path: Optional[str] = None
    payload: Any
    payload_type: str  # e.g., 'int_overflow', 'canary_xss', 'arithmetic_sqli'
    canary_token: Optional[str] = None
    expected_oracle: str = "canary_echo"  # 'canary_echo', 'contrastive_diff', '500_db_error'


class DASTProbeResult(BaseModel):
    """
    The empirical wire execution result of a SurgicalProbePlan.
    """
    plan: SurgicalProbePlan
    status_code: int
    headers: Dict[str, str] = Field(default_factory=dict)
    body: str = ""
    latency_ms: float = 0.0
    error: Optional[str] = None
    observation_reward: float = 0.0


class DASTFinding(BaseModel):
    """
    A verified, evidence-backed vulnerability finding confirmed by Universal Oracles.
    """
    template_id: str
    name: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    matched_at: str
    target_parameter: str
    vuln_type: str
    oracle_name: str
    proof: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    curl_command: str = ""

