"""
Falsifiable verification oracles and dynamic test planning domain models.
Zero heuristic string detectors, zero closed taxonomies.
Verification criteria are mathematically and structurally falsifiable.
"""

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from core.domain.models import InputVector


class OracleType(str, Enum):
    """Falsifiable verification oracle types."""
    STRUCTURAL_DIFFERENTIAL = "structural_differential"
    PROPORTIONAL_TIMING = "proportional_timing"
    OAST_INTERACTION = "oast_interaction"
    DUAL_TENANT_MUTATION = "dual_tenant_mutation"
    COGNITIVE_SYNTAX_ERROR = "cognitive_syntax_error"


class VerificationOracle(BaseModel):
    """
    Specification of how a hypothesis must be verified or falsified.
    """
    oracle_type: OracleType
    canary_token: Optional[str] = Field(
        default=None,
        description="Unique dynamic token or reflection canary to search for"
    )
    min_structural_distance: float = Field(
        default=0.35,
        description="Normalized tree edit or key-set distance [0.0 - 1.0]"
    )
    timing_interval_low: float = Field(
        default=2.0,
        description="Low sleep delay in seconds for proportional timing"
    )
    timing_interval_high: float = Field(
        default=6.0,
        description="High sleep delay in seconds for proportional timing"
    )
    oast_identifier: Optional[str] = Field(
        default=None,
        description="Unique OAST callback token (DNS/HTTP)"
    )
    require_unauth_denial: bool = Field(
        default=True,
        description="For authorization oracles: require anonymous request to be 401/403"
    )


class InvestigationHypothesis(BaseModel):
    """
    Dynamic attack hypothesis formulated by cognitive reasoning.
    Not bounded by closed vulnerability taxonomies.
    """
    operation_id: str
    target_vector: InputVector
    vulnerability_concept: str = Field(description="Cognitive security flaw concept")
    rationale: str = Field(description="Grounding rationale based on wire observations")
    mutation_payload: Any = Field(description="Payload or mutation applied to target vector")
    verification_oracle: VerificationOracle


class DynamicTestPlan(BaseModel):
    """
    A collection of hypotheses prioritized for execution against an operation.
    """
    operation_id: str
    hypotheses: List[InvestigationHypothesis] = Field(default_factory=list)
