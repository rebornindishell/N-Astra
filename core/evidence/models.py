from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
import time


class ProbePurpose(str, Enum):
    BASELINE = "baseline"
    CONTROL = "control"
    DETECTION = "detection"
    CONFIRMATION = "confirmation"
    TRUE_CONDITION = "true_condition"
    FALSE_CONDITION = "false_condition"
    ERROR_INDUCING = "error_inducing"
    CANARY = "canary"
    OAST_TRIGGER = "oast_trigger"


@dataclass
class HTTPExchange:
    request_id: str
    url: str
    method: str
    headers: Dict[str, str]
    body: str
    status_code: int
    elapsed_ms: float
    timestamp: float = field(default_factory=time.time)


@dataclass
class Probe:
    id: str
    purpose: ProbePurpose
    mutation: str
    exchange: HTTPExchange
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CausalEvidence:
    """
    Explicit model establishing why the observed state change was caused
    by the parameter mutation rather than external jitter or random variance.
    """
    injection_point: str
    baseline_ids: List[str] = field(default_factory=list)
    control_ids: List[str] = field(default_factory=list)
    attack_ids: List[str] = field(default_factory=list)
    confirmation_ids: List[str] = field(default_factory=list)
    causal_relationship: str = ""
    attribution_checks: List[str] = field(default_factory=list)
    repeatable: bool = False
    evidence_details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvidenceRecord:
    experiment_id: str
    vulnerability_type: str
    target: str
    parameter: str
    timestamp: float = field(default_factory=time.time)
    probes: List[Probe] = field(default_factory=list)
    causal_evidence: Optional[CausalEvidence] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
