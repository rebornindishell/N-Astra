from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional
from core.evidence.models import CausalEvidence, HTTPExchange, Probe, ProbePurpose


class VerificationDecision(str, Enum):
    CONFIRMED = "confirmed"
    SUSPECT = "suspect"
    INCONCLUSIVE = "inconclusive"
    REJECTED = "rejected"


@dataclass
class InvariantCheck:
    name: str
    layer: int  # 1: Response, 2: Differential, 3: Causal, 4: Negative
    passed: bool
    description: str
    evidence: str = ""


@dataclass
class VerificationContext:
    target_url: str
    parameter: str
    vuln_type: str
    baseline: Optional[Probe] = None
    control: Optional[Probe] = None
    true_condition: Optional[Probe] = None
    false_condition: Optional[Probe] = None
    probes: List[Probe] = field(default_factory=list)
    identities: Dict[str, Any] = field(default_factory=dict)
    resources: Dict[str, Any] = field(default_factory=dict)
    oast_events: List[Any] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def get_probes_by_purpose(self, purpose: ProbePurpose) -> List[Probe]:
        return [p for p in self.probes if p.purpose == purpose]

    def get_first_probe(self, purpose: ProbePurpose) -> Optional[Probe]:
        for p in self.probes:
            if p.purpose == purpose:
                return p
        return None


@dataclass
class VerificationResult:
    decision: VerificationDecision
    confidence: float  # Evidence quality metric, does NOT override invariant decision rules
    vuln_type: str
    parameter: str
    invariants: List[InvariantCheck] = field(default_factory=list)
    failed_invariants: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    causal_evidence: Optional[CausalEvidence] = None
    request_ids: List[str] = field(default_factory=list)

    @property
    def is_confirmed(self) -> bool:
        return self.decision == VerificationDecision.CONFIRMED


class BaseInvariant(ABC):
    """Abstract evaluator for vulnerability invariants."""

    vuln_type: str = "generic"
    required_invariants: List[str] = []

    @abstractmethod
    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        """
        Evaluate context against formal invariants.
        Must enforce: CONFIRMED iff 100% of required_invariants pass.
        """
        pass
