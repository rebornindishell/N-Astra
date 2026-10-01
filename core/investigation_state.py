"""
core/investigation_state.py

Phase 3: Investigation State Machine & Working Memory.
Deterministic, observable lifecycle engine for the autonomous Burp Agent.
Ensures that the LLM proposes actions within strict budget, rate, and state transitions,
preventing infinite loops and unguided fuzzing.
"""

import time
import logging
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from core.burp_adapter import NormalizedRequest, NormalizedResponse

logger = logging.getLogger("ai_asset_discovery.core.investigation_state")


class InvestigationPhase(str, Enum):
    NEW = "NEW"
    OBSERVING = "OBSERVING"
    UNDERSTANDING = "UNDERSTANDING"
    HYPOTHESIS_CREATED = "HYPOTHESIS_CREATED"
    TESTING = "TESTING"
    ANALYZING = "ANALYZING"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    VALIDATING = "VALIDATING"
    CONFIRMED = "CONFIRMED"
    EVIDENCE = "EVIDENCE"
    COMPLETED = "COMPLETED"


class HypothesisStatus(str, Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    TESTING = "TESTING"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    CONFIRMED = "CONFIRMED"


@dataclass
class Hypothesis:
    """
    Formulated security invariant hypothesis regarding a target endpoint and parameter.
    """
    id: str
    category: str  # e.g., 'BOLA', 'SQLI', 'XSS', 'SSRF', 'MASS_ASSIGNMENT', 'WEB_CACHE', 'HPP'
    target_param: str
    param_location: str  # 'query', 'form_body', 'json_body', 'cookie', 'header'
    reason: List[str]
    confidence: float
    security_invariant: str
    test_strategy: str
    expected_secure: List[str]
    expected_insecure: List[str]
    status: HypothesisStatus = HypothesisStatus.PENDING
    tests_performed: int = 0
    collaborator_payload: Optional[str] = None
    collaborator_id: Optional[str] = None
    validation_notes: List[str] = field(default_factory=list)
    custom_mutations: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "target_param": self.target_param,
            "param_location": self.param_location,
            "reason": self.reason,
            "confidence": round(self.confidence, 2),
            "security_invariant": self.security_invariant,
            "test_strategy": self.test_strategy,
            "expected_secure": self.expected_secure,
            "expected_insecure": self.expected_insecure,
            "status": self.status.value,
            "tests_performed": self.tests_performed,
            "collaborator_payload": self.collaborator_payload,
            "validation_notes": self.validation_notes,
        }


@dataclass
class Observation:
    """
    Objective result of a single mutation test against Burp Suite.
    """
    test_id: str
    hypothesis_id: str
    mutation_description: str
    mutated_param: str
    original_val: Any
    mutated_val: Any
    request_sent: NormalizedRequest
    response_received: NormalizedResponse
    diff_summary: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    eval_verdict: Optional[str] = None  # 'SUPPORTED', 'REFUTED', 'INCONCLUSIVE'

    def to_dict(self) -> Dict[str, Any]:
        return {
            "test_id": self.test_id,
            "hypothesis_id": self.hypothesis_id,
            "mutation_description": self.mutation_description,
            "mutated_param": self.mutated_param,
            "original_val": str(self.original_val),
            "mutated_val": str(self.mutated_val),
            "status_code": self.response_received.status_code,
            "latency_ms": round(self.response_received.latency_ms, 2),
            "diff_summary": self.diff_summary,
            "eval_verdict": self.eval_verdict,
            "timestamp": self.timestamp,
        }


@dataclass
class InvestigationBudget:
    """
    Protective bounds preventing runaway LLM queries or traffic flooding.
    """
    max_hypotheses_per_endpoint: int = 3
    max_tests_per_hypothesis: int = 4
    total_requests_budget: int = 15
    requests_sent: int = 0

    def can_add_hypothesis(self, current_count: int) -> bool:
        return current_count < self.max_hypotheses_per_endpoint

    def can_send_request(self, tests_for_hyp: int) -> bool:
        if self.requests_sent >= self.total_requests_budget:
            return False
        if tests_for_hyp >= self.max_tests_per_hypothesis:
            return False
        return True

    def record_request(self) -> None:
        self.requests_sent += 1


class InvestigationSession:
    """
    Deterministic state machine and working memory for an individual endpoint investigation.
    """

    # Valid transitions in the finite state machine
    VALID_TRANSITIONS: Dict[InvestigationPhase, Set[InvestigationPhase]] = {
        InvestigationPhase.NEW: {InvestigationPhase.OBSERVING, InvestigationPhase.UNDERSTANDING, InvestigationPhase.HYPOTHESIS_CREATED},
        InvestigationPhase.OBSERVING: {InvestigationPhase.UNDERSTANDING, InvestigationPhase.HYPOTHESIS_CREATED, InvestigationPhase.INCONCLUSIVE},
        InvestigationPhase.UNDERSTANDING: {InvestigationPhase.HYPOTHESIS_CREATED, InvestigationPhase.INCONCLUSIVE, InvestigationPhase.COMPLETED},
        InvestigationPhase.HYPOTHESIS_CREATED: {InvestigationPhase.TESTING, InvestigationPhase.INCONCLUSIVE, InvestigationPhase.COMPLETED},
        InvestigationPhase.TESTING: {InvestigationPhase.ANALYZING, InvestigationPhase.INCONCLUSIVE},
        InvestigationPhase.ANALYZING: {
            InvestigationPhase.SUPPORTED,
            InvestigationPhase.REFUTED,
            InvestigationPhase.INCONCLUSIVE,
            InvestigationPhase.TESTING,
            InvestigationPhase.VALIDATING,
            InvestigationPhase.COMPLETED,
        },
        InvestigationPhase.SUPPORTED: {InvestigationPhase.VALIDATING, InvestigationPhase.TESTING, InvestigationPhase.EVIDENCE, InvestigationPhase.COMPLETED},
        InvestigationPhase.REFUTED: {InvestigationPhase.TESTING, InvestigationPhase.HYPOTHESIS_CREATED, InvestigationPhase.EVIDENCE, InvestigationPhase.COMPLETED},
        InvestigationPhase.INCONCLUSIVE: {InvestigationPhase.TESTING, InvestigationPhase.HYPOTHESIS_CREATED, InvestigationPhase.EVIDENCE, InvestigationPhase.COMPLETED},
        InvestigationPhase.VALIDATING: {InvestigationPhase.CONFIRMED, InvestigationPhase.REFUTED, InvestigationPhase.INCONCLUSIVE},
        InvestigationPhase.CONFIRMED: {InvestigationPhase.EVIDENCE, InvestigationPhase.COMPLETED},
        InvestigationPhase.EVIDENCE: {InvestigationPhase.TESTING, InvestigationPhase.COMPLETED},
        InvestigationPhase.COMPLETED: set(),
    }

    def __init__(
        self,
        engagement_id: str,
        endpoint_id: str,
        target_url: str,
        method: str = "GET",
        budget: Optional[InvestigationBudget] = None,
    ):
        self.engagement_id = engagement_id
        self.endpoint_id = endpoint_id
        self.target_url = target_url
        self.method = method.upper()
        self.phase: InvestigationPhase = InvestigationPhase.NEW
        self.budget: InvestigationBudget = budget or InvestigationBudget()

        self.baseline_request: Optional[NormalizedRequest] = None
        self.baseline_response: Optional[NormalizedResponse] = None

        self.hypotheses: List[Hypothesis] = []
        self.active_hypothesis_id: Optional[str] = None
        self.observations: List[Observation] = []
        self.confirmed_findings: List[Dict[str, Any]] = []

        self.state_history: List[Tuple[float, InvestigationPhase, str]] = [
            (time.time(), InvestigationPhase.NEW, "Session initialized")
        ]

    def can_transition_to(self, new_phase: InvestigationPhase) -> bool:
        allowed = self.VALID_TRANSITIONS.get(self.phase, set())
        return new_phase in allowed

    def transition_to(self, new_phase: InvestigationPhase, reason: str = "") -> bool:
        """
        Transitions session phase if permitted by the deterministic state machine.
        """
        if not self.can_transition_to(new_phase):
            logger.warning(
                f"[FSM] Invalid state transition rejected: {self.phase.value} -> {new_phase.value} (Reason: {reason})"
            )
            return False

        old_phase = self.phase
        self.phase = new_phase
        self.state_history.append((time.time(), new_phase, reason))
        logger.info(f"[FSM] State transition: {old_phase.value} -> {new_phase.value} ({reason})")
        return True

    def set_baseline(self, req: NormalizedRequest, resp: NormalizedResponse) -> None:
        self.baseline_request = req
        self.baseline_response = resp

    def add_hypothesis(self, hypothesis: Hypothesis) -> bool:
        if not self.budget.can_add_hypothesis(len(self.hypotheses)):
            logger.info(f"[FSM] Hypothesis budget reached ({self.budget.max_hypotheses_per_endpoint}). Skipping.")
            return False
        self.hypotheses.append(hypothesis)
        if not self.active_hypothesis_id:
            self.active_hypothesis_id = hypothesis.id
        return True

    def get_active_hypothesis(self) -> Optional[Hypothesis]:
        for h in self.hypotheses:
            if h.id == self.active_hypothesis_id:
                return h
        return self.hypotheses[0] if self.hypotheses else None

    def can_execute_test(self, hypothesis_id: str) -> bool:
        hyp = next((h for h in self.hypotheses if h.id == hypothesis_id), None)
        if not hyp:
            return False
        return self.budget.can_send_request(hyp.tests_performed)

    def record_observation(self, obs: Observation) -> None:
        self.observations.append(obs)
        self.budget.record_request()
        hyp = next((h for h in self.hypotheses if h.id == obs.hypothesis_id), None)
        if hyp:
            hyp.tests_performed += 1
            if obs.eval_verdict == "SUPPORTED":
                hyp.status = HypothesisStatus.SUPPORTED
            elif obs.eval_verdict == "REFUTED":
                hyp.status = HypothesisStatus.REFUTED
            elif obs.eval_verdict == "INCONCLUSIVE":
                hyp.status = HypothesisStatus.INCONCLUSIVE

    def add_confirmed_finding(self, finding: Dict[str, Any]) -> None:
        self.confirmed_findings.append(finding)
        self.transition_to(InvestigationPhase.CONFIRMED, reason=f"Confirmed {finding.get('category', 'vulnerability')}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "endpoint_id": self.endpoint_id,
            "target_url": self.target_url,
            "method": self.method,
            "phase": self.phase.value,
            "budget": {
                "max_hypotheses": self.budget.max_hypotheses_per_endpoint,
                "max_tests_per_hypothesis": self.budget.max_tests_per_hypothesis,
                "total_budget": self.budget.total_requests_budget,
                "requests_sent": self.budget.requests_sent,
            },
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "active_hypothesis_id": self.active_hypothesis_id,
            "observations_count": len(self.observations),
            "observations": [o.to_dict() for o in self.observations],
            "confirmed_findings": self.confirmed_findings,
            "history": [(t, p.value, r) for t, p, r in self.state_history],
        }
