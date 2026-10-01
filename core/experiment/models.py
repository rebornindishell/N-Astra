from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from core.evidence.models import ProbePurpose


@dataclass
class ProbeDefinition:
    probe_id: str
    purpose: ProbePurpose
    mutation: str
    method: str = "GET"
    url_override: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    expected_effect: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ExperimentPlan:
    """
    Experimental contract designed by LLM/Agent or Reasoning Engine
    before execution begins.
    """
    experiment_id: str
    vulnerability: str
    target: str
    injection_point: str
    hypothesis: str

    baseline_required: bool = True
    control_required: bool = True
    confirmation_required: bool = True

    probes: List[ProbeDefinition] = field(default_factory=list)
    success_criteria: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
