"""
Core Logic Auditor & Application Understanding Engine
======================================================
Autonomous Web Agent & Surgical Security Auditor powered by:
- BrowserGym: Sandboxed browser interaction & Accessibility Tree (AXTree) perception
- MagenticLite: Goal-driven multi-step workflow planner & logic state machine modeler
- Fara Operator: Safe, quota-governed UI action executor
- Scalpel Fuzzer: Context-aware precision parameter mutator & differential invariant validator
"""

from importlib import import_module

_EXPORT_MODULES = {
    "ApplicationBlueprint": "models",
    "WorkflowStep": "models",
    "WorkflowJourney": "models",
    "StateTransition": "models",
    "LogicFinding": "models",
    "ScalpelProbe": "models",
    "SafetyViolationError": "models",
    "SafetyFirewall": "safety_firewall",
    "BrowserGymAdapter": "browsergym_adapter",
    "MagenticLitePlanner": "workflow_planner",
    "ScalpelEngine": "scalpel_engine",
    "LogicAuditor": "auditor",
    "EndpointNormalizer": "normalizer",
    "NormalizedOperation": "normalizer",
    "ApplicationWorldModel": "world_model",
    "ExplorationController": "exploration_controller",
    "ExplorationCandidate": "exploration_controller",
    "HeuristicExplorationPolicy": "exploration_controller",
    "SessionManager": "session_manager",
    "SPAObservationAdapter": "spa_adapter",
}
__all__ = list(_EXPORT_MODULES)


def __getattr__(name: str):
    module = _EXPORT_MODULES.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    exported = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = exported
    return exported
