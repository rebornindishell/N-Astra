"""
Browser AI Dynamic Exploration & CDP Sensor Subsystem.
"""

from core.browser.accessibility_agent import AccessibilityAgent, ActionCandidate
from core.browser.overlay_manager import OverlayManager
from core.browser.wire_interceptor import WireInterceptor
from core.browser.browser_engine import BrowserEngine, BrowserExplorationResult
from core.browser.cdp_interceptor import CDPInFlightInterceptor
from core.browser.goal_synthesizer import GoalSynthesizer
from core.browser.task_agent import BrowserTaskAgent, TaskResult, TaskStep

__all__ = [
    "AccessibilityAgent",
    "ActionCandidate",
    "OverlayManager",
    "WireInterceptor",
    "BrowserEngine",
    "BrowserExplorationResult",
    "CDPInFlightInterceptor",
    "GoalSynthesizer",
    "BrowserTaskAgent",
    "TaskResult",
    "TaskStep",
]
