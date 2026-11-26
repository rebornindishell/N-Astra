"""
Stateful Workflow & Temporal State Machine RAG.
Implements Hierarchical / Stateful Workflow RAG for autonomous security testing.
Indexes and retrieves multi-step workflow states, temporal sequence transitions,
and identity-boundary invariants across application interactions.
Strictly complies with AGENTS.md: zero target hardcoding, dynamic causal modeling.
"""

import json
import logging
import time
from typing import Dict, List, Any, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.stateful_workflow_rag")


class WorkflowStep:
    def __init__(
        self,
        step_index: int,
        action_name: str,
        method: str,
        url: str,
        headers: Dict[str, Any],
        params: Dict[str, Any],
        status_code: int,
        response_body: str,
        identity_role: str = "anonymous",
        session_id: str = "default",
        timestamp: float = 0.0,
    ):
        self.step_index = step_index
        self.action_name = action_name
        self.method = method.upper()
        self.url = url
        self.headers = headers
        self.params = params
        self.status_code = status_code
        self.response_body = response_body
        self.identity_role = identity_role
        self.session_id = session_id
        self.timestamp = timestamp or time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_index": self.step_index,
            "action_name": self.action_name,
            "method": self.method,
            "url": self.url,
            "status_code": self.status_code,
            "identity_role": self.identity_role,
            "params_summary": list(self.params.keys()),
            "response_preview": self.response_body[:300] if self.response_body else "",
            "timestamp": self.timestamp,
        }


class StatefulWorkflowRAG:
    """
    Hierarchical / Stateful Workflow RAG:
    Tracks causal sequences across multi-step business transactions.
    Supplies the LLM with chronological context, state transitions,
    and business logic invariant checks.
    """

    def __init__(self):
        # session_id -> List[WorkflowStep]
        self.session_workflows: Dict[str, List[WorkflowStep]] = {}
        # identity -> List[WorkflowStep]
        self.identity_sessions: Dict[str, List[WorkflowStep]] = {}
        # State checkpoint registry for time-travel state reversals
        self.checkpoints: Dict[str, Dict[str, Any]] = {}

    def create_checkpoint(self, session_id: str = "default", label: Optional[str] = None) -> str:
        """
        Saves a snapshot of the session's state machine (checkpoints).
        Enables time-travel rollback when active security tests mutate or spend session state.
        """
        import uuid
        chk_id = f"chk_{uuid.uuid4().hex[:8]}"
        history = self.session_workflows.get(session_id, [])
        self.checkpoints[chk_id] = {
            "session_id": session_id,
            "label": label or f"Checkpoint after step {len(history)}",
            "steps": list(history),
            "step_count": len(history),
            "timestamp": time.time(),
        }
        logger.debug("[StatefulWorkflowRAG] Created state checkpoint '%s' for session '%s'", chk_id, session_id)
        return chk_id

    def rollback_to_checkpoint(self, checkpoint_id: str) -> bool:
        """
        Restores the session state to a prior snapshot (time-travel state reversal).
        Reverts the active workflow sequence to the pre-attack state.
        """
        chk = self.checkpoints.get(checkpoint_id)
        if not chk:
            logger.warning("[StatefulWorkflowRAG] Rollback failed: checkpoint '%s' not found", checkpoint_id)
            return False

        session_id = chk["session_id"]
        self.session_workflows[session_id] = list(chk["steps"])
        logger.info("[StatefulWorkflowRAG] Time-travel rollback to '%s' (restored %d steps)", checkpoint_id, chk["step_count"])
        return True

    def record_interaction(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, Any]] = None,
        status_code: int = 200,
        response_body: str = "",
        action_name: Optional[str] = None,
        identity_role: str = "anonymous",
        session_id: str = "default",
    ) -> WorkflowStep:
        """Records an HTTP wire interaction into the temporal state machine."""
        history = self.session_workflows.setdefault(session_id, [])
        step_idx = len(history) + 1
        act = action_name or f"Action {step_idx}"

        step = WorkflowStep(
            step_index=step_idx,
            action_name=act,
            method=method,
            url=url,
            headers=headers or {},
            params=params or {},
            status_code=status_code,
            response_body=response_body,
            identity_role=identity_role,
            session_id=session_id,
        )
        history.append(step)
        self.identity_sessions.setdefault(identity_role, []).append(step)
        return step

    def get_workflow_history(self, session_id: str = "default", max_steps: int = 8) -> List[Dict[str, Any]]:
        """Retrieves preceding chronological steps for a session."""
        history = self.session_workflows.get(session_id, [])
        return [s.to_dict() for s in history[-max_steps:]]

    def infer_business_invariants(self, session_id: str = "default") -> List[Dict[str, str]]:
        """
        Derives state machine invariants from observed step transitions.
        Identifies potential business logic attack surfaces.
        """
        history = self.session_workflows.get(session_id, [])
        if len(history) < 2:
            return []

        invariants: List[Dict[str, str]] = []
        # Check order-of-operation invariants
        prev_step = history[-2]
        curr_step = history[-1]

        invariants.append({
            "type": "ORDER_OF_OPERATIONS",
            "invariant": f"Step {curr_step.step_index} ({curr_step.method} {curr_step.url}) executed after Step {prev_step.step_index} ({prev_step.method} {prev_step.url})",
            "attack_hypothesis": "Test skipping the preceding step or executing the terminal step directly with arbitrary state values.",
        })

        # Check parameter state replay
        shared_params = set(prev_step.params.keys()) & set(curr_step.params.keys())
        if shared_params:
            invariants.append({
                "type": "STATE_CONTINUITY",
                "invariant": f"Parameters propagated across steps: {list(shared_params)}",
                "attack_hypothesis": "Test parameter desynchronization or mutating propagated identifiers between steps.",
            })

        return invariants

    def query_cross_identity_differential(
        self,
        url: str,
        current_identity: str = "anonymous",
    ) -> Optional[Dict[str, Any]]:
        """
        Retrieves baseline interactions for the same resource under alternate identities
        to power Differential Authorization / BOLA reasoning.
        """
        for ident, steps in self.identity_sessions.items():
            if ident != current_identity:
                for s in reversed(steps):
                    if s.url == url and s.status_code == 200:
                        return {
                            "alternate_identity": ident,
                            "baseline_status": s.status_code,
                            "baseline_response_sample": s.response_body[:500],
                            "step_index": s.step_index,
                        }
        return None


# Global Singleton Instance
stateful_workflow_rag = StatefulWorkflowRAG()
