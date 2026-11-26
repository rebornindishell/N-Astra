"""
LangGraph Directed Cyclic State Graph Orchestrator
==================================================
Transforms the autonomous logic-audit platform from monolithic procedural loops
into an auditable directed cyclic state machine with:
- Backtracking across unexplored routes and operations
- Closed-loop "Reflexion" evasion cycles (max 3 turns)
- Multi-tenant identity swapping (User A <-> User B <-> Admin) for BOLA/IDOR
- Epistemic quality decoupling (CLEAN, BLOCKED, IDENTITY_LOST)
- Context budgeting to prevent LLM context degradation

Strictly adheres to AGENTS.md Invariants:
- Zero target hardcoding
- Zero heuristic regex detectors
- Zero closed vulnerability taxonomies
"""

import asyncio
import logging
import math
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, TypedDict

from .models import (
    ContextEnvelope,
    DynamicTestPlan,
    FrontierClass,
    FrontierItemStatus,
    InvestigationFrontierItem,
    InvestigationHypothesis,
    LogicFinding,
    VerificationOracle,
)

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.graph_orchestrator")


class PentestGraphState(TypedDict, total=False):
    """
    Typed, immutable state passing through each node in the directed pentesting graph.
    """
    target_url: str
    active_identity: str
    auth_headers: Dict[str, str]
    secondary_auth: Dict[str, str]
    discovered_routes: List[str]
    candidates: List[ContextEnvelope]
    active_candidate_idx: int
    active_candidate: Optional[ContextEnvelope]
    active_hypotheses: List[Dict[str, Any]]
    active_hypothesis_idx: int
    active_test_plan: Optional[DynamicTestPlan]
    last_probe_status: int
    last_probe_body: str
    last_probe_headers: Dict[str, str]
    last_probe_duration: float
    reflexion_turn: int
    total_reflexion_turns: int
    last_reflexion_turn: int
    quality_state: str  # CLEAN, BLOCKED, RATE_LIMITED, IDENTITY_LOST
    verdict_state: str  # UNTESTED, CONFIRMED, DISPROVEN, INCONCLUSIVE
    findings: List[LogicFinding]
    frontier_backlog: List[InvestigationFrontierItem]
    audit_complete: bool
    termination_reason: Optional[str]
    cancellation_tokens: Set[str]  # Cooperative early-exit cancellation tokens (AIxCC RoboDuck pattern)
    token_budget: Optional[Dict[str, Any]]  # Token-metered governance tracking (AIxCC Atlantis pattern)


class PentestStateGraph:
    """
    Directed State Graph managing execution transitions, reflexion cycles,
    and multi-tenant boundary checks.
    """

    MAX_REFLEXION_TURNS = 3

    def __init__(
        self,
        target_url: str,
        investigator: Any,
        scalpel: Any,
        world_model: Optional[Any] = None,
        session_manager: Optional[Any] = None,
        reauth_callback: Optional[Callable[[], Dict[str, str]]] = None,
        target_budget_tokens: int = 150000,
        on_finding_accepted: Optional[Callable[[LogicFinding], Any]] = None,
    ):
        self.target_url = target_url
        self.investigator = investigator
        self.scalpel = scalpel
        self.world_model = world_model
        self.session_manager = session_manager
        self.reauth_callback = reauth_callback
        self.on_finding_accepted = on_finding_accepted
        from .governance import CognitiveTokenBudget
        self.token_budget = CognitiveTokenBudget(target_budget_tokens=target_budget_tokens)
        if hasattr(self.investigator, "token_budget"):
            self.investigator.token_budget = self.token_budget
        if hasattr(self.investigator, "prompt_synthesizer") and hasattr(self.investigator.prompt_synthesizer, "token_budget"):
            self.investigator.prompt_synthesizer.token_budget = self.token_budget
        self._compiled_graph = None
        self._retried_candidate_keys: Set[str] = set()
        self._init_langgraph_if_available()

    def _init_langgraph_if_available(self) -> None:
        """Attempts to compile via langgraph.graph.StateGraph if installed."""
        try:
            from langgraph.graph import StateGraph, END
            workflow = StateGraph(PentestGraphState)

            workflow.add_node("state_identification", self.node_state_identification)
            workflow.add_node("hypothesis_formulation", self.node_hypothesis_formulation)
            workflow.add_node("surgical_probe", self.node_surgical_probe)
            workflow.add_node("reflexion_evasion", self.node_reflexion_evasion)
            workflow.add_node("finding_accepted", self.node_finding_accepted)
            workflow.add_node("state_backtrack", self.node_state_backtrack)

            workflow.set_entry_point("state_identification")

            workflow.add_edge("state_identification", "hypothesis_formulation")
            workflow.add_edge("hypothesis_formulation", "surgical_probe")

            # Conditional routing from surgical probe
            workflow.add_conditional_edges(
                "surgical_probe",
                self._route_after_probe,
                {
                    "confirmed": "finding_accepted",
                    "reflexion": "reflexion_evasion",
                    "backtrack": "state_backtrack",
                },
            )

            workflow.add_edge("reflexion_evasion", "surgical_probe")
            workflow.add_edge("finding_accepted", "state_backtrack")

            workflow.add_conditional_edges(
                "state_backtrack",
                self._route_after_backtrack,
                {
                    "next_hypothesis": "surgical_probe",
                    "next_candidate": "state_identification",
                    "complete": END,
                },
            )

            self._compiled_graph = workflow.compile()
            logger.info("[PentestStateGraph] Compiled LangGraph directed state graph successfully.")
        except ImportError:
            logger.info("[PentestStateGraph] LangGraph not installed; utilizing native cyclic state driver.")
            self._compiled_graph = None

    # -------------------------------------------------------------------------
    # Routing Oracles & Graph Edges
    # -------------------------------------------------------------------------

    def _route_after_probe(self, state: PentestGraphState) -> str:
        """
        Determines the next edge after surgical probe execution:
        - Confirmed finding -> finding_accepted
        - Blocked / Filtered -> reflexion_evasion (if turn < 3)
        - Disproven / Completed -> state_backtrack
        """
        if state.get("verdict_state") == "CONFIRMED":
            return "confirmed"

        q_state = state.get("quality_state", "CLEAN")
        turn = state.get("reflexion_turn", 0)
        max_turns = self.token_budget.get_max_reflexion_turns() if hasattr(self, "token_budget") else self.MAX_REFLEXION_TURNS
        if q_state in ("BLOCKED", "RATE_LIMITED") and turn < max_turns:
            return "reflexion"

        return "backtrack"

    def _route_after_backtrack(self, state: PentestGraphState) -> str:
        """Determines whether investigation continues to next hypothesis, next candidate, or terminates."""
        if state.get("audit_complete"):
            return "complete"
        if state.get("active_candidate") is not None and state.get("active_hypotheses"):
            return "next_hypothesis"
        cands = state.get("candidates", [])
        if not self._has_eligible_candidates(cands):
            state["audit_complete"] = True
            return "complete"
        return "next_candidate"

    # -------------------------------------------------------------------------
    # Node Logic
    # -------------------------------------------------------------------------

    def _has_eligible_candidates(self, candidates: List[ContextEnvelope]) -> bool:
        """Checks if any candidate in the frontier is still eligible for exploration/exploitation."""
        MAX_VISITS_PER_CANDIDATE = 4
        for c in candidates:
            if getattr(c, "investigation_status", "") in ("verified", "exhausted", "benign"):
                continue
            if getattr(c, "visits", 0) >= MAX_VISITS_PER_CANDIDATE:
                continue
            return True
        return False

    def _select_candidate_ucb1(
        self,
        candidates: List[ContextEnvelope],
        c_param: float = 1.414,
    ) -> Tuple[Optional[ContextEnvelope], Optional[int]]:
        """
        Selects the next candidate using the Upper Confidence Bound (UCB1) formula
        guaranteeing:
        1. Complete exploration: Unvisited candidates (visits == 0) have infinite score and are visited first, ordered by structural priority.
        2. Exploitation: Candidates with high empirical reward are prioritized for deeper passes.
        3. Convergence: When all candidates reach saturation or max visits, returns (None, None).
        """
        if not candidates:
            return None, None

        MAX_VISITS_PER_CANDIDATE = 4
        eligible: List[Tuple[float, int, ContextEnvelope]] = []
        total_visits = sum(getattr(c, "visits", 0) for c in candidates)

        for idx, c in enumerate(candidates):
            v = getattr(c, "visits", 0)
            if getattr(c, "investigation_status", "") in ("verified", "exhausted", "benign"):
                continue
            if v >= MAX_VISITS_PER_CANDIDATE:
                continue

            if v == 0:
                p_score = float(getattr(c, "priority_score", 50.0))
                score = 10000.0 + p_score
            else:
                avg_r = getattr(c, "average_reward", 0.0)
                exploration_term = c_param * math.sqrt(math.log(max(total_visits, 1)) / v)
                score = avg_r + exploration_term

            c.ucb1_score = score
            eligible.append((score, idx, c))

        if not eligible:
            return None, None

        eligible.sort(key=lambda x: x[0], reverse=True)
        best_score, best_idx, best_cand = eligible[0]

        m = best_cand.request.get("method", "GET")
        parsed_c_url = urllib.parse.urlparse(best_cand.request.get("url", ""))
        p = f"{parsed_c_url.path}?{parsed_c_url.query}" if parsed_c_url.query else (best_cand.request.get("path") or parsed_c_url.path or best_cand.request.get("url", ""))
        logger.info(
            f"[LATS UCB1 🌳] Selected candidate [{best_idx+1}/{len(candidates)}] {m} {p} "
            f"(Score: {best_score:.3f}, Visits: {getattr(best_cand, 'visits', 0)}, AvgReward: {getattr(best_cand, 'average_reward', 0.0):.2f})"
        )
        return best_cand, best_idx

    def _select_hypothesis_ucb1(
        self,
        hypotheses: List[Dict[str, Any]],
        cand_visits: int,
        c_param: float = 1.414,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[int]]:
        """
        Level 2 Action UCB1 (Theori RoboDuck Pattern):
        Selects the highest-utility attack hypothesis for the active candidate node.
        1. Exploration: Unvisited hypotheses (visits == 0) receive infinite score bonus and are evaluated first.
        2. Exploitation: Hypotheses that produce high empirical wire reward (status shift, syntax leak, length delta)
           are prioritized for follow-up verification.
        3. Pruning: Hypotheses that have completed verification, exceeded MAX_VISITS_PER_HYPOTHESIS, or been
           cancelled by the early-exit race on the same parameter are excluded.
        """
        if not hypotheses:
            return None, None

        MAX_VISITS_PER_HYPOTHESIS = 2
        eligible: List[Tuple[float, int, Dict[str, Any]]] = []

        for idx, h in enumerate(hypotheses):
            if not isinstance(h, dict):
                continue
            if h.get("is_cancelled") or h.get("status") in ("verified", "disproven_exhausted"):
                continue

            h_visits = h.get("visits", 0)
            if h_visits >= MAX_VISITS_PER_HYPOTHESIS:
                continue

            if h_visits == 0:
                conf = h.get("confidence", 0.5)
                conf_val = float(conf) if isinstance(conf, (int, float)) else 0.5
                score = 10000.0 + (conf_val * 100.0)
            else:
                exploitation = h.get("average_reward", 0.0)
                exploration = c_param * math.sqrt(math.log(max(cand_visits, 1)) / h_visits)
                score = exploitation + exploration

            h["ucb1_score"] = score
            eligible.append((score, idx, h))

        if not eligible:
            return None, None

        eligible.sort(key=lambda x: x[0], reverse=True)
        best_score, best_idx, best_h = eligible[0]
        return best_h, best_idx

    async def node_state_identification(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 1 (LATS MCTS Selection): Selects the next candidate ContextEnvelope from the search tree using UCB1 mathematics.
        """
        cands = state.get("candidates", [])
        active_cand, best_idx = self._select_candidate_ucb1(cands)

        if not active_cand:
            state["audit_complete"] = True
            state["active_candidate"] = None
            logger.info("[PentestStateGraph 🏁] Investigation frontier fully exhausted via UCB1 tree convergence.")
            return state

        state["active_candidate"] = active_cand
        state["active_candidate_idx"] = best_idx
        state["active_hypotheses"] = []
        state["active_hypothesis_idx"] = 0
        state["reflexion_turn"] = 0
        state["quality_state"] = "CLEAN"
        state["verdict_state"] = "UNTESTED"
        return state

    async def node_hypothesis_formulation(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 2: Generates candidate hypotheses via Instructor + Pydantic v2 schemas.
        Includes robust retry with adaptive backoff against remote LLM latency and read timeouts.
        If a candidate yields zero testable hypotheses, it is marked exhausted with zero reward to advance the search tree.
        """
        cand = state.get("active_candidate")
        if not cand:
            return state

        # Reuse existing formulated hypotheses for this candidate if already synthesized
        existing_hyps = getattr(cand, "formulated_hypotheses", None)
        if existing_hyps is not None:
            raw_hyps = existing_hyps
        else:
            hypotheses = None
            for attempt in range(1, 3):
                try:
                    hypotheses = await self.investigator.synthesize_hypotheses_with_llm(cand)
                    if hasattr(self, "token_budget") and self.token_budget:
                        self.token_budget.record_usage(prompt_tokens=1200, completion_tokens=400)
                        state["token_budget"] = self.token_budget.to_dict()
                    if hypotheses:
                        break
                except Exception as e:
                    logger.warning(f"[PentestStateGraph] LLM hypothesis synthesis attempt {attempt} failed ({e}); retrying...")
                    await asyncio.sleep(1.5)

            if not hypotheses:
                # Candidate has no controllable inputs or LLM produced zero hypotheses; mark node explored and exhausted
                cand.visits = getattr(cand, "visits", 0) + 1
                cand.investigation_status = "exhausted"
                cand.total_reward = getattr(cand, "total_reward", 0.0) + 0.0
                cand.average_reward = cand.total_reward / cand.visits
                if self.world_model and hasattr(self.world_model, "record_node_reward"):
                    self.world_model.record_node_reward(cand.envelope_id, 0.0, evidence="Zero hypotheses generated - surface exhausted")

                req = cand.request if isinstance(getattr(cand, "request", None), dict) else (getattr(cand, "request", {}) or {})
                cand_method = req.get("method", "GET") if isinstance(req, dict) else "GET"
                cand_path = req.get("path") or (req.get("url", "") if isinstance(req, dict) else "")
                logger.info(f"[PentestStateGraph ℹ️] No testable hypotheses for {cand_method} {cand_path}; surface marked exhausted.")

            raw_hyps = hypotheses or []

            # Metadata and static endpoint guard (AGENTS.md Section 9.4)
            from .investigator import is_metadata_or_static_endpoint
            cand_req = cand.request if isinstance(getattr(cand, "request", None), dict) else {}
            cand_url = str(cand_req.get("url") or "")
            cand_path = str(cand_req.get("path") or "")
            if is_metadata_or_static_endpoint(cand_url, cand_path):
                raw_hyps = [
                    h for h in raw_hyps
                    if not any(b in h.get("vulnerability_family", "").lower() for b in ("bola", "idor", "broken_object", "bfla", "access_control"))
                ]

            for h in raw_hyps:
                h.setdefault("visits", 0)
                h.setdefault("total_reward", 0.0)
                h.setdefault("average_reward", 0.0)
            cand.formulated_hypotheses = raw_hyps

        best_h, best_h_idx = self._select_hypothesis_ucb1(raw_hyps, getattr(cand, "visits", 0))
        state["active_hypotheses"] = raw_hyps
        state["active_hypothesis_idx"] = best_h_idx if best_h_idx is not None else 0
        return state

    async def node_surgical_probe(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 3: Formulates a DynamicTestPlan and dispatches the surgical probe.
        Evaluates the verification oracle and updates quality and verdict states.
        """
        cand = state.get("active_candidate")
        hyps = state.get("active_hypotheses", [])
        h_idx = state.get("active_hypothesis_idx", 0)

        if not cand or h_idx >= len(hyps):
            state["verdict_state"] = "DISPROVEN"
            return state

        curr_hyp = hyps[h_idx]
        param = curr_hyp.get("parameter", "")
        v_fam = curr_hyp.get("vulnerability_family", "")
        rat = curr_hyp.get("rationale", "")

        # Intra-Family Duplicate Guard: Skip only if the *exact same vulnerability family* on the same
        # parameter has already been confirmed. Distinct vuln families (e.g., SQLi vs XSS vs BOLA vs
        # MassAssignment) on the same parameter MUST still be investigated independently.
        c_tokens = state.setdefault("cancellation_tokens", set())
        hyp_key = f"{cand.envelope_id}:{param}:{v_fam}"
        if hyp_key in c_tokens:
            logger.info(f"[LATS UCB1 🏁 Intra-Family Dedup] Skipped confirmed-duplicate hypothesis: {hyp_key}")
            state["verdict_state"] = "DISPROVEN"
            return state

        # Metadata and static endpoint guard (AGENTS.md Section 9.4)
        from .investigator import is_metadata_or_static_endpoint
        cand_req = cand.request if isinstance(getattr(cand, "request", None), dict) else {}
        cand_url = str(cand_req.get("url") or "")
        cand_path = str(cand_req.get("path") or "")
        if is_metadata_or_static_endpoint(cand_url, cand_path) and any(b in v_fam.lower() for b in ("bola", "idor", "broken_object", "bfla", "access_control")):
            logger.info(f"[PentestStateGraph 🛡️ Metadata Guard] Skipping BOLA probe on metadata/static endpoint: {cand_path or cand_url}")
            state["verdict_state"] = "DISPROVEN"
            return state

        import inspect
        try:
            res = self.investigator._call_execute_dynamic_hypothesis(
                cand, param, v_fam, rat, curr_hyp
            )
            if inspect.isawaitable(res):
                res = await res
            hyp_obj, finding_obj = res
            reward = getattr(hyp_obj, "empirical_reward", 0.0) if hyp_obj else 0.0

            # Update Candidate MCTS Node statistics
            cand.visits = getattr(cand, "visits", 0) + 1
            cand.total_reward = getattr(cand, "total_reward", 0.0) + reward
            cand.average_reward = cand.total_reward / max(cand.visits, 1)

            # Update Hypothesis MCTS Child Node statistics
            curr_hyp["visits"] = curr_hyp.get("visits", 0) + 1
            curr_hyp["total_reward"] = curr_hyp.get("total_reward", 0.0) + reward
            curr_hyp["average_reward"] = curr_hyp["total_reward"] / max(curr_hyp["visits"], 1)

            # Backpropagate reward to WorldModel if available
            if self.world_model and hasattr(self.world_model, "record_node_reward"):
                self.world_model.record_node_reward(cand.envelope_id, reward, evidence=f"Hypothesis {v_fam}: {rat}")

            # Extract authoritative execution result
            exec_res = getattr(hyp_obj, "execution_result", None)
            if not exec_res and hasattr(self.scalpel, "last_execution_result"):
                cand_res = getattr(self.scalpel, "last_execution_result", None)
                if cand_res and isinstance(getattr(cand_res, "status_code", None), int):
                    exec_res = cand_res

            if exec_res and isinstance(getattr(exec_res, "status_code", None), int):
                last_status = exec_res.status_code
            else:
                raw_status = getattr(self.scalpel, "last_probe_status", 0)
                last_status = raw_status if isinstance(raw_status, int) else 0

            if finding_obj:
                # Confirmed: keep candidate status as 'active' so other vuln families can still be tested.
                # Only mark as fully 'verified' once all hypotheses for this candidate are exhausted.
                curr_hyp["status"] = "verified"
                state["verdict_state"] = "CONFIRMED"
                state["quality_state"] = "CLEAN"
                state["findings"].append(finding_obj)

                # Intra-Family Dedup: Cancel ONLY hypotheses with the *same vulnerability family* on the
                # same parameter (e.g. duplicate SQL tautology variants if one was already confirmed).
                # Hypotheses with different vulnerability families on the same parameter are NOT cancelled.
                for remaining_hyp in hyps:
                    if (
                        remaining_hyp.get("parameter") == param
                        and remaining_hyp is not curr_hyp
                        and remaining_hyp.get("vulnerability_family") == v_fam
                    ):
                        remaining_hyp["is_cancelled"] = True
                        c_tokens.add(f"{cand.envelope_id}:{param}:{remaining_hyp.get('vulnerability_family')}")

                logger.info(
                    f"[PentestStateGraph ✅ Multi-Vuln] Finding confirmed: {v_fam} on '{param}'. "
                    f"Continuing investigation of other vulnerability families on this parameter."
                )
            else:
                if last_status in (403, 406):
                    state["quality_state"] = "BLOCKED"
                    curr_hyp["status"] = "blocked_waf"
                    state["verdict_state"] = "BLOCKED"
                elif last_status in (401, 302):
                    state["quality_state"] = "IDENTITY_LOST"
                    curr_hyp["status"] = "identity_lost"
                    state["verdict_state"] = "BLOCKED"
                    # Reachability Precondition Resolver: Query WorldModel for producer operations
                    try:
                        from .reachability import ReachabilityEngine
                        cand_p = cand.request.get("path", "") if isinstance(cand.request, dict) else ""
                        producers = ReachabilityEngine.find_producer_operations(cand_p, self.world_model)
                        if producers:
                            p_res = ReachabilityEngine.execute_precondition_workflow(producers[0], self.scalpel, state.get("auth_headers"))
                            if p_res.get("cookies"):
                                state.setdefault("auth_headers", {})["Cookie"] = p_res["cookies"]
                        elif self.reauth_callback:
                            new_hdrs = self.reauth_callback()
                            state["auth_headers"].update(new_hdrs)
                    except Exception as reach_err:
                        logger.debug(f"[PentestStateGraph] Reachability resolver notice: {reach_err}")
                elif last_status in (404, 500):
                    # Check for unseeded target state (500) or missing resource prerequisite (404)
                    is_unseeded = (last_status == 500)
                    bound_ok = False
                    try:
                        from .reachability import ReachabilityEngine
                        cand_p = cand.request.get("path", "") if isinstance(cand.request, dict) else ""
                        producers = ReachabilityEngine.find_producer_operations(cand_p, self.world_model, is_unseeded=is_unseeded)
                        if producers:
                            p_res = ReachabilityEngine.execute_precondition_workflow(producers[0], self.scalpel, state.get("auth_headers"))
                            if p_res.get("created_id"):
                                new_id = p_res["created_id"]
                                curr_hyp["probe_payload"] = new_id
                                curr_hyp["payload"] = new_id
                                curr_hyp["status"] = "prerequisite_retry"
                                state["quality_state"] = "RETRY_PRECONDITION"
                                state["verdict_state"] = "PREREQUISITE_SATISFIED"
                                bound_ok = True
                                logger.info(f"[PentestStateGraph 🔗 Precondition Satisfied] Bound created resource ID '{new_id}' to '{param}'. Retrying experiment.")
                    except Exception as prec_err:
                        logger.debug(f"[PentestStateGraph] Precondition resolver notice: {prec_err}")
                    if not bound_ok:
                        state["quality_state"] = "BLOCKED"
                        curr_hyp["status"] = "blocked_missing_prerequisite"
                        state["verdict_state"] = "BLOCKED"
                elif last_status == 0:
                    state["quality_state"] = "EXECUTION_FAILED"
                    curr_hyp["status"] = "execution_failed"
                    state["verdict_state"] = "INCONCLUSIVE"
                else:
                    state["quality_state"] = "CLEAN"
                    curr_hyp["status"] = "disproven_exhausted"
                    state["verdict_state"] = "DISPROVEN"

            if exec_res and isinstance(getattr(exec_res, "status_code", None), int):
                state["last_probe_status"] = exec_res.status_code
                state["last_probe_body"] = str(exec_res.response_body or "")
                state["last_probe_headers"] = dict(exec_res.response_headers or {})
            else:
                raw_st = getattr(self.scalpel, "last_probe_status", 0)
                state["last_probe_status"] = raw_st if isinstance(raw_st, int) else 0
                raw_bd = getattr(self.scalpel, "last_probe_body", "")
                state["last_probe_body"] = raw_bd if isinstance(raw_bd, str) else ""
                raw_hd = getattr(self.scalpel, "last_probe_headers", {})
                state["last_probe_headers"] = dict(raw_hd) if isinstance(raw_hd, dict) else {}
        except Exception as exc:
            logger.debug(f"[PentestStateGraph] Probe execution exception: {exc}")
            state["quality_state"] = "BLOCKED"
            state["verdict_state"] = "INCONCLUSIVE"

        return state

    async def node_reflexion_evasion(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 4 (AutoNudge): Adapts payload based on wire feedback (WAF 403 / filter stripping).
        Increments reflexion_turn (circuit breaker: max 3).
        """
        turn = state.get("reflexion_turn", 0) + 1
        state["reflexion_turn"] = turn
        state["total_reflexion_turns"] = state.get("total_reflexion_turns", 0) + 1
        state["last_reflexion_turn"] = turn

        cand = state.get("active_candidate")
        hyps = state.get("active_hypotheses", [])
        h_idx = state.get("active_hypothesis_idx", 0)

        if not cand or h_idx >= len(hyps):
            return state

        curr_hyp = hyps[h_idx]
        param = curr_hyp.get("parameter", "")
        v_fam = curr_hyp.get("vulnerability_family", "")
        orig_payload = curr_hyp.get("probe_payload", "")

        refined = await self.investigator.prompt_synthesizer.refine_hypothesis(
            request=cand.request,
            param=param,
            vuln_family=v_fam,
            original_payload=orig_payload,
            server_status=state.get("last_probe_status", 403),
            server_body=state.get("last_probe_body", ""),
        )

        if refined and refined.get("probe_payload"):
            curr_hyp["probe_payload"] = refined["probe_payload"]
            curr_hyp["mutation_type"] = refined.get("mutation_type", curr_hyp.get("mutation_type", "replace"))
            if refined.get("secondary_payload"):
                curr_hyp["secondary_payload"] = refined["secondary_payload"]
            if refined.get("oracle_type"):
                curr_hyp["oracle_type"] = refined["oracle_type"]
            if "expected_value" in refined:
                curr_hyp["expected_value"] = refined["expected_value"]
            logger.info(
                f"[AutoNudge Reflexion 🔄 Turn {turn}/{self.MAX_REFLEXION_TURNS}] "
                f"Synthesized evasive payload for {v_fam} on '{param}'"
            )

        if hasattr(self, "token_budget") and self.token_budget:
            self.token_budget.record_usage(prompt_tokens=800, completion_tokens=300)
            state["token_budget"] = self.token_budget.to_dict()

        return state

    async def node_finding_accepted(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 5: Registers confirmed finding into World Model and seeds Burp Repeater tabs.
        """
        findings = state.get("findings", [])
        if findings:
            latest = findings[-1]
            logger.info(f"[PentestStateGraph 🏆 CONFIRMED] {latest.title} on {latest.endpoint}")

            # PoV python script generation deprecated per user requirements (Markdown/JSON/HTML with reproducible curl is used instead)
            logger.info(f"[PentestStateGraph] Finding {latest.finding_id} recorded with request/response proof for reporting.")

            if getattr(self, "on_finding_accepted", None):
                try:
                    self.on_finding_accepted(latest)
                except Exception as ckpt_err:
                    logger.debug(f"[PentestStateGraph] Direct finding checkpoint notice: {ckpt_err}")

            if self.world_model:
                if hasattr(self.world_model, "add_finding"):
                    self.world_model.add_finding(latest)
                elif hasattr(self.world_model, "record_security_finding"):
                    self.world_model.record_security_finding(latest)
        return state

    async def node_state_backtrack(self, state: PentestGraphState) -> PentestGraphState:
        """
        Node 6 (Two-Tier MCTS Backtracking): Selects the next highest-utility hypothesis via UCB1,
        or backtracks to Level 1 candidate selection when candidate hypotheses are exhausted.
        """
        cand = state.get("active_candidate")
        hyps = state.get("active_hypotheses", [])
        cand_visits = getattr(cand, "visits", 0) if cand else 0
        h_idx = state.get("active_hypothesis_idx", 0)

        # Mark current active hypothesis exhausted only if unverified and not explicitly blocked/pending
        if hyps and 0 <= h_idx < len(hyps):
            active_h = hyps[h_idx]
            h_stat = active_h.get("status")
            if h_stat not in ("verified", "disproven_exhausted", "blocked", "blocked_waf", "blocked_missing_prerequisite", "identity_lost", "prerequisite_retry", "execution_failed"):
                active_h["status"] = "disproven_exhausted"

        next_h, next_h_idx = self._select_hypothesis_ucb1(hyps, cand_visits)

        if next_h is not None and next_h_idx is not None:
            state["active_hypothesis_idx"] = next_h_idx
            state["last_reflexion_turn"] = state.get("reflexion_turn", 0)
            state["reflexion_turn"] = 0
            state["verdict_state"] = "UNTESTED"
            state["quality_state"] = "CLEAN"
            return state

        # Hypotheses exhausted for this candidate; clear active candidate to trigger UCB1 re-selection across global tree
        cand = state.get("active_candidate")
        if cand:
            if getattr(cand, "investigation_status", "") != "verified":
                cand.investigation_status = "exhausted"

        state["active_candidate"] = None
        state["active_hypotheses"] = []
        state["active_hypothesis_idx"] = 0
        state["last_reflexion_turn"] = state.get("reflexion_turn", 0)
        state["reflexion_turn"] = 0

        cands = state.get("candidates", [])
        if not self._has_eligible_candidates(cands):
            state["audit_complete"] = True
            logger.info("[PentestStateGraph 🏁] Investigation frontier fully exhausted via UCB1 tree convergence.")

        return state

    # -------------------------------------------------------------------------
    # Execution Driver
    # -------------------------------------------------------------------------

    async def run_graph(self, initial_state: PentestGraphState) -> PentestGraphState:
        """
        Executes the state graph until audit_complete is reached.
        Uses compiled LangGraph when available; falls back to deterministic cyclic runner.
        """
        if self._compiled_graph is not None:
            try:
                final_state = await self._compiled_graph.ainvoke(initial_state)
                return final_state
            except Exception as e:
                logger.debug(f"[PentestStateGraph] LangGraph ainvoke exception ({e}); executing native cyclic driver")

        # Native Cyclic Driver (Deterministic fallback identical to graph semantics)
        state = dict(initial_state)
        state.setdefault("findings", [])
        state.setdefault("active_candidate_idx", 0)
        state.setdefault("reflexion_turn", 0)
        state.setdefault("total_reflexion_turns", 0)
        state.setdefault("last_reflexion_turn", 0)
        state.setdefault("audit_complete", False)

        while not state.get("audit_complete"):
            state = await self.node_state_identification(state)
            if state.get("audit_complete"):
                break

            state = await self.node_hypothesis_formulation(state)
            if not state.get("active_hypotheses"):
                state = await self.node_state_backtrack(state)
                continue

            while state.get("active_hypothesis_idx", 0) < len(state.get("active_hypotheses", [])):
                state = await self.node_surgical_probe(state)
                route = self._route_after_probe(state)

                if route == "confirmed":
                    state = await self.node_finding_accepted(state)
                    state = await self.node_state_backtrack(state)
                elif route == "reflexion":
                    state = await self.node_reflexion_evasion(state)
                    # Loop repeats node_surgical_probe with evasive mutation
                    continue
                else:
                    state = await self.node_state_backtrack(state)

        return state
