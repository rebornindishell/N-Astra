import time
import logging
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Any, Optional, Tuple, Deque
from collections import deque
from pydantic import BaseModel, Field

from .world_model import ApplicationWorldModel
from .normalizer import EndpointNormalizer

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.exploration_controller")


class ExplorationStatus(str, Enum):
    """Exploration termination or continuation status."""
    FRONTIER_AVAILABLE = "FRONTIER_AVAILABLE"
    FRONTIER_EXHAUSTED = "FRONTIER_EXHAUSTED"
    CONVERGED = "CONVERGED"
    TIMEOUT = "TIMEOUT"
    SAFETY_STOP = "SAFETY_STOP"
    ERROR = "ERROR"


@dataclass
class InformationGainWeights:
    """Configurable scoring weights for application knowledge progress."""
    new_ui_route: float = 5.0
    new_api_operation: float = 5.0
    new_ui_action: float = 3.0
    new_http_observation: float = 3.0
    new_parameter: float = 2.0
    new_entity: float = 3.0
    new_application_state: float = 4.0
    new_state_transition: float = 4.0
    new_workflow_step: float = 4.0
    new_identity_context: float = 5.0
    duplicate_action: float = 0.0


@dataclass
class ExplorationMetrics:
    """Quantitative tracking of exploration progress and information gain."""
    total_actions: int = 0
    unique_meaningful_actions: int = 0
    duplicate_actions: int = 0
    total_information_gain: float = 0.0
    new_routes_discovered: int = 0
    new_api_operations_discovered: int = 0
    new_actions_discovered: int = 0
    new_observations_captured: int = 0
    new_states_discovered: int = 0
    new_transitions_discovered: int = 0
    consecutive_low_windows: int = 0


class ExplorationCandidate(BaseModel):
    """
    Unified exploration candidate emitted by the ExplorationController.
    Explicitly distinguishes UI navigation targets from API testing targets.
    """
    candidate_id: str
    target_type: str            # 'ui_route', 'ui_action', 'api_operation'
    target: str                 # The route, action_id, or operation_id
    full_url: Optional[str] = None
    priority_score: float = 0.0
    reason: str = ""
    requires_state: Optional[str] = None
    is_blocked: bool = False
    blocked_reason: Optional[str] = None
    scoped_ref: Optional[str] = None
    semantic_id: Optional[str] = None


class BaseExplorationPolicy:
    """Abstract base exploration policy interface for future ML extension."""

    def select_candidate(
        self,
        world_model: ApplicationWorldModel,
        current_state: str,
        visited_routes: List[str],
        prefix_visit_counts: Optional[Dict[str, int]] = None,
    ) -> Optional[ExplorationCandidate]:
        raise NotImplementedError


class HeuristicExplorationPolicy(BaseExplorationPolicy):
    """
    Deterministic coverage-driven exploration policy.
    Scores candidates considering:
    - Unvisited UI routes vs already explored routes
    - Dynamic Path-Prefix Diversity (anti-starvation across disparate functional areas)
    - Structural interactivity (forms, dynamic search, tabs, modals)
    - Prerequisite reachability (Directed Reachability)
    - Distinguishes UI routes from API operations (Never navigates APIs in browser)
    - Duplicate penalty for over-explored paths
    """

    @classmethod
    def get_path_prefix(cls, route_or_url: str) -> str:
        """Extracts the first path segment as a generic structural prefix (e.g. /sqli/search -> /sqli)."""
        parsed = urllib.parse.urlparse(route_or_url)
        path = parsed.path.strip("/")
        if not path:
            return "/"
        return "/" + path.split("/")[0]

    def score_ui_route(
        self,
        route_data: Dict[str, Any],
        current_state: str,
        prefix_visit_counts: Optional[Dict[str, int]] = None,
    ) -> float:
        route = route_data.get("route", "").lower()
        full_url = route_data.get("full_url", "").lower()
        score = 85.0

        # Dynamic Path-Prefix Diversity: Anti-starvation across application sections
        # Dynamically penalizes routes whose structural parent prefix has already received heavy exploration
        prefix = self.get_path_prefix(full_url or route)
        if prefix_visit_counts and prefix in prefix_visit_counts:
            p_visits = prefix_visit_counts[prefix]
            if p_visits > 0:
                score -= min(140.0, p_visits * 25.0)

        # Structural interactivity (routes containing known forms or inputs)
        has_interactive_elements = bool(route_data.get("has_form") or route_data.get("inputs_count", 0) > 0)
        if has_interactive_elements:
            score += 70.0

        # SPA Client-Side Routes (e.g. /#/search, /#/login, /#/basket)
        # Modern applications mount views, forms, and client components on hash routes
        is_spa_route = "#" in route or "#" in full_url
        if is_spa_route:
            score += 40.0

        # Technical parameterization priority (dynamic entities, UUIDs, numeric identifiers in path)
        parsed_p = urllib.parse.urlparse(full_url or route)
        path_segs = [s for s in parsed_p.path.split("/") if s]
        has_dynamic_segs = any(seg.isdigit() or len(seg) >= 24 or (len(seg) >= 8 and "-" in seg) for seg in path_segs)
        if has_dynamic_segs:
            score += 50.0

        # Structural route complexity (nested functional controllers)
        if len(path_segs) >= 2:
            score += 20.0

        # Query parameterization (non-redirect)
        if parsed_p.query:
            score += 15.0

        # Deprioritize external redirect / out-of-scope parameters in browser navigation
        if any(tok in full_url for tok in ("=http://", "=https://", "%3a%2f%2f", "%3A%2F%2F")):
            score -= 100.0

        # Anti-drift: Minor technical leaf penalty only for static unparameterized views
        # Never penalize SPA client routes which render interactive components dynamically
        if not has_interactive_elements and not has_dynamic_segs and not is_spa_route:
            score -= 20.0

        # Source map discovered routes
        if route_data.get("source") == "sourcemap":
            score += 30.0

        # Katana discovered routes
        if route_data.get("source") == "katana":
            score += 30.0

        # Visited penalty
        if route_data.get("visited", False):
            score -= 150.0

        # Anti-Loop Wizard Penalty: penalize repeated query-string permutations on the same base path
        parsed_path = urllib.parse.urlparse(full_url or route).path
        same_path_visits = route_data.get("path_visit_count", 0)
        if same_path_visits >= 3:
            score -= (same_path_visits * 40.0)

        return score

    def select_candidate(
        self,
        world_model: ApplicationWorldModel,
        current_state: str,
        visited_routes: List[str],
        prefix_visit_counts: Optional[Dict[str, int]] = None,
    ) -> Optional[ExplorationCandidate]:
        """
        Selects the highest-priority reachable exploration candidate.
        Prioritizes unexecuted actions on the current page, then high-information unvisited routes.
        """
        scored_candidates: List[ExplorationCandidate] = []

        STATIC_ASSET_EXTENSIONS = (
            ".js", ".css", ".json", ".map", ".svg", ".png", ".jpg", ".jpeg",
            ".gif", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf"
        )

        # 1. Evaluate Unvisited UI Routes (for Browser Navigation)
        unvisited_routes = world_model.get_unexplored_ui_routes()
        for r_data in unvisited_routes:
            route = r_data.get("route", "")
            if route in visited_routes:
                continue

            # Ensure we NEVER treat pure API endpoints or static asset files as browser navigation targets
            if EndpointNormalizer.is_api_endpoint(route) or EndpointNormalizer.is_api_endpoint(r_data.get("full_url", "")):
                continue

            parsed_path_lower = urllib.parse.urlparse(r_data.get("full_url") or route).path.lower()
            if any(parsed_path_lower.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS):
                continue

            # Anti-Loop Wizard Guard: avoid re-navigating different query string permutations of the same path
            p_obj = urllib.parse.urlparse(r_data.get("full_url") or route)
            parsed_path = f"{p_obj.path}#{p_obj.fragment.split('?')[0]}" if p_obj.fragment else p_obj.path
            base_path_visits = sum(
                1 for v in visited_routes
                if (f"{urllib.parse.urlparse(v).path}#{urllib.parse.urlparse(v).fragment.split('?')[0]}" if urllib.parse.urlparse(v).fragment else urllib.parse.urlparse(v).path) == parsed_path
            )
            if base_path_visits >= 3:
                continue

            score = self.score_ui_route(r_data, current_state, prefix_visit_counts=prefix_visit_counts)
            candidate = ExplorationCandidate(
                candidate_id=f"cand_ui_{route}",
                target_type="ui_route",
                target=route,
                full_url=r_data.get("full_url"),
                priority_score=score,
                reason=f"Unvisited UI route discovered by {r_data.get('source', 'sensor')}",
                requires_state=None,
                is_blocked=False,
            )
            scored_candidates.append(candidate)

        # 2. Evaluate Actions with Preconditions (Directed Reachability & On-Page Interactivity)
        for node_id, data in world_model.graph.nodes(data=True):
            if data.get("node_type") == "UIAction":
                if data.get("executed", False) or data.get("status") in ("EXECUTED", "EXHAUSTED") or data.get("exhausted", False):
                    continue
                req_state = data.get("requires_state")
                action_id = data.get("action_id", "") or node_id
                is_blocked = False
                blocked_reason = None

                if req_state and req_state != current_state:
                    is_blocked = True
                    blocked_reason = f"Requires state '{req_state}', but current state is '{current_state}'"

                # On-Page Interactivity: prioritize unexecuted actions available on the active view
                assoc_r = data.get("associated_ui_route", "")
                curr_state_data = world_model.graph.nodes.get(current_state, {}) if current_state else {}
                curr_url = curr_state_data.get("url", "")
                is_on_current_view = (
                    (current_state and world_model.graph.has_edge(current_state, node_id))
                    or (assoc_r and curr_url and EndpointNormalizer.normalize_ui_route(assoc_r) == EndpointNormalizer.normalize_ui_route(curr_url))
                )

                if is_blocked:
                    score = 10.0
                elif is_on_current_view:
                    score = 125.0  # High priority to explore interactive elements on current view
                    # View Satiation: damp excess actions if view has already received multiple actions
                    if curr_url:
                        view_act_count = sum(
                            1 for _, d in world_model.graph.nodes(data=True)
                            if d.get("node_type") == "UIAction" and d.get("executed", False) and d.get("associated_ui_route") == curr_url
                        )
                        if view_act_count >= 3:
                            score -= min(60.0, (view_act_count - 2) * 15.0)
                else:
                    # Off-view actions must NOT preempt unvisited UI routes (prevents ping-pong navigation loop)
                    score = 15.0
                cand = ExplorationCandidate(
                    candidate_id=f"cand_act_{action_id}",
                    target_type="ui_action",
                    target=action_id,
                    scoped_ref=data.get("latest_scoped_ref") or data.get("scoped_ref"),
                    semantic_id=data.get("semantic_id"),
                    priority_score=score,
                    reason=f"Unexecuted UI Action: {data.get('label') or action_id}",
                    requires_state=req_state,
                    is_blocked=is_blocked,
                    blocked_reason=blocked_reason,
                )
                scored_candidates.append(cand)

        # Sort candidates: non-blocked first, then highest score
        valid_candidates = [c for c in scored_candidates if not c.is_blocked]
        if not valid_candidates:
            blocked_candidates = [c for c in scored_candidates if c.is_blocked]
            if blocked_candidates:
                blocked_candidates.sort(key=lambda x: x.priority_score, reverse=True)
                return blocked_candidates[0]
            return None

        valid_candidates.sort(key=lambda x: x.priority_score, reverse=True)
        # Convergence guard: if highest valid candidate has score <= 0 (all remaining are penalized informational routes)
        if valid_candidates[0].priority_score <= 0:
            logger.info("[HeuristicExplorationPolicy] Frontier converged: all remaining routes are non-functional/informational.")
            return None
        return valid_candidates[0]


class ExplorationController:
    """
    Coordinates Application Understanding and Convergence-Driven Exploration.
    Replaces premature action-counter loops (step_count < max_steps) with
    information-gain tracking, rolling-window convergence detection,
    frontier exhaustion, and safe runaway boundaries.
    """

    def __init__(
        self,
        world_model: ApplicationWorldModel,
        policy: Optional[BaseExplorationPolicy] = None,
        weights: Optional[InformationGainWeights] = None,
        window_size: int = 15,
        max_low_windows: int = 2,
        min_window_gain: float = 1.0,
        exploration_hard_limit: int = 200,
        max_wall_time_sec: float = 600.0,
    ):
        self.world_model = world_model
        self.policy: BaseExplorationPolicy = policy or HeuristicExplorationPolicy()
        self.weights = weights or InformationGainWeights()
        self.window_size = window_size
        self.max_low_windows = max_low_windows
        self.min_window_gain = min_window_gain
        self.exploration_hard_limit = exploration_hard_limit
        self.max_wall_time_sec = max_wall_time_sec

        self.visited_routes: List[str] = []
        self.prefix_visit_counts: Dict[str, int] = {}
        self.action_failure_counts: Dict[str, int] = {}
        self.metrics = ExplorationMetrics()
        self.start_time = time.time()
        self.current_status: ExplorationStatus = ExplorationStatus.FRONTIER_AVAILABLE
        self.termination_reason: str = ""

        # Rolling window storing information gain per action
        self._action_window: Deque[float] = deque(maxlen=self.window_size)
        self._window_accumulated_actions: int = 0

    def get_next_exploration_target(self, current_state: Optional[str] = None) -> Optional[ExplorationCandidate]:
        """
        Returns the next strategic exploration target from the World Model.
        """
        active_state = current_state or self.world_model.current_state
        candidate = self.policy.select_candidate(
            world_model=self.world_model,
            current_state=active_state,
            visited_routes=self.visited_routes,
            prefix_visit_counts=self.prefix_visit_counts,
        )
        return candidate

    def mark_route_visited(self, route: str):
        """Records route visitation in controller history, prefix diversity index, and World Model."""
        if route not in self.visited_routes:
            self.visited_routes.append(route)
            prefix = HeuristicExplorationPolicy.get_path_prefix(route)
            self.prefix_visit_counts[prefix] = self.prefix_visit_counts.get(prefix, 0) + 1
        self.world_model.mark_ui_route_visited(route)

    def record_action_result(
        self,
        action_type: str = "click",
        description: str = "",
        action_id: str = "",
        success: bool = True,
        verified: bool = True,
        new_routes: int = 0,
        new_api_operations: int = 0,
        new_actions: int = 0,
        new_observations: int = 0,
        new_states: int = 0,
        new_transitions: int = 0,
        new_parameters: int = 0,
        is_duplicate: bool = False,
        failure_reason: Optional[str] = None,
    ) -> float:
        """
        Records the outcome of a browser action and updates information gain metrics.
        Returns the delta information gain produced by this action.
        """
        self.metrics.total_actions += 1

        if not success and action_id:
            clean_act_id = action_id[7:] if action_id.startswith("action:") else action_id
            self.action_failure_counts[action_id] = self.action_failure_counts.get(action_id, 0) + 1
            if clean_act_id != action_id:
                self.action_failure_counts[clean_act_id] = self.action_failure_counts.get(clean_act_id, 0) + 1

            fail_count = max(self.action_failure_counts.get(action_id, 0), self.action_failure_counts.get(clean_act_id, 0))
            is_perm_reason = failure_reason in ("element_not_found", "stale_reference", "detached_element")
            is_transient_timeout = (failure_reason == "action_timeout")
            # Permanent failure exhausted after 2 attempts; transient timeout allows 3 attempts; unclassified failure after 2
            if is_transient_timeout:
                should_exhaust = (fail_count >= 3)
            else:
                should_exhaust = (fail_count >= 2)
            if should_exhaust:
                for act_key in (action_id, f"action:{action_id}", clean_act_id, f"action:{clean_act_id}"):
                    if act_key in self.world_model.graph:
                        self.world_model.graph.nodes[act_key]["status"] = "EXHAUSTED"
                        self.world_model.graph.nodes[act_key]["exhausted"] = True
                        self.world_model.graph.nodes[act_key]["failure_reason"] = failure_reason or "repeated_failure"
                        logger.warning(f"[ExplorationController 🛑] Action {act_key} reached failure threshold ({fail_count} attempts, reason={failure_reason}). Marked EXHAUSTED.")

        delta_gain = 0.0
        delta_gain += new_routes * self.weights.new_ui_route
        delta_gain += new_api_operations * self.weights.new_api_operation
        delta_gain += new_actions * self.weights.new_ui_action
        delta_gain += new_observations * self.weights.new_http_observation
        delta_gain += new_states * self.weights.new_application_state
        delta_gain += new_transitions * self.weights.new_state_transition
        delta_gain += new_parameters * self.weights.new_parameter

        if is_duplicate:
            self.metrics.duplicate_actions += 1
        elif delta_gain > 0:
            self.metrics.unique_meaningful_actions += 1

        self.metrics.total_information_gain += delta_gain
        self.metrics.new_routes_discovered += new_routes
        self.metrics.new_api_operations_discovered += new_api_operations
        self.metrics.new_actions_discovered += new_actions
        self.metrics.new_observations_captured += new_observations
        self.metrics.new_states_discovered += new_states
        self.metrics.new_transitions_discovered += new_transitions

        # Critical: Significant structural discoveries immediately reset convergence fatigue
        if new_routes > 0 or new_api_operations > 0 or new_states > 0:
            if self.metrics.consecutive_low_windows > 0:
                logger.info(
                    f"[ExplorationController 💡] New structural knowledge discovered "
                    f"(routes={new_routes}, api={new_api_operations}, states={new_states}). "
                    f"Resetting convergence fatigue."
                )
            self.metrics.consecutive_low_windows = 0

        self._action_window.append(delta_gain)
        self._window_accumulated_actions += 1

        # Check completed rolling window
        if len(self._action_window) == self.window_size and (self._window_accumulated_actions % self.window_size == 0):
            window_gain = sum(self._action_window)
            if window_gain < self.min_window_gain:
                self.metrics.consecutive_low_windows += 1
                logger.info(
                    f"[ExplorationController ⏳] Low-information window ({self.metrics.consecutive_low_windows}/"
                    f"{self.max_low_windows}) observed (gain: {window_gain:.1f} < {self.min_window_gain:.1f})."
                )
            else:
                self.metrics.consecutive_low_windows = 0

        return delta_gain

    def should_continue(self, has_active_page_actions: bool = True, current_step: Optional[int] = None) -> Tuple[bool, ExplorationStatus, str]:
        """
        Determines whether exploration should proceed.
        Evaluates:
        1. Wall-clock timeout (TIMEOUT)
        2. Emergency runaway safety limit (SAFETY_STOP)
        3. Rolling-window convergence (CONVERGED)
        4. Viable frontier presence (FRONTIER_EXHAUSTED)
        Returns: (continue_flag: bool, status: ExplorationStatus, reason: str)
        """
        elapsed = time.time() - self.start_time

        # 1. Wall-Clock Timeout Check
        if self.max_wall_time_sec > 0 and elapsed > self.max_wall_time_sec:
            self.current_status = ExplorationStatus.TIMEOUT
            self.termination_reason = f"Exploration wall-clock timeout ({elapsed:.1f}s > {self.max_wall_time_sec}s)."
            return False, self.current_status, self.termination_reason

        # 2. Emergency Runaway Safety Guard
        step_budget_exceeded = (
            current_step is not None
            and self.exploration_hard_limit > 0
            and current_step >= self.exploration_hard_limit
        )
        actions_budget_exceeded = (
            self.exploration_hard_limit > 0
            and self.metrics.total_actions >= self.exploration_hard_limit
        )
        if step_budget_exceeded or actions_budget_exceeded:
            self.current_status = ExplorationStatus.SAFETY_STOP
            limit_val = current_step if step_budget_exceeded else self.metrics.total_actions
            self.termination_reason = (
                f"Emergency runaway limit reached ({limit_val} >= {self.exploration_hard_limit}). "
                f"Halting as a safety precaution."
            )
            return False, self.current_status, self.termination_reason

        # 3. Rolling-Window Convergence Check
        if self.metrics.consecutive_low_windows >= self.max_low_windows:
            # Only terminate on convergence if no high-priority unvisited routes remain in the frontier
            unexplored = self.world_model.get_unexplored_ui_routes()
            unvisited_count = len([r for r in unexplored if (r.get("route") or r.get("full_url")) not in self.visited_routes])
            if unvisited_count == 0:
                self.current_status = ExplorationStatus.CONVERGED
                self.termination_reason = (
                    f"Exploration converged: {self.metrics.consecutive_low_windows} consecutive windows "
                    f"with minimal information gain and no unvisited UI routes."
                )
                return False, self.current_status, self.termination_reason
            else:
                logger.debug(
                    f"[ExplorationController] Convergence delayed: {unvisited_count} unvisited routes remain in frontier."
                )

        # 4. Frontier Exhaustion Check
        candidate = self.get_next_exploration_target()
        unexplored_routes = self.world_model.get_unexplored_ui_routes()
        unvisited_routes = [r for r in unexplored_routes if (r.get("route") or r.get("full_url")) not in self.visited_routes]

        if not candidate and not unvisited_routes and not has_active_page_actions:
            self.current_status = ExplorationStatus.FRONTIER_EXHAUSTED
            self.termination_reason = "Exploration frontier exhausted: all reachable UI routes and actions explored."
            return False, self.current_status, self.termination_reason

        self.current_status = ExplorationStatus.FRONTIER_AVAILABLE
        return True, self.current_status, "Exploration continuing with viable frontier and active information gain."

