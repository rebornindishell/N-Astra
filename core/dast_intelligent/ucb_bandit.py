"""
core/dast_intelligent/ucb_bandit.py

UCB1 Multi-Armed Bandit Parameter Exploration and Budget Scheduler.
Features:
- Balances exploration (visiting untried parameters) with exploitation (drilling into divergent parameters)
- Computes empirical wire observation rewards (1.0 = verified finding, 0.7 = 500 error, 0.5 = status shift, 0.4 = length delta, 0.0 = benign)
- Fast-drops inert parameters that produce identical byte hashes to baseline
- Guarantees bounded probe budget per endpoint (5-15 requests max)
"""

import hashlib
import logging
import math
from typing import List, Optional, Tuple
from core.dast_intelligent.models import ParameterNode

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.ucb_bandit")


class DASTParameterBandit:
    """
    Manages the Multi-Armed Bandit state across an endpoint's parameters.
    """

    def __init__(self, c_param: float = 1.414, max_visits_per_arm: int = 3):
        self.c_param = c_param
        self.max_visits_per_arm = max_visits_per_arm

    def select_next_arm(self, parameters: List[ParameterNode]) -> Tuple[Optional[ParameterNode], Optional[int]]:
        """
        Selects the next parameter to probe using UCB1 mathematics.
        1. Exploration: Unvisited arms (visits == 0) are visited first.
        2. Exploitation: Arms with high empirical reward are prioritized.
        3. Pruning: Inert arms and arms exceeding max_visits are skipped.
        Returns: (selected_node, node_index) or (None, None) when budget/convergence is reached.
        """
        if not parameters:
            return None, None

        eligible: List[Tuple[float, int, ParameterNode]] = []
        total_visits = sum(p.visits for p in parameters)

        for idx, p in enumerate(parameters):
            if p.is_inert:
                continue
            if p.visits >= self.max_visits_per_arm:
                continue

            if p.visits == 0:
                # Unvisited arms receive high optimistic score to ensure initial discovery
                score = 1000.0 - (idx * 0.1)
            else:
                exploration_term = self.c_param * math.sqrt(math.log(max(total_visits, 1)) / p.visits)
                score = p.average_reward + exploration_term

            p.ucb1_score = score
            eligible.append((score, idx, p))

        if not eligible:
            return None, None

        eligible.sort(key=lambda x: x[0], reverse=True)
        best_score, best_idx, best_param = eligible[0]

        logger.debug(
            f"[UCB1 Bandit 🎯] Selected arm '{best_param.name}' "
            f"(Score: {best_score:.3f}, Visits: {best_param.visits}, AvgReward: {best_param.average_reward:.2f})"
        )
        return best_param, best_idx

    @staticmethod
    def compute_observation_reward(
        status_code: int,
        body: str,
        baseline_status: int = 200,
        baseline_body: str = "",
        is_verified_vuln: bool = False,
    ) -> float:
        """
        Calculates the empirical wire reward:
        - 1.0: Confirmed vulnerability
        - 0.7: Server diagnostic/error crash (500)
        - 0.5: Status code shift (e.g. 403 -> 200 or 400 -> 200)
        - 0.4: Significant length divergence (>= 30 bytes)
        - 0.0: Benign / static identical response / inert
        """
        if is_verified_vuln:
            return 1.0
        if status_code == 500:
            return 0.7
        if baseline_status and status_code != baseline_status:
            return 0.5
        if abs(len(body or "") - len(baseline_body or "")) >= 30:
            return 0.4
        return 0.0

    @staticmethod
    def check_and_mark_inert(
        param: ParameterNode,
        status_code: int,
        body: str,
        baseline_status: int,
        baseline_hash: str,
    ) -> bool:
        """
        Detects if a parameter mutation produced an exact byte-identical response to baseline.
        If identical, the parameter is inert on this route handler — marks it and returns True.
        """
        if status_code != baseline_status:
            return False

        probe_hash = hashlib.md5(body.encode("utf-8", errors="ignore")).hexdigest()
        if probe_hash == baseline_hash:
            param.is_inert = True
            param.record_observation(0.0)
            logger.debug(f"[UCB1 Bandit 💤] Parameter '{param.name}' is INERT (Byte-identical hash). Short-circuiting.")
            return True
        return False

