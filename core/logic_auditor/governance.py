"""
Token-Metered Cognitive Governance & Adaptive Model Routing (Team Atlanta Atlantis Pattern).
Guarantees deterministic scan budgets, prevents runaway LLM loops, and ensures complete
audit convergence across complex targets via 3-tier adaptive down-shifting.
"""

import logging
from typing import Any, Dict, Optional

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.governance")


class CognitiveTokenBudget:
    """
    Centralized token meter and governance controller for autonomous cognitive pentesting.
    Tiers:
    - NORMAL (0% - 60% budget): Unconstrained reasoning, multi-source RAG, up to 3 reflexion turns.
    - CONSERVE (60% - 85% budget): Compact prompts, single reflexion turn, compact model routing.
    - EXHAUSTION_FALLBACK (85%+ budget): Deterministic differential/syntax oracles only.
    """

    def __init__(self, target_budget_tokens: int = 150000):
        self.target_budget_tokens = max(target_budget_tokens, 10000)
        self.used_prompt_tokens: int = 0
        self.used_completion_tokens: int = 0
        self.call_count: int = 0

    @property
    def total_tokens(self) -> int:
        return self.used_prompt_tokens + self.used_completion_tokens

    @property
    def usage_ratio(self) -> float:
        return min(self.total_tokens / self.target_budget_tokens, 1.0)

    def record_usage(self, prompt_tokens: int, completion_tokens: int):
        self.used_prompt_tokens += max(prompt_tokens, 0)
        self.used_completion_tokens += max(completion_tokens, 0)
        self.call_count += 1

    def estimate_tokens(self, text: str) -> int:
        """Rough estimation of token count from character length (~4 chars per token)."""
        if not text:
            return 0
        return max(len(text) // 4, 1)

    def get_tier(self) -> str:
        ratio = self.usage_ratio
        if ratio < 0.60:
            return "NORMAL"
        elif ratio < 0.85:
            return "CONSERVE"
        else:
            return "EXHAUSTION_FALLBACK"

    def should_use_deterministic_only(self) -> bool:
        return self.get_tier() == "EXHAUSTION_FALLBACK"

    def get_max_reflexion_turns(self) -> int:
        tier = self.get_tier()
        if tier == "NORMAL":
            return 3
        elif tier == "CONSERVE":
            return 1
        return 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_budget_tokens": self.target_budget_tokens,
            "used_prompt_tokens": self.used_prompt_tokens,
            "used_completion_tokens": self.used_completion_tokens,
            "total_tokens": self.total_tokens,
            "usage_percentage": round(self.usage_ratio * 100, 1),
            "tier": self.get_tier(),
            "call_count": self.call_count,
        }
