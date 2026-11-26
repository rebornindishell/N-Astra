"""
Autonomous Self-Directing Goal Synthesizer (Capability 2).
Enables the autonomous browser agent to inspect an unfamiliar target landing page,
evaluate its interactive affordances, and dynamically formulate domain-specific
business goals without human prompting or hardcoded playbooks.
"""

import json
import logging
import re
from typing import Any, List, Optional
from core.browser.accessibility_agent import ActionCandidate

logger = logging.getLogger("ai_asset_discovery.goal_synthesizer")


class GoalSynthesizer:
    """
    Synthesizes multi-step business journeys and testing objectives
    by reasoning over observed page accessibility structure.
    """

    @classmethod
    async def synthesize_goals(
        cls,
        page_title: str,
        current_url: str,
        candidates: List[ActionCandidate],
        action_yaml: str,
        llm: Optional[Any] = None
    ) -> List[str]:
        """
        Dynamically formulates 1 to 3 high-priority business goals
        grounded in the observed application structure.
        """
        # 1. Cognitive reasoning via LLM if available
        if llm:
            try:
                system_prompt = (
                    "You are an autonomous cognitive web security testing agent.\n"
                    "You have just landed on a web application. Inspect the page title, URL, and interactive elements.\n"
                    "Formulate 1 to 3 distinct, high-impact business journeys or workflows to execute.\n"
                    "Examples of valid business journeys:\n"
                    "- 'Select a product, add to cart, and proceed to checkout'\n"
                    "- 'Fill and submit the user inquiry/contact form'\n"
                    "- 'Navigate to user account registration or sign-in'\n"
                    "- 'Execute search query and inspect result items'\n\n"
                    "You must return ONLY a JSON array of goal strings, e.g.:\n"
                    '["Select an item and proceed through checkout", "Submit feedback form"]'
                )

                yaml_snippet = action_yaml[:3000]
                user_prompt = (
                    f"Page Title: {page_title}\n"
                    f"Landing URL: {current_url}\n\n"
                    f"Interactive UI Elements:\n{yaml_snippet}\n\n"
                    "Synthesize 1 to 3 business goals (JSON array only):"
                )

                response = await llm.generate_response(
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ]
                )

                resp_text = getattr(response, "text", "") or str(response)
                json_match = re.search(r"\[.*\]", resp_text, re.DOTALL)
                if json_match:
                    goals = json.loads(json_match.group(0))
                    if isinstance(goals, list) and goals:
                        valid_goals = [str(g).strip() for g in goals if str(g).strip()]
                        if valid_goals:
                            logger.info(f"[Goal Synthesizer] AI formulated {len(valid_goals)} autonomous goals: {valid_goals}")
                            return valid_goals
            except Exception as e:
                logger.debug(f"[Goal Synthesizer] LLM synthesis notice: {e}. Falling back to structural heuristic.")

        # 2. Structural Heuristic Fallback (Target-Agnostic Affordance Analysis)
        return cls._synthesize_from_affordances(candidates)

    @classmethod
    def _synthesize_from_affordances(cls, candidates: List[ActionCandidate]) -> List[str]:
        """
        Target-agnostic heuristic analysis of interactive affordances.
        Relies primarily on structural roles, HTML5 input types, and form topologies (language-independent).
        """
        goals: List[str] = []

        has_auth_fields = False
        has_search_role = False
        has_form_cluster = False
        has_cart_affordance = False
        has_clickable_items = False
        fillable_count = 0
        clickable_count = 0

        for c in candidates:
            role = (c.role or "").lower()
            itype = (c.input_type or "").lower()
            c_name = (c.name or "").lower()

            # 1. Structural authentication affordance (password input type or sign in / login link)
            if itype == "password" or "password" in role or any(k in c_name for k in ("sign in", "signin", "login", "log in", "auth")):
                has_auth_fields = True

            # 2. Structural search affordance (searchbox role, input type search, or search name)
            if role in {"searchbox"} or itype == "search" or (c.action_type == "fill" and any(k in c_name for k in ("search", "find", "query"))):
                has_search_role = True

            # 3. Commercial / Transactional checkout affordance
            if any(k in c_name for k in ("cart", "checkout", "basket", "buy", "order")):
                has_cart_affordance = True

            # 4. Input topology tracking
            if c.action_type == "fill":
                fillable_count += 1
            elif c.action_type in {"click", "check", "select"}:
                clickable_count += 1
                has_clickable_items = True

        if fillable_count >= 2 and clickable_count >= 1:
            has_form_cluster = True

        # Synthesize goals strictly based on observed structural affordances
        if has_cart_affordance:
            goals.append("Inspect product catalog, add item to cart, and proceed to checkout")
        if has_auth_fields:
            goals.append("Locate authentication portal and test authentication and session lifecycle")
        if has_search_role:
            goals.append("Execute search query and navigate to result details")
        if has_form_cluster:
            goals.append("Fill out and submit form with input parameters")
        if has_clickable_items and not goals:
            goals.append("Explore primary navigation workflows and inspect interactive components")

        if not goals:
            if has_clickable_items:
                goals.append("Explore primary navigation workflows and inspect interactive components")
            else:
                goals.append("Explore primary application features")

        logger.info(f"[Goal Synthesizer] Structurally synthesized {len(goals)} autonomous goals: {goals}")
        return goals
