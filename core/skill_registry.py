"""
core/skill_registry.py

Modular, Declarative Pentest Skill Registry.
Decouples vulnerability detection strategies, triggers, payload synthesis,
and invariant proofs into reusable, observable testing skills.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger("ai_asset_discovery.core.skill_registry")


@dataclass
class PentestSkill:
    """
    Standardized, declarative penetration testing capability.
    """
    id: str
    category: str
    name: str
    description: str
    triggers: Dict[str, Any] = field(default_factory=dict)
    # triggers schema:
    # - param_names: List[str]
    # - methods: List[str]
    # - content_types: List[str]
    # - header_keys: List[str]
    # - path_patterns: List[str]
    # - param_locations: List[str]
    # - tech_stacks: List[str]
    mutations: List[Dict[str, Any]] = field(default_factory=list)
    invariant_type: str = "generic"
    repeater_tab_prefix: str = "AI-VULN"
    severity: str = "HIGH"
    references: List[Dict[str, str]] = field(default_factory=list)

    def matches_context(
        self,
        method: str,
        path: str,
        param_name: str,
        param_value: Any,
        param_location: str,
        content_type: str = "",
        headers: Optional[Dict[str, str]] = None,
        tech_stack: str = "",
    ) -> bool:
        """Determines if the skill triggers for the current HTTP interaction context."""
        p_name = param_name.lower()
        method = method.upper()
        c_type = (content_type or "").lower()
        p_loc = (param_location or "").lower()

        t = self.triggers

        # 1. Method check
        if "methods" in t and method not in [m.upper() for m in t["methods"]]:
            return False

        # 2. Content-type check
        if "content_types" in t:
            if not any(ct.lower() in c_type for ct in t["content_types"]):
                return False

        # 3. Location check
        if "param_locations" in t:
            if p_loc not in [loc.lower() for loc in t["param_locations"]]:
                return False

        # 4. Parameter name match (if specified)
        if "param_names" in t:
            match_found = False
            for pat in t["param_names"]:
                if pat.lower() == p_name or pat.lower() in p_name:
                    match_found = True
                    break
            if not match_found:
                if "always_test_endpoints" not in t:
                    return False

        # 5. Header checks
        if "header_keys" in t and headers:
            h_low = [k.lower() for k in headers.keys()]
            if not any(hk.lower() in h_low for hk in t["header_keys"]):
                return False

        return True


class SkillRegistry:
    """
    Central repository of modular offensive security skills.
    Supports dynamic registration and context-driven matching.
    """

    _skills: Dict[str, PentestSkill] = {}

    @classmethod
    def register(cls, skill: PentestSkill) -> None:
        cls._skills[skill.id] = skill

    @classmethod
    def get(cls, skill_id: str) -> Optional[PentestSkill]:
        return cls._skills.get(skill_id)

    @classmethod
    def get_all(cls) -> List[PentestSkill]:
        return list(cls._skills.values())

    @classmethod
    def get_by_category(cls, category: str) -> List[PentestSkill]:
        cat_norm = category.upper()
        return [s for s in cls._skills.values() if s.category.upper() == cat_norm]

    @classmethod
    def load_skills_directory(cls, dir_path: str = "skills") -> int:
        """Loads and registers all YAML skill definitions from the given directory."""
        import yaml
        path = Path(dir_path)
        if not path.exists() or not path.is_dir():
            return 0

        count = 0
        for f in path.rglob("*.y*ml"):
            try:
                with open(f, "r", encoding="utf-8") as yf:
                    data = yaml.safe_load(yf)
                if not data or not isinstance(data, dict) or "id" not in data:
                    continue

                skill = PentestSkill(
                    id=data["id"],
                    category=data.get("category", "GENERAL").upper(),
                    name=data.get("name", data["id"]),
                    description=data.get("description", ""),
                    triggers=data.get("triggers", {}),
                    mutations=data.get("mutations", []),
                    invariant_type=data.get("invariant_type", "generic"),
                    repeater_tab_prefix=data.get("repeater_tab_prefix", f"AI-{data.get('category', 'VULN')}"),
                    severity=data.get("severity", "HIGH"),
                    references=[
                        {"source": "WSTG", "id": data.get("wstg_id", "")},
                        {"source": "PortSwigger", "category": data.get("portswigger_category", "")},
                    ] if (data.get("wstg_id") or data.get("portswigger_category")) else [],
                )
                cls.register(skill)
                count += 1
            except Exception as e:
                logger.warning(f"[SkillRegistry] Error loading skill from {f}: {e}")

        logger.info(f"[SkillRegistry] Loaded {count} declarative skills from {dir_path}")
        return count

    @classmethod
    def match_skills(
        cls,
        method: str,
        path: str,
        param_name: str,
        param_value: Any,
        param_location: str,
        content_type: str = "",
        headers: Optional[Dict[str, str]] = None,
        tech_stack: str = "",
    ) -> List[PentestSkill]:
        """Returns all skills whose triggers match the target interaction context."""
        matched = []
        for skill in cls._skills.values():
            if skill.matches_context(
                method=method,
                path=path,
                param_name=param_name,
                param_value=param_value,
                param_location=param_location,
                content_type=content_type,
                headers=headers,
                tech_stack=tech_stack,
            ):
                matched.append(skill)
        return matched

    @classmethod
    def synthesize_skill(
        cls,
        category: str,
        param_name: str = "input",
        param_value: Any = "",
        tech_stack: str = "",
    ) -> PentestSkill:
        """
        Dynamically synthesizes an authentic PentestSkill using RAG offensive knowledge
        for arbitrary or uncatalogued vulnerability categories.
        """
        cat_clean = category.strip().upper()
        skill_id = f"dynamic_skill_{cat_clean.lower()}_{param_name}"

        # Check if already cached
        if skill_id in cls._skills:
            return cls._skills[skill_id]

        mutations = []
        try:
            from core.payload_rag import PayloadVectorRAG
            rag = PayloadVectorRAG()
            retrieved = rag.retrieve_payloads(f"{cat_clean} {param_name} {tech_stack}", top_k=4)
            for i, p in enumerate(retrieved):
                mutations.append({
                    "label": f"rag_{cat_clean.lower()}_{i+1}",
                    "value": p.get("payload", ""),
                    "param": param_name,
                })
        except Exception:
            pass

        if not mutations:
            val_str = str(param_value) if param_value else "test"
            mutations = [
                {"label": f"{cat_clean.lower()}_probe", "value": f"{val_str}'\"--/*"},
                {"label": f"{cat_clean.lower()}_boundary", "value": f"{val_str}><script>#"},
            ]

        skill = PentestSkill(
            id=skill_id,
            category=cat_clean,
            name=f"Dynamic Cognitive Pentest Skill: {cat_clean}",
            description=f"AI-synthesized offensive testing capability for {cat_clean} on '{param_name}'.",
            triggers={"param_names": [param_name]},
            mutations=mutations,
            invariant_type=f"{cat_clean.lower()}_invariant",
            repeater_tab_prefix=f"AI-{cat_clean[:6]}",
            severity="HIGH",
        )
        cls.register(skill)
        return skill


# Load declarative skills from disk
SkillRegistry.load_skills_directory("skills")

