"""
core/burp_knowledge_interface.py

Phase 5: Hybrid RAG & Knowledge Graph Retrieval Interface.
Provides contextual, methodology-driven knowledge retrieval from PortSwigger Web Security Academy
and HackTricks rather than generic document search.
Transforms HTTP endpoint context into structured pentest playbooks, security invariants,
and concrete validation criteria.
"""

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from core.skill_registry import SkillRegistry

logger = logging.getLogger("ai_asset_discovery.core.burp_knowledge_interface")


@dataclass
class VulnerabilityPlaybook:
    category: str
    technique: str
    prerequisites: List[str]
    security_invariant: str
    testing_strategy: str
    mutations: List[Dict[str, Any]]
    expected_secure: List[str]
    expected_insecure: List[str]
    validation_criteria: List[str]
    portswigger_references: List[Dict[str, str]] = field(default_factory=list)


class BurpKnowledgeInterface:
    """
    Interfaces with the PortSwigger Academy database and attack-surface knowledge graph.
    Translates observed traffic primitives into structured attack hypotheses and testing playbooks.
    """

    KB_FILE = Path("data/portswigger_labs_and_solutions.json")

    def __init__(self):
        self._labs_data: List[Dict[str, Any]] = []
        self._load_portswigger_kb()
        if not SkillRegistry.get_all():
            SkillRegistry.load_skills_directory()

    def _load_portswigger_kb(self) -> None:
        if self.KB_FILE.exists():
            try:
                with open(self.KB_FILE, "r", encoding="utf-8") as f:
                    self._labs_data = json.load(f)
                logger.info(f"[Burp KB] Loaded {len(self._labs_data)} PortSwigger Academy labs from {self.KB_FILE}")
            except Exception as e:
                logger.warning(f"[Burp KB] Error loading {self.KB_FILE}: {e}")
        else:
            logger.warning(f"[Burp KB] File {self.KB_FILE} not found. Fallback to builtin playbooks.")

    def find_portswigger_references(self, category: str, limit: int = 2) -> List[Dict[str, str]]:
        """Retrieves matching PortSwigger Academy labs and solution methodologies."""
        cat_norm = category.lower().replace("_", "-")
        matches = []
        for lab in self._labs_data:
            lab_cat = lab.get("category", "").lower()
            if cat_norm in lab_cat or lab_cat in cat_norm:
                matches.append({
                    "title": lab.get("title", ""),
                    "url": lab.get("url", ""),
                    "description": lab.get("description", "")[:200] + "...",
                    "solution": lab.get("solution", "")[:250] + "...",
                })
                if len(matches) >= limit:
                    break
        return matches

    def _get_rag_mutations(
        self,
        vuln_type: str,
        param_name: str,
        tech_stack: str,
        limit: int = 4,
    ) -> List[Dict[str, Any]]:
        """Queries the local dense vector index for SecLists payloads tailored to parameter and tech stack."""
        try:
            from core.payload_rag import payload_vector_rag
            target_vuln = "lfi" if vuln_type in ("traversal", "file_inclusion") else vuln_type
            payloads = payload_vector_rag.get_targeted_payloads(
                vuln_type=target_vuln,
                parameter_name=param_name,
                tech_stack=tech_stack,
                limit=limit,
            )
            return [{"label": f"seclists_{target_vuln}_{i+1}", "value": p} for i, p in enumerate(payloads)]
        except Exception as e:
            logger.debug(f"[Burp KB] PayloadVectorRAG retrieval note: {e}")
            return []

    def get_playbooks_for_context(
        self,
        method: str,
        path: str,
        param_name: str,
        param_value: Any,
        param_location: str,
        content_type: str = "",
        is_authenticated: bool = True,
        tech_stack: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        category: Optional[str] = None,
    ) -> List[VulnerabilityPlaybook]:
        """
        Dynamically derives targeted investigation playbooks based on parameter semantics,
        location, content-type, detected technology stack, explicit category, and dynamic vector RAG retrieval.
        """
        playbooks: List[VulnerabilityPlaybook] = []
        p_name = param_name.lower()
        p_val_str = str(param_value) if param_value is not None else ""
        p_location = (param_location or "").lower()
        c_type = content_type.lower()
        method = method.upper()
        target_cat = category.upper() if category else None

        # Infer target technology stack from headers if not explicitly provided
        tech = tech_stack or ""
        if not tech and headers:
            h_low = {k.lower(): v.lower() for k, v in headers.items()}
            server = h_low.get("server", "")
            x_powered = h_low.get("x-powered-by", "")
            combo = f"{server} {x_powered}".strip()
            if "php" in combo:
                tech = "PHP"
            elif "iis" in combo or "asp" in combo:
                tech = "ASP.NET"
            elif "nginx" in combo:
                tech = "Nginx"
            elif "apache" in combo:
                tech = "Apache"
        if not tech:
            tech = "Web Application"

        # Determine candidate categories based on target_cat or technical wire shape
        candidate_categories: List[str] = []
        if target_cat:
            candidate_categories.append(target_cat)
        else:
            # Pure technical wire characteristics (zero parameter name guessing)
            is_numeric = p_val_str.isdigit() or (p_location == "path" and p_val_str)
            is_url_like = any(p_val_str.startswith(proto) for proto in ("http://", "https://", "ftp://", "//"))
            is_file_like = any(p_val_str.lower().endswith(ext) for ext in (".php", ".html", ".htm", ".txt", ".jsp", ".asp", ".aspx"))
            is_state_mutation = method in ("POST", "PUT", "PATCH") and ("json" in c_type or p_location == "json_body")

            if is_numeric:
                candidate_categories.append("BOLA")
                candidate_categories.append("SQLI")
            elif is_url_like:
                candidate_categories.append("SSRF")
            elif is_file_like:
                candidate_categories.append("FILE_INCLUSION")
                candidate_categories.append("PATH_TRAVERSAL")
            elif is_state_mutation:
                candidate_categories.append("MASS_ASSIGNMENT")
            else:
                if p_location in ("query", "form_body"):
                    candidate_categories.append("SQLI")
                    candidate_categories.append("XSS")

        # Build dynamic playbooks for candidates
        for cat in candidate_categories:
            pb = self._build_playbook(
                category=cat,
                param_name=p_name,
                param_value=param_value,
                param_location=p_location,
                tech=tech,
                method=method,
                content_type=c_type,
            )
            playbooks.append(pb)

        # Augment with Declarative Skills from SkillRegistry
        matched_skills = SkillRegistry.match_skills(
            method=method,
            path=path,
            param_name=p_name,
            param_value=param_value,
            param_location=p_location,
            content_type=c_type,
            headers=headers,
            tech_stack=tech,
        )
        existing_categories = set(p.category for p in playbooks)
        for skill in matched_skills:
            if skill.category not in existing_categories:
                muts = list(skill.mutations)
                rag_muts = self._get_rag_mutations(skill.category.lower(), p_name, tech, limit=3)
                if rag_muts:
                    muts.extend(rag_muts)

                playbooks.append(VulnerabilityPlaybook(
                    category=skill.category,
                    technique=skill.name,
                    prerequisites=[f"Parameter '{p_name}' ({p_location}) processed by endpoint runtime"],
                    security_invariant=skill.description,
                    testing_strategy=f"Execute {skill.name} using declarative skill mutations and invariant proofs.",
                    mutations=muts,
                    expected_secure=["400 Bad Request", "403 Forbidden", "Input rejection"],
                    expected_insecure=["Unsanitized execution", "Leaked sensitive data or state modification"],
                    validation_criteria=[f"Invariant verification for {skill.invariant_type}"],
                    portswigger_references=self.find_portswigger_references(skill.category),
                ))
                existing_categories.add(skill.category)

        if target_cat:
            playbooks = [p for p in playbooks if p.category.upper() == target_cat or target_cat in p.category.upper()]

        return playbooks

    def _build_playbook(
        self,
        category: str,
        param_name: str,
        param_value: Any,
        param_location: str,
        tech: str,
        method: str,
        content_type: str,
    ) -> VulnerabilityPlaybook:
        """
        Dynamically constructs a VulnerabilityPlaybook grounded in PortSwigger Academy RAG,
        empirical invariants, and SecLists vector retrieval. Completely open-ended for any vulnerability class.
        """
        cat_upper = category.upper()
        p_val_str = str(param_value) if param_value is not None else ""
        refs = self.find_portswigger_references(category)

        # 1. Dynamic Invariant & Skill Resolution (SkillRegistry + PortSwigger Academy RAG)
        skills = SkillRegistry.get_by_category(cat_upper)
        skill = skills[0] if skills else None

        if skill:
            technique = skill.name
            sec_inv = skill.description
            strategy = f"Execute dynamic mutation testing and empirical invariant proofs for {category}"
            mutations = list(skill.mutations)
            exp_sec = ["400 Bad Request", "403 Forbidden", "Input rejection"]
            exp_insec = ["Unsanitized execution, leaked sensitive data or anomalous state transition"]
            val_crit = [f"Invariant verification for {skill.invariant_type}"]
        else:
            technique = refs[0]["title"] if refs else f"Dynamic Invariant Testing for {category}"
            sec_inv = f"Application execution boundaries must remain invariant under untrusted input for {category}"
            strategy = refs[0].get("solution", "")[:200] if refs and refs[0].get("solution") else f"Execute dynamic mutation testing and empirical invariant proofs for {category}"
            exp_sec = ["400 Bad Request", "403 Forbidden", "Input rejection"]
            exp_insec = [f"Unsanitized execution or anomalous state transition proving {category}"]
            val_crit = [f"Empirical verification for {category}"]
            mutations = []

        # 2. Neutral wire shape adjustments for object identifier testing
        if p_val_str.isdigit() and (not skill or skill.category in ("BOLA", "IDOR") or getattr(skill, "invariant_type", "") == "semantic_diff"):
            val_int = int(p_val_str)
            if not any(m.get("label") == "adjacent_id" for m in mutations):
                mutations.insert(0, {"label": "adjacent_id", "value": val_int + 1})
            if not any(m.get("label") == "alternate_id" for m in mutations):
                mutations.insert(1, {"label": "alternate_id", "value": max(1, val_int - 1)})

        # 3. Dynamic SecLists vector retrieval via PayloadVectorRAG
        rag_muts = self._get_rag_mutations(category.lower(), param_name, tech, limit=4)
        if rag_muts:
            for rm in rag_muts:
                if not any(m.get("value") == rm.get("value") for m in mutations):
                    mutations.append(rm)

        if not mutations:
            mutations.append({"label": f"probe_{category.lower()}", "value": f"{p_val_str}_test"})

        return VulnerabilityPlaybook(
            category=cat_upper,
            technique=technique,
            prerequisites=[f"Parameter '{param_name}' ({param_location}) processed by backend runtime"],
            security_invariant=sec_inv,
            testing_strategy=strategy,
            mutations=mutations,
            expected_secure=exp_sec,
            expected_insecure=exp_insec,
            validation_criteria=val_crit,
            portswigger_references=refs,
        )

    def mine_portswigger_knowledge_for_category(self, category: str, top_k: int = 5) -> Dict[str, Any]:
        """
        Mines the PortSwigger Academy database for labs, solutions, and tactical methodologies
        belonging to a specific category.
        """
        cat_norm = category.lower().replace("_", "-")
        all_matches = [lab for lab in self._labs_data if cat_norm in lab.get("category", "").lower() or lab.get("category", "").lower() in cat_norm]
        matching_labs = []
        common_solutions = []
        for lab in all_matches[:top_k]:
            matching_labs.append({
                "title": lab.get("title", ""),
                "url": lab.get("url", ""),
                "description": lab.get("description", ""),
                "solution": lab.get("solution", ""),
            })
            sol = lab.get("solution", "")
            if sol:
                common_solutions.append(sol[:150].replace("\n", " ").strip())

        return {
            "category": category,
            "total_matching_labs": len(all_matches),
            "labs": matching_labs,
            "sample_solutions": common_solutions,
        }
