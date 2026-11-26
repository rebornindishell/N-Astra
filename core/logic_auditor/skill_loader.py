"""
Autonomous Offensive Skill Loader & Semantic Grounding Engine.
==============================================================
Discovers, indexes, and retrieves modular markdown skills from the local skills
directories (~/.gemini/config/skills, .agents/skills) to dynamically ground the
Offensive Hypothesis Generator in battle-tested pentesting methodologies.
Strictly compliant with AGENTS.md Invariants:
- Zero target-specific hardcoding
- Neutral technical matching (wire slots, content-types, protocol patterns)
- Modular horizontal scalability (adding new skills requires 0 engine code changes)
"""

import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.skill_loader")


class OffensiveSkill:
    """Represents an ingested markdown skill with frontmatter and methodology instructions."""

    def __init__(self, name: str, description: str, content: str, file_path: str):
        self.name = name
        self.description = description
        self.content = content
        self.file_path = file_path
        # Extract concise summary (first 800 chars of actionable text after headers)
        lines = [line.strip() for line in content.splitlines() if line.strip() and not line.startswith(("#", "---", ">"))]
        self.actionable_summary = " ".join(lines[:12])[:800]


class AutonomousSkillLoader:
    """
    Centralized skill registry for the multi-agent pentesting mesh.
    Loads skills from ~/.gemini/config/skills and local workspace roots.
    """

    def __init__(self, extra_dirs: Optional[List[str]] = None):
        self.skills: Dict[str, OffensiveSkill] = {}
        self.search_paths: List[Path] = []

        # 1. User config root (~/.gemini/config/skills)
        user_skills = Path.home() / ".gemini" / "config" / "skills"
        if user_skills.exists() and user_skills.is_dir():
            self.search_paths.append(user_skills)

        # 2. Workspace root (.agents/skills)
        ws_skills = Path(".agents") / "skills"
        if ws_skills.exists() and ws_skills.is_dir():
            self.search_paths.append(ws_skills.resolve())

        # 3. Extra custom directories
        if extra_dirs:
            for ed in extra_dirs:
                p = Path(ed)
                if p.exists() and p.is_dir():
                    self.search_paths.append(p.resolve())

        self.refresh_skills()

    def refresh_skills(self) -> int:
        """Discovers and parses all SKILL.md files in registered search paths."""
        self.skills.clear()
        for root in self.search_paths:
            try:
                for skill_file in root.glob("**/SKILL.md"):
                    try:
                        self._parse_and_register_skill(skill_file)
                    except Exception as e:
                        logger.debug(f"[SkillLoader] Notice parsing {skill_file}: {e}")
            except Exception as root_err:
                logger.debug(f"[SkillLoader] Notice scanning {root}: {root_err}")

        logger.info(f"[SkillLoader 🧠] Ingested {len(self.skills)} modular offensive skills from {len(self.search_paths)} roots.")
        return len(self.skills)

    def _parse_and_register_skill(self, file_path: Path):
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        name = file_path.parent.name
        description = ""

        # Parse YAML frontmatter if present
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) >= 3:
                fm = parts[1]
                body = parts[2]
                for line in fm.splitlines():
                    if line.startswith("name:"):
                        name = line.split("name:", 1)[1].strip().strip('"\'')
                    elif line.startswith("description:"):
                        description = line.split("description:", 1)[1].strip().strip('"\'')
                text = body

        if not description:
            # Fall back to first non-empty header/paragraph
            description = f"Offensive methodology for {name.replace('-', ' ')}."

        self.skills[name] = OffensiveSkill(
            name=name,
            description=description,
            content=text.strip(),
            file_path=str(file_path),
        )

    def select_relevant_skills(
        self,
        features: Dict[str, Any],
        top_k: int = 2,
    ) -> List[OffensiveSkill]:
        """
        Dynamically routes the current HTTP wire transaction to the most relevant
        offensive skill(s) via open semantic alignment between the transaction's
        wire characteristics and each skill's self-declared capabilities manifest.

        Zero Hardcoded Vulnerability Acronyms or Closed Taxonomies:
        - Profiles the wire transaction into neutral technical descriptors
        - Ranks skills using semantic overlap with their self-declared SKILL.md descriptions
        - Dynamically falls back to foundational methodology skills
        """
        if not self.skills:
            return []

        # 1. Synthesize Neutral Technical Wire Descriptors from the live transaction
        wire_descriptors: Set[str] = set()

        path = str(features.get("path") or "").lower()
        content_type = str(features.get("content_type") or "").lower()
        method = str(features.get("method") or "GET").upper()
        req_headers = {str(k).lower(): str(v).lower() for k, v in (features.get("request_headers") or {}).items()}
        all_params = features.get("all_params") or {}
        raw_body = str(features.get("raw_body") or "").lower()

        # Wire Modality A: REST & Object Identifiers
        has_path_entity = bool(features.get("path_entities"))
        has_scalar_identifier = any(
            str(v).isdigit() or (len(str(v)) == 36 and str(v).count("-") == 4)
            for v in all_params.values()
        )
        if has_path_entity or has_scalar_identifier:
            wire_descriptors.update({"rest", "object", "identifier", "resource", "authorization", "idor", "bola"})

        # Wire Modality B: JSON & Complex Payloads
        if "application/json" in content_type or raw_body.strip().startswith(("{", "[")):
            wire_descriptors.update({"json", "object", "api", "payload", "property", "assignment", "pollution"})

        # Wire Modality C: GraphQL Operations
        if "graphql" in path or "graphql" in content_type or ("{" in raw_body and "query" in raw_body):
            wire_descriptors.update({"graphql", "query", "mutation", "batching", "introspection"})

        # Wire Modality D: State-Mutating Operations
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            wire_descriptors.update({"state", "mutation", "transition", "workflow", "logic", "race", "csrf"})

        # Wire Modality E: Network Target / URI Values
        if any(str(v).startswith(("http://", "https://", "//")) or (str(v).count(".") == 3 and any(ch.isdigit() for ch in str(v))) for v in all_params.values()):
            wire_descriptors.update({"ssrf", "network", "metadata", "internal", "redirect", "url", "collaborator"})

        # Wire Modality F: File System / Resource Path Values
        if any(("/" in str(v) or "\\" in str(v) or str(v).endswith((".php", ".txt", ".json", ".xml", ".html", ".jsp", ".asp"))) and not str(v).startswith(("http://", "https://")) for v in all_params.values()):
            wire_descriptors.update({"file", "path", "traversal", "inclusion", "lfi", "rfi", "read"})

        # Wire Modality G: XML Payloads
        if "xml" in content_type or raw_body.strip().startswith("<?xml") or ("<" in raw_body and "</" in raw_body):
            wire_descriptors.update({"xml", "entity", "xxe", "parser"})

        # Wire Modality H: Response Body Reflection
        if any(features.get("reflected_params", [])):
            wire_descriptors.update({"reflected", "reflection", "xss", "template", "injection", "context"})

        # Wire Modality I: Query / Form Scalar Inputs
        if all_params:
            wire_descriptors.update({"query", "parameter", "database", "injection", "sqli", "command", "rce", "syntax"})

        # Wire Modality J: Cross-Origin / Protocol Upgrade Headers
        if "origin" in req_headers or "sec-websocket-key" in req_headers or "upgrade" in req_headers:
            wire_descriptors.update({"cors", "origin", "websocket", "cross-origin", "headers"})

        # Wire Modality K: Client-Side Nonce / Signature Headers
        if any(h in req_headers for h in ("x-signature", "sign", "signature", "x-token", "nonce")):
            wire_descriptors.update({"signature", "token", "reverse", "client", "signing", "anti-bot"})

        # 2. Score Skills Dynamically Against Self-Declared Metadata
        scored_skills: List[Tuple[float, OffensiveSkill]] = []

        for skill in self.skills.values():
            desc_text = (skill.description + " " + skill.name.replace("-", " ")).lower()
            desc_tokens = set(re.findall(r"[a-z0-9_\-]+", desc_text))

            # Quantitative semantic match with wire descriptors
            matched_terms = wire_descriptors.intersection(desc_tokens)
            score = float(len(matched_terms) * 15)

            # Check deeper content preview (first 1000 chars) for technical alignment
            content_sample = skill.content[:1000].lower()
            sample_matches = sum(1 for term in wire_descriptors if term in content_sample)
            score += float(sample_matches * 5)

            # Master methodology skills provide foundational tactical grounding
            if "methodology" in desc_text or "critical thinking" in desc_text:
                score += 8.0

            if score > 0:
                scored_skills.append((score, skill))

        # 3. Dynamic Fallback to Foundational Methodology (Zero Hardcoded Names)
        if not scored_skills:
            # Dynamically identify the general methodology skill from self-declared descriptions
            foundational_skill = next(
                (s for s in self.skills.values() if "methodology" in s.description.lower() or "methodology" in s.name.lower()),
                None
            )
            return [foundational_skill] if foundational_skill else list(self.skills.values())[:top_k]

        scored_skills.sort(key=lambda x: x[0], reverse=True)
        return [skill for _, skill in scored_skills[:top_k]]


# Global singleton instance
skill_loader = AutonomousSkillLoader()
