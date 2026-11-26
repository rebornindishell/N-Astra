"""
scripts/ingest_offensive_knowledge.py

Indexes deep offensive knowledge (Yaklang HackSkills, PortSwigger Technique Guides,
Agent Skills, and BChecks) directly into the local Hybrid Graph RAG vector database.
"""

import json
import logging
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ingest_offensive_knowledge")


def parse_markdown_skill(file_path: Path) -> List[Dict[str, Any]]:
    """Parses an Agent Skill or technique guide into semantic RAG chunks."""
    chunks = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()

        # Extract YAML frontmatter if present
        meta: Dict[str, Any] = {}
        content_text = text
        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) >= 3:
                yaml_block = parts[1]
                content_text = parts[2]
                for line in yaml_block.splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        meta[k.strip()] = v.strip()

        skill_name = meta.get("name") or file_path.stem.replace("_", "-").lower()
        description = meta.get("description") or f"Offensive security testing guide for {skill_name}"

        # Split into sections by markdown headers
        sections = re.split(r'\n(?=##?\s+)', content_text)
        for sec in sections:
            sec_clean = sec.strip()
            if len(sec_clean) < 80:
                continue

            sec_title = sec_clean.split("\n")[0].lstrip("#").strip()
            chunks.append({
                "source": "HackSkills & PortSwigger Academy",
                "category": skill_name.replace("hunt-", "").replace("-", " ").title(),
                "title": f"Skill [{skill_name}]: {sec_title}",
                "url": str(file_path),
                "content": (
                    f"Offensive Security Technical Guide: {skill_name}\n"
                    f"Description: {description}\n"
                    f"Section: {sec_title}\n\n"
                    f"{sec_clean[:1800]}"
                ),
                "solution": "",
                "tags": [skill_name, "offensive_skill", "rag_grounding"],
            })
    except Exception as e:
        logger.error("Failed to parse %s: %s", file_path, e)

    return chunks


def ingest_all_skills(source_dirs: List[Path], output_metadata_path: Path) -> int:
    """Ingests skills from source directories into hybrid_graph_metadata.json."""
    existing_metadata: List[Dict[str, Any]] = []
    if output_metadata_path.exists():
        try:
            with open(output_metadata_path, "r", encoding="utf-8") as f:
                existing_metadata = json.load(f)
            logger.info("Found %d existing RAG metadata entries.", len(existing_metadata))
        except Exception as e:
            logger.warning("Could not load existing metadata: %s", e)

    existing_titles = {item.get("title") for item in existing_metadata if item.get("title")}

    new_chunks = []
    for s_dir in source_dirs:
        if not s_dir.exists():
            continue
        for root, _, files in os.walk(s_dir):
            for file in files:
                if file.endswith((".md", ".txt")) and not file.startswith("."):
                    file_path = Path(root) / file
                    chunks = parse_markdown_skill(file_path)
                    for c in chunks:
                        if c["title"] not in existing_titles:
                            new_chunks.append(c)
                            existing_titles.add(c["title"])

    if not new_chunks:
        logger.info("No new unique skill chunks to add.")
        return len(existing_metadata)

    logger.info("Ingesting %d new offensive knowledge chunks...", len(new_chunks))
    combined_metadata = existing_metadata + new_chunks

    # Save updated metadata
    with open(output_metadata_path, "w", encoding="utf-8") as f:
        json.dump(combined_metadata, f, indent=2)

    logger.info("Successfully updated RAG metadata to %d entries at %s", len(combined_metadata), output_metadata_path)
    return len(combined_metadata)


if __name__ == "__main__":
    skills_sources = [
        PROJECT_ROOT / "data" / "offensive_knowledge",
        Path.home() / ".gemini" / "config" / "skills",
    ]
    meta_path = PROJECT_ROOT / "data" / "hybrid_graph_metadata.json"
    ingest_all_skills(skills_sources, meta_path)
