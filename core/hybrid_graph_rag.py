"""
Hybrid Graph RAG Ingestion & Query Engine
Integrates:
1. PortSwigger Web Security Academy Research, Labs & Official Solutions
2. OWASP API Security Top 10 (2023) Threat Models & Playbooks
3. Burp Suite BChecks Declarative Detection Signatures
4. PayloadsAllTheThings Contextual Bypass Knowledge
5. Kiterunner / SecLists API Routing Taxonomies

Combines ultra-fast dense vector retrieval (<2ms cosine similarity via FastEmbed BAAI/bge-small-en-v1.5)
with a semantic graph knowledge layer linking Technologies -> Sinks -> Vulnerabilities -> Detection Heuristics.
"""

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

import numpy as np
from fastembed import TextEmbedding

logger = logging.getLogger("ai_asset_discovery.core.hybrid_graph_rag")


class HybridGraphRAG:
    """
    Unified Hybrid Graph RAG Engine for offensive security auditing,
    attack hypothesis generation, and tactical exploitation guidance.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
        graph_path: Optional[Path] = None,
    ):
        base_dir = Path(__file__).resolve().parent.parent
        self.data_dir = base_dir / "data"
        self.vectors_path = Path(vectors_path or (self.data_dir / "hybrid_graph_vectors.npy"))
        self.metadata_path = Path(metadata_path or (self.data_dir / "hybrid_graph_metadata.json"))
        self.graph_path = Path(graph_path or (self.data_dir / "hybrid_graph_edges.json"))

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []
        self.graph: Dict[str, Any] = {
            "tech_to_vulns": {},
            "param_to_vulns": {},
            "vuln_to_labs": {},
            "vuln_to_bchecks": {},
            "route_taxonomy": {},
        }

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("hybrid_graph", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[HybridGraphRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def embedding_model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info("Initializing FastEmbed (%s) ONNX model...", self.MODEL_NAME)
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self) -> None:
        """Loads precomputed vectors, metadata, and graph edges if available."""
        if self.vectors_path.exists() and self.metadata_path.exists():
            try:
                self.vectors = np.load(self.vectors_path)
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)

                # Load offensive skills overlay if present
                skills_overlay = self.data_dir / "skills_knowledge_metadata.json"
                if skills_overlay.exists():
                    try:
                        with open(skills_overlay, "r", encoding="utf-8") as sf:
                            skills_items = json.load(sf)
                            self.metadata.extend(skills_items)
                            logger.info(f"[HybridGraphRAG] Merged {len(skills_items)} active offensive skills into metadata.")
                    except Exception as s_err:
                        logger.debug(f"[HybridGraphRAG] Skills overlay load notice: {s_err}")

                logger.info(
                    "Loaded Hybrid Graph RAG with %d items from %s",
                    len(self.metadata),
                    self.vectors_path,
                )
                self._init_bm25_index()
            except Exception as e:
                logger.error("Failed to load Hybrid Graph RAG index: %s", e)
                self.vectors = None
                self.metadata = []

        if self.graph_path.exists():
            try:
                with open(self.graph_path, "r", encoding="utf-8") as f:
                    self.graph = json.load(f)
                logger.info("Loaded Hybrid Knowledge Graph from %s", self.graph_path)
            except Exception as e:
                logger.error("Failed to load Hybrid Knowledge Graph: %s", e)

    def is_indexed(self) -> bool:
        return self.vectors is not None and len(self.metadata) > 0

    # -------------------------------------------------------------------------
    # Ingestion & Index Building Pipeline
    # -------------------------------------------------------------------------

    def build_index(
        self,
        owasp_dir: Optional[str] = None,
        bchecks_dir: Optional[str] = None,
        payloads_dir: Optional[str] = None,
        seclists_api_dir: Optional[str] = None,
        wstg_dir: Optional[str] = None,
        batch_size: int = 128,
    ) -> int:
        """
        Gathers all sources, chunks them, generates FastEmbed dense vectors,
        persists vector matrices + metadata, and constructs graph relationships.
        """
        logger.info("Starting Hybrid Graph RAG ingestion pipeline...")
        all_chunks: List[Dict[str, Any]] = []

        # 1. PortSwigger Web Security Academy Labs & Solutions
        ps_chunks = self._collect_portswigger_labs()
        all_chunks.extend(ps_chunks)
        logger.info("Collected %d PortSwigger Academy chunks", len(ps_chunks))

        # 2. OWASP API Security Top 10 (2023)
        owasp_path = owasp_dir or r"C:\Users\aditya.upadhya\OWASP-API-Security\editions\2023\en"
        owasp_chunks = self._collect_owasp_api_top10(owasp_path)
        all_chunks.extend(owasp_chunks)
        logger.info("Collected %d OWASP API Top 10 chunks", len(owasp_chunks))

        # 3. Burp BChecks
        bc_path = bchecks_dir or r"C:\Users\aditya.upadhya\Downloads\BChecks-main\BChecks-main"
        bc_chunks = self._collect_bchecks(bc_path)
        all_chunks.extend(bc_chunks)
        logger.info("Collected %d Burp BCheck chunks", len(bc_chunks))

        # 4. PayloadsAllTheThings (All 60+ attack categories)
        patt_path = payloads_dir or r"C:\Users\aditya.upadhya\PayloadsAllTheThings"
        patt_chunks = self._collect_payloads_all_the_things(patt_path)
        all_chunks.extend(patt_chunks)
        logger.info("Collected %d PayloadsAllTheThings chunks", len(patt_chunks))

        # 5. OWASP Web Security Testing Guide (WSTG v4.2 / master)
        wstg_path = wstg_dir or r"C:\Users\aditya.upadhya\wstg"
        wstg_chunks = self._collect_owasp_wstg(wstg_path)
        all_chunks.extend(wstg_chunks)
        logger.info("Collected %d OWASP WSTG chunks", len(wstg_chunks))

        # 6. Specialized Research & Offensive Guidance Repositories
        research_chunks = self._collect_research_references()
        all_chunks.extend(research_chunks)
        logger.info("Collected %d Specialized Offensive Research chunks", len(research_chunks))

        # 7. Kiterunner / SecLists API Taxonomies & HTTPArchive Routes
        sec_api_path = seclists_api_dir or r"C:\Users\aditya.upadhya\Downloads\SecLists-master\SecLists-master\Discovery\Web-Content\api"
        sec_chunks = self._collect_seclists_api_taxonomies(sec_api_path)
        all_chunks.extend(sec_chunks)
        logger.info("Collected %d API Route Taxonomy chunks", len(sec_chunks))

        if not all_chunks:
            logger.warning("No chunks collected. Ingestion aborted.")
            return 0

        # Build Knowledge Graph edges
        self._construct_graph_edges(all_chunks)

        # Generate Dense Vector Embeddings
        texts = [chunk["content"] for chunk in all_chunks]
        logger.info("Generating embeddings for %d total chunks...", len(texts))
        start_time = time.time()

        embeddings_gen = self.embedding_model.embed(texts, batch_size=batch_size)
        embeddings_list = list(embeddings_gen)
        vectors_np = np.array(embeddings_list, dtype=np.float32)

        # Normalize vectors for sub-millisecond dot product cosine similarity
        norms = np.linalg.norm(vectors_np, axis=1, keepdims=True)
        norms[norms == 0] = 1e-10
        vectors_np = vectors_np / norms

        elapsed = time.time() - start_time
        logger.info("Embedded %d chunks in %.2f seconds", len(texts), elapsed)

        # Save to disk
        self.data_dir.mkdir(parents=True, exist_ok=True)
        np.save(self.vectors_path, vectors_np)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(all_chunks, f, indent=2)
        with open(self.graph_path, "w", encoding="utf-8") as f:
            json.dump(self.graph, f, indent=2)

        self.vectors = vectors_np
        self.metadata = all_chunks
        logger.info(
            "Successfully indexed %d items into %s and saved graph to %s",
            len(all_chunks),
            self.vectors_path,
            self.graph_path,
        )
        return len(all_chunks)

    # -------------------------------------------------------------------------
    # Source Harvesters
    # -------------------------------------------------------------------------

    def _collect_portswigger_labs(self) -> List[Dict[str, Any]]:
        """Extracts PortSwigger Academy labs and official step-by-step solutions."""
        ps_file = self.data_dir / "portswigger_labs_and_solutions.json"
        chunks = []
        if not ps_file.exists():
            logger.warning("PortSwigger dataset %s not found.", ps_file)
            return chunks

        try:
            with open(ps_file, "r", encoding="utf-8") as f:
                labs = json.load(f)

            for lab in labs:
                title = lab.get("title", "")
                cat = lab.get("category", "general")
                desc = lab.get("description", "")
                sol = lab.get("solution", "")
                url = lab.get("url", "")

                content_parts = [
                    f"PortSwigger Web Security Academy Lab: {title}",
                    f"Vulnerability Category: {cat}",
                    f"Description: {desc}",
                ]
                if sol:
                    content_parts.append(f"Official Solution & Exploitation Mechanics:\n{sol}")

                chunks.append({
                    "source": "PortSwigger Academy",
                    "category": cat,
                    "title": title,
                    "url": url,
                    "content": "\n\n".join(content_parts),
                    "solution": sol,
                    "tags": [cat, "portswigger", "academy", "solution"],
                })
        except Exception as e:
            logger.error("Error reading PortSwigger dataset: %s", e)

        return chunks

    def _collect_owasp_api_top10(self, owasp_dir: str) -> List[Dict[str, Any]]:
        """Parses OWASP API Security Top 10 (2023) playbooks, scenarios, and controls."""
        chunks = []
        path = Path(owasp_dir)
        if not path.exists():
            logger.warning("OWASP API directory %s not found.", path)
            return chunks

        md_files = list(path.glob("*.md"))
        for md_path in md_files:
            try:
                with open(md_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                fname = md_path.name
                sections = re.split(r'\n(?=##?\s+)', content)
                for sec in sections:
                    sec = sec.strip()
                    if len(sec) < 80:
                        continue

                    lines = sec.split("\n")
                    sec_title = lines[0].lstrip("#").strip()

                    # Extract API tag (e.g. API1, API2)
                    api_tag_m = re.search(r'API\d+:2023', sec)
                    api_tag = api_tag_m.group(0) if api_tag_m else "OWASP API Top 10"

                    chunks.append({
                        "source": "OWASP API Top 10 (2023)",
                        "category": "API Security",
                        "title": f"OWASP {fname.replace('.md', '')} - {sec_title}",
                        "url": f"https://owasp.org/API-Security/editions/2023/en/{fname}",
                        "content": f"OWASP API Security Top 10 (2023)\nTopic: {sec_title}\n\n{sec[:1800]}",
                        "solution": "",
                        "tags": ["owasp", "api_security", api_tag.lower(), fname.replace(".md", "")],
                    })
            except Exception as e:
                logger.error("Failed to parse OWASP file %s: %s", md_path, e)

        return chunks

    def _collect_bchecks(self, bchecks_dir: str) -> List[Dict[str, Any]]:
        """Parses Burp BChecks declarative detection signatures and matching conditions."""
        chunks = []
        path = Path(bchecks_dir)
        if not path.exists():
            logger.warning("BChecks directory %s not found.", path)
            return chunks

        for root, _, files in os.walk(path):
            for file in files:
                if not file.endswith(".bcheck"):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    name_m = re.search(r'name:\s*"([^"]+)"', text)
                    desc_m = re.search(r'description:\s*"([^"]+)"', text)
                    sev_m = re.search(r'severity:\s*([a-zA-Z]+)', text)
                    conf_m = re.search(r'confidence:\s*([a-zA-Z]+)', text)
                    remed_m = re.search(r'remediation:\s*"([^"]+)"', text)

                    name = name_m.group(1) if name_m else file
                    desc = desc_m.group(1) if desc_m else "Burp Scanner declarative check"
                    sev = sev_m.group(1) if sev_m else "Info"
                    conf = conf_m.group(1) if conf_m else "Firm"
                    remediation = remed_m.group(1) if remed_m else ""

                    chunks.append({
                        "source": "Burp BChecks",
                        "category": "Declarative Detection Signature",
                        "title": f"BCheck: {name}",
                        "url": str(file_path),
                        "content": (
                            f"Burp Suite BCheck Detection Rule: {name}\n"
                            f"Description: {desc}\n"
                            f"Severity: {sev} | Confidence: {conf}\n"
                            f"Remediation Guidance: {remediation}\n\n"
                            f"Detection Logic & Pattern:\n{text[:1200]}"
                        ),
                        "solution": remediation,
                        "tags": ["bcheck", "burp", sev.lower(), conf.lower()],
                    })
                except Exception as e:
                    logger.debug("Failed reading BCheck %s: %s", file_path, e)

        return chunks

    def _collect_payloads_all_the_things(self, payloads_dir: str) -> List[Dict[str, Any]]:
        """
        Parses all PayloadsAllTheThings contextual bypass guides and payload taxonomies.
        Ingests all offensive categories (Prototype Pollution, SSRF, XXE, Deserialization,
        Web Cache Deception, Race Conditions, HTTP Parameter Pollution, etc.).
        """
        chunks = []
        path = Path(payloads_dir)
        if not path.exists():
            logger.warning("PayloadsAllTheThings directory %s not found.", path)
            return chunks

        # Exclude administrative/non-offensive directories
        skip_folders = {".git", "_template_vuln", "_LEARNING_AND_SOCIALS"}

        for root, dirs, files in os.walk(path):
            if any(part in skip_folders or part.startswith(".") for part in Path(root).parts):
                continue

            folder_name = os.path.basename(root)

            for file in files:
                if not file.endswith(".md"):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    # Chunk by markdown headers
                    sections = re.split(r'\n(?=##?\s+)', text)
                    for sec in sections:
                        sec = sec.strip()
                        if len(sec) < 90:
                            continue

                        title_line = sec.split("\n")[0].lstrip("#").strip()
                        category_name = folder_name.replace("-", " ").replace("_", " ").title()
                        chunks.append({
                            "source": "PayloadsAllTheThings",
                            "category": category_name,
                            "title": f"PayloadsAllTheThings - {category_name}: {title_line}",
                            "url": f"https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/{folder_name}",
                            "content": (
                                f"PayloadsAllTheThings Technical Guide\n"
                                f"Vulnerability Class: {category_name}\n"
                                f"Topic: {title_line}\n\n"
                                f"{sec[:1600]}"
                            ),
                            "solution": "",
                            "tags": ["payloads_all_the_things", category_name.lower().replace(" ", "_")],
                        })
                except Exception as e:
                    logger.debug("Failed reading PayloadsAllTheThings file %s: %s", file_path, e)

        return chunks

    def _collect_owasp_wstg(self, wstg_dir: str) -> List[Dict[str, Any]]:
        """
        Parses OWASP Web Security Testing Guide (WSTG) methodology guides.
        Extracts test objectives, how to test, remediation, and offensive techniques across all sections.
        """
        chunks = []
        path = Path(wstg_dir)
        if not path.exists():
            logger.warning("OWASP WSTG directory %s not found.", path)
            return chunks

        test_dir = path / "document" / "4-Web_Application_Security_Testing"
        if not test_dir.exists():
            test_dir = path

        for root, dirs, files in os.walk(test_dir):
            category_name = os.path.basename(root)
            for file in files:
                if not file.endswith(".md"):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    # Chunk by markdown headers
                    sections = re.split(r'\n(?=##?\s+)', text)
                    for sec in sections:
                        sec = sec.strip()
                        if len(sec) < 90:
                            continue

                        title_line = sec.split("\n")[0].lstrip("#").strip()
                        clean_cat = category_name.replace("-", " ").replace("_", " ").title()
                        chunks.append({
                            "source": "OWASP Web Security Testing Guide (WSTG)",
                            "category": clean_cat,
                            "title": f"OWASP WSTG - {clean_cat}: {title_line}",
                            "url": f"https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/{category_name}/{file}",
                            "content": (
                                f"OWASP Web Security Testing Guide (WSTG)\n"
                                f"Vulnerability Category: {clean_cat}\n"
                                f"Guide: {file.replace('.md', '')}\n"
                                f"Topic: {title_line}\n\n"
                                f"{sec[:1800]}"
                            ),
                            "solution": "",
                            "tags": ["owasp", "wstg", clean_cat.lower().replace(" ", "_"), file.replace(".md", "").lower()],
                        })
                except Exception as e:
                    logger.debug("Failed reading OWASP WSTG file %s: %s", file_path, e)

        return chunks

    def _collect_research_references(self) -> List[Dict[str, Any]]:
        """
        Extracts high-fidelity attack references from specialized offensive engineering repositories
        (LLM SAST offensive guides, Burp Suite logic testing playbooks, etc.).
        """
        chunks: List[Dict[str, Any]] = []

        # 1. LLM SAST Scanner Attack References
        sast_ref_dir = self.data_dir / "research_repos" / "llm-sast-scanner" / "llm-sast-scanner" / "references"
        if sast_ref_dir.exists():
            for md_file in sast_ref_dir.glob("*.md"):
                try:
                    with open(md_file, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    vuln_name = md_file.stem.replace("_", " ").title()
                    sections = re.split(r'\n(?=##?\s+)', text)
                    for sec in sections:
                        sec = sec.strip()
                        if len(sec) < 80:
                            continue
                        sec_title = sec.split("\n")[0].lstrip("#").strip()
                        chunks.append({
                            "source": "Offensive Security References",
                            "category": vuln_name,
                            "title": f"Offensive Playbook - {vuln_name}: {sec_title}",
                            "url": str(md_file),
                            "content": (
                                f"Advanced Offensive Testing Playbook\n"
                                f"Vulnerability Category: {vuln_name}\n"
                                f"Section: {sec_title}\n\n"
                                f"{sec[:1600]}"
                            ),
                            "solution": "",
                            "tags": ["offensive_playbook", vuln_name.lower().replace(" ", "_")],
                        })
                except Exception as e:
                    logger.debug("Failed reading SAST reference %s: %s", md_file, e)

        # 2. BurpAPISecuritySuite Documentation & Logic Architecture
        burp_docs_dir = Path(r"C:\Users\aditya.upadhya\Downloads\BurpAPISecuritySuite-main\BurpAPISecuritySuite-main\docs")
        if burp_docs_dir.exists():
            for doc in burp_docs_dir.glob("*.md"):
                try:
                    with open(doc, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    title = doc.stem.replace("_", " ").title()
                    sections = re.split(r'\n(?=##?\s+)', text)
                    for sec in sections:
                        sec = sec.strip()
                        if len(sec) < 100:
                            continue
                        sec_title = sec.split("\n")[0].lstrip("#").strip()
                        chunks.append({
                            "source": "Burp API Security Suite",
                            "category": "API Pentesting Methodology",
                            "title": f"Burp API Suite - {title}: {sec_title}",
                            "url": str(doc),
                            "content": (
                                f"Burp API Suite Testing Methodology\n"
                                f"Topic: {title} > {sec_title}\n\n"
                                f"{sec[:1600]}"
                            ),
                            "solution": "",
                            "tags": ["burp_api_suite", "methodology", title.lower().replace(" ", "_")],
                        })
                except Exception as e:
                    logger.debug("Failed reading Burp doc %s: %s", doc, e)

        return chunks

    def _collect_seclists_api_taxonomies(self, seclists_api_dir: str) -> List[Dict[str, Any]]:
        """Parses SecLists API actions, objects, and HTTPArchive patterns into route prediction chunks."""
        chunks = []
        path = Path(seclists_api_dir)
        if path.exists():
            key_files = ["actions.txt", "objects.txt", "api-endpoints.txt", "api-seen-in-wild.txt"]
            for kf in key_files:
                file_path = path / kf
                if not file_path.exists():
                    continue

                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        entries = [line.strip() for line in f if line.strip() and not line.startswith("#")]

                    sample_entries = entries[:200]
                    chunks.append({
                        "source": "SecLists API Taxonomy",
                        "category": "API Route Prediction",
                        "title": f"API Route Taxonomy: {kf}",
                        "url": str(file_path),
                        "content": (
                            f"Kiterunner & SecLists API Route Prediction Dataset: {kf}\n"
                            f"Total Route Patterns: {len(entries)}\n"
                            f"Representative Routes/Objects/Actions:\n" + "\n".join(sample_entries[:100])
                        ),
                        "solution": "",
                        "tags": ["kiterunner", "seclists", "api_routing", kf.replace(".txt", "")],
                    })
                except Exception as e:
                    logger.error("Failed reading SecLists API file %s: %s", file_path, e)

        # Ingest HTTPArchive API routes if present
        httparchive_path = Path(r"C:\Users\aditya.upadhya\Downloads\httparchive_apiroutes_2026_02_27.txt")
        if httparchive_path.exists():
            try:
                with open(httparchive_path, "r", encoding="utf-8", errors="ignore") as f:
                    route_lines = [line.strip() for line in f if line.strip()]

                # Sample high-value architectural routes
                filtered_routes = [
                    r for r in route_lines
                    if any(k in r.lower() for k in ("admin", "auth", "user", "token", "v1", "v2", "bill", "pay", "order", "debug", "internal", "config", "graphql", "oauth"))
                ]
                sample_hr = (filtered_routes or route_lines)[:300]
                chunks.append({
                    "source": "HTTPArchive API Routes",
                    "category": "API Route Prediction",
                    "title": "HTTPArchive Real-World API Route Patterns",
                    "url": str(httparchive_path),
                    "content": (
                        f"HTTPArchive In-The-Wild API Routes Dataset\n"
                        f"Total Real-World Endpoints: {len(route_lines)}\n"
                        f"Representative Critical Microservice Paths:\n" + "\n".join(sample_hr[:150])
                    ),
                    "solution": "",
                    "tags": ["httparchive", "api_routes", "microservices"],
                })
            except Exception as e:
                logger.error("Failed reading HTTPArchive API routes: %s", e)

        return chunks

    # -------------------------------------------------------------------------
    # Knowledge Graph Construction Layer
    # -------------------------------------------------------------------------

    def _construct_graph_edges(self, chunks: List[Dict[str, Any]]) -> None:
        """
        Dynamically constructs the semantic relationship graph linking Technologies,
        Parameters, Vulnerabilities, PortSwigger Labs, and BChecks from ingested chunks.
        Strictly complies with AGENTS.md Invariant #8: Zero hardcoded dictionaries.
        """
        existing_graph: Dict[str, Any] = {}
        if self.graph_path.exists():
            try:
                with open(self.graph_path, "r", encoding="utf-8") as f:
                    existing_graph = json.load(f)
            except Exception as e:
                logger.warning("Could not read existing graph edges: %s", e)

        tech_map: Dict[str, List[str]] = existing_graph.get("tech_to_vulns", {})
        param_map: Dict[str, List[str]] = existing_graph.get("param_to_vulns", {})
        vuln_to_labs: Dict[str, List[Dict[str, str]]] = {}
        vuln_to_bchecks: Dict[str, List[Dict[str, str]]] = {}

        for chunk in chunks:
            cat = chunk.get("category", "").lower()
            title = chunk.get("title", "")
            url = chunk.get("url", "")
            sol = chunk.get("solution", "")
            tags = chunk.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]

            # Dynamically link technologies from chunk tags
            for t in tags:
                t_low = t.lower()
                if cat and cat not in tech_map.setdefault(t_low, []):
                    tech_map[t_low].append(cat)

            if chunk.get("source") == "PortSwigger Academy":
                vuln_to_labs.setdefault(cat, []).append({
                    "title": title,
                    "url": url,
                    "solution_preview": sol[:200] + "..." if sol else "",
                })
            elif chunk.get("source") == "Burp BChecks":
                vuln_to_bchecks.setdefault(cat, []).append({
                    "title": title,
                    "url": url,
                })

        self.graph = {
            "tech_to_vulns": tech_map,
            "param_to_vulns": param_map,
            "vuln_to_labs": vuln_to_labs,
            "vuln_to_bchecks": vuln_to_bchecks,
        }


    # -------------------------------------------------------------------------
    # Fast-Path Vector & Graph Query Engine (<2ms wire speed)
    # -------------------------------------------------------------------------

    def _init_bm25_index(self) -> None:
        """Initializes fast in-memory BM25 lexical index over metadata content."""
        if not self.metadata:
            return
        import math
        from collections import Counter
        self.doc_tokens: List[List[str]] = []
        self.doc_lens: List[int] = []
        df: Counter = Counter()

        for item in self.metadata:
            text = f"{item.get('title', '')} {item.get('category', '')} {item.get('content', '')} {' '.join(item.get('tags', []))}".lower()
            tokens = re.findall(r"[a-z0-9_\-\.\:\*\/\$]+", text)
            self.doc_tokens.append(tokens)
            self.doc_lens.append(len(tokens))
            for t in set(tokens):
                df[t] += 1

        self.N_docs = len(self.metadata)
        self.avg_doc_len = sum(self.doc_lens) / max(self.N_docs, 1)
        self.idf: Dict[str, float] = {
            term: math.log(1.0 + (self.N_docs - count + 0.5) / (count + 0.5))
            for term, count in df.items()
        }

    def _bm25_search(self, query: str, top_k: int = 20) -> List[Tuple[int, float]]:
        """Computes BM25 lexical relevance scores for query terms."""
        if not hasattr(self, "doc_tokens") or not self.doc_tokens:
            self._init_bm25_index()
        if not hasattr(self, "doc_tokens") or not self.doc_tokens:
            return []

        q_tokens = re.findall(r"[a-z0-9_\-\.\:\*\/\$]+", query.lower())
        if not q_tokens:
            return []

        k1 = 1.5
        b = 0.75
        scores = [0.0] * self.N_docs

        for q in q_tokens:
            idf_val = self.idf.get(q, 0.0)
            if idf_val <= 0:
                continue
            for i, tokens in enumerate(self.doc_tokens):
                tf = tokens.count(q)
                if tf > 0:
                    denom = tf + k1 * (1.0 - b + b * (self.doc_lens[i] / max(self.avg_doc_len, 1.0)))
                    scores[i] += idf_val * (tf * (k1 + 1.0)) / denom

        ranked = sorted(enumerate(scores), key=lambda x: x[1], reverse=True)[:top_k]
        return [r for r in ranked if r[1] > 0]

    def search(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
        source: Optional[str] = None,
        tech_filter: Optional[str] = None,
        hybrid: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Hybrid dense vector and BM25 lexical search using Reciprocal Rank Fusion (RRF).
        Optional filtering by category, source, or tech_filter.
        """
        if self.vectors is None or len(self.metadata) == 0:
            logger.warning("HybridGraphRAG is not indexed yet.")
            return []

        # 1. Dense vector embedding and similarity scoring
        q_gen = self.embedding_model.embed([query])
        q_vec = next(q_gen)
        q_norm = np.linalg.norm(q_vec)
        if q_norm > 0:
            q_vec = q_vec / q_norm

        scores = np.dot(self.vectors, q_vec)

        # Apply category or source filter masks if requested
        if category or source:
            mask = np.ones(len(self.metadata), dtype=bool)
            for i, meta in enumerate(self.metadata):
                if category and category.lower() not in meta.get("category", "").lower():
                    mask[i] = False
                if source and source.lower() not in meta.get("source", "").lower():
                    mask[i] = False
            scores = scores * mask

        ranked_dense_indices = np.argsort(scores)[::-1][:top_k * 3]

        if not hybrid:
            results = []
            for idx in ranked_dense_indices[:top_k]:
                score = float(scores[idx])
                if score < 0.20:
                    continue
                item = dict(self.metadata[idx])
                item["similarity"] = round(score, 4)
                results.append(item)
            return results

        # 2. BM25 Lexical Retrieval
        bm25_ranked = self._bm25_search(query, top_k=top_k * 3)

        # 3. Reciprocal Rank Fusion (RRF)
        rrf_scores: Dict[int, float] = {}
        k_const = 60.0

        for rank, idx in enumerate(ranked_dense_indices):
            if float(scores[idx]) >= 0.20:
                rrf_scores[idx] = rrf_scores.get(idx, 0.0) + (1.0 / (k_const + rank + 1.0))

        for rank, (idx, bm_score) in enumerate(bm25_ranked):
            # Check filter masks
            if category and category.lower() not in self.metadata[idx].get("category", "").lower():
                continue
            if source and source.lower() not in self.metadata[idx].get("source", "").lower():
                continue
            rrf_scores[idx] = rrf_scores.get(idx, 0.0) + (1.0 / (k_const + rank + 1.0))

        # 4. Tech-Stack Dynamic Context Weighting
        if tech_filter:
            tf_lower = tech_filter.lower()
            for idx in rrf_scores:
                meta = self.metadata[idx]
                dense_sim = float(scores[idx]) if idx < len(scores) else 0.0
                # Invariant: Technology filtering cannot make an incompatible technique appear applicable without supporting evidence.
                # Must have baseline semantic relevance (dense_sim >= 0.40) to receive contextual boost.
                if dense_sim < 0.40:
                    continue
                tags = [t.lower() for t in meta.get("tags", [])]
                if tf_lower in tags or tf_lower in meta.get("title", "").lower() or tf_lower in meta.get("content", "").lower():
                    rrf_scores[idx] *= 1.25

        ranked_hybrid = sorted(rrf_scores.items(), key=lambda x: x[1], reverse=True)[:top_k]

        results = []
        for rank, (idx, rrf_score) in enumerate(ranked_hybrid):
            item = dict(self.metadata[idx])
            dense_sim = float(scores[idx]) if idx < len(scores) else 0.0
            item["similarity"] = round(dense_sim, 4)
            item["rrf_score"] = round(rrf_score, 4)
            item["hybrid_rank"] = rank + 1
            results.append(item)

        return results

    def get_attack_graph(
        self,
        tech: Optional[str] = None,
        param: Optional[str] = None,
        query: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Traverses the graph layer for a given detected technology, parameter,
        or conceptual attack query, returning associated vulnerability classes,
        PortSwigger lab references, and BCheck detection rules.
        """
        result = {
            "suggested_vulnerabilities": [],
            "relevant_portswigger_labs": [],
            "relevant_bchecks": [],
        }

        vuln_keys = set()
        all_vuln_categories = set(self.graph.get("vuln_to_labs", {}).keys()) | set(self.graph.get("vuln_to_bchecks", {}).keys())

        # 1. Tech mapping
        if tech:
            tech_lower = tech.lower()
            for k, v in self.graph.get("tech_to_vulns", {}).items():
                if k in tech_lower:
                    vuln_keys.update(v)

        # 2. Parameter mapping
        if param:
            param_lower = param.lower()
            for k, v in self.graph.get("param_to_vulns", {}).items():
                if k in param_lower:
                    result["suggested_vulnerabilities"].extend(v)

        # 3. Conceptual query & direct vulnerability mapping (Dynamic Graph Traversal)
        query_text = f"{tech or ''} {param or ''} {query or ''}".lower()
        query_tokens = set(re.findall(r"[a-z0-9]+", query_text))

        for cat in all_vuln_categories:
            words = cat.replace("-", " ").split()
            cat_norm = " ".join(words)
            cat_acronym = "".join(w[0] for w in words if w)

            # Match full category slug, normalized phrase, derived acronym, or primary semantic tokens
            if (
                cat in query_text
                or cat_norm in query_text
                or (cat_acronym and cat_acronym in query_tokens)
                or any(len(w) > 3 and w in query_tokens for w in words)
            ):
                vuln_keys.add(cat)
                result["suggested_vulnerabilities"].append(cat_norm.title())

        # 4. Contextual relevance ranking & filtering
        ordered_keys = list(vuln_keys)
        intent_query = query if query else (tech or "")
        intent_tokens = set(re.findall(r"[a-z0-9]+", intent_query.lower()))

        if intent_tokens:
            def key_relevance(k: str) -> int:
                word_list = [w for w in k.replace("-", " ").split() if w]
                k_words = set(word_list)
                k_acronym = "".join(w[0] for w in word_list)
                score = len(k_words & intent_tokens)
                if k_acronym and k_acronym in intent_tokens:
                    score += 5
                return score

            ordered_keys = sorted(ordered_keys, key=key_relevance, reverse=True)
            top_rel = key_relevance(ordered_keys[0]) if ordered_keys else 0
            if top_rel > 0:
                ordered_keys = [k for k in ordered_keys if key_relevance(k) > 0]

        for vk in ordered_keys:
            labs = self.graph.get("vuln_to_labs", {}).get(vk, [])
            if labs:
                for lab in labs[:3]:
                    lab_copy = dict(lab)
                    lab_copy["source"] = "PortSwigger Academy"
                    if not any(existing.get("title") == lab_copy["title"] for existing in result["relevant_portswigger_labs"]):
                        result["relevant_portswigger_labs"].append(lab_copy)
            bchecks = self.graph.get("vuln_to_bchecks", {}).get(vk, [])
            if bchecks:
                for bc in bchecks[:3]:
                    bc_copy = dict(bc)
                    bc_copy["source"] = "Burp BChecks"
                    if not any(existing.get("title") == bc_copy["title"] for existing in result["relevant_bchecks"]):
                        result["relevant_bchecks"].append(bc_copy)

        # Deduplicate suggested vulnerabilities
        seen_vulns = set()
        deduped_vulns = []
        for v in result["suggested_vulnerabilities"]:
            if v not in seen_vulns:
                seen_vulns.add(v)
                deduped_vulns.append(v)
        result["suggested_vulnerabilities"] = deduped_vulns

        return result


# Singleton instance
hybrid_graph_rag = HybridGraphRAG()
