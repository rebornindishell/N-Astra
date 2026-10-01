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
                logger.info(
                    "Loaded Hybrid Graph RAG with %d vectors from %s",
                    len(self.metadata),
                    self.vectors_path,
                )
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

        # 4. PayloadsAllTheThings
        patt_path = payloads_dir or r"C:\Users\aditya.upadhya\PayloadsAllTheThings"
        patt_chunks = self._collect_payloads_all_the_things(patt_path)
        all_chunks.extend(patt_chunks)
        logger.info("Collected %d PayloadsAllTheThings chunks", len(patt_chunks))

        # 5. Kiterunner / SecLists API Taxonomies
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
        """Parses PayloadsAllTheThings contextual bypass guides and payload taxonomies."""
        chunks = []
        path = Path(payloads_dir)
        if not path.exists():
            logger.warning("PayloadsAllTheThings directory %s not found.", path)
            return chunks

        # Prioritize key attack classes matching modern web and APIs
        priority_folders = {
            "Prototype Pollution",
            "Server Side Template Injection",
            "WebSockets",
            "OAuth",
            "JSON Web Token",
            "GraphQL Injection",
            "API Key Leaks",
            "Command Injection",
            "SQL Injection",
            "Directory Traversal",
            "CRLF Injection",
            "CORS Misconfiguration",
            "Account Takeover",
            "Business Logic Errors",
            "Brute Force Rate Limit",
        }

        for root, _, files in os.walk(path):
            folder_name = os.path.basename(root)
            if folder_name not in priority_folders and not any(p in root for p in priority_folders):
                continue

            for file in files:
                if not file.endswith(".md"):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()

                    # Chunk by markdown sections
                    sections = re.split(r'\n(?=##\s+)', text)
                    for sec in sections:
                        sec = sec.strip()
                        if len(sec) < 100:
                            continue

                        title_line = sec.split("\n")[0].lstrip("#").strip()
                        chunks.append({
                            "source": "PayloadsAllTheThings",
                            "category": folder_name,
                            "title": f"PayloadsAllTheThings - {folder_name}: {title_line}",
                            "url": f"https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/{folder_name}",
                            "content": (
                                f"PayloadsAllTheThings Technical Guide\n"
                                f"Category: {folder_name}\n"
                                f"Topic: {title_line}\n\n"
                                f"{sec[:1600]}"
                            ),
                            "solution": "",
                            "tags": ["payloads_all_the_things", folder_name.lower().replace(" ", "_")],
                        })
                except Exception as e:
                    logger.debug("Failed reading PayloadsAllTheThings file %s: %s", file_path, e)

        return chunks

    def _collect_seclists_api_taxonomies(self, seclists_api_dir: str) -> List[Dict[str, Any]]:
        """Parses SecLists API actions, objects, and seen-in-wild patterns into route prediction chunks."""
        chunks = []
        path = Path(seclists_api_dir)
        if not path.exists():
            logger.warning("SecLists API directory %s not found.", path)
            return chunks

        key_files = ["actions.txt", "objects.txt", "api-endpoints.txt", "api-seen-in-wild.txt"]
        for kf in key_files:
            file_path = path / kf
            if not file_path.exists():
                continue

            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    entries = [line.strip() for line in f if line.strip() and not line.startswith("#")]

                # Sample high-frequency entries for structured indexing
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

        return chunks

    # -------------------------------------------------------------------------
    # Knowledge Graph Construction Layer
    # -------------------------------------------------------------------------

    def _construct_graph_edges(self, chunks: List[Dict[str, Any]]) -> None:
        """
        Builds the semantic relationship graph linking Technologies,
        Parameters, Vulnerabilities, PortSwigger Labs, and BChecks.
        """
        tech_map = {
            "node": ["prototype-pollution", "nosql-injection", "server-side-template-injection", "cors"],
            "express": ["prototype-pollution", "nosql-injection", "server-side-template-injection"],
            "python": ["server-side-template-injection", "sql-injection", "ssrf"],
            "flask": ["server-side-template-injection", "sql-injection"],
            "django": ["sql-injection", "csrf", "ssrf"],
            "php": ["file-upload-vulnerabilities", "path-traversal", "sql-injection", "command-injection"],
            "java": ["insecure-deserialization", "xxe", "ssrf", "sql-injection"],
            "tomcat": ["access-control-vulnerabilities", "information-disclosure", "path-traversal"],
            "graphql": ["graphql-api-vulnerabilities", "information-disclosure", "access-control-vulnerabilities"],
            "rest": ["api-testing", "access-control-vulnerabilities", "authentication"],
        }

        param_map = {
            "id": ["API1: Broken Object Level Authorization (BOLA)", "SQL Injection", "IDOR"],
            "user_id": ["API1: Broken Object Level Authorization (BOLA)", "IDOR", "Account Takeover"],
            "account": ["API1: Broken Object Level Authorization (BOLA)", "IDOR"],
            "url": ["Server-Side Request Forgery (SSRF)", "Open Redirect"],
            "redirect": ["Open Redirect", "OAuth Redirect URI Tampering"],
            "callback": ["OAuth Authentication Bypass", "Cross-Origin Resource Sharing (CORS)"],
            "file": ["Directory / Path Traversal", "File Upload Vulnerabilities", "LFI"],
            "path": ["Directory / Path Traversal", "SSRF"],
            "query": ["SQL Injection", "NoSQL Injection", "GraphQL API Vulnerabilities"],
            "q": ["SQL Injection", "Cross-Site Scripting (XSS)"],
            "template": ["Server-Side Template Injection (SSTI)"],
            "token": ["JWT Authentication Bypass", "Broken Authentication"],
        }

        vuln_to_labs: Dict[str, List[Dict[str, str]]] = {}
        vuln_to_bchecks: Dict[str, List[Dict[str, str]]] = {}

        for chunk in chunks:
            cat = chunk.get("category", "").lower()
            title = chunk.get("title", "")
            url = chunk.get("url", "")
            sol = chunk.get("solution", "")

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

    def search(
        self,
        query: str,
        top_k: int = 5,
        category: Optional[str] = None,
        source: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Fast dense vector search using normalized dot product (< 2ms on CPU).
        Optional filtering by category or source.
        """
        if self.vectors is None or len(self.metadata) == 0:
            logger.warning("HybridGraphRAG is not indexed yet.")
            return []

        # Embed single query
        q_gen = self.embedding_model.embed([query])
        q_vec = next(q_gen)
        q_norm = np.linalg.norm(q_vec)
        if q_norm > 0:
            q_vec = q_vec / q_norm

        # Matrix dot product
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

        ranked_indices = np.argsort(scores)[::-1][:top_k]

        results = []
        for idx in ranked_indices:
            score = float(scores[idx])
            if score < 0.20:
                continue
            item = dict(self.metadata[idx])
            item["similarity"] = round(score, 4)
            results.append(item)

        return results

    def get_attack_graph(
        self,
        tech: Optional[str] = None,
        param: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Traverses the graph layer for a given detected technology or parameter,
        returning associated vulnerability classes, PortSwigger lab references,
        and BCheck detection rules.
        """
        result = {
            "suggested_vulnerabilities": [],
            "relevant_portswigger_labs": [],
            "relevant_bchecks": [],
        }

        vuln_keys = set()
        if tech:
            for k, v in self.graph.get("tech_to_vulns", {}).items():
                if k in tech.lower():
                    vuln_keys.update(v)

        if param:
            for k, v in self.graph.get("param_to_vulns", {}).items():
                if k in param.lower():
                    result["suggested_vulnerabilities"].extend(v)

        for vk in vuln_keys:
            labs = self.graph.get("vuln_to_labs", {}).get(vk, [])
            if labs:
                result["relevant_portswigger_labs"].extend(labs[:3])
            bchecks = self.graph.get("vuln_to_bchecks", {}).get(vk, [])
            if bchecks:
                result["relevant_bchecks"].extend(bchecks[:3])

        return result


# Singleton instance
hybrid_graph_rag = HybridGraphRAG()
