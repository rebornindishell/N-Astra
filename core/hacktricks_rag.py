"""
HackTricks & HackTricks-Cloud Vector RAG Engine
Embeds the comprehensive offensive security encyclopedia from HackTricks and HackTricks Cloud
(1,700+ articles covering network services, web vulnerabilities, privilege escalation,
AWS/GCP/Azure cloud attacks, Kubernetes, Docker, and CI/CD security).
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

from config import config

logger = logging.getLogger("ai_asset_discovery.core.hacktricks_rag")


class HackTricksVectorRAG:
    """
    Production Dense Vector Retrieval Engine for HackTricks & HackTricks-Cloud.
    Chunks and indexes the entire offensive security wiki into a normalized 384-d vector space
    for sub-10ms tactical penetration testing guidance.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        hacktricks_dir: Optional[Path] = None,
        hacktricks_cloud_dir: Optional[Path] = None,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.hacktricks_dir = Path(hacktricks_dir or r"C:\Users\aditya.upadhya\hacktricks")
        self.hacktricks_cloud_dir = Path(hacktricks_cloud_dir or r"C:\Users\aditya.upadhya\hacktricks-cloud")
        self.vectors_path = Path(vectors_path or "data/hacktricks_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/hacktricks_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("hacktricks", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[HackTricksRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info(f"[*] Initializing FastEmbed ONNX model for HackTricks ({self.MODEL_NAME})...")
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded HackTricks Vector Index: {len(self.metadata)} sections ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed to load cached HackTricks vector index: {e}")
                self.vectors = None
                self.metadata = []

    def _chunk_markdown_file(self, fpath: Path, repo_name: str) -> List[Tuple[Dict[str, Any], str]]:
        """
        Splits a HackTricks markdown document into section-level semantic chunks.
        """
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            return []

        if len(content.strip()) < 100:
            return []

        # Extract main title
        title_match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
        if title_match:
            main_title = title_match.group(1).strip()
        else:
            main_title = fpath.stem.replace("-", " ").replace("_", " ").title()

        # Clean out images and banner includes
        content_clean = re.sub(r"\{\{#include.*?\}\}", "", content)
        content_clean = re.sub(r"!\[.*?\]\(.*?\)", "", content_clean)

        # Derive category and subcategory from path
        rel_parts = fpath.parts
        category = "general"
        subcategory = "general"
        if "src" in rel_parts:
            src_idx = rel_parts.index("src")
            if len(rel_parts) > src_idx + 1:
                category = rel_parts[src_idx + 1]
            if len(rel_parts) > src_idx + 2:
                subcategory = rel_parts[src_idx + 2]

        # Focus on major sections (## only) for clean thematic chunks
        major_sections = list(re.finditer(r"^##\s+(.+)$", content_clean, re.MULTILINE))
        chunks: List[Tuple[Dict[str, Any], str]] = []

        if len(major_sections) <= 1:
            text_body = content_clean[:1200].strip()
            if len(text_body) >= 80:
                chunk_text = (
                    f"HackTricks Knowledge Base ({repo_name}): {main_title}\n"
                    f"Category: {category} | Subcategory: {subcategory}\n"
                    f"Methodology and Techniques:\n{text_body}"
                )
                meta = {
                    "repo": repo_name,
                    "title": main_title,
                    "section": "Overview",
                    "category": category,
                    "subcategory": subcategory,
                    "filename": fpath.name,
                    "filepath": str(fpath),
                }
                chunks.append((meta, chunk_text))
            return chunks

        # Take overview section if present
        overview = content_clean[:major_sections[0].start()].strip()
        if len(overview) >= 80:
            chunks.append(({
                "repo": repo_name,
                "title": main_title,
                "section": "Overview",
                "category": category,
                "subcategory": subcategory,
                "filename": fpath.name,
                "filepath": str(fpath),
            }, f"HackTricks Knowledge Base ({repo_name}): {main_title} > Overview\nCategory: {category} | Area: {subcategory}\nOverview:\n{overview[:1200]}"))

        # Extract all major technical sections (Enumeration, Exploitation, Privilege Escalation, Bypasses, etc.)
        for i, m in enumerate(major_sections):
            sec_title = m.group(1).strip()
            start = m.end()
            end = major_sections[i + 1].start() if i + 1 < len(major_sections) else start + 1600
            body = content_clean[start:end].strip()
            if len(body) >= 80:
                chunk_text = (
                    f"HackTricks Knowledge Base ({repo_name}): {main_title} > {sec_title}\n"
                    f"Category: {category} | Area: {subcategory}\n"
                    f"Exploitation Guide:\n{body[:1400]}"
                )
                meta = {
                    "repo": repo_name,
                    "title": main_title,
                    "section": sec_title,
                    "category": category,
                    "subcategory": subcategory,
                    "filename": fpath.name,
                    "filepath": str(fpath),
                }
                chunks.append((meta, chunk_text))

        return chunks

    def ingest_all_hacktricks(self, batch_size: int = 512, force_reindex: bool = False) -> int:
        """
        Crawls, chunks, and indexes both HackTricks and HackTricks Cloud repositories.
        """
        if self.vectors is not None and len(self.metadata) > 0 and not force_reindex:
            logger.info(f"HackTricks Vector index already populated ({len(self.metadata)} sections). Set force_reindex=True to rebuild.")
            return len(self.metadata)

        repos = [
            ("HackTricks", self.hacktricks_dir / "src"),
            ("HackTricks-Cloud", self.hacktricks_cloud_dir / "src"),
        ]

        all_chunks: List[Tuple[Dict[str, Any], str]] = []

        for repo_name, src_dir in repos:
            if not src_dir.exists():
                print(f"[!] Warning: {src_dir} does not exist, skipping.", flush=True)
                continue

            print(f"[*] Discovering and chunking articles in {repo_name} ({src_dir})...", flush=True)
            md_files = list(src_dir.rglob("*.md"))
            print(f"[*] Found {len(md_files)} markdown documents in {repo_name}.", flush=True)

            for f in md_files:
                file_chunks = self._chunk_markdown_file(f, repo_name)
                all_chunks.extend(file_chunks)

        total_chunks = len(all_chunks)
        print(f"[+] Total optimized semantic sections across both HackTricks wikis: {total_chunks}", flush=True)

        if total_chunks == 0:
            print("[!] No sections found to embed.", flush=True)
            return 0

        metadata_list = [c[0] for c in all_chunks]
        passages_list = [c[1] for c in all_chunks]

        print(f"[*] Embedding {total_chunks} sections with FastEmbed ({self.MODEL_NAME}) in batches of {batch_size}...", flush=True)
        t0 = time.time()

        all_embeddings: List[np.ndarray] = []
        # Embed in batches with real-time progress printing
        for i in range(0, total_chunks, batch_size):
            batch = passages_list[i : i + batch_size]
            batch_embs = list(self.model.embed(batch, batch_size=batch_size))
            all_embeddings.extend(batch_embs)
            done = len(all_embeddings)
            pct = (done / total_chunks) * 100
            elapsed = time.time() - t0
            rate = done / elapsed if elapsed > 0 else 0
            print(f"    -> Embedded {done}/{total_chunks} sections ({pct:.1f}%) [{rate:.1f} sec/s]...", flush=True)

        vector_matrix = np.array(all_embeddings, dtype=np.float32)

        # L2-normalize vectors for instant dot-product cosine similarity
        norms = np.linalg.norm(vector_matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_vectors = vector_matrix / norms

        dur = time.time() - t0
        rate = total_chunks / dur if dur > 0 else 0
        print(f"[+] Finished HackTricks embedding in {dur:.2f}s ({rate:.1f} sections/sec)!")

        # Persist vectors and metadata
        np.save(str(self.vectors_path), normalized_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata_list, f, indent=2)

        self.vectors = normalized_vectors
        self.metadata = metadata_list

        file_size_mb = self.vectors_path.stat().st_size / (1024 * 1024)
        print(f"[+] Persisted HackTricks vector matrix to {self.vectors_path} ({file_size_mb:.2f} MB, shape: {self.vectors.shape})")
        print(f"[+] Persisted HackTricks metadata catalog to {self.metadata_path} ({len(metadata_list)} records)")
        return total_chunks

    def query_semantic(
        self,
        query_text: str,
        top_k: int = 10,
        category_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Dense semantic vector search across all HackTricks articles and sections.
        """
        if self.vectors is None or len(self.metadata) == 0:
            self.ingest_all_hacktricks(force_reindex=False)

        if self.vectors is None or len(self.metadata) == 0:
            return []

        # 1. Embed query
        query_emb = list(self.model.embed([query_text]))[0].astype(np.float32)
        q_norm = np.linalg.norm(query_emb)
        if q_norm > 0:
            query_emb = query_emb / q_norm

        # Fast-path: Search embedded Qdrant collection if populated
        if self.qdrant and self.qdrant.get_count("hacktricks") > 0:
            try:
                hits = self.qdrant.search(
                    collection_name="hacktricks",
                    query_vector=query_emb.tolist(),
                    top_k=top_k * 2,
                    category=category_filter,
                    min_score=0.25,
                )
                if hits:
                    results: List[Dict[str, Any]] = []
                    seen_keys = set()
                    for h in hits:
                        doc_key = (h.get("filepath", ""), h.get("section", ""))
                        if doc_key in seen_keys:
                            continue
                        seen_keys.add(doc_key)
                        item = dict(h)
                        if not item.get("content_preview") and item.get("content"):
                            item["content_preview"] = item["content"][:300]
                        item["id"] = h.get("id") or f"{h.get('filename', '')}#{h.get('section', '')}"
                        results.append(item)
                        if len(results) >= top_k:
                            break
                    if results:
                        return results
            except Exception as q_err:
                logger.debug(f"[HackTricksRAG] Qdrant search fallback: {q_err}")

        # 2. Cosine similarity dot product across all sections
        similarities = self.vectors @ query_emb

        # 3. Sort top indices
        top_indices = np.argsort(-similarities)

        # 3. Deduplication and content resolution (Defects D and F)
        seen_keys = set()
        results: List[Dict[str, Any]] = []
        for idx in top_indices:
            meta = self.metadata[idx]
            sim_score = float(similarities[idx])

            if category_filter and category_filter.lower() not in meta.get("category", "").lower():
                continue

            doc_key = (meta.get("filepath", ""), meta.get("section", ""))
            if doc_key in seen_keys:
                continue
            seen_keys.add(doc_key)

            res = dict(meta)
            # Ensure content is populated (fallback to reading file excerpt if not in cached metadata)
            if not res.get("content") and res.get("filepath"):
                try:
                    fp = Path(res["filepath"])
                    if fp.exists():
                        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                            res["content"] = f.read(1200)
                except Exception:
                    pass
            if not res.get("content_preview") and res.get("content"):
                res["content_preview"] = res["content"][:300]

            res["id"] = meta.get("id") or f"{meta.get('filename', '')}#{meta.get('section', '')}"
            res["source"] = "HackTricks Encyclopedia"
            res["similarity_score"] = round(sim_score, 4)
            results.append(res)

            if len(results) >= top_k:
                break

        return results

    def get_service_guide(self, port_or_service: str) -> List[Dict[str, Any]]:
        """
        Specifically retrieves network service pentesting guides for open ports
        (e.g., 21/FTP, 22/SSH, 445/SMB, 3306/MySQL, 6379/Redis, 8080/Tomcat).
        """
        query = f"Pentesting service and port enumeration, default credentials, and exploit techniques for: {port_or_service}"
        return self.query_semantic(query, top_k=5, category_filter="network-services-pentesting")

    def get_cloud_guide(self, cloud_provider: str, target_service: str) -> List[Dict[str, Any]]:
        """
        Specifically retrieves cloud privilege escalation, metadata theft, and post-exploitation guides
        (e.g., AWS S3/IAM, GCP Metadata, Azure Entra ID, Kubernetes API server).
        """
        query = f"Cloud security penetration testing, IAM privilege escalation, token theft, and persistence for {cloud_provider} {target_service}"
        return self.query_semantic(query, top_k=5, category_filter="pentesting-cloud")


# Global Singleton
hacktricks_vector_rag = HackTricksVectorRAG()
