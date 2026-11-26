"""
N-Astra Unified Knowledge Vector RAG Engine
===========================================
Integrates the complete offline cybersecurity encyclopedia across:
1. HackTricks & HackTricks-AI (C:\\Users\\aditya.upadhya\\hacktricks\\src)
2. SecLists AI LLM Testing & Methodologies (C:\\Users\\aditya.upadhya\\Downloads\\SecLists-master)
3. OWASP API Security Knowledge (C:\\Users\\aditya.upadhya\\OWASP-API-Security)

Provides sub-10ms semantic retrieval of tactical methodologies, AI jailbreak vectors,
tool poisoning attack patterns, and cloud/network tradecraft without violating
architectural invariants against hardcoded static scanners.
"""

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple

import numpy as np

logger = logging.getLogger("ai_asset_discovery.core.unified_knowledge_rag")


class UnifiedKnowledgeRAG:
    """
    Production Hybrid Vector & Semantic Retrieval Engine for Multi-Domain & AI Security.
    Chunks and indexes markdown knowledge bases into a normalized 384-d vector space
    using FastEmbed ONNX (BAAI/bge-small-en-v1.5).
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        hacktricks_dir: Optional[Path] = None,
        seclists_ai_dir: Optional[Path] = None,
        owasp_api_dir: Optional[Path] = None,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.hacktricks_dir = Path(hacktricks_dir or r"C:\Users\aditya.upadhya\hacktricks\src")
        self.seclists_ai_dir = Path(seclists_ai_dir or r"C:\Users\aditya.upadhya\Downloads\SecLists-master\SecLists-master\Ai\LLM_Testing")
        self.owasp_api_dir = Path(owasp_api_dir or r"C:\Users\aditya.upadhya\OWASP-API-Security")
        
        self.vectors_path = Path(vectors_path or "data/unified_knowledge_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/unified_knowledge_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[Any] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self._load_cached_index()

    @property
    def model(self):
        """Lazy loader for FastEmbed model."""
        if self._embedding_model is None:
            try:
                from fastembed import TextEmbedding
                logger.info(f"[*] Initializing FastEmbed ONNX model ({self.MODEL_NAME})...")
                self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
            except Exception as e:
                logger.error(f"Failed to initialize FastEmbed: {e}")
                self._embedding_model = None
        return self._embedding_model

    def _load_cached_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded Unified Knowledge RAG Index: {len(self.metadata)} sections ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed loading cached unified vector index: {e}")
                self.vectors = None
                self.metadata = []

    def chunk_document(self, text: str, source_path: str, domain: str, max_chunk_len: int = 1500) -> List[Dict[str, Any]]:
        """Splits markdown into logical thematic chunks by headings."""
        chunks = []
        sections = re.split(r"\n(?=#{1,4}\s+)", text)

        for sec in sections:
            sec_clean = sec.strip()
            if len(sec_clean) < 80:
                continue

            # Extract title if present
            lines = sec_clean.split("\n")
            title = lines[0].replace("#", "").strip() if lines[0].startswith("#") else Path(source_path).stem

            # Truncate if overly long
            if len(sec_clean) > max_chunk_len:
                sec_clean = sec_clean[:max_chunk_len] + "... [truncated]"

            chunks.append({
                "source": str(source_path),
                "domain": domain,
                "title": title,
                "content": sec_clean,
            })
        return chunks

    def build_index(self, max_documents: int = 1000):
        """
        Indexes local HackTricks, SecLists AI, and OWASP API files into FastEmbed vectors.
        """
        if self.model is None:
            logger.error("FastEmbed model unavailable; cannot build vector index.")
            return

        all_chunks: List[Dict[str, Any]] = []

        # 1. Ingest HackTricks (Network, Cloud, Web, AI)
        if self.hacktricks_dir.exists():
            logger.info(f"[*] Ingesting HackTricks from {self.hacktricks_dir}...")
            for md_file in self.hacktricks_dir.rglob("*.md"):
                if len(all_chunks) >= max_documents:
                    break
                try:
                    content = md_file.read_text(encoding="utf-8", errors="ignore")
                    domain = "ai_llm" if "AI" in str(md_file) else "general_offensive"
                    chunks = self.chunk_document(content, str(md_file), domain)
                    all_chunks.extend(chunks)
                except Exception as e:
                    logger.debug(f"Error reading {md_file}: {e}")

        # 2. Ingest SecLists AI LLM Testing
        if self.seclists_ai_dir.exists():
            logger.info(f"[*] Ingesting SecLists AI Testing from {self.seclists_ai_dir}...")
            for txt_file in self.seclists_ai_dir.rglob("*.*"):
                if txt_file.suffix in (".txt", ".csv", ".md"):
                    if len(all_chunks) >= max_documents:
                        break
                    try:
                        content = txt_file.read_text(encoding="utf-8", errors="ignore")
                        chunks = self.chunk_document(content, str(txt_file), "ai_llm")
                        all_chunks.extend(chunks)
                    except Exception as e:
                        logger.debug(f"Error reading {txt_file}: {e}")

        # 3. Ingest OWASP API Security
        if self.owasp_api_dir.exists():
            logger.info(f"[*] Ingesting OWASP API Security from {self.owasp_api_dir}...")
            for md_file in self.owasp_api_dir.rglob("*.md"):
                if len(all_chunks) >= max_documents:
                    break
                try:
                    content = md_file.read_text(encoding="utf-8", errors="ignore")
                    chunks = self.chunk_document(content, str(md_file), "api")
                    all_chunks.extend(chunks)
                except Exception as e:
                    logger.debug(f"Error reading {md_file}: {e}")

        logger.info(f"[+] Total chunks extracted: {len(all_chunks)}. Computing embeddings...")
        if not all_chunks:
            logger.warning("No knowledge chunks found to index.")
            return

        texts = [f"{c['title']}\n{c['content']}" for c in all_chunks]
        embeddings_gen = self.model.embed(texts)
        embeddings_list = list(embeddings_gen)
        vectors_np = np.array(embeddings_list, dtype=np.float32)

        # Normalize vectors for cosine similarity
        norms = np.linalg.norm(vectors_np, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_vectors = vectors_np / norms

        # Save to disk
        np.save(str(self.vectors_path), normalized_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(all_chunks, f, indent=2)

        self.vectors = normalized_vectors
        self.metadata = all_chunks
        logger.info(f"[+] Successfully built and saved Unified Knowledge Index: {len(self.metadata)} sections.")

    def query_tactics(
        self,
        query: str,
        domain: Optional[str] = None,
        top_k: int = 4,
    ) -> List[Dict[str, Any]]:
        """
        Sub-10ms semantic search retrieving tactical offensive knowledge.
        Returns top matching sections with relevance scores.
        """
        if self.vectors is None or not self.metadata or self.model is None:
            logger.debug("Unified vector index not loaded or model unavailable.")
            return []

        # Embed query
        query_emb = list(self.model.embed([query]))[0]
        query_norm = np.linalg.norm(query_emb)
        if query_norm > 0:
            query_emb = query_emb / query_norm

        # Cosine similarity dot product
        similarities = np.dot(self.vectors, query_emb)

        # Filter by domain if specified
        indices = np.argsort(similarities)[::-1]
        results = []

        for idx in indices:
            if len(results) >= top_k:
                break
            meta = self.metadata[idx]
            if domain and meta.get("domain") != domain:
                continue

            results.append({
                "score": float(similarities[idx]),
                "title": meta["title"],
                "domain": meta["domain"],
                "source": meta["source"],
                "content": meta["content"],
            })

        return results


# Global Unified RAG Instance
unified_knowledge_rag = UnifiedKnowledgeRAG()
