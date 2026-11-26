"""
Tri-Store RAG Retrieval Engine (Phase 2).

Provides high-precision semantic and boolean-constrained offensive intelligence retrieval
across the 3 segregated stores:
1. Payloads Store (clean_payloads.json & clean_payloads_vectors.npy):
   - Strict dialect filtering (e.g. dialect="sqlite" mathematically excludes BigQuery, MySQL, MSSQL).
   - Evasion tag matching ("no-spaces", "inline-comment", "waf-evasion", "boolean-based").
2. Playbooks Store (clean_playbooks.json & clean_playbooks_vectors.npy):
   - Tactical pentesting methodology, parser differential guides, and exploitation workflows.
   - 100% free of tables of contents, summaries, and link lists.
3. Empirical PoC Store (clean_empirical_pocs.json & clean_empirical_pocs_vectors.npy):
   - Real-world bug bounty writeups with verified reproduction steps and code snippets.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
from fastembed import TextEmbedding

logger = logging.getLogger("ai_asset_discovery.core.tri_store_rag")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


class TriStoreRAG:
    """
    Unified high-precision retrieval engine for N-Astra offensive reasoning.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = Path(data_dir or DATA_DIR)

        # 1. Payloads Store
        self.payloads_meta_path = self.data_dir / "clean_payloads.json"
        self.payloads_vec_path = self.data_dir / "clean_payloads_vectors.npy"
        self.payloads_meta: List[Dict[str, Any]] = []
        self.payloads_vectors: Optional[np.ndarray] = None

        # 2. Playbooks Store
        self.playbooks_meta_path = self.data_dir / "clean_playbooks.json"
        self.playbooks_vec_path = self.data_dir / "clean_playbooks_vectors.npy"
        self.playbooks_meta: List[Dict[str, Any]] = []
        self.playbooks_vectors: Optional[np.ndarray] = None

        # 3. Empirical PoC Store
        self.empirical_meta_path = self.data_dir / "clean_empirical_pocs.json"
        self.empirical_vec_path = self.data_dir / "clean_empirical_pocs_vectors.npy"
        self.empirical_meta: List[Dict[str, Any]] = []
        self.empirical_vectors: Optional[np.ndarray] = None

        self._embedding_model: Optional[TextEmbedding] = None
        self._load_stores()

    @property
    def embedding_model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info("Initializing FastEmbed (%s) ONNX model for TriStoreRAG...", self.MODEL_NAME)
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_stores(self) -> None:
        """Loads metadata catalogs and vector matrices for all available stores."""
        # Load Payloads
        if self.payloads_meta_path.exists() and self.payloads_vec_path.exists():
            try:
                with open(self.payloads_meta_path, "r", encoding="utf-8") as f:
                    self.payloads_meta = json.load(f)
                self.payloads_vectors = np.load(str(self.payloads_vec_path))
                logger.info(f"[TriStoreRAG] Loaded {len(self.payloads_meta)} payloads ({self.payloads_vectors.shape})")
            except Exception as e:
                logger.debug(f"[TriStoreRAG] Error loading payloads store: {e}")

        # Load Playbooks
        if self.playbooks_meta_path.exists() and self.playbooks_vec_path.exists():
            try:
                with open(self.playbooks_meta_path, "r", encoding="utf-8") as f:
                    self.playbooks_meta = json.load(f)
                self.playbooks_vectors = np.load(str(self.playbooks_vec_path))
                logger.info(f"[TriStoreRAG] Loaded {len(self.playbooks_meta)} playbooks ({self.playbooks_vectors.shape})")
            except Exception as e:
                logger.debug(f"[TriStoreRAG] Error loading playbooks store: {e}")

        # Load Empirical PoCs
        if self.empirical_meta_path.exists() and self.empirical_vec_path.exists():
            try:
                with open(self.empirical_meta_path, "r", encoding="utf-8") as f:
                    self.empirical_meta = json.load(f)
                self.empirical_vectors = np.load(str(self.empirical_vec_path))
                logger.info(f"[TriStoreRAG] Loaded {len(self.empirical_meta)} bounty PoCs ({self.empirical_vectors.shape})")
            except Exception as e:
                logger.debug(f"[TriStoreRAG] Error loading empirical store: {e}")

    def refresh(self) -> None:
        """Reloads indices from disk."""
        self._load_stores()

    # =========================================================================
    # 1. PAYLOAD RETRIEVAL WITH STRICT METADATA PRE-FILTERING
    # =========================================================================
    def search_payloads(
        self,
        query: str,
        category: Optional[str] = None,
        dialect: Optional[str] = None,
        context: Optional[str] = None,
        evasion_tag: Optional[str] = None,
        top_k: int = 5,
        min_similarity: float = 0.30,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves atomic attack payloads with strict dialect enforcement.
        If dialect='sqlite', non-matching dialects (e.g. bigquery, mssql, mysql)
        are strictly excluded before vector ranking.
        """
        if self.payloads_vectors is None or not self.payloads_meta:
            self._load_stores()
            if self.payloads_vectors is None or not self.payloads_meta:
                return []

        # 1. Build Query Vector
        q_emb = list(self.embedding_model.embed([query]))[0].astype(np.float32)
        q_norm = np.linalg.norm(q_emb)
        if q_norm > 0:
            q_emb = q_emb / q_norm

        # 2. Vector Cosine Similarity
        scores = self.payloads_vectors @ q_emb

        # 3. Strict Boolean Pre-Filter Mask
        cat_lower = category.lower() if category else None
        d_lower = dialect.lower() if dialect else None
        tag_lower = evasion_tag.lower() if evasion_tag else None

        allowed_dialects: Optional[Set[str]] = None
        if d_lower:
            allowed_dialects = {d_lower, "generic"}
            if d_lower in ("postgres", "postgresql"):
                allowed_dialects.update(["postgres", "postgresql"])
            if d_lower in ("mssql", "sqlserver"):
                allowed_dialects.update(["mssql", "sqlserver"])

        ranked_indices = np.argsort(-scores)
        results: List[Dict[str, Any]] = []

        for idx in ranked_indices:
            score = float(scores[idx])
            if score < min_similarity:
                break

            meta = self.payloads_meta[idx]

            # Enforce category filter
            if cat_lower and meta.get("category", "").lower() != cat_lower:
                continue

            # Invariant: Strict Dialect Isolation
            # If the user asks for SQLite, BigQuery or MySQL MUST NOT be returned!
            if allowed_dialects:
                rec_d = meta.get("dialect", "generic").lower()
                if rec_d not in allowed_dialects:
                    continue
                # Clean dialect mismatches mislabeled as "generic" in raw source files
                if d_lower == "sqlite":
                    p_low = meta.get("payload", "").lower()
                    if any(my in p_low for my in ("extractvalue", "updatexml", "benchmark(", "sleep(", "elt(", "waitfor delay", "pg_sleep", "@@version", "sysdatabases")):
                        continue

            # Context filter
            if context and meta.get("context") and meta.get("context") != context:
                continue

            # Evasion tag boosting/filtering
            rec_tags = [t.lower() for t in meta.get("evasion_tags", [])]
            if tag_lower:
                if tag_lower in rec_tags:
                    score = min(1.0, score * 1.25)
                else:
                    # Still consider if similarity is high, but without boost
                    pass

            item = dict(meta)
            item["similarity_score"] = round(score, 4)
            results.append(item)
            if len(results) >= top_k:
                break

        return results

    # =========================================================================
    # 2. PLAYBOOK RETRIEVAL (METHODOLOGY & PARSER DIFFERENTIALS)
    # =========================================================================
    def search_playbooks(
        self,
        query: str,
        category: Optional[str] = None,
        dialect: Optional[str] = None,
        top_k: int = 3,
        min_similarity: float = 0.35,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves step-by-step pentesting methodologies and parser differential insights.
        Guaranteed zero tables of contents, summaries, or dead anchor links.
        """
        if self.playbooks_vectors is None or not self.playbooks_meta:
            self._load_stores()
            if self.playbooks_vectors is None or not self.playbooks_meta:
                return []

        q_emb = list(self.embedding_model.embed([query]))[0].astype(np.float32)
        q_norm = np.linalg.norm(q_emb)
        if q_norm > 0:
            q_emb = q_emb / q_norm

        scores = self.playbooks_vectors @ q_emb
        cat_lower = category.lower() if category else None
        d_lower = dialect.lower() if dialect else None

        ranked_indices = np.argsort(-scores)
        results: List[Dict[str, Any]] = []

        for idx in ranked_indices:
            score = float(scores[idx])
            if score < min_similarity:
                break

            meta = self.playbooks_meta[idx]
            if cat_lower and cat_lower not in meta.get("category", "").lower():
                continue

            if d_lower:
                rec_d = meta.get("dialect", "generic").lower()
                if rec_d != "generic" and rec_d != d_lower:
                    continue

            item = dict(meta)
            item["similarity_score"] = round(score, 4)
            results.append(item)
            if len(results) >= top_k:
                break

        return results

    # =========================================================================
    # 3. EMPIRICAL POC RETRIEVAL (REAL BUG BOUNTY WRITEUPS)
    # =========================================================================
    def search_empirical_pocs(
        self,
        query: str,
        category: Optional[str] = None,
        top_k: int = 3,
        min_similarity: float = 0.35,
    ) -> List[Dict[str, Any]]:
        """
        Retrieves concrete bug bounty disclosures with actual parameters, chains, and PoCs.
        """
        if self.empirical_vectors is None or not self.empirical_meta:
            self._load_stores()
            if self.empirical_vectors is None or not self.empirical_meta:
                return []

        q_emb = list(self.embedding_model.embed([query]))[0].astype(np.float32)
        q_norm = np.linalg.norm(q_emb)
        if q_norm > 0:
            q_emb = q_emb / q_norm

        scores = self.empirical_vectors @ q_emb
        cat_lower = category.lower() if category else None

        ranked_indices = np.argsort(-scores)
        results: List[Dict[str, Any]] = []

        for idx in ranked_indices:
            score = float(scores[idx])
            if score < min_similarity:
                break

            meta = self.empirical_meta[idx]
            if cat_lower:
                meta_cat = meta.get("category", "").lower()
                meta_title = meta.get("title", "").lower()
                meta_content = meta.get("content", "").lower()
                
                # Category aliases normalization (e.g. sqli -> sql, xss -> cross-site)
                category_aliases = [cat_lower]
                if cat_lower in ("sqli", "sql_injection"):
                    category_aliases.extend(["sql", "sqli", "injection", "database"])
                elif cat_lower in ("xss", "cross_site_scripting"):
                    category_aliases.extend(["xss", "cross-site", "script"])
                elif cat_lower in ("ssrf", "server_side_request_forgery"):
                    category_aliases.extend(["ssrf", "request forgery", "metadata"])
                elif cat_lower in ("idor", "bola", "access_control"):
                    category_aliases.extend(["idor", "bola", "authorization", "access control", "tenant"])

                matches_cat = any(k in meta_cat or k in meta_title or k in meta_content for k in category_aliases)
                if not matches_cat and meta_cat not in ("payload", "bypass"):
                    continue

            item = dict(meta)
            item["similarity_score"] = round(score, 4)
            results.append(item)
            if len(results) >= top_k:
                break

        return results


# Global Singleton
tri_store_rag = TriStoreRAG()
