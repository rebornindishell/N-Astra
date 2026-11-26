"""
SecLists & DAST Payloads Vector RAG Engine
Embeds multi-class attack vectors from SecLists (SQLi, CMDi, LFI, XSS, SSTI, SSRF, XXE, NoSQLi)
into a dense vector space for sub-2ms context-aware payload retrieval matching
live target parameters, HTTP methods, WAF constraints, and detected technologies.
"""

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
from fastembed import TextEmbedding

from config import config

logger = logging.getLogger("ai_asset_discovery.core.payload_rag")


class PayloadVectorRAG:
    """
    Production Context-Aware Payload Retrieval Engine.
    Enables targeted parameter fuzzing by retrieving the most potent evasion payloads
    from SecLists matching parameter names, application frameworks, and injection classes.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        seclists_dir: Optional[Path] = None,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.seclists_dir = Path(seclists_dir or r"C:\Users\aditya.upadhya\Downloads\SecLists-master\SecLists-master")
        self.vectors_path = Path(vectors_path or "data/payload_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/payload_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("payloads", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[PayloadVectorRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info(f"[*] Initializing FastEmbed ONNX model for Payloads ({self.MODEL_NAME})...")
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded Payload Vector Index: {len(self.metadata)} vectors ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed to load cached payload vector index: {e}")
                self.vectors = None
                self.metadata = []

    def _collect_seclist_sources(self) -> List[Tuple[str, str, str, str, Path]]:
        """
        Dynamically discovers attack vector files across SecLists directory hierarchy.
        Extracts semantic metadata (vuln_type, sub_category, tech_stack, context) directly from
        the directory hierarchy and file nomenclature rather than static catalogs.
        Returns tuples: (vuln_type, sub_category, tech_stack, context, file_path)
        """
        sources: List[Tuple[str, str, str, str, Path]] = []
        if not self.seclists_dir.exists():
            return sources

        search_roots = [
            self.seclists_dir / "Fuzzing",
            self.seclists_dir / "Payloads",
        ]

        known_techs = ["mysql", "mssql", "oracle", "postgres", "linux", "windows", "node", "php", "java", "python", "aws", "docker"]

        for root in search_roots:
            if not root.exists():
                continue
            for fpath in root.rglob("*.txt"):
                if not fpath.is_file():
                    continue
                try:
                    rel = fpath.relative_to(root)
                    parts = [p.lower() for p in rel.parts]
                    stem = fpath.stem.lower()

                    vuln_type = parts[0] if len(parts) > 1 else stem
                    if len(parts) > 2 and parts[0] in ("databases", "payloads"):
                        vuln_type = parts[1]

                    subcat = fpath.parent.name.lower()
                    tech = "generic"
                    for cand in known_techs:
                        if cand in stem or any(cand in p for p in parts):
                            tech = cand
                            break

                    context = "header" if "header" in stem or any("header" in p for p in parts) else ("json" if "json" in stem else "parameter")
                    sources.append((vuln_type, subcat, tech, context, fpath))
                except Exception:
                    continue

        return sources

    def _collect_waf_evasion_sources(self) -> List[Dict[str, Any]]:
        """
        Ingests curated WAF bypass and evasion vector catalogs from data/offensive_knowledge/waf_evasion/.
        Extracts rich metadata (category, notes, tags, vendor, expected_block) into structured payload records.
        """
        waf_records: List[Dict[str, Any]] = []
        waf_dir = Path("data/offensive_knowledge/waf_evasion")
        if not waf_dir.exists() or not waf_dir.is_dir():
            return waf_records

        for fpath in waf_dir.glob("*.json"):
            try:
                with open(fpath, "r", encoding="utf-8") as jf:
                    data = json.load(jf)
                items = data if isinstance(data, list) else data.get("payloads", [])
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    p_val = item.get("payload")
                    if not p_val or len(p_val) > 500:
                        continue
                    cat = item.get("category", fpath.stem.replace("-advanced", "").replace("-evasion", ""))
                    vendor = item.get("vendor", "generic")
                    notes = item.get("notes", "")
                    tags = item.get("tags", [])
                    waf_records.append({
                        "vuln_type": cat,
                        "sub_category": "waf_evasion",
                        "tech_stack": vendor.lower() if vendor else "generic",
                        "context": "waf_bypass",
                        "payload": p_val,
                        "source_file": fpath.name,
                        "notes": notes,
                        "tags": tags,
                        "vendor": vendor,
                    })
            except Exception as e:
                logger.debug(f"[PayloadVectorRAG] Error reading WAF evasion file {fpath}: {e}")
        return waf_records

    def ingest_payloads(self, max_per_file: int = 150, force_reindex: bool = False) -> int:
        """
        Parses SecLists attack vector files, deduplicates, and embeds payload chunks.
        """
        if self.vectors is not None and len(self.metadata) > 0 and not force_reindex:
            logger.info(f"Payload vector index already populated ({len(self.metadata)} payloads). Set force_reindex=True to rebuild.")
            return len(self.metadata)

        print("[*] Dynamically collecting attack vector files from SecLists...")
        sources = self._collect_seclist_sources()
        print(f"[*] Found {len(sources)} payload source files across SecLists!")

        payload_records: List[Dict[str, Any]] = []
        seen_payloads: Set[str] = set()

        # Ingest from SecLists
        for vuln_type, subcat, tech, ctx, fpath in sources:
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]

                # Sample diverse payloads up to max_per_file
                if len(lines) > max_per_file:
                    step = max(1, len(lines) // max_per_file)
                    sampled = lines[::step][:max_per_file]
                else:
                    sampled = lines

                for line in sampled:
                    if line not in seen_payloads and len(line) < 500:
                        seen_payloads.add(line)
                        payload_records.append({
                            "vuln_type": vuln_type,
                            "sub_category": subcat,
                            "tech_stack": tech,
                            "context": ctx,
                            "payload": line,
                            "source_file": fpath.name,
                        })
            except Exception as e:
                logger.debug(f"Skipping {fpath}: {e}")

        # Ingest from WAF evasion catalogs
        waf_sources = self._collect_waf_evasion_sources()
        for rec in waf_sources:
            if rec["payload"] not in seen_payloads:
                seen_payloads.add(rec["payload"])
                payload_records.append(rec)

        print(f"[*] Total unique attack payloads extracted (SecLists + WAFtester): {len(payload_records)}")

        # Construct semantic passage for each payload
        chunks_list: List[str] = []
        for rec in payload_records:
            vendor_str = f"WAF Vendor: {rec.get('vendor')}\n" if rec.get("vendor") and rec.get("vendor") != "generic" else ""
            notes_str = f"Evasion Technique: {rec.get('notes')}\n" if rec.get("notes") else ""
            tags_str = f"Tags: {', '.join(rec.get('tags', []))}\n" if rec.get("tags") else ""
            chunk = (
                f"Attack Class: {rec['vuln_type'].upper()} ({rec['sub_category']})\n"
                f"{vendor_str}"
                f"{notes_str}"
                f"{tags_str}"
                f"Target Technology: {rec['tech_stack']}\n"
                f"Injection Context: {rec['context']}\n"
                f"Exploitation Payload: {rec['payload']}"
            )
            chunks_list.append(chunk)

        print(f"[*] Generating FastEmbed vectors for {len(chunks_list)} payloads...")
        t0 = time.time()
        embeddings_gen = self.model.embed(chunks_list, batch_size=512)
        all_embeddings = list(embeddings_gen)

        vector_matrix = np.array(all_embeddings, dtype=np.float32)

        # L2 normalize
        norms = np.linalg.norm(vector_matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_vectors = vector_matrix / norms

        dur = time.time() - t0
        print(f"[+] Finished payload embedding in {dur:.2f}s ({len(chunks_list)/dur:.1f} payloads/sec)!")

        # Persist vectors and metadata
        np.save(str(self.vectors_path), normalized_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(payload_records, f, indent=2)

        self.vectors = normalized_vectors
        self.metadata = payload_records

        file_size_mb = self.vectors_path.stat().st_size / (1024 * 1024)
        print(f"[+] Persisted payload vector matrix to {self.vectors_path} ({file_size_mb:.2f} MB, shape: {self.vectors.shape})")
        print(f"[+] Persisted payload metadata catalog to {self.metadata_path} ({len(payload_records)} records)")
        return len(payload_records)

    def query_semantic(
        self,
        query_text: str,
        top_k: int = 15,
        vuln_type_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Sub-2ms semantic retrieval across all indexed SecLists payloads.
        """
        if self.vectors is None or len(self.metadata) == 0:
            self.ingest_payloads(force_reindex=False)

        if self.vectors is None or len(self.metadata) == 0:
            return []

        query_emb = list(self.model.embed([query_text]))[0].astype(np.float32)
        q_norm = np.linalg.norm(query_emb)
        if q_norm > 0:
            query_emb = query_emb / q_norm

        # Fast-path: Search embedded Qdrant collection if populated
        if self.qdrant and self.qdrant.get_count("payloads") > 0:
            try:
                hits = self.qdrant.search(
                    collection_name="payloads",
                    query_vector=query_emb.tolist(),
                    top_k=top_k * 2,
                    min_score=0.20,
                )
                if hits:
                    results: List[Dict[str, Any]] = []
                    for h in hits:
                        if vuln_type_filter and h.get("vuln_type") != vuln_type_filter.lower():
                            continue
                        item = dict(h)
                        item["similarity_score"] = round(float(h.get("score", 0.0)), 4)
                        results.append(item)
                        if len(results) >= top_k:
                            break
                    if results:
                        return results
            except Exception as q_err:
                logger.debug(f"[PayloadVectorRAG] Qdrant search fallback: {q_err}")

        similarities = self.vectors @ query_emb
        top_indices = np.argsort(-similarities)

        results: List[Dict[str, Any]] = []
        for idx in top_indices:
            meta = self.metadata[idx]
            if vuln_type_filter and meta.get("vuln_type") != vuln_type_filter.lower():
                continue
            item = dict(meta)
            item["similarity_score"] = round(float(similarities[idx]), 4)
            results.append(item)
            if len(results) >= top_k:
                break

        return results

    def get_targeted_payloads(
        self,
        vuln_type: str,
        parameter_name: str,
        tech_stack: Optional[str] = None,
        context: Optional[str] = None,
        limit: int = 10,
    ) -> List[str]:
        """
        High-level DAST fuzzing interface:
        Generates optimal injection payloads tailored for a parameter and tech stack.
        """
        tech = tech_stack or "Linux PHP Apache"
        ctx = context or "query_parameter"

        query = (
            f"Vulnerability Class: {vuln_type}\n"
            f"Injection Parameter: {parameter_name}\n"
            f"Target Environment: {tech}\n"
            f"Injection Context: {ctx}\n"
            f"Objective: High-probability exploit payload bypassing filters and executing payload."
        )

        hits = self.query_semantic(query, top_k=limit * 2, vuln_type_filter=vuln_type)
        payloads = [h["payload"] for h in hits]
        return payloads[:limit]


# Global Singleton
payload_vector_rag = PayloadVectorRAG()
