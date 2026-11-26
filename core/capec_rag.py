"""
MITRE CAPEC & CWE Vector RAG Engine
Embeds the official MITRE CAPEC Attack Patterns, execution flows, prerequisites,
and CWE weakness mappings into a dense vector space for semantic exploit chaining
and multi-hop attack path synthesis in AttackPathChainingEngine.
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

logger = logging.getLogger("ai_asset_discovery.core.capec_rag")


class CapecVectorRAG:
    """
    Semantic Retrieval Engine for MITRE CAPEC Attack Patterns.
    Enables autonomous attack graph chaining by linking atomic findings (CWEs, CVEs, technologies)
    to real-world multi-stage adversary techniques.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        stix_path: Optional[Path] = None,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.stix_path = Path(stix_path or "data/stix-capec.json")
        self.vectors_path = Path(vectors_path or "data/capec_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/capec_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("capec", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[CapecVectorRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info(f"[*] Initializing FastEmbed ONNX model for CAPEC ({self.MODEL_NAME})...")
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded CAPEC Vector Index: {len(self.metadata)} patterns ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed to load cached CAPEC vector index: {e}")
                self.vectors = None
                self.metadata = []

    def ingest_capec(self, force_reindex: bool = False) -> int:
        """
        Parses stix-capec.json and embeds all attack patterns into a normalized vector space.
        """
        if self.vectors is not None and len(self.metadata) > 0 and not force_reindex:
            logger.info(f"CAPEC Vector index already populated ({len(self.metadata)} patterns). Set force_reindex=True to rebuild.")
            return len(self.metadata)

        if not self.stix_path.is_file():
            raise FileNotFoundError(f"STIX CAPEC dataset not found at {self.stix_path}")

        print(f"[*] Loading STIX CAPEC data from {self.stix_path}...")
        with open(self.stix_path, "r", encoding="utf-8") as f:
            stix_data = json.load(f)

        objects = stix_data.get("objects", [])
        patterns = [obj for obj in objects if obj.get("type") == "attack-pattern"]
        print(f"[*] Parsing {len(patterns)} MITRE CAPEC Attack Patterns...")

        metadata_list: List[Dict[str, Any]] = []
        chunks_list: List[str] = []

        for p in patterns:
            name = p.get("name", "Unknown Pattern")
            desc = p.get("description", "")
            refs = p.get("external_references", [])

            capec_id = ""
            cwes = []
            mitre_attacks = []
            for r in refs:
                src = r.get("source_name", "").lower()
                ext_id = r.get("external_id", "")
                if src == "capec" and not capec_id:
                    capec_id = ext_id
                elif "cwe" in src:
                    cwes.append(ext_id)
                elif "attack" in src:
                    mitre_attacks.append(ext_id)

            # Execution flow and prerequisites from x_capec fields
            prereqs = p.get("x_capec_prerequisites", [])
            if isinstance(prereqs, list):
                prereqs_text = " ".join(prereqs)
            else:
                prereqs_text = str(prereqs)

            consequences = p.get("x_capec_consequences", {})
            consequences_text = str(consequences) if consequences else ""

            likelihood = p.get("x_capec_likelihood_of_attack", "")
            typical_severity = p.get("x_capec_typical_severity", "")

            # Construct rich semantic passage
            chunk_text = (
                f"Attack Pattern: {name} (ID: {capec_id})\n"
                f"Description: {desc}\n"
                f"Prerequisites: {prereqs_text}\n"
                f"Consequences: {consequences_text}\n"
                f"Related CWE Weaknesses: {', '.join(cwes)}\n"
                f"Related ATT&CK Techniques: {', '.join(mitre_attacks)}\n"
                f"Typical Severity: {typical_severity} Likelihood: {likelihood}"
            ).strip()

            meta = {
                "capec_id": capec_id,
                "name": name,
                "description": desc,
                "cwes": cwes,
                "mitre_attacks": mitre_attacks,
                "severity": typical_severity,
                "likelihood": likelihood,
                "prerequisites": prereqs_text,
                "url": f"https://capec.mitre.org/data/definitions/{capec_id.replace('CAPEC-', '')}.html" if capec_id else "",
            }

            metadata_list.append(meta)
            chunks_list.append(chunk_text)

        print(f"[*] Embedding {len(chunks_list)} CAPEC attack pattern chunks with FastEmbed ({self.MODEL_NAME})...")
        t0 = time.time()
        embeddings_gen = self.model.embed(chunks_list, batch_size=256)
        all_embeddings = list(embeddings_gen)

        vector_matrix = np.array(all_embeddings, dtype=np.float32)

        # L2-normalize vectors for instant dot-product cosine similarity
        norms = np.linalg.norm(vector_matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_vectors = vector_matrix / norms

        dur = time.time() - t0
        print(f"[+] Finished CAPEC embedding in {dur:.2f}s ({len(chunks_list)/dur:.1f} patterns/sec)!")

        # Persist vectors and metadata
        np.save(str(self.vectors_path), normalized_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata_list, f, indent=2)

        self.vectors = normalized_vectors
        self.metadata = metadata_list

        file_size_mb = self.vectors_path.stat().st_size / (1024 * 1024)
        print(f"[+] Persisted CAPEC vector matrix to {self.vectors_path} ({file_size_mb:.2f} MB, shape: {self.vectors.shape})")
        print(f"[+] Persisted CAPEC metadata catalog to {self.metadata_path} ({len(metadata_list)} records)")
        return len(metadata_list)

    def query_semantic(self, query_text: str, top_k: int = 10) -> List[Dict[str, Any]]:
        """
        Sub-millisecond semantic search across all MITRE CAPEC attack patterns.
        """
        if self.vectors is None or len(self.metadata) == 0:
            self.ingest_capec(force_reindex=False)

        if self.vectors is None or len(self.metadata) == 0:
            return []

        query_emb = list(self.model.embed([query_text]))[0].astype(np.float32)
        q_norm = np.linalg.norm(query_emb)
        if q_norm > 0:
            query_emb = query_emb / q_norm

        # Fast-path: Search embedded Qdrant collection if populated
        if self.qdrant and self.qdrant.get_count("capec") > 0:
            try:
                hits = self.qdrant.search(
                    collection_name="capec",
                    query_vector=query_emb.tolist(),
                    top_k=top_k,
                    min_score=0.20,
                )
                if hits:
                    results = []
                    for h in hits:
                        item = dict(h)
                        item["similarity_score"] = round(float(h.get("score", 0.0)), 4)
                        results.append(item)
                    return results
            except Exception as q_err:
                logger.debug(f"[CapecVectorRAG] Qdrant search fallback: {q_err}")

        similarities = self.vectors @ query_emb
        top_indices = np.argsort(-similarities)[:top_k]

        results = []
        for idx in top_indices:
            meta = dict(self.metadata[idx])
            meta["similarity_score"] = round(float(similarities[idx]), 4)
            results.append(meta)

        return results

    def match_chain_for_findings(
        self,
        finding_names: List[str],
        cwes: Optional[List[str]] = None,
        technologies: Optional[List[str]] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Correlates multiple atomic findings and weaknesses to discover valid adversary attack chains.
        """
        findings_str = ", ".join(finding_names)
        cwes_str = ", ".join(cwes) if cwes else "None"
        tech_str = ", ".join(technologies) if technologies else "Web Architecture"

        query = (
            f"Adversary Multi-Step Attack Chaining and Exploit Escalation:\n"
            f"Observed Atomic Findings: {findings_str}\n"
            f"CWE Weaknesses: {cwes_str}\n"
            f"Target Technologies: {tech_str}\n"
            f"Objective: Identify compound attack patterns, privilege escalation paths, "
            f"account takeover sequences, and lateral movement tactics that combine these findings."
        )

        return self.query_semantic(query, top_k=top_k)


# Global Singleton
capec_vector_rag = CapecVectorRAG()
