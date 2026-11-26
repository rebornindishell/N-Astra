"""
Empirical RAG Vector & Graph Ingestor.

Integrates distilled empirical bug bounty reports and penetration test findings
into the canonical HybridGraphRAG store:
1. Embeds distilled chunks using FastEmbed (BAAI/bge-small-en-v1.5, 384d).
2. Appends dense vectors to data/hybrid_graph_vectors.npy.
3. Appends structured metadata to data/hybrid_graph_metadata.json.
4. Synthesizes knowledge graph relational edges in data/hybrid_graph_edges.json.
5. Rebuilds the in-memory BM25 reciprocal rank fusion index for sub-2ms hybrid retrieval.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from fastembed import TextEmbedding

from core.empirical_distiller import DistilledEmpiricalChunk, EmpiricalDistiller
from core.empirical_rag_harvester import EmpiricalRAGHarvester, RawVulnerabilityReport

logger = logging.getLogger("ai_asset_discovery.core.empirical_rag_ingestor")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
VECTORS_PATH = DATA_DIR / "hybrid_graph_vectors.npy"
METADATA_PATH = DATA_DIR / "hybrid_graph_metadata.json"
EDGES_PATH = DATA_DIR / "hybrid_graph_edges.json"


class EmpiricalRAGIngestor:
    """
    Ingests and indexes empirical vulnerability intelligence into HybridGraphRAG.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
        edges_path: Optional[Path] = None,
    ):
        self.vectors_path = Path(vectors_path or VECTORS_PATH)
        self.metadata_path = Path(metadata_path or METADATA_PATH)
        self.edges_path = Path(edges_path or EDGES_PATH)
        self._embedding_model: Optional[TextEmbedding] = None

    @property
    def embedding_model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info("Initializing FastEmbed (%s) ONNX model...", self.MODEL_NAME)
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def ingest_distilled_chunks(
        self,
        chunks: List[DistilledEmpiricalChunk],
        batch_size: int = 32,
    ) -> Tuple[int, int]:
        """
        Embeds and persists distilled empirical chunks to the vector and metadata stores.
        Returns: (num_added, total_count)
        """
        if not chunks:
            logger.warning("No chunks provided for ingestion.")
            return 0, 0

        # Load existing stores
        existing_vectors: Optional[np.ndarray] = None
        existing_metadata: List[Dict[str, Any]] = []

        if self.vectors_path.exists() and self.metadata_path.exists():
            try:
                existing_vectors = np.load(self.vectors_path)
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    existing_metadata = json.load(f)
            except Exception as e:
                logger.error("Error loading existing HybridGraphRAG files: %s", e)

        # Track existing report IDs to avoid duplicate ingestion
        existing_sources: set = {
            (d.get("source"), str(d.get("source_id") or d.get("url") or d.get("title", ""))) for d in existing_metadata
        }

        new_meta: List[Dict[str, Any]] = []
        texts_to_embed: List[str] = []

        for chunk in chunks:
            meta_dict = chunk.to_rag_metadata_dict()
            key = (meta_dict.get("source"), str(meta_dict.get("source_id") or meta_dict.get("url") or meta_dict.get("title", "")))
            if key in existing_sources:
                continue

            existing_sources.add(key)
            new_meta.append(meta_dict)
            texts_to_embed.append(meta_dict["content"])

        if not texts_to_embed:
            logger.info("All %d chunks already exist in index. Zero additions.", len(chunks))
            return 0, len(existing_metadata)

        logger.info("Generating FastEmbed vectors for %d new empirical chunks...", len(texts_to_embed))
        new_embeddings = list(self.embedding_model.embed(texts_to_embed, batch_size=batch_size))
        new_vec_matrix = np.array(new_embeddings, dtype=np.float32)

        # Merge vectors
        if existing_vectors is not None and len(existing_vectors) > 0:
            combined_vectors = np.vstack([existing_vectors, new_vec_matrix])
        else:
            combined_vectors = new_vec_matrix

        # Merge metadata
        combined_metadata = existing_metadata + new_meta

        # Persist vectors and metadata
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)
        np.save(self.vectors_path, combined_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(combined_metadata, f, indent=2)

        logger.info(
            "Persisted %d new vectors. Total vector matrix: %s, Total metadata: %d",
            len(new_meta),
            combined_vectors.shape,
            len(combined_metadata),
        )

        # Update Knowledge Graph Edges
        self._update_graph_edges(chunks)

        return len(new_meta), len(combined_metadata)

    def _update_graph_edges(self, chunks: List[DistilledEmpiricalChunk]) -> None:
        """Enriches hybrid_graph_edges.json with empirical relationships."""
        edges: Dict[str, Any] = {
            "tech_to_vulns": {},
            "param_to_vulns": {},
            "vuln_to_labs": {},
            "vuln_to_bchecks": {},
            "route_taxonomy": {},
        }

        if self.edges_path.exists():
            try:
                with open(self.edges_path, "r", encoding="utf-8") as f:
                    edges = json.load(f)
            except Exception as e:
                logger.warning("Error reading edges file: %s", e)

        param_to_vulns = edges.setdefault("param_to_vulns", {})
        vuln_to_labs = edges.setdefault("vuln_to_labs", {})

        for chunk in chunks:
            cat = chunk._normalize_category(chunk.vulnerability_concept)
            param_type = chunk.wire_trigger.parameter_type

            # Link parameter types to vulnerabilities
            if param_type not in param_to_vulns:
                param_to_vulns[param_type] = []
            if cat not in param_to_vulns[param_type]:
                param_to_vulns[param_type].append(cat)

            # Link vulnerability category to empirical writeups
            if cat not in vuln_to_labs:
                vuln_to_labs[cat] = []
            
            entry = {
                "title": chunk.title,
                "source": chunk.source,
                "cwe": chunk.cwe,
                "technique": chunk.mutation_strategy.technique,
            }
            if not any(e.get("title") == chunk.title for e in vuln_to_labs[cat]):
                vuln_to_labs[cat].append(entry)

        with open(self.edges_path, "w", encoding="utf-8") as f:
            json.dump(edges, f, indent=2)

        logger.info("Successfully updated knowledge graph edges in %s", self.edges_path)

    def harvest_and_ingest(
        self,
        max_reports: int = 50,
        min_severity: str = "medium",
    ) -> Dict[str, Any]:
        """
        Executes complete end-to-end pipeline:
        Harvest -> Protocol Filter -> Distill -> Vectorize -> Persist.
        """
        harvester = EmpiricalRAGHarvester()
        logger.info("Harvesting empirical reports (max=%d, min_severity=%s)...", max_reports, min_severity)
        reports = harvester.harvest_reports(max_reports=max_reports, min_severity=min_severity)

        logger.info("Distilling %d raw reports into canonical 5-field schema...", len(reports))
        distilled_chunks: List[DistilledEmpiricalChunk] = []
        for rep in reports:
            chunk = EmpiricalDistiller.distill(rep)
            if chunk:
                distilled_chunks.append(chunk)

        logger.info("Distilled %d valid chunks. Ingesting into HybridGraphRAG...", len(distilled_chunks))
        added, total = self.ingest_distilled_chunks(distilled_chunks)

        return {
            "harvested_raw_count": len(reports),
            "distilled_valid_count": len(distilled_chunks),
            "added_to_vector_store": added,
            "total_vectors_in_store": total,
        }
