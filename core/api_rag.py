"""
Dynamic API & Target Specification Vector RAG Engine
Embeds OpenAPI, Swagger, Postman, and GraphQL schemas into dense vector space.
Enables autonomous agents to discover high-risk endpoints, BOLA/BFLA candidates,
stateful request dependency sequences, and unauthenticated administrative routes.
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

logger = logging.getLogger("ai_asset_discovery.core.api_rag")


class ApiVectorRAG:
    """
    Semantic Retrieval Engine for Discovered Target API Specifications.
    Parses OpenAPI 2.0/3.0, Swagger, Postman, and GraphQL introspection schemas,
    indexing all routes, methods, parameter schemas, and authentication requirements.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.vectors_path = Path(vectors_path or "data/api_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/api_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("api", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[APIRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info(f"[*] Initializing FastEmbed ONNX model for API RAG ({self.MODEL_NAME})...")
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded API Vector Index: {len(self.metadata)} endpoints ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed to load cached API vector index: {e}")
                self.vectors = None
                self.metadata = []

    def parse_openapi_spec(self, spec_data: Dict[str, Any], source_url: str = "") -> List[Dict[str, Any]]:
        """
        Extracts semantic endpoint chunks from OpenAPI 2.0 / 3.0 / Swagger specifications.
        """
        endpoints: List[Dict[str, Any]] = []
        paths = spec_data.get("paths", {})
        base_path = spec_data.get("basePath", "")

        for path_str, methods in paths.items():
            full_path = f"{base_path.rstrip('/')}/{path_str.lstrip('/')}"
            for method, details in methods.items():
                if method.lower() not in ("get", "post", "put", "delete", "patch", "options", "head"):
                    continue

                operation_id = details.get("operationId", "")
                summary = details.get("summary", "")
                description = details.get("description", "")
                tags = details.get("tags", [])
                security = details.get("security", [])

                # Extract parameters
                params = details.get("parameters", [])
                param_names = [p.get("name", "") for p in params if "name" in p]
                path_params = [p.get("name", "") for p in params if p.get("in") == "path"]

                # Extract body properties if OpenAPI 3.0
                body_properties = []
                req_body = details.get("requestBody", {})
                content = req_body.get("content", {})
                for ctype, cschema in content.items():
                    schema_obj = cschema.get("schema", {})
                    props = schema_obj.get("properties", {})
                    body_properties.extend(list(props.keys()))

                # Determine risk indicators
                is_bola_candidate = len(path_params) > 0 or any(k in full_path.lower() for k in ("id", "user", "account", "order"))
                is_authenticated = len(security) > 0 or "security" in spec_data
                is_admin = any(k in (full_path + summary + description).lower() for k in ("admin", "manage", "delete", "role", "internal", "config"))

                chunk_text = (
                    f"API Endpoint: {method.upper()} {full_path}\n"
                    f"Operation: {operation_id} (Summary: {summary})\n"
                    f"Description: {description}\n"
                    f"Tags: {', '.join(tags)}\n"
                    f"Parameters: {', '.join(param_names)}\n"
                    f"Path Parameters (BOLA Vectors): {', '.join(path_params)}\n"
                    f"Request Body Schema: {', '.join(body_properties)}\n"
                    f"Authentication Required: {'Yes' if is_authenticated else 'Public/None'}\n"
                    f"High-Risk Admin Function: {'Yes' if is_admin else 'No'}"
                ).strip()

                meta = {
                    "source_url": source_url,
                    "method": method.upper(),
                    "path": full_path,
                    "operation_id": operation_id,
                    "summary": summary,
                    "tags": tags,
                    "path_params": path_params,
                    "body_params": body_properties,
                    "is_authenticated": is_authenticated,
                    "is_bola_candidate": is_bola_candidate,
                    "is_admin": is_admin,
                    "chunk_text": chunk_text,
                }
                endpoints.append(meta)

        return endpoints

    def ingest_spec_file(self, file_path: Path, source_url: str = "") -> int:
        """
        Parses an OpenAPI / Swagger file (JSON or YAML), generates vector embeddings,
        and adds them to the persistent index.
        """
        if not file_path.exists():
            return 0

        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        try:
            spec_data = json.loads(content)
        except Exception:
            import yaml
            spec_data = yaml.safe_load(content)

        endpoints = self.parse_openapi_spec(spec_data, source_url=source_url or str(file_path))
        if not endpoints:
            return 0

        chunks_list = [ep["chunk_text"] for ep in endpoints]
        embeddings_gen = self.model.embed(chunks_list, batch_size=64)
        new_vectors = np.array(list(embeddings_gen), dtype=np.float32)

        # L2 normalize
        norms = np.linalg.norm(new_vectors, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_new = new_vectors / norms

        if self.vectors is not None and len(self.metadata) > 0:
            self.vectors = np.vstack([self.vectors, normalized_new])
            self.metadata.extend(endpoints)
        else:
            self.vectors = normalized_new
            self.metadata = endpoints

        np.save(str(self.vectors_path), self.vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(self.metadata, f, indent=2)

        return len(endpoints)

    def query_semantic(self, query_text: str, top_k: int = 10) -> List[Dict[str, Any]]:
        """
        Dense semantic vector retrieval across all indexed API endpoints.
        """
        if self.vectors is None or len(self.metadata) == 0:
            return []

        query_emb = list(self.model.embed([query_text]))[0].astype(np.float32)
        q_norm = np.linalg.norm(query_emb)
        if q_norm > 0:
            query_emb = query_emb / q_norm

        # Fast-path: Search embedded Qdrant collection if populated
        if self.qdrant and self.qdrant.get_count("api") > 0:
            try:
                hits = self.qdrant.search(
                    collection_name="api",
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
                logger.debug(f"[APIRAG] Qdrant search fallback: {q_err}")

        similarities = self.vectors @ query_emb
        top_indices = np.argsort(-similarities)[:top_k]

        results = []
        for idx in top_indices:
            meta = dict(self.metadata[idx])
            meta["similarity_score"] = round(float(similarities[idx]), 4)
            results.append(meta)

        return results

    def find_bola_candidates(self, top_k: int = 10) -> List[Dict[str, Any]]:
        """
        Discovers prime Broken Object Level Authorization (IDOR / BOLA) endpoint targets.
        """
        query = (
            "Retrieve sensitive user-specific data, profiles, account records, financial transactions, "
            "or documents using a numeric or UUID object identifier parameter in the path or body."
        )
        return self.query_semantic(query, top_k=top_k)

    def find_privilege_escalation_targets(self, top_k: int = 10) -> List[Dict[str, Any]]:
        """
        Discovers Broken Function Level Authorization (BFLA) targets.
        """
        query = (
            "Administrative operations, user role assignments, tenant permissions, system configurations, "
            "password resets, user deletion, or elevated access management."
        )
        return self.query_semantic(query, top_k=top_k)


# Global Singleton
api_vector_rag = ApiVectorRAG()
