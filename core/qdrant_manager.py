"""
Embedded Qdrant Vector & Semantic Knowledge Manager
===================================================
Provides zero-dependency in-process vector storage, incremental indexing,
and composite metadata filtering over offensive security knowledge vectors.
Supports multi-collection isolation across knowledge bases (hybrid_graph,
hacktricks, payloads, nuclei, capec, api) and in-memory test isolation.
"""

import atexit
import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional, Union

import numpy as np
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    VectorParams,
    PointStruct,
    Filter,
    FieldCondition,
    MatchValue,
    MatchText,
)

logger = logging.getLogger("ai_asset_discovery.core.qdrant_manager")


class EmbeddedQdrantManager:
    """
    Embedded in-process Qdrant client managing persistent collections on disk
    without requiring external Docker containers or background services.
    """

    COLLECTION_NAME = "offensive_knowledge"
    DEFAULT_COLLECTION = "offensive_knowledge"
    VECTOR_DIM = 384  # Matches BAAI/bge-small-en-v1.5 and all-MiniLM-L6-v2

    KNOWN_DATASETS = {
        "hybrid_graph": {
            "vectors": "data/hybrid_graph_vectors.npy",
            "metadata": "data/hybrid_graph_metadata.json",
            "dim": 384,
        },
        "hacktricks": {
            "vectors": "data/hacktricks_vectors.npy",
            "metadata": "data/hacktricks_metadata.json",
            "dim": 384,
        },
        "payloads": {
            "vectors": "data/payload_vectors.npy",
            "metadata": "data/payload_metadata.json",
            "dim": 384,
        },
        "nuclei": {
            "vectors": "data/nuclei_vectors.npy",
            "metadata": "data/nuclei_metadata.json",
            "dim": 384,
        },
        "capec": {
            "vectors": "data/capec_vectors.npy",
            "metadata": "data/capec_metadata.json",
            "dim": 384,
        },
        "api": {
            "vectors": "data/api_vectors.npy",
            "metadata": "data/api_metadata.json",
            "dim": 384,
        },
    }

    _instances: Dict[str, "EmbeddedQdrantManager"] = {}

    def __new__(
        cls,
        storage_path: Optional[str] = None,
        db_path: Optional[str] = None,
    ) -> "EmbeddedQdrantManager":
        target = storage_path if storage_path is not None else db_path
        if target == ":memory:":
            resolved_key = ":memory:"
        else:
            base_dir = Path(__file__).resolve().parent.parent
            resolved_key = str(Path(target or (base_dir / "data" / "qdrant_db")).resolve())
        if resolved_key not in cls._instances:
            instance = super().__new__(cls)
            cls._instances[resolved_key] = instance
        return cls._instances[resolved_key]

    def __init__(
        self,
        storage_path: Optional[str] = None,
        db_path: Optional[str] = None,
    ):
        if getattr(self, "_initialized", False):
            return

        target = storage_path if storage_path is not None else db_path
        if target == ":memory:":
            self.db_path = None
            self.is_memory = True
            logger.info("[EmbeddedQdrant] Initializing in-memory vector store")
            self.client = QdrantClient(":memory:")
        else:
            base_dir = Path(__file__).resolve().parent.parent
            self.db_path = Path(target or (base_dir / "data" / "qdrant_db"))
            self.db_path.mkdir(parents=True, exist_ok=True)
            self.is_memory = False
            logger.info(f"[EmbeddedQdrant] Initializing embedded vector store at: {self.db_path}")
            self.client = QdrantClient(path=str(self.db_path))

        self.ensure_collection(self.DEFAULT_COLLECTION)
        self._initialized = True
        atexit.register(self.close)

    def close(self) -> None:
        """Explicitly closes client connection before interpreter shutdown."""
        client = getattr(self, "client", None)
        if client is not None:
            self.client = None
            try:
                client.close()
            except Exception:
                pass
        for k, v in list(self._instances.items()):
            if v is self:
                self._instances.pop(k, None)
        self._initialized = False

    def ensure_collection(
        self,
        collection_name: str,
        vector_size: int = VECTOR_DIM,
        distance: Distance = Distance.COSINE,
    ) -> bool:
        """Ensures a collection exists with specified dimensionality and distance metric."""
        if not self.client:
            return False
        try:
            collections = [c.name for c in self.client.get_collections().collections]
            if collection_name not in collections:
                logger.info(f"[EmbeddedQdrant] Creating collection '{collection_name}' (dim={vector_size})")
                self.client.create_collection(
                    collection_name=collection_name,
                    vectors_config=VectorParams(size=vector_size, distance=distance),
                )
            return True
        except Exception as e:
            logger.warning(f"[EmbeddedQdrant] Collection check notice for '{collection_name}': {e}")
            return False

    def get_count(self, collection_name: str) -> int:
        """Returns the number of indexed points in the collection."""
        if not self.client:
            return 0
        try:
            return self.client.count(collection_name=collection_name).count
        except Exception:
            return 0

    def upsert_vectors(
        self,
        collection_name: str,
        vectors: Any,
        payloads: List[Dict[str, Any]],
        ids: Optional[List[Any]] = None,
        batch_size: int = 250,
    ) -> int:
        """
        Upserts parallel vectors and payload dictionaries into a specified collection.
        Handles both numpy arrays and lists of floats.
        """
        if not vectors or len(vectors) == 0:
            return 0

        first_vec = vectors[0]
        v_dim = len(first_vec) if hasattr(first_vec, "__len__") else self.VECTOR_DIM
        self.ensure_collection(collection_name, vector_size=v_dim)

        points: List[PointStruct] = []
        for idx, (vec, meta) in enumerate(zip(vectors, payloads)):
            v_list = vec.tolist() if isinstance(vec, np.ndarray) else list(vec)
            p_id = ids[idx] if ids and idx < len(ids) else (idx + 1)
            points.append(
                PointStruct(
                    id=p_id,
                    vector=v_list,
                    payload=meta if isinstance(meta, dict) else {"content": str(meta)},
                )
            )

        self.upsert_points(points, collection_name=collection_name, batch_size=batch_size)
        return len(points)

    def upsert_points(
        self,
        points: List[PointStruct],
        collection_name: Optional[str] = None,
        batch_size: int = 250,
    ) -> None:
        """Batch upserts points into a specified collection."""
        if not self.client or not points:
            return
        col = collection_name or self.COLLECTION_NAME
        self.ensure_collection(col)
        for i in range(0, len(points), batch_size):
            batch = points[i : i + batch_size]
            self.client.upsert(
                collection_name=col,
                points=batch,
                wait=True,
            )

    def search(
        self,
        collection_name: Any,
        query_vector: Optional[Any] = None,
        top_k: int = 5,
        category: Optional[str] = None,
        source: Optional[str] = None,
        min_score: float = 0.0,
        query_filter: Optional[Filter] = None,
    ) -> List[Dict[str, Any]]:
        """
        Performs semantic vector search with optional metadata filtering.
        Supports both signatures:
          mgr.search(collection_name, query_vector, top_k=5)
          mgr.search(query_vector, top_k=5)  # legacy single-collection
        """
        if not self.client:
            return []

        # Polymorphic signature resolution
        if isinstance(collection_name, (list, np.ndarray)):
            actual_vec = collection_name
            col = self.COLLECTION_NAME
        else:
            col = str(collection_name)
            actual_vec = query_vector

        if actual_vec is None:
            return []

        v_list = actual_vec.tolist() if isinstance(actual_vec, np.ndarray) else list(actual_vec)

        conditions = []
        if category:
            conditions.append(FieldCondition(key="category", match=MatchValue(value=category)))
        if source:
            conditions.append(FieldCondition(key="source", match=MatchValue(value=source)))

        if query_filter is None and conditions:
            query_filter = Filter(must=conditions)

        try:
            if hasattr(self.client, "query_points"):
                res = self.client.query_points(
                    collection_name=col,
                    query=v_list,
                    query_filter=query_filter,
                    limit=top_k,
                    score_threshold=min_score if min_score > 0 else None,
                )
                results = getattr(res, "points", res) or []
            elif hasattr(self.client, "search"):
                results = self.client.search(
                    collection_name=col,
                    query_vector=v_list,
                    query_filter=query_filter,
                    limit=top_k,
                    score_threshold=min_score if min_score > 0 else None,
                )
            elif hasattr(self.client, "search_points"):
                results = self.client.search_points(
                    collection_name=col,
                    vector=v_list,
                    filter=query_filter,
                    limit=top_k,
                    score_threshold=min_score if min_score > 0 else None,
                )
            else:
                results = []

            return [
                {
                    "id": getattr(hit, "id", None),
                    "score": float(getattr(hit, "score", 0.0)),
                    "payload": getattr(hit, "payload", {}) or {},
                    **(getattr(hit, "payload", {}) or {}),
                }
                for hit in results
            ]
        except Exception as e:
            logger.warning(f"[EmbeddedQdrant] Search query notice for '{col}': {e}")
            return []

    def migrate_dataset(
        self,
        collection_name: str,
        vectors_path: Path,
        metadata_path: Path,
        vector_dim: int = VECTOR_DIM,
    ) -> int:
        """
        Migrates a flat .npy vector matrix and .json metadata file into a dedicated Qdrant collection.
        Skips if the collection already contains points.
        """
        if not self.client or not vectors_path.exists() or not metadata_path.exists():
            return 0

        self.ensure_collection(collection_name, vector_size=vector_dim)
        current_count = self.get_count(collection_name)
        if current_count > 0:
            logger.info(f"[EmbeddedQdrant] Collection '{collection_name}' already populated with {current_count} points. Skipping.")
            return current_count

        logger.info(f"[EmbeddedQdrant] Migrating {collection_name} from {vectors_path.name}...")
        try:
            vectors = np.load(vectors_path)
            with open(metadata_path, "r", encoding="utf-8") as f:
                metadata = json.load(f)

            points = []
            for idx, (vec, meta) in enumerate(zip(vectors, metadata)):
                v_list = vec.tolist() if isinstance(vec, np.ndarray) else list(vec)
                payload = dict(meta) if isinstance(meta, dict) else {"content": str(meta)}
                payload["_collection"] = collection_name
                points.append(
                    PointStruct(
                        id=idx + 1,
                        vector=v_list,
                        payload=payload,
                    )
                )

            self.upsert_points(points, collection_name=collection_name, batch_size=250)
            total = self.get_count(collection_name)
            logger.info(f"[EmbeddedQdrant] Successfully migrated {total} points into '{collection_name}'.")
            return total
        except Exception as err:
            logger.error(f"[EmbeddedQdrant] Failed migrating {collection_name}: {err}")
            return 0

    def migrate_from_numpy(
        self,
        vectors_path: Path,
        metadata_path: Path,
        collection_name: Optional[str] = None,
    ) -> int:
        """Backwards-compatible migration helper for legacy single-collection callers."""
        col = collection_name or self.COLLECTION_NAME
        return self.migrate_dataset(col, vectors_path, metadata_path)

    def migrate_all_knowledge_bases(self, base_dir: Optional[Path] = None) -> Dict[str, int]:
        """
        Iterates over all curated knowledge bases (hybrid_graph, hacktricks, payloads, nuclei, capec, api)
        and migrates their vectors into persistent embedded Qdrant collections.
        """
        root = base_dir or Path(__file__).resolve().parent.parent
        results = {}
        for col_name, info in self.KNOWN_DATASETS.items():
            v_path = root / info["vectors"]
            m_path = root / info["metadata"]
            if v_path.exists() and m_path.exists():
                count = self.migrate_dataset(col_name, v_path, m_path, vector_dim=info["dim"])
                results[col_name] = count
            else:
                logger.debug(f"[EmbeddedQdrant] Dataset {col_name} files not present on disk.")
        return results
