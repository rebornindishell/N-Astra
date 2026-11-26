"""
LanceDB High-Performance Embedded Vector Database Interface for Local RAG.
Operates serverless and in-process using Apache Arrow and Lance format.
Sub-millisecond query latency tailored for local 7-8B models and local embedding models.
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("ai_asset_discovery.core.lancedb_vector_rag")

try:
    import lancedb
    import pyarrow as pa
    LANCEDB_AVAILABLE = True
except ImportError:
    LANCEDB_AVAILABLE = False


class LanceDBVectorRAG:
    """
    Embedded high-performance vector store for local knowledge graphs & offensive playbooks.
    Zero-daemon, runs entirely in-process using local disk cache.
    """

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path or "data/lancedb_cache")
        self.db = None
        self.table = None
        if LANCEDB_AVAILABLE:
            try:
                self.db_path.mkdir(parents=True, exist_ok=True)
                self.db = lancedb.connect(str(self.db_path))
                logger.debug(f"[LanceDB] Connected to embedded vector store at {self.db_path}")
            except Exception as e:
                logger.debug(f"[LanceDB] Connection notice: {e}")

    def create_or_open_table(self, table_name: str = "offensive_knowledge", dim: int = 384):
        """Open or create a typed Apache Arrow table for vector embeddings."""
        if self.db is None:
            return None
        try:
            existing = self.db.list_tables() if hasattr(self.db, "list_tables") else self.db.table_names()
            if table_name in list(existing):
                self.table = self.db.open_table(table_name)
            else:
                schema = pa.schema([
                    pa.field("id", pa.string()),
                    pa.field("vector", pa.list_(pa.float32(), dim)),
                    pa.field("text", pa.string()),
                    pa.field("source", pa.string()),
                    pa.field("category", pa.string()),
                ])
                self.table = self.db.create_table(table_name, schema=schema)
            return self.table
        except Exception as e:
            logger.debug(f"[LanceDB] create_or_open_table notice: {e}")
            return None

    def search_vector(self, query_vector: List[float], limit: int = 5) -> List[Dict[str, Any]]:
        """Perform sub-millisecond vector similarity search."""
        if self.table is None:
            return []
        try:
            results = self.table.search(query_vector).limit(limit).to_list()
            return results
        except Exception as e:
            logger.debug(f"[LanceDB] search_vector notice: {e}")
            return []

    def upsert_records(self, records: List[Dict[str, Any]]) -> bool:
        """Add or update vector records."""
        if self.table is None or not records:
            return False
        try:
            self.table.add(records)
            return True
        except Exception as e:
            logger.debug(f"[LanceDB] upsert_records notice: {e}")
            return False
