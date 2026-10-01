"""
storage/db.py

SQLite Persistent State & Crash Recovery Database.
Provides persistent, crash-proof storage for assessments, network assets,
endpoints, hypotheses, tasks, evidence, and confirmed findings.
"""

import sqlite3
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger("ai_asset_discovery.storage.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    start_time REAL NOT NULL,
    end_time REAL,
    config_json TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    hostname TEXT,
    ip TEXT,
    port INTEGER,
    service TEXT,
    tech_stack_json TEXT,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    cluster_hash TEXT,
    params_json TEXT,
    source TEXT,
    created_at REAL,
    UNIQUE(assessment_id, method, url),
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    category TEXT NOT NULL,
    priority INTEGER DEFAULT 5,
    status TEXT DEFAULT 'PENDING',
    details_json TEXT,
    created_at REAL,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hypothesis_id INTEGER,
    assessment_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    target_url TEXT NOT NULL,
    payload TEXT,
    status TEXT DEFAULT 'QUEUED',
    started_at REAL,
    completed_at REAL,
    error_msg TEXT,
    FOREIGN KEY(hypothesis_id) REFERENCES hypotheses(id),
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER,
    assessment_id TEXT NOT NULL,
    request_raw TEXT,
    response_raw TEXT,
    proof_snippet TEXT,
    status_code INTEGER,
    created_at REAL,
    FOREIGN KEY(task_id) REFERENCES tasks(id),
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    template_id TEXT,
    matched_at TEXT NOT NULL,
    vuln_type TEXT,
    burp_tab TEXT,
    proof TEXT,
    details_json TEXT,
    created_at REAL,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    type TEXT NOT NULL,
    label TEXT NOT NULL,
    metadata_json TEXT,
    first_seen REAL,
    last_seen REAL,
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    metadata_json TEXT,
    UNIQUE(assessment_id, source_id, relation, target_id),
    FOREIGN KEY(assessment_id) REFERENCES assessments(id)
);

CREATE INDEX IF NOT EXISTS idx_endpoints_assessment ON endpoints(assessment_id);
CREATE INDEX IF NOT EXISTS idx_hypotheses_assessment ON hypotheses(assessment_id, status);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(assessment_id, status);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_assessment ON graph_nodes(assessment_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_assessment ON graph_edges(assessment_id, source_id);
"""



from contextlib import contextmanager


class DatabaseManager:
    """
    Manages SQLite database connections and table lifecycle.
    """

    def __init__(self, db_path: Optional[str | Path] = None):
        if db_path is None:
            from config import config
            db_path = config.output_dir / "pentest_state.db"
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def get_connection(self):
        """Yields an active SQLite connection and guarantees clean closure on exit."""
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _init_schema(self) -> None:
        """Initializes tables and indexes if not present."""
        with self.get_connection() as conn:
            conn.executescript(SCHEMA_SQL)
            conn.commit()
        logger.info(f"[DatabaseManager] SQLite schema initialized at {self.db_path}")


# Global default database instance
default_db = DatabaseManager()
