"""
storage/repository.py

High-level Repository for State Persistence, Task Queuing, and Evidence Storage.
Enables full crash-resilience and mid-scan pause/resumption.
"""

import json
import time
import logging
from typing import Any, Dict, List, Optional
from storage.db import default_db, DatabaseManager

logger = logging.getLogger("ai_asset_discovery.storage.repository")


class PentestRepository:
    """
    CRUD repository for autonomous mission state.
    """

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager or default_db

    def start_assessment(self, assessment_id: str, target: str, profile: str, config_data: Optional[Dict[str, Any]] = None) -> None:
        """Registers a new assessment mission."""
        with self.db.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO assessments (id, target, profile, status, start_time, config_json)
                VALUES (?, ?, ?, 'RUNNING', ?, ?)
                """,
                (assessment_id, target, profile, time.time(), json.dumps(config_data or {}))
            )
            conn.commit()

    def complete_assessment(self, assessment_id: str) -> None:
        """Marks an assessment as completed."""
        with self.db.get_connection() as conn:
            conn.execute(
                "UPDATE assessments SET status = 'COMPLETED', end_time = ? WHERE id = ?",
                (time.time(), assessment_id)
            )
            conn.commit()

    def save_endpoints(self, assessment_id: str, endpoints: List[Dict[str, Any]]) -> int:
        """Stores discovered endpoints with deduplication."""
        saved = 0
        with self.db.get_connection() as conn:
            for ep in endpoints:
                try:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO endpoints (assessment_id, method, url, cluster_hash, params_json, source, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            assessment_id,
                            ep.get("method", "GET"),
                            ep.get("url", ""),
                            ep.get("cluster_hash", ""),
                            json.dumps(ep.get("params", [])),
                            ep.get("source", "crawler"),
                            time.time(),
                        )
                    )
                    saved += 1
                except Exception:
                    continue
            conn.commit()
        return saved

    def enqueue_hypothesis(self, assessment_id: str, endpoint_url: str, category: str, priority: int = 5, details: Optional[Dict[str, Any]] = None) -> int:
        """Queues a new testing hypothesis."""
        with self.db.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO hypotheses (assessment_id, endpoint_url, category, priority, status, details_json, created_at)
                VALUES (?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (assessment_id, endpoint_url, category, priority, json.dumps(details or {}), time.time())
            )
            conn.commit()
            return cur.lastrowid

    def pop_highest_priority_task(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        """Pulls the highest-priority pending task/hypothesis from the queue."""
        with self.db.get_connection() as conn:
            row = conn.execute(
                """
                SELECT id, endpoint_url, category, priority, details_json
                FROM hypotheses
                WHERE assessment_id = ? AND status = 'PENDING'
                ORDER BY priority DESC, id ASC
                LIMIT 1
                """,
                (assessment_id,)
            ).fetchone()

            if not row:
                return None

            # Mark as IN_PROGRESS
            conn.execute("UPDATE hypotheses SET status = 'IN_PROGRESS' WHERE id = ?", (row["id"],))
            conn.commit()

            return {
                "hypothesis_id": row["id"],
                "endpoint_url": row["endpoint_url"],
                "category": row["category"],
                "priority": row["priority"],
                "details": json.loads(row["details_json"] or "{}"),
            }

    def complete_hypothesis(self, hypothesis_id: int, status: str = "TESTED") -> None:
        """Marks a hypothesis as tested or rejected."""
        with self.db.get_connection() as conn:
            conn.execute("UPDATE hypotheses SET status = ? WHERE id = ?", (status, hypothesis_id))
            conn.commit()

    def record_evidence(self, assessment_id: str, task_id: Optional[int], request_raw: str, response_raw: str, proof_snippet: str, status_code: int) -> int:
        """Stores full reproducible evidence of a test execution."""
        with self.db.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO evidence (task_id, assessment_id, request_raw, response_raw, proof_snippet, status_code, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (task_id, assessment_id, request_raw, response_raw, proof_snippet, status_code, time.time())
            )
            conn.commit()
            return cur.lastrowid

    def record_finding(self, assessment_id: str, finding_data: Dict[str, Any]) -> int:
        """Stores a confirmed vulnerability with attached evidence and Burp Repeater tab."""
        with self.db.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO findings (assessment_id, title, severity, template_id, matched_at, vuln_type, burp_tab, proof, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    finding_data.get("name") or finding_data.get("title", "Finding"),
                    finding_data.get("severity", "HIGH"),
                    finding_data.get("template_id", ""),
                    finding_data.get("matched_at") or finding_data.get("url", ""),
                    finding_data.get("type", "vulnerability"),
                    finding_data.get("burp_repeater_tab", ""),
                    finding_data.get("proof", ""),
                    json.dumps(finding_data.get("details", {})),
                    time.time(),
                )
            )
            conn.commit()
            return cur.lastrowid

    def get_findings(self, assessment_id: str) -> List[Dict[str, Any]]:
        """Retrieves all confirmed findings for an assessment."""
        with self.db.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM findings WHERE assessment_id = ? ORDER BY id ASC",
                (assessment_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def count_pending_hypotheses(self, assessment_id: str) -> int:
        """Returns the number of remaining hypotheses waiting to be tested."""
        with self.db.get_connection() as conn:
            row = conn.execute(
                "SELECT count(*) as cnt FROM hypotheses WHERE assessment_id = ? AND status = 'PENDING'",
                (assessment_id,)
            ).fetchone()
            return row["cnt"] if row else 0


repo = PentestRepository()
