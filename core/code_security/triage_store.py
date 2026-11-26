"""
Persistent Triage Memory & Active Learning Feedback Loop.
Inspired by Rivian AI-SAST.

Stores human and verified AI triage verdicts (CONFIRMED, FALSE_POSITIVE, SUPPRESSED)
in a persistent SQLite store and dynamically injects past decisions as few-shot
in-context memory into future triage prompts, eliminating repetitive false positives.
"""
import hashlib
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Dict, Any


@dataclass
class TriageRecord:
    finding_hash: str
    category: str
    cwe_id: str
    file_path: str
    code_pattern: str
    verdict: str  # "CONFIRMED", "FALSE_POSITIVE", "SUPPRESSED"
    reason: str
    created_at: float = 0.0


class TriageFeedbackStore:
    """
    Persistent SQLite store for historical triage decisions and active learning memory.
    """

    def __init__(self, db_path: Optional[Path] = None):
        if db_path is None:
            # Default to local data/triage_feedback.db
            base_dir = Path(__file__).resolve().parent.parent.parent / "data"
            base_dir.mkdir(parents=True, exist_ok=True)
            db_path = base_dir / "triage_feedback.db"

        self.db_path = Path(db_path)
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS triage_decisions (
                    finding_hash TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    cwe_id TEXT,
                    file_path TEXT,
                    code_pattern TEXT,
                    verdict TEXT NOT NULL,
                    reason TEXT,
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_cat ON triage_decisions(category)")
            conn.commit()

    @staticmethod
    def compute_pattern_hash(category: str, code_snippet: str) -> str:
        """Computes a normalized SHA-256 hash of a vulnerability pattern."""
        # Normalize whitespace and lower
        norm = " ".join(code_snippet.strip().split()).lower()
        key = f"{category.strip().lower()}::{norm}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def record_decision(
        self,
        category: str,
        code_snippet: str,
        verdict: str,
        reason: str,
        file_path: str = "",
        cwe_id: str = "",
    ) -> str:
        """Saves a triage decision to the persistent database."""
        h = self.compute_pattern_hash(category, code_snippet)
        now = time.time()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                INSERT OR REPLACE INTO triage_decisions
                (finding_hash, category, cwe_id, file_path, code_pattern, verdict, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (h, category, cwe_id, file_path, code_snippet[:500], verdict.upper(), reason, now))
            conn.commit()
        return h

    def get_similar_feedback(self, category: str, limit: int = 2) -> List[Dict[str, str]]:
        """
        Retrieves recent triage feedback for the given category to inject as few-shot memory.
        """
        results = []
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT verdict, reason, code_pattern FROM triage_decisions
                WHERE category = ?
                ORDER BY created_at DESC
                LIMIT ?
            """, (category, limit))
            for row in cur.fetchall():
                results.append({
                    "verdict": row[0],
                    "reason": row[1],
                    "pattern": row[2],
                })
        return results

    def is_suppressed(self, category: str, code_snippet: str) -> Optional[str]:
        """
        Returns the suppression reason if this exact pattern was previously marked FALSE_POSITIVE or SUPPRESSED.
        """
        h = self.compute_pattern_hash(category, code_snippet)
        with sqlite3.connect(self.db_path) as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT verdict, reason FROM triage_decisions WHERE finding_hash = ?
            """, (h,))
            row = cur.fetchone()
            if row and row[0] in {"FALSE_POSITIVE", "SUPPRESSED", "LIKELY_FP"}:
                return row[1]
        return None
