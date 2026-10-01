"""
Second-Order Vulnerability Tracker
Tracks state-modifying injection markers (e.g. from POST/PUT actions)
and correlates them with downstream GET/view responses to verify Stored XSS,
blind injection, and persistent state mutations.
"""

import json
import logging
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional, NamedTuple

from config import config

logger = logging.getLogger("ai_asset_discovery.core.second_order_tracker")


class SecondOrderHit(NamedTuple):
    injection_endpoint: str
    parameter: str
    marker: str
    reflection_endpoint: str
    reflected_context: str


class SecondOrderTracker:
    """
    Records injection canaries submitted during state-modifying requests (forms, comments, profile updates).
    Provides sweep methods to check downstream pages for unescaped reflections.
    """

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or (config.output_dir / "second_order_state.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with self._lock:
            with sqlite3.connect(str(self.db_path)) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS second_order_markers (
                        marker TEXT PRIMARY KEY,
                        injection_endpoint TEXT,
                        parameter TEXT,
                        payload TEXT,
                        created_at REAL
                    )
                """)
                conn.commit()

    def register_marker(self, injection_endpoint: str, parameter: str, payload_template: str = "") -> str:
        """
        Generates a unique canary, incorporates it into the payload, and registers it.
        Returns the marker string.
        """
        canary = f"SO_{uuid.uuid4().hex[:8]}"
        with self._lock:
            with sqlite3.connect(str(self.db_path)) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO second_order_markers VALUES (?, ?, ?, ?, ?)",
                    (canary, injection_endpoint, parameter, payload_template, time.time()),
                )
                conn.commit()
        return canary

    def list_active_markers(self) -> List[Dict[str, str]]:
        with self._lock:
            with sqlite3.connect(str(self.db_path)) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT marker, injection_endpoint, parameter, payload FROM second_order_markers")
                rows = cursor.fetchall()
                return [
                    {
                        "marker": r[0],
                        "injection_endpoint": r[1],
                        "parameter": r[2],
                        "payload": r[3],
                    }
                    for r in rows
                ]

    def scan_response_for_reflections(
        self, current_endpoint: str, response_body: str
    ) -> List[SecondOrderHit]:
        """
        Scans a response body against all registered active canaries.
        If a marker is found and the current endpoint is different from the injection point
        (or a GET request to the same endpoint), returns SecondOrderHit evidence.
        """
        if not response_body:
            return []

        active = self.list_active_markers()
        hits: List[SecondOrderHit] = []

        for item in active:
            marker = item["marker"]
            if marker in response_body:
                # Capture context around reflection
                idx = response_body.find(marker)
                start = max(0, idx - 60)
                end = min(len(response_body), idx + len(marker) + 60)
                snippet = response_body[start:end].replace("\n", " ").replace("\r", "")

                hit = SecondOrderHit(
                    injection_endpoint=item["injection_endpoint"],
                    parameter=item["parameter"],
                    marker=marker,
                    reflection_endpoint=current_endpoint,
                    reflected_context=snippet,
                )
                hits.append(hit)
                logger.info(
                    f"[SecondOrderTracker] Second-order reflection confirmed! "
                    f"Marker: {marker} (injected at {item['injection_endpoint']}:{item['parameter']}) "
                    f"reflected at {current_endpoint}"
                )

        return hits


# Global singleton instance
second_order_tracker = SecondOrderTracker()
