"""
Empirical RAG Dataset Harvester.

Harvests and filters empirical web and API vulnerability reports from:
1. HackerOne Disclosed Reports (ajaysenr/HackerOne-Disclosed-Reports)
2. Curated public penetration testing audit reports (Cure53, Trail of Bits, NCC Group)
3. Specialized bug bounty research disclosures

Enforces the Protocol-Driven Scoping Invariant:
- In-Scope: HTTP/HTTPS, REST, GraphQL, SOAP, WebSockets, gRPC-Web, Webhooks, OAuth/SAML.
- Out-of-Scope: Local binary memory corruption, kernel privilege escalation, hardware/JTAG,
  pure client-side social engineering without web exploits.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

logger = logging.getLogger("ai_asset_discovery.core.empirical_rag_harvester")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CACHE_DIR = DATA_DIR / "empirical_reports_cache"
INDEX_PATH = DATA_DIR / "hackerone_index.json"

HACKERONE_RAW_INDEX_URL = (
    "https://raw.githubusercontent.com/ajaysenr/HackerOne-Disclosed-Reports/main/index.json"
)
HACKERONE_RAW_REPORT_URL_PREFIX = (
    "https://raw.githubusercontent.com/ajaysenr/HackerOne-Disclosed-Reports/main/reports/"
)

# Pure non-application / physical / local memory corruption domains strictly excluded
NON_APPLICATION_DOMAINS: Set[str] = {
    "memory corruption",
    "buffer overflow",
    "heap overflow",
    "stack overflow",
    "use after free",
    "integer overflow",
    "out-of-bounds read",
    "out-of-bounds write",
    "double free",
    "type confusion",
    "null pointer dereference",
    "kernel",
    "local privilege escalation",
    "hardware",
    "firmware",
    "bluetooth",
    "social engineering",
    "phishing",
}


@dataclass
class RawVulnerabilityReport:
    """Represents a raw empirical vulnerability disclosure before distillation."""
    source: str
    report_id: str
    title: str
    weakness: str
    severity: str
    url: str
    bounty: Optional[float]
    raw_markdown: str
    metadata: Dict[str, Any] = field(default_factory=dict)


class EmpiricalRAGHarvester:
    """
    Harvester and Protocol Filter for empirical public security reports.
    """

    def __init__(
        self,
        index_path: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
    ):
        self.index_path = Path(index_path or INDEX_PATH)
        self.cache_dir = Path(cache_dir or CACHE_DIR)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._index_data: List[Dict[str, Any]] = []

    def ensure_index_downloaded(self) -> Path:
        """Ensures the HackerOne index.json is available locally."""
        if not self.index_path.exists() or self.index_path.stat().st_size < 1000:
            logger.info("Downloading HackerOne Disclosed Reports index.json from GitHub...")
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            req = urllib.request.Request(
                HACKERONE_RAW_INDEX_URL,
                headers={"User-Agent": "N-Astra-Autonomous-Auditor/1.0"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                content = resp.read()
                with open(self.index_path, "wb") as f:
                    f.write(content)
            logger.info("Downloaded index.json (%d bytes)", len(content))
        return self.index_path

    def load_index(self) -> List[Dict[str, Any]]:
        """Loads and caches the index file."""
        if not self._index_data:
            self.ensure_index_downloaded()
            with open(self.index_path, "r", encoding="utf-8", errors="ignore") as f:
                self._index_data = json.load(f)
            logger.info("Loaded %d reports from %s", len(self._index_data), self.index_path)
        return self._index_data

    @staticmethod
    def is_in_scope_web_vulnerability(record: Dict[str, Any]) -> bool:
        """
        Determines whether a report describes a web/API vulnerability.
        Protocol-Driven Scope (AGENTS.md Invariants #6, #7 & #8):
        - Zero closed vulnerability category allowlists.
        - Excludes strictly non-application domains (hardware, local OS kernel, binary memory corruption).
        - Includes all vulnerabilities involving web/API transport, HTTP protocols, networked services,
          endpoints, URLs, or web asset types.
        """
        weakness = str(record.get("weakness") or "").strip().lower()
        title = str(record.get("title") or "").strip().lower()
        asset_type = str(record.get("asset_type") or "").strip().upper()

        combined = f"{weakness} {title}"

        # 1. Hard exclusion of non-application / physical / memory corruption domains
        if any(bad in combined for bad in NON_APPLICATION_DOMAINS):
            return False

        # 2. Wire transport check: explicit Web asset types
        if asset_type in ("URL", "DOMAIN", "WILDCARD", "API", "WEB"):
            return True

        # 3. Protocol & wire artifacts: presence of URLs, endpoints, paths, or HTTP methods
        if re.search(
            r"(?:https?://|/[a-z0-9_\-\./]+|\?[a-z0-9_\-]+=|@[a-z0-9_\-]+\.[a-z]{2,}|\.[a-z]{2,4}/|\b(?:get|post|put|delete|patch|options|head|graphql|websocket)\b)",
            combined,
            re.IGNORECASE,
        ):
            return True

        # 4. Standard Software/Application weaknesses (CWE Software Development domain)
        # Any software vulnerability that is not in the non-application exclusion is in scope
        if weakness and not any(bad in weakness for bad in ("hardware", "kernel", "binary", "firmware")):
            return True

        return False

    def filter_candidates(
        self,
        min_severity: Optional[str] = None,
        require_full_content: bool = True,
        limit_per_weakness: int = 40,
        max_total: int = 1000,
    ) -> List[Dict[str, Any]]:
        """
        Filters index records for high-value web & API reports with broad diversity.
        """
        index = self.load_index()
        candidates: List[Dict[str, Any]] = []
        weakness_counts: Dict[str, int] = {}

        severity_rank = {
            "critical": 4,
            "high": 3,
            "medium": 2,
            "low": 1,
            "none": 0,
            None: 1,
        }
        min_rank = severity_rank.get(min_severity, 1)

        # Sort with preference for high severity, bounties, and votes
        sorted_records = sorted(
            index,
            key=lambda r: (
                severity_rank.get(r.get("severity"), 0),
                float(r.get("bounty") or 0.0),
                int(r.get("votes") or 0),
            ),
            reverse=True,
        )

        for record in sorted_records:
            if require_full_content and record.get("visibility") != "full":
                continue

            sev = record.get("severity")
            if severity_rank.get(sev, 0) < min_rank and not record.get("bounty"):
                continue

            if not self.is_in_scope_web_vulnerability(record):
                continue

            weakness = str(record.get("weakness") or "Generic Web Flaw").strip()
            w_count = weakness_counts.get(weakness, 0)
            if w_count >= limit_per_weakness:
                continue

            candidates.append(record)
            weakness_counts[weakness] = w_count + 1

            if len(candidates) >= max_total:
                break

        logger.info(
            "Selected %d high-value candidate reports across %d unique weaknesses",
            len(candidates),
            len(weakness_counts),
        )
        return candidates

    def fetch_report_content(self, report_id: int) -> Optional[str]:
        """
        Retrieves markdown report text, utilizing local file cache.
        """
        cached_file = self.cache_dir / f"{report_id}.md"
        if cached_file.exists() and cached_file.stat().st_size > 50:
            try:
                with open(cached_file, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()
            except Exception as e:
                logger.debug("Failed reading cached report %d: %s", report_id, e)

        url = f"{HACKERONE_RAW_REPORT_URL_PREFIX}{report_id}.md"
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "N-Astra-Autonomous-Auditor/1.0"},
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                text = resp.read().decode("utf-8", errors="ignore")
                with open(cached_file, "w", encoding="utf-8", errors="ignore") as f:
                    f.write(text)
                return text
        except Exception as e:
            logger.warning("Failed fetching report %d from %s: %s", report_id, url, e)
            return None

    def harvest_reports(
        self,
        max_reports: int = 100,
        min_severity: str = "medium",
    ) -> List[RawVulnerabilityReport]:
        """
        Harvests and returns a batch of filtered RawVulnerabilityReport objects.
        """
        candidates = self.filter_candidates(
            min_severity=min_severity,
            require_full_content=True,
            limit_per_weakness=20,
            max_total=max_reports,
        )

        results: List[RawVulnerabilityReport] = []
        for cand in candidates:
            r_id = cand["id"]
            md_text = self.fetch_report_content(r_id)
            if not md_text or len(md_text.strip()) < 100:
                continue

            bounty_val = None
            if cand.get("bounty") is not None:
                try:
                    bounty_val = float(cand["bounty"])
                except Exception:
                    pass

            report = RawVulnerabilityReport(
                source="HackerOne Disclosed",
                report_id=str(r_id),
                title=cand.get("title", f"Report #{r_id}"),
                weakness=cand.get("weakness") or "Web Vulnerability",
                severity=(cand.get("severity") or "medium").upper(),
                url=cand.get("url") or f"https://hackerone.com/reports/{r_id}",
                bounty=bounty_val,
                raw_markdown=md_text,
                metadata=cand,
            )
            results.append(report)

        logger.info("Successfully harvested %d complete empirical reports", len(results))
        return results
