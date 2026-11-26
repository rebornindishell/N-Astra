"""
core/ingest_hexbrain_1800_reports.py

Concurrent fetch, distillation, and vector ingestion pipeline for the
1,800 top-voted bug bounty reports across all 18 HexBrain vulnerability classes.
Extracts full disclosure bodies, distills into target-agnostic empirical schemas,
and embeds into HybridGraphRAG and Embedded Qdrant via FastEmbed.
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.empirical_distiller import DistilledEmpiricalChunk, EmpiricalDistiller
from core.empirical_rag_harvester import EmpiricalRAGHarvester, RawVulnerabilityReport
from core.empirical_rag_ingestor import EmpiricalRAGIngestor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("hexbrain_1800_ingestor")

TARGETS_FILE = BASE_DIR / "data" / "hexbrain_1800_reports.json"


def process_report(
    item: Dict[str, Any],
    harvester: EmpiricalRAGHarvester,
    distiller: EmpiricalDistiller,
) -> Optional[DistilledEmpiricalChunk]:
    r_id = item["id"]
    try:
        md_text = harvester.fetch_report_content(r_id)
        if not md_text or len(md_text.strip()) < 80:
            return None

        raw = RawVulnerabilityReport(
            source=f"HexBrain/HackerOne ({item.get('program', 'Public')})",
            report_id=str(r_id),
            title=item.get("title", f"Report #{r_id}"),
            weakness=item.get("weakness", "Web Vulnerability"),
            severity=item.get("severity", "HIGH"),
            url=item.get("url", f"https://hackerone.com/reports/{r_id}"),
            bounty=float(item["bounty"]) if item.get("bounty") else None,
            raw_markdown=md_text,
        )

        chunk = distiller.distill(raw)
        if chunk:
            chunk.url = raw.url
            return chunk
    except Exception as exc:
        logger.debug("Failed processing report %d: %s", r_id, exc)
    return None


def main(max_workers: int = 12):
    print("=" * 70)
    print("[*] HexBrain Top 1,800 Disclosed Bug Bounty Reports Ingestion")
    print("=" * 70)

    if not TARGETS_FILE.exists():
        print(f"[-] Target file {TARGETS_FILE} not found. Run discovery first.")
        sys.exit(1)

    targets = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
    print(f"[*] Loaded {len(targets)} top-voted report candidates across 18 classes.")

    harvester = EmpiricalRAGHarvester()
    distiller = EmpiricalDistiller()
    ingestor = EmpiricalRAGIngestor()

    print(f"[*] Fetching and distilling full disclosure bodies (concurrency={max_workers})...")
    start_time = time.time()
    distilled_chunks: List[DistilledEmpiricalChunk] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_item = {
            executor.submit(process_report, item, harvester, distiller): item
            for item in targets
        }
        completed = 0
        for future in concurrent.futures.as_completed(future_to_item):
            completed += 1
            chunk = future.result()
            if chunk:
                distilled_chunks.append(chunk)

            if completed % 100 == 0 or completed == len(targets):
                print(f"    Progress: {completed}/{len(targets)} processed ({len(distilled_chunks)} distilled chunks ready)...")

    fetch_duration = time.time() - start_time
    print(f"[+] Download & distillation completed in {fetch_duration:.1f}s.")
    print(f"[+] Successfully distilled {len(distilled_chunks)} valid, target-agnostic empirical chunks.")

    if not distilled_chunks:
        print("[-] No chunks available to ingest.")
        return

    print("[*] Vectorizing and indexing chunks into HybridGraphRAG and Qdrant via FastEmbed...")
    ingest_start = time.time()
    added, total = ingestor.ingest_distilled_chunks(distilled_chunks, batch_size=64)
    ingest_duration = time.time() - ingest_start

    print("=" * 70)
    print(f"[+] INGESTION COMPLETE in {ingest_duration:.1f}s!")
    print(f"    - Newly embedded report vectors: {added}")
    print(f"    - Total HybridGraphRAG nodes now: {total}")
    print("=" * 70)


if __name__ == "__main__":
    main()
