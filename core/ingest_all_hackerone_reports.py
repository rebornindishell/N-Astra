"""
core/ingest_all_hackerone_reports.py

Comprehensive local distillation and vector ingestion pipeline for all in-scope
HackerOne Disclosed Reports into HybridGraphRAG and Qdrant.
Distills raw Markdown disclosures into target-agnostic empirical schemas:
- Sanitizes hardcoded target domains, IP addresses, credentials, and account IDs.
- Extracts empirical prerequisites, execution steps, and verification oracle patterns.
- Encodes dense embeddings using FastEmbed (BAAI/bge-small-en-v1.5, 384d).
- Appends to hybrid_graph_vectors.npy and hybrid_graph_metadata.json.
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.empirical_distiller import DistilledEmpiricalChunk, EmpiricalDistiller
from core.empirical_rag_harvester import EmpiricalRAGHarvester, RawVulnerabilityReport
from core.empirical_rag_ingestor import EmpiricalRAGIngestor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("all_h1_ingestor")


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

        program_name = item.get("program") or item.get("program_handle") or "Public"
        raw = RawVulnerabilityReport(
            source=f"HackerOne Disclosed ({program_name})",
            report_id=str(r_id),
            title=item.get("title", f"Report #{r_id}"),
            weakness=item.get("weakness") or "Web Vulnerability",
            severity=(item.get("severity") or "HIGH").upper(),
            url=item.get("url") or f"https://hackerone.com/reports/{r_id}",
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


def main(max_workers: int = 16, batch_size: int = 256):
    print("=" * 75)
    print("[*] Comprehensive HackerOne Disclosed Reports RAG Ingestion Pipeline")
    print("=" * 75)

    harvester = EmpiricalRAGHarvester()
    distiller = EmpiricalDistiller()
    ingestor = EmpiricalRAGIngestor()

    index = harvester.load_index()
    print(f"[*] Loaded index with {len(index)} total reports.")

    # Load existing metadata to find already ingested reports
    existing_meta: List[Dict[str, Any]] = []
    if ingestor.metadata_path.exists():
        try:
            with open(ingestor.metadata_path, "r", encoding="utf-8") as f:
                existing_meta = json.load(f)
        except Exception as e:
            logger.warning("Could not load existing metadata: %s", e)

    ingested_ids: Set[str] = {
        str(m.get("source_id")) for m in existing_meta if m.get("source_id")
    }
    ingested_urls: Set[str] = {
        m.get("url") for m in existing_meta if m.get("url")
    }

    print(f"[*] Existing RAG store contains {len(existing_meta)} nodes ({len(ingested_ids)} unique report IDs).")

    # Filter in-scope candidate reports
    candidates: List[Dict[str, Any]] = []
    for r in index:
        if r.get("visibility") != "full":
            continue
        if not harvester.is_in_scope_web_vulnerability(r):
            continue
        r_id = str(r.get("id"))
        r_url = r.get("url", "")
        if r_id in ingested_ids or r_url in ingested_urls:
            continue
        candidates.append(r)

    print(f"[*] Found {len(candidates)} remaining in-scope web/API reports to distill and ingest.")
    if not candidates:
        print("[+] All candidate reports already ingested into RAG! Exiting.")
        return

    # Phase 1: Parallel Distillation from local markdown cache
    print(f"[*] Phase 1: Distilling {len(candidates)} reports (parallel workers={max_workers})...")
    start_time = time.time()
    distilled_chunks: List[DistilledEmpiricalChunk] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_item = {
            executor.submit(process_report, item, harvester, distiller): item
            for item in candidates
        }
        completed = 0
        for future in concurrent.futures.as_completed(future_to_item):
            completed += 1
            chunk = future.result()
            if chunk:
                distilled_chunks.append(chunk)

            if completed % 500 == 0 or completed == len(candidates):
                print(f"    [Distill] Progress: {completed}/{len(candidates)} processed ({len(distilled_chunks)} high-quality empirical chunks generated)...")

    distill_duration = time.time() - start_time
    print(f"[+] Distillation complete: {len(distilled_chunks)} empirical chunks ready in {distill_duration:.2f}s.")

    # Phase 2: Batch Vector Embedding & Ingestion
    print(f"[*] Phase 2: FastEmbed vector embedding & graph ingestion (batch_size={batch_size})...")
    ingest_start = time.time()

    total_added = 0
    total_chunks = len(distilled_chunks)

    for i in range(0, total_chunks, batch_size):
        batch = distilled_chunks[i : i + batch_size]
        added, total_in_store = ingestor.ingest_distilled_chunks(batch, batch_size=64)
        total_added += added
        pct = min(100.0, (i + len(batch)) / total_chunks * 100)
        print(f"    [Embed] Batch {i // batch_size + 1}: Ingested {added} chunks (Store total: {total_in_store} nodes, Progress: {pct:.1f}%)...")

    ingest_duration = time.time() - ingest_start
    print("=" * 75)
    print(f"[+] SUCCESS: Ingestion pipeline finished in {ingest_duration:.2f}s.")
    print(f"    Newly added vector nodes: {total_added}")
    print(f"    Total RAG store size: {total_in_store if 'total_in_store' in locals() else 'N/A'} nodes")
    print("=" * 75)


if __name__ == "__main__":
    main()
