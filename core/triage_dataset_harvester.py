"""
Triage Dataset Harvester & Telemetry Synthesizer.

Extracts historical findings from output directories (e.g. output/*/findings.json)
and converts them into structured training triples for fine-tuning the Laya decision model.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger("ai_asset_discovery.dataset_harvester")

BASE_DIR = Path(__file__).resolve().parent.parent
OUTPUT_DIR = BASE_DIR / "output"
DATASET_PATH = BASE_DIR / "training_data" / "triage_dataset.jsonl"


def harvest_historical_findings() -> int:
    """Scans all output/*/findings.json files and appends unlabeled/labeled samples to dataset."""
    DATASET_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing_hashes = set()

    if DATASET_PATH.exists():
        with open(DATASET_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        record = json.loads(line)
                        existing_hashes.add((record.get("path"), record.get("type")))
                    except Exception:
                        pass

    added_count = 0
    if not OUTPUT_DIR.exists():
        return 0

    for domain_dir in OUTPUT_DIR.iterdir():
        if not domain_dir.is_dir():
            continue
        findings_file = domain_dir / "findings.json"
        if not findings_file.exists():
            continue

        try:
            with open(findings_file, "r", encoding="utf-8") as f:
                findings = json.load(f)

            for finding in findings:
                f_path = finding.get("path", finding.get("matched_at", finding.get("url", "")))
                f_type = finding.get("type", finding.get("template_id", "unknown"))
                if (f_path, f_type) in existing_hashes:
                    continue

                # Deduce heuristic initial label from existing triage or confidence
                triage = finding.get("triage", {})
                is_fp = bool(triage.get("likely_fp", False))
                category = triage.get("category", "inconclusive_review")
                if not is_fp and finding.get("severity") in ("critical", "high"):
                    category = "true_positive"

                record = {
                    "source": domain_dir.name,
                    "finding_id": finding.get("id", f_type),
                    "type": f_type,
                    "severity": finding.get("severity", "unknown"),
                    "path": f_path,
                    "request_sample": finding.get("request", finding.get("raw_request", ""))[:800],
                    "response_sample": str(finding.get("response", finding.get("response_body", "")))[:1200],
                    "decision": {
                        "likely_fp": is_fp,
                        "fp_probability": 0.95 if is_fp else 0.05,
                        "confidence": "high" if triage else "medium",
                        "category": category,
                        "reason": triage.get("reason", "Imported from historical scan run"),
                        "engine": "historical_harvest",
                    },
                }

                with open(DATASET_PATH, "a", encoding="utf-8") as out:
                    out.write(json.dumps(record, ensure_ascii=False) + "\n")

                existing_hashes.add((f_path, f_type))
                added_count += 1
        except Exception as e:
            logger.debug(f"Error harvesting from {findings_file}: {e}")

    logger.info(f"[Dataset Harvester] Harvested {added_count} records into {DATASET_PATH}")
    return added_count


def get_dataset_stats() -> Dict[str, Any]:
    """Returns statistics on the current training dataset."""
    if not DATASET_PATH.exists():
        return {"total": 0, "false_positives": 0, "true_positives": 0, "categories": {}}

    total = 0
    fps = 0
    categories: Dict[str, int] = {}

    with open(DATASET_PATH, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                total += 1
                decision = row.get("decision", {})
                if decision.get("likely_fp"):
                    fps += 1
                cat = decision.get("category", "unknown")
                categories[cat] = categories.get(cat, 0) + 1
            except Exception:
                pass

    return {
        "total": total,
        "false_positives": fps,
        "true_positives": total - fps,
        "categories": categories,
    }


if __name__ == "__main__":
    count = harvest_historical_findings()
    stats = get_dataset_stats()
    print("Dataset Stats:", json.dumps(stats, indent=2))
