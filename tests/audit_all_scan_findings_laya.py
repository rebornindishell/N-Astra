"""
Comprehensive Scan Audit Script: Run all findings across all target scans through Laya Triage.

Audits every single finding in output/*/findings.json:
- Evaluates Laya triage prediction (is_false_positive, probability, category, confidence).
- Audits for potential False Negatives (real vulnerabilities incorrectly labeled as False Positives).
- Audits for potential False Positives (garbage / noise incorrectly kept as real vulnerabilities).
- Saves full structured audit log to output/laya_scans_audit_report.json.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from core.laya_triage import LayaTriageEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("laya_audit")

OUTPUT_DIR = ROOT_DIR / "output"
AUDIT_REPORT_FILE = OUTPUT_DIR / "laya_scans_audit_report.json"


def audit_all_scans():
    engine = LayaTriageEngine.get_instance()
    logger.info(f"Initialized Laya Triage Engine: {engine}")

    target_dirs = [d for d in OUTPUT_DIR.iterdir() if d.is_dir() and (d / "findings.json").exists()]
    logger.info(f"Found {len(target_dirs)} targets with scan findings in {OUTPUT_DIR}")

    total_findings = 0
    triage_results = []
    by_target_summary = {}

    start_audit_time = time.perf_counter()

    for target_dir in sorted(target_dirs, key=lambda p: p.name):
        target_name = target_dir.name
        findings_path = target_dir / "findings.json"

        try:
            with open(findings_path, "r", encoding="utf-8") as f:
                findings = json.load(f)
        except Exception as e:
            logger.warning(f"Could not load {findings_path}: {e}")
            continue

        target_stats = {
            "total": len(findings),
            "classified_real": 0,
            "classified_fp": 0,
            "categories": {},
            "flagged_fp_items": [],
            "flagged_real_items": [],
            "suspect_decisions": [],
        }

        logger.info(f"Auditing target: {target_name} ({len(findings)} findings)...")

        for finding in findings:
            total_findings += 1
            f_name = finding.get("name", finding.get("template_id", "Finding"))
            f_type = finding.get("type", finding.get("template_id", "unknown"))
            f_path = finding.get("path", finding.get("matched_at", finding.get("url", "")))
            f_sev = finding.get("severity", "UNKNOWN")

            t0 = time.perf_counter()
            decision = engine.predict(finding)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            is_fp = decision.is_false_positive
            cat = decision.category
            prob = decision.fp_probability
            conf = decision.confidence_score

            target_stats["categories"][cat] = target_stats["categories"].get(cat, 0) + 1

            # Quality heuristic inspection: check if Laya might be doing something wrong!
            suspicion = None

            # 1. Did it drop a high/critical finding as False Positive? (Potential False Negative danger!)
            resp_sample = str(finding.get("response", finding.get("response_body", "")))
            req_sample = str(finding.get("request", finding.get("raw_request", "")))

            if is_fp:
                target_stats["classified_fp"] += 1
                target_stats["flagged_fp_items"].append({
                    "name": f_name,
                    "type": f_type,
                    "severity": f_sev,
                    "path": f_path,
                    "category": cat,
                    "probability": prob,
                    "reason": decision.reason,
                })

                # Check if this might be a real vulnerability mistakenly dropped
                known_real_signatures = ["root:x:0:0", "uid=", "sql syntax", "syntax error", "aws_secret", "private key", "repositoryformatversion"]
                if any(sig in resp_sample.lower() for sig in known_real_signatures) or f_sev.lower() in ("critical", "high"):
                    suspicion = {
                        "issue": "POTENTIAL_FALSE_NEGATIVE",
                        "severity": f_sev,
                        "finding": f_name,
                        "path": f_path,
                        "reason": f"Classified as FP ({cat}, p={prob:.2f}), but has high severity or real exploit signature",
                        "resp_snippet": resp_sample[:250],
                    }
            else:
                target_stats["classified_real"] += 1
                target_stats["flagged_real_items"].append({
                    "name": f_name,
                    "type": f_type,
                    "severity": f_sev,
                    "path": f_path,
                    "category": cat,
                    "probability": prob,
                })

                # Check if this might be an obvious SPA / 404 / Cloudflare noise that slipped through (Potential False Positive retained)
                if any(spa in resp_sample.lower() for spa in ["<div id=\"root\"", "<app-root", "<div id=\"__next\"", "attention required! | cloudflare", "page not found"]):
                    suspicion = {
                        "issue": "POTENTIAL_FALSE_POSITIVE_RETAINED",
                        "severity": f_sev,
                        "finding": f_name,
                        "path": f_path,
                        "reason": f"Classified as Real ({cat}, p={prob:.2f}), but body contains SPA root or WAF block signature",
                        "resp_snippet": resp_sample[:250],
                    }

            if suspicion:
                target_stats["suspect_decisions"].append(suspicion)

            triage_results.append({
                "target": target_name,
                "finding_name": f_name,
                "type": f_type,
                "severity": f_sev,
                "path": f_path,
                "is_false_positive": is_fp,
                "category": cat,
                "probability": prob,
                "confidence": conf,
                "latency_ms": elapsed_ms,
                "suspicion": suspicion,
            })

        by_target_summary[target_name] = target_stats

    total_audit_time = time.perf_counter() - start_audit_time

    # Generate Audit Summary Report
    all_suspects = [r for r in triage_results if r.get("suspicion")]
    suspect_fn = [s for s in all_suspects if s["suspicion"]["issue"] == "POTENTIAL_FALSE_NEGATIVE"]
    suspect_fp = [s for s in all_suspects if s["suspicion"]["issue"] == "POTENTIAL_FALSE_POSITIVE_RETAINED"]

    total_fp_classified = sum(1 for r in triage_results if r["is_false_positive"])
    total_real_classified = sum(1 for r in triage_results if not r["is_false_positive"])

    logger.info("=" * 80)
    logger.info("                  LAYA GLOBAL AUDIT SUMMARY")
    logger.info("=" * 80)
    logger.info(f"Total Targets Audited      : {len(target_dirs)}")
    logger.info(f"Total Findings Audited     : {total_findings}")
    logger.info(f"Classified as Valid Vulns  : {total_real_classified} ({total_real_classified / total_findings * 100:.1f}%)")
    logger.info(f"Classified as False Alarms : {total_fp_classified} ({total_fp_classified / total_findings * 100:.1f}%)")
    logger.info(f"Potential False Negatives  : {len(suspect_fn)}")
    logger.info(f"Potential False Positives  : {len(suspect_fp)}")
    logger.info(f"Total Audit Wall Clock Time: {total_audit_time:.2f}s ({total_audit_time / total_findings * 1000:.2f} ms / finding)")
    logger.info("=" * 80)

    report_payload = {
        "timestamp": time.time(),
        "total_targets": len(target_dirs),
        "total_findings": total_findings,
        "valid_vulns_count": total_real_classified,
        "false_positives_filtered": total_fp_classified,
        "suspect_false_negatives_count": len(suspect_fn),
        "suspect_false_positives_count": len(suspect_fp),
        "audit_duration_seconds": round(total_audit_time, 2),
        "targets_summary": by_target_summary,
        "suspect_items": all_suspects,
    }

    with open(AUDIT_REPORT_FILE, "w", encoding="utf-8") as out:
        json.dump(report_payload, out, indent=2)

    logger.info(f"Full audit report written to: {AUDIT_REPORT_FILE}")
    return report_payload


if __name__ == "__main__":
    audit_all_scans()
