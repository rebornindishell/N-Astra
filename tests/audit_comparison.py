"""
Detailed Audit & Comparison Script for Laya Triage across all 440 findings.
Inspects both the fine-tuned pipeline and official Laya router to pinpoint any errors.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
import time

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from core.laya_triage import LayaTriageEngine
OUTPUT_DIR = ROOT_DIR / "output"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("audit_comparison")

def run_deep_comparison():
    engine = LayaTriageEngine.get_instance()
    engine._init_router()
    
    target_dirs = [d for d in OUTPUT_DIR.iterdir() if d.is_dir() and (d / "findings.json").exists()]
    
    total_findings = 0
    discrepancies = []
    spa_catchall_errors = []
    info_leak_triage = []
    true_vulns_checked = 0
    false_negatives = []

    spa_signatures = ["<div id=\"root\"", "<app-root", "<div id=\"__next\"", "bundle.js", "<script type=\"module\"", "operations workspace"]

    for tdir in sorted(target_dirs, key=lambda p: p.name):
        tname = tdir.name
        fpath = tdir / "findings.json"
        with open(fpath, "r", encoding="utf-8") as f:
            findings = json.load(f)
            
        for f in findings:
            total_findings += 1
            f_name = f.get("name", f.get("template_id", "Finding"))
            f_type = f.get("type", "unknown")
            f_sev = f.get("severity", "UNKNOWN")
            f_path = f.get("matched_at", f.get("path", f.get("url", "")))
            proof = str(f.get("proof", f.get("response", f.get("response_body", ""))))

            # Check if this finding has SPA signature in proof
            is_spa_body = any(sig in proof.lower() for sig in spa_signatures)
            
            # 1. Prediction via trained pipeline
            pipe_dec = engine._infer_pipeline(f, time.perf_counter())
            
            # Check for known critical exploits
            real_signatures = ["root:x:0:0", "uid=", "sql syntax", "syntax error", "repositoryformatversion", "aws_secret"]
            is_verified_exploit = any(sig in proof.lower() for sig in real_signatures) or f_type in ("sqli", "rce", "lfi", "ssrf")
            
            if is_verified_exploit:
                true_vulns_checked += 1
                if pipe_dec.is_false_positive:
                    false_negatives.append({
                        "target": tname,
                        "finding": f_name,
                        "type": f_type,
                        "prob": pipe_dec.fp_probability,
                        "reason": pipe_dec.reason
                    })

            # Check if SPA body was erroneously classified as True Positive
            if is_spa_body and not pipe_dec.is_false_positive:
                # Also check router
                router_dec = engine._infer_laya_router(f, time.perf_counter())
                spa_catchall_errors.append({
                    "target": tname,
                    "finding": f_name,
                    "path": f_path,
                    "pipeline_pred": pipe_dec.to_dict(),
                    "router_pred": router_dec.to_dict(),
                    "proof_snippet": proof[:200]
                })

            if f_sev.upper() == "INFO":
                info_leak_triage.append({
                    "target": tname,
                    "finding": f_name,
                    "path": f_path,
                    "pipe_fp": pipe_dec.is_false_positive,
                    "pipe_prob": pipe_dec.fp_probability,
                })

    print("=" * 80)
    print("AUDIT FINDINGS:")
    print(f"Total Findings Audited: {total_findings}")
    print(f"True Exploits Verified: {true_vulns_checked}")
    print(f"False Negatives (Real vulns dropped): {len(false_negatives)}")
    print(f"SPA Catch-all Misclassifications: {len(spa_catchall_errors)}")
    for err in spa_catchall_errors:
        print(f"\n[SPA Error] Target: {err['target']} | Finding: {err['finding']}")
        print(f"  Path: {err['path']}")
        print(f"  Pipeline: {err['pipeline_pred']}")
        print(f"  Laya Router: {err['router_pred']}")
        print(f"  Proof snippet: {err['proof_snippet']!r}")

    print("\nINFO Findings Classified as Real Vulns:")
    info_as_real = [i for i in info_leak_triage if not i["pipe_fp"]]
    print(f"Count: {len(info_as_real)} of {len(info_leak_triage)}")
    for inf in info_as_real[:5]:
        print(f"  {inf['target']} -> {inf['finding']} (prob={inf['pipe_prob']})")
    print("=" * 80)

if __name__ == "__main__":
    run_deep_comparison()
