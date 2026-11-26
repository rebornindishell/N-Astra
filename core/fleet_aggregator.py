"""
N-Astra Platform — Cross-Fleet Assessment Aggregator
Aggregates independent per-target DAST and vulnerability audit outputs across a multi-application fleet.
Produces consolidated executive summaries and cross-target metrics while preserving per-port isolation.
"""

import json
import logging
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.core.fleet_aggregator")


def aggregate_fleet_reports(
    targets: List[Dict[str, Any]],
    output_base_dir: Optional[Path] = None,
) -> Optional[Path]:
    """
    Scans per-target output directories for all targets in the queue, aggregates their findings,
    generates a unified fleet summary JSON file, and logs a formatted executive report.
    """
    if not targets:
        return None

    if output_base_dir is None:
        from config import config
        output_base_dir = config.output_dir

    output_base = Path(output_base_dir)
    target_summaries: List[Dict[str, Any]] = []
    global_severity_counts = defaultdict(int)
    all_findings_master: List[Dict[str, Any]] = []
    seen_finding_fingerprints = set()

    common_host = "fleet_targets"

    for t_info in targets:
        t_url = t_info.get("url", "")
        if not t_url:
            continue

        p = urlparse(t_url)
        host = p.hostname or "unknown_host"
        common_host = host
        port = p.port or (443 if p.scheme == "https" else 80)
        dir_part = p.path.rstrip("/")
        clean_tag = dir_part.strip("/").split("/")[0] if dir_part and dir_part not in ("/", "") else ""

        # Check candidate output directories for this target
        candidate_dirs = [
            output_base / host / f"port_{port}_{clean_tag}" if clean_tag and p.port else None,
            output_base / host / f"port_{port}" if p.port else None,
            output_base / host / clean_tag if clean_tag else None,
            output_base / host,
        ]

        target_findings: List[Dict[str, Any]] = []
        found_dir: Optional[Path] = None

        for c_dir in candidate_dirs:
            if c_dir and c_dir.is_dir():
                f_path = c_dir / "findings.json"
                if f_path.is_file():
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="ignore") as f:
                            target_findings = json.load(f)
                            found_dir = c_dir
                            break
                    except Exception as r_err:
                        logger.debug(f"Error reading findings from {f_path}: {r_err}")

        # Origin-level policy roll-up & deduplication per target
        deduped_target_findings: List[Dict[str, Any]] = []
        origin_policy_map: Dict[str, Dict[str, Any]] = {}

        for item in target_findings:
            f_type = (item.get("type") or item.get("template_id") or "").lower()
            is_origin_policy = any(p in f_type for p in ("cors", "security_header", "information_disclosure", "technology_exposure", "ssl_tls"))

            if is_origin_policy:
                p_match = urlparse(item.get("matched_at", t_url))
                origin_netloc = f"{p_match.scheme or 'http'}://{p_match.netloc or host}"
                origin_key = f"{origin_netloc}_{item.get('template_id', f_type)}"
                if origin_key not in origin_policy_map:
                    rolled = dict(item)
                    rolled["matched_at"] = origin_netloc
                    rolled["details"] = dict(item.get("details") or {})
                    rolled["details"]["affected_endpoints"] = [item.get("matched_at", t_url)]
                    origin_policy_map[origin_key] = rolled
                    deduped_target_findings.append(rolled)
                else:
                    existing = origin_policy_map[origin_key]
                    affected = existing["details"].setdefault("affected_endpoints", [])
                    curr_url = item.get("matched_at", t_url)
                    if curr_url not in affected:
                        affected.append(curr_url)
            else:
                deduped_target_findings.append(item)

        # Compute per-target severities
        t_sev = defaultdict(int)
        for item in deduped_target_findings:
            sev = item.get("severity", "UNKNOWN").upper()
            t_sev[sev] += 1
            global_severity_counts[sev] += 1

            # Master deduplication across fleet
            fp = f"{item.get('title')}_{item.get('matched_at')}_{item.get('template_id')}"
            if fp not in seen_finding_fingerprints:
                seen_finding_fingerprints.add(fp)
                all_findings_master.append(item)

        target_summaries.append({
            "url": t_url,
            "port": port,
            "output_directory": str(found_dir) if found_dir else "None",
            "total_findings": len(deduped_target_findings),
            "severities": dict(t_sev),
            "top_findings": [
                {
                    "title": f.get("title") or f.get("name", "Unknown"),
                    "severity": f.get("severity", "UNKNOWN"),
                    "matched_at": f.get("matched_at", "")
                }
                for f in deduped_target_findings[:5]
            ]
        })

    fleet_summary = {
        "timestamp": datetime.now().isoformat(),
        "total_targets": len(targets),
        "total_findings": len(all_findings_master),
        "severity_distribution": dict(global_severity_counts),
        "targets": target_summaries,
    }

    # Save fleet summary
    summary_dir = output_base / common_host
    summary_dir.mkdir(parents=True, exist_ok=True)
    summary_file = summary_dir / "fleet_summary.json"

    try:
        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(fleet_summary, f, indent=2)
        logger.info(f"[Fleet Aggregator] Consolidated fleet summary saved to {summary_file}")
    except Exception as w_err:
        logger.error(f"[Fleet Aggregator] Failed saving fleet summary: {w_err}")
        return None

    # Print terminal executive report
    print("\n" + "=" * 80)
    print(f"🏁 FLEET ASSESSMENT SUMMARY REPORT — {len(targets)} TARGETS")
    print("=" * 80)
    print(f"Total Unique Findings Across Fleet: {len(all_findings_master)}")
    print(f"Severity Breakdown: Critical={global_severity_counts.get('CRITICAL', 0)} | High={global_severity_counts.get('HIGH', 0)} | Medium={global_severity_counts.get('MEDIUM', 0)} | Low={global_severity_counts.get('LOW', 0)}")
    print("-" * 80)
    print(f"{'Target URL':<42} | {'Port':<6} | {'Findings':<8} | {'Critical':<8} | {'High':<6}")
    print("-" * 80)
    for ts in target_summaries:
        u_display = ts["url"][:40]
        p_display = str(ts["port"])
        tot = ts["total_findings"]
        crit = ts["severities"].get("CRITICAL", 0)
        hi = ts["severities"].get("HIGH", 0)
        print(f"{u_display:<42} | {p_display:<6} | {tot:<8} | {crit:<8} | {hi:<6}")
    print("=" * 80 + "\n")

    return summary_file
