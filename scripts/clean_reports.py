#!/usr/bin/env python3
"""
scripts/clean_reports.py

Utility to safely remove old raw reports, scan logs, and outdated vulnerability findings
from output/ and reports/ directories, preparing a pristine slate for fresh DAST audits.

Usage:
    python scripts/clean_reports.py --all                # Purges all old scan artifacts and raw reports
    python scripts/clean_reports.py --target 8091        # Purges only target-specific artifacts (e.g. port 8091 / DVWA)
    python scripts/clean_reports.py --logs-only          # Purges large log files without deleting reports
"""

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional


def remove_path(path: Path) -> bool:
    """Safely removes a file or directory tree."""
    try:
        if path.is_file() or path.is_symlink():
            path.unlink()
            print(f"  [-] Removed file: {path}")
            return True
        elif path.is_dir():
            shutil.rmtree(path)
            print(f"  [-] Removed directory: {path}")
            return True
    except Exception as e:
        print(f"  [!] Failed to remove {path}: {e}")
        return False
    return False


def clean_target_artifacts(target_pattern: str, output_dir: Path) -> int:
    """Removes artifacts matching a specific target name, host, or port."""
    cleaned = 0
    t_clean = target_pattern.lower().replace(":", "_").replace("http://", "").replace("https://", "").strip("/")
    
    print(f"\n[*] Scanning for artifacts matching target '{target_pattern}' in {output_dir}...")
    if not output_dir.exists():
        return cleaned

    for item in list(output_dir.iterdir()):
        item_name_lower = item.name.lower()
        if t_clean in item_name_lower:
            if remove_path(item):
                cleaned += 1
        elif item.is_dir():
            # Check for port subdirectories inside host folders (e.g. output/192.168.200.129/port_8091)
            for sub_item in list(item.iterdir()):
                if t_clean in sub_item.name.lower():
                    if remove_path(sub_item):
                        cleaned += 1

    return cleaned


def clean_all_outputs(output_dir: Path, reports_dir: Path, keep_models: bool = True) -> int:
    """Removes all old raw reports, findings, and logs while preserving repository blueprints."""
    cleaned = 0
    print(f"\n[*] Purging all historical scan outputs and findings from {output_dir}...")

    if output_dir.exists():
        for item in list(output_dir.iterdir()):
            name = item.name

            # Preserve active cache templates if required
            if keep_models and name in ("active_rag_templates.txt", ".gitignore"):
                continue

            # Remove batch summary files
            if name.startswith("batch_scan_summary_") or name.startswith("batch_dast_summary_"):
                if remove_path(item):
                    cleaned += 1
                continue

            # Remove large scanner log files
            if name.endswith(".log") or name.endswith(".jsonl") or name.endswith(".db"):
                if remove_path(item):
                    cleaned += 1
                continue

            # Target folders (e.g. 192.168.200.129, 192.168.200.129_8091, etc.)
            if item.is_dir():
                # Check if it's a target directory containing scan outputs
                has_findings = (
                    (item / "findings.json").exists()
                    or (item / "logic_findings.json").exists()
                    or (item / "report.html").exists()
                    or (item / "raw").exists()
                    or any(p.name.startswith("port_") for p in item.iterdir() if p.is_dir())
                )
                if has_findings or "_" in name or "." in name:
                    if remove_path(item):
                        cleaned += 1

    # Clean reports/ directory if present
    if reports_dir.exists():
        print(f"\n[*] Purging legacy reports from {reports_dir}...")
        for item in list(reports_dir.iterdir()):
            if remove_path(item):
                cleaned += 1

    return cleaned


def main():
    parser = argparse.ArgumentParser(description="Purge old raw reports, findings, and logs.")
    parser.add_argument("--all", action="store_true", help="Purge all historical scan findings and raw reports.")
    parser.add_argument("--target", "-t", type=str, default=None, help="Purge findings and reports for a specific target.")
    parser.add_argument("--output-dir", type=str, default="output", help="Path to output directory (default: output).")
    parser.add_argument("--reports-dir", type=str, default="reports", help="Path to reports directory (default: reports).")

    args = parser.parse_args()

    out_path = Path(args.output_dir).resolve()
    rep_path = Path(args.reports_dir).resolve()

    if not args.all and not args.target:
        print("[!] Specify either --all to purge all outputs or --target <id/port> to purge a specific target.")
        print("Example: python scripts/clean_reports.py --all")
        print("Example: python scripts/clean_reports.py -t dvwa-local")
        sys.exit(1)

    total_removed = 0
    if args.target:
        total_removed += clean_target_artifacts(args.target, out_path)
    elif args.all:
        total_removed += clean_all_outputs(out_path, rep_path)

    print(f"\n[+] Cleanup complete. Total artifacts removed: {total_removed}")


if __name__ == "__main__":
    main()
