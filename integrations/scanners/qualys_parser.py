import json
import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.integrations.scanners.qualys")


class QualysReportParser:
    """
    Parser for Qualys XML & JSON vulnerability scan exports.
    Normalizes Qualys IDs (QIDs), vulnerability severities, CVE mappings, and host assets.
    """

    @staticmethod
    def parse_file(file_path: str | Path) -> Dict[str, Any]:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Qualys report file not found: {file_path}")

        # Check if JSON or XML
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read(500)
                if content.strip().startswith("{") or content.strip().startswith("["):
                    return QualysReportParser._parse_json(path)
        except Exception:
            pass

        return QualysReportParser._parse_xml(path)

    @staticmethod
    def _parse_xml(path: Path) -> Dict[str, Any]:
        tree = ET.parse(str(path))
        root = tree.getroot()
        all_findings = []
        hosts_seen = set()

        for host in root.findall(".//HOST") + root.findall(".//IP"):
            ip = host.findtext("IP") or host.get("value", "unknown")
            hostname = host.findtext("DNS") or host.findtext("NETBIOS") or ip
            hosts_seen.add(hostname)

            for vuln in host.findall(".//CAT_ENTRY") + host.findall(".//VULN"):
                qid = vuln.findtext("QID") or vuln.get("qid", "QID-0")
                title = vuln.findtext("TITLE") or vuln.findtext("NAME") or f"Qualys QID {qid}"
                sev_num = vuln.findtext("SEVERITY") or vuln.get("severity", "3")
                
                sev_map = {"1": "INFO", "2": "LOW", "3": "MEDIUM", "4": "HIGH", "5": "CRITICAL"}
                severity = sev_map.get(str(sev_num), "MEDIUM")
                
                cve_list = [c.text for c in vuln.findall(".//CVE") if c.text]
                diag = vuln.findtext("DIAGNOSIS") or vuln.findtext("RESULT") or ""
                solution = vuln.findtext("CONSEQUENCE") or vuln.findtext("SOLUTION") or ""

                finding = {
                    "plugin_id": f"QID-{qid}",
                    "name": title,
                    "severity": severity,
                    "host": hostname,
                    "ip": ip,
                    "port": 0,
                    "cve_ids": cve_list,
                    "description": diag.strip(),
                    "remediation": solution.strip(),
                    "source": "qualys_scanner",
                }
                all_findings.append(finding)

        logger.info(f"Parsed Qualys report: {len(hosts_seen)} hosts, {len(all_findings)} findings.")
        return {
            "source_type": "qualys",
            "total_hosts": len(hosts_seen),
            "total_findings": len(all_findings),
            "findings": all_findings,
        }

    @staticmethod
    def _parse_json(path: Path) -> Dict[str, Any]:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        findings = []
        items = data if isinstance(data, list) else data.get("findings", data.get("data", []))
        for item in items:
            findings.append({
                "plugin_id": f"QID-{item.get('qid', '0')}",
                "name": item.get("title") or item.get("name", "Qualys Finding"),
                "severity": (item.get("severity") or "MEDIUM").upper(),
                "host": item.get("host") or item.get("ip", "unknown"),
                "ip": item.get("ip", ""),
                "cve_ids": item.get("cves", []),
                "description": item.get("diagnosis", ""),
                "remediation": item.get("solution", ""),
                "source": "qualys_scanner",
            })

        return {
            "source_type": "qualys",
            "total_hosts": len(set([f['host'] for f in findings])),
            "total_findings": len(findings),
            "findings": findings,
        }
