import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.integrations.scanners.nessus")


class NessusReportParser:
    """
    Parser for Nessus .nessus (NessusClientData_v2 XML) scan exports.
    Extracts host metadata, open ports, plugin IDs, CVEs, CVSS scores, and evidence logs.
    """

    @staticmethod
    def parse_file(file_path: str | Path) -> Dict[str, Any]:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Nessus file not found: {file_path}")

        tree = ET.parse(str(path))
        root = tree.getroot()

        hosts_data = []
        all_findings = []

        # Find Report block
        report_elem = root.find("Report")
        if report_elem is None:
            return {"hosts": [], "findings": []}

        for host in report_elem.findall("ReportHost"):
            hostname = host.get("name", "unknown")
            host_props = {}
            
            # Extract HostProperties
            tag_elem = host.find("HostProperties")
            if tag_elem is not None:
                for tag in tag_elem.findall("tag"):
                    host_props[tag.get("name")] = tag.text

            ip_address = host_props.get("host-ip", hostname)
            os_name = host_props.get("operating-system", "Unknown OS")

            host_findings = []
            for item in host.findall("ReportItem"):
                plugin_id = item.get("pluginID")
                plugin_name = item.get("pluginName", "Nessus Finding")
                port = item.get("port", "0")
                protocol = item.get("protocol", "tcp")
                svc_name = item.get("svc_name", "unknown")
                severity_num = int(item.get("severity", "0"))

                # Convert numeric severity: 0=Info, 1=Low, 2=Med, 3=High, 4=Crit
                sev_map = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
                severity = sev_map.get(severity_num, "INFO")

                cve_list = [cve.text for cve in item.findall("cve") if cve.text]
                cvss3_base = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score")
                description = item.findtext("description") or ""
                solution = item.findtext("solution") or ""
                plugin_output = item.findtext("plugin_output") or ""

                finding_record = {
                    "plugin_id": plugin_id,
                    "name": plugin_name,
                    "severity": severity,
                    "host": hostname,
                    "ip": ip_address,
                    "port": int(port) if port.isdigit() else 0,
                    "protocol": protocol,
                    "service": svc_name,
                    "cve_ids": cve_list,
                    "cvss_score": float(cvss3_base) if cvss3_base else None,
                    "description": description.strip(),
                    "remediation": solution.strip(),
                    "evidence": plugin_output.strip(),
                    "source": "nessus_scanner",
                }

                host_findings.append(finding_record)
                all_findings.append(finding_record)

            hosts_data.append({
                "hostname": hostname,
                "ip": ip_address,
                "os": os_name,
                "findings_count": len(host_findings),
            })

        logger.info(f"Parsed .nessus report: {len(hosts_data)} hosts, {len(all_findings)} total findings.")
        return {
            "source_type": "nessus",
            "total_hosts": len(hosts_data),
            "total_findings": len(all_findings),
            "hosts": hosts_data,
            "findings": all_findings,
        }
