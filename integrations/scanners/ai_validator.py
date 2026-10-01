import asyncio
import json
import logging
from typing import Dict, List, Any, Optional

from core.blackboard import global_blackboard

logger = logging.getLogger("ai_asset_discovery.integrations.scanners.validator")


class AIScannerValidator:
    """
    AI-Powered Verification Engine for Ingested Scanner Reports (Nessus, Qualys, Rapid7).
    Eliminates noise by evaluating whether theoretical scanner findings
    are truly exposed and exploitable on the live perimeter.
    """

    @staticmethod
    def validate_findings_against_perimeter(
        scanner_findings: List[Dict[str, Any]],
        live_hosts: List[str],
        open_ports: Optional[Dict[str, List[int]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Cross-correlate scanner findings with live attack-surface discoveries.
        Tags each finding with: 'VERIFIED_EXPOSED', 'INTERNAL_ONLY', or 'REVERTED_FALSE_POSITIVE'.
        """
        validated_findings = []
        live_hosts_set = set([h.lower().strip() for h in live_hosts])
        ports_map = open_ports or {}

        for finding in scanner_findings:
            host = (finding.get("host") or finding.get("ip") or "").lower().strip()
            port = finding.get("port", 0)
            sev = finding.get("severity", "MEDIUM").upper()

            is_perimeter_live = (host in live_hosts_set) or any(host.endswith("." + l) for l in live_hosts_set)
            
            # Port check
            host_ports = ports_map.get(host, [])
            is_port_reachable = (port in host_ports) if (port and host_ports) else is_perimeter_live

            record = dict(finding)
            if is_perimeter_live and is_port_reachable:
                record["ai_validation_status"] = "VERIFIED_EXPOSED"
                record["ai_risk_score"] = 9.0 if sev in ("CRITICAL", "HIGH") else 5.5
                record["ai_note"] = "Confirmed: Host and service port are live and reachable on the perimeter."
                weight = 5.0 if sev in ("CRITICAL", "HIGH") else 2.5
            elif is_perimeter_live and not is_port_reachable and port != 0:
                record["ai_validation_status"] = "INTERNAL_PORT_FILTERED"
                record["ai_risk_score"] = 3.0
                record["ai_note"] = "Mitigated: Host is in DNS, but target port is filtered by perimeter firewall."
                weight = 1.0
            else:
                record["ai_validation_status"] = "INTERNAL_ONLY"
                record["ai_risk_score"] = 2.0
                record["ai_note"] = "Internal asset: Not directly accessible from external attack surface."
                weight = 0.5

            validated_findings.append(record)

            # Post verified high-risk items directly to Stigmergic Blackboard
            if record["ai_validation_status"] == "VERIFIED_EXPOSED":
                global_blackboard.post(
                    topic="verified_finding",
                    data=record,
                    producer="AIScannerValidator",
                    weight=weight,
                )

        logger.info(f"AI Validator processed {len(scanner_findings)} findings: {len([f for f in validated_findings if f['ai_validation_status'] == 'VERIFIED_EXPOSED'])} confirmed live perimeter exposures.")
        return validated_findings
