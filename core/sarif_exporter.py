import json
import logging
import re
from pathlib import Path
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse

logger = logging.getLogger("ai_asset_discovery.core.sarif_exporter")


class SARIFExporter:
    """
    Enterprise OASIS SARIF v2.1.0 Exporter.
    Translates DAST findings, BOLA matrices, and AST results into the standard SARIF JSON
    format consumed natively by GitHub Advanced Security (Code Scanning), GitLab Security Dashboard,
    Azure DevOps, and SonarQube.
    """

    SEVERITY_MAP = {
        "CRITICAL": {"level": "error", "security_severity": "9.5"},
        "HIGH": {"level": "error", "security_severity": "8.0"},
        "MEDIUM": {"level": "warning", "security_severity": "5.5"},
        "LOW": {"level": "note", "security_severity": "2.5"},
        "INFO": {"level": "note", "security_severity": "1.0"},
    }

    @classmethod
    def export_sarif(
        cls,
        findings: List[Dict[str, Any]],
        target_name: str = "Application Target",
        tool_version: str = "4.0.0",
    ) -> Dict[str, Any]:
        """
        Generate complete OASIS SARIF 2.1.0 schema document.
        """
        rules: List[Dict[str, Any]] = []
        results: List[Dict[str, Any]] = []
        rule_ids: Dict[str, int] = {}

        for finding in findings:
            raw = finding.get("raw", {})
            info = raw.get("info", {}) if isinstance(raw, dict) else {}

            f_id = (finding.get("template_id") or finding.get("type") or "sec-vuln").replace(" ", "-")
            name = finding.get("name") or "Security Vulnerability"
            severity = (finding.get("severity") or "HIGH").upper()
            matched_at = finding.get("matched_at") or "http://target.local"
            description = finding.get("description") or info.get("description") or f"Discovered {name} at {matched_at}."
            impact = info.get("impact") or "Potential compromise of confidentiality, integrity, or availability."
            remediation = info.get("remediation") or "Remediate according to OWASP secure coding guidelines."
            curl_cmd = raw.get("curl-command") if isinstance(raw, dict) else ""
            cve_ids = finding.get("cve_ids", [])

            sev_meta = cls.SEVERITY_MAP.get(severity, cls.SEVERITY_MAP["HIGH"])
            level = sev_meta["level"]
            sec_sev = sev_meta["security_severity"]

            # Register Rule if not yet present
            if f_id not in rule_ids:
                rule_ids[f_id] = len(rules)
                rule_def = {
                    "id": f_id,
                    "name": _clean_rule_name(name),
                    "shortDescription": {"text": name},
                    "fullDescription": {"text": description},
                    "help": {
                        "text": f"{remediation}\n\nImpact: {impact}",
                        "markdown": f"### Remediation\n{remediation}\n\n### Impact\n{impact}\n\n### Reproduction\n```bash\n{curl_cmd or 'N/A'}\n```",
                    },
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "security-severity": sec_sev,
                        "tags": ["security", "dast", "owasp"] + [c.lower() for c in cve_ids],
                    },
                }
                rules.append(rule_def)

            # Build Location URI
            clean_uri = matched_at
            if "://" in matched_at:
                try:
                    p = urlparse(matched_at)
                    clean_uri = f"{p.scheme}://{p.netloc}{p.path or '/'}"
                except Exception:
                    clean_uri = matched_at

            # Build Result Entry
            res_entry = {
                "ruleId": f_id,
                "ruleIndex": rule_ids[f_id],
                "level": level,
                "message": {
                    "text": f"{name}: Confirmed on {matched_at}. {description}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": clean_uri,
                            },
                            "region": {
                                "startLine": 1,
                                "startColumn": 1,
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": severity,
                    "matched_at": matched_at,
                    "reproduction": curl_cmd,
                    "cve_ids": cve_ids,
                },
            }
            results.append(res_entry)

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "N-Astra Autonomous Offensive Security Platform",
                            "version": tool_version,
                            "informationUri": "https://github.com/n-astra",
                            "rules": rules,
                        }
                    },
                    "automationDetails": {
                        "id": f"scan-{target_name}",
                    },
                    "results": results,
                }
            ],
        }
        return sarif_doc


class DevSecOpsFormatter:
    """
    Enterprise Issue Formatter for Jira & ServiceNow SecOps Incident Response.
    """

    PRIORITY_MAP = {
        "CRITICAL": {"jira": "Highest", "snow_sev": "1", "snow_prio": "1"},
        "HIGH": {"jira": "High", "snow_sev": "2", "snow_prio": "2"},
        "MEDIUM": {"jira": "Medium", "snow_sev": "3", "snow_prio": "3"},
        "LOW": {"jira": "Low", "snow_sev": "4", "snow_prio": "4"},
        "INFO": {"jira": "Lowest", "snow_sev": "5", "snow_prio": "5"},
    }

    @classmethod
    def format_jira_issue(cls, finding: Dict[str, Any], project_key: str = "SEC") -> Dict[str, Any]:
        """
        Format finding into Atlassian Jira REST API v2/v3 compatible issue creation payload.
        """
        name = finding.get("name") or "Security Vulnerability"
        severity = (finding.get("severity") or "HIGH").upper()
        matched_at = finding.get("matched_at") or "Unknown Endpoint"
        cve_ids = finding.get("cve_ids", [])
        raw = finding.get("raw", {})
        info = raw.get("info", {}) if isinstance(raw, dict) else {}

        description = finding.get("description") or info.get("description") or "Automated finding detected by SEC-AGI."
        impact = info.get("impact") or "Compromise of application security posture."
        remediation = info.get("remediation") or "Follow standard remediation practices."
        curl_cmd = raw.get("curl-command") if isinstance(raw, dict) else ""

        prio_info = cls.PRIORITY_MAP.get(severity, cls.PRIORITY_MAP["HIGH"])

        jira_desc = (
            f"h2. Vulnerability Details\n"
            f"*Finding:* {name}\n"
            f"*Severity:* {severity}\n"
            f"*Target:* {matched_at}\n"
            f"*CVE / CWE:* {', '.join(cve_ids) if cve_ids else 'N/A'}\n\n"
            f"h3. Description\n{description}\n\n"
            f"h3. Impact\n{impact}\n\n"
            f"h3. Reproduction\n"
            f"{{code:bash}}\n{curl_cmd or 'N/A'}\n{{code}}\n\n"
            f"h3. Recommended Remediation\n{remediation}\n"
        )

        return {
            "fields": {
                "project": {"key": project_key},
                "summary": f"[SEC-{severity}] {name} on {matched_at[:80]}",
                "issuetype": {"name": "Bug"},
                "priority": {"name": prio_info["jira"]},
                "description": jira_desc,
                "labels": ["security", "dast", "sec-agi", severity.lower()] + [c.lower() for c in cve_ids],
            }
        }

    @classmethod
    def format_servicenow_incident(cls, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Format finding into ServiceNow SecOps Table API (sn_si_incident or incident) payload.
        """
        name = finding.get("name") or "Security Incident"
        severity = (finding.get("severity") or "HIGH").upper()
        matched_at = finding.get("matched_at") or "Unknown Endpoint"
        raw = finding.get("raw", {})
        curl_cmd = raw.get("curl-command") if isinstance(raw, dict) else ""
        cve_ids = finding.get("cve_ids", [])

        prio_info = cls.PRIORITY_MAP.get(severity, cls.PRIORITY_MAP["HIGH"])

        return {
            "short_description": f"Security Vulnerability: {name} ({severity})",
            "description": (
                f"Automated security platform detected a {severity} vulnerability on {matched_at}.\n"
                f"CVE/CWE: {', '.join(cve_ids) if cve_ids else 'N/A'}\n\n"
                f"Reproduction command:\n{curl_cmd or 'N/A'}"
            ),
            "severity": prio_info["snow_sev"],
            "priority": prio_info["snow_prio"],
            "category": "Security",
            "subcategory": "Application Vulnerability",
            "impact": prio_info["snow_sev"],
            "urgency": prio_info["snow_prio"],
            "work_notes": f"Ingested from SEC-AGI Autonomous Security Swarm for target: {matched_at}",
        }

    @classmethod
    def export_devsecops_bundle(
        cls,
        findings: List[Dict[str, Any]],
        output_dir: Path,
        target_name: str = "target",
    ) -> Dict[str, str]:
        """
        Generate and persist the complete DevSecOps suite:
        1. findings.sarif (GitHub / GitLab / Azure DevOps)
        2. jira_tickets.json (Atlassian Jira)
        3. servicenow_incidents.json (ServiceNow SecOps)
        """
        output_dir.mkdir(parents=True, exist_ok=True)

        # 1. SARIF Export
        sarif_doc = SARIFExporter.export_sarif(findings, target_name=target_name)
        sarif_path = output_dir / "findings.sarif"
        with open(sarif_path, "w", encoding="utf-8") as f:
            json.dump(sarif_doc, f, indent=2)

        # 2. Jira Export
        jira_tickets = [cls.format_jira_issue(f) for f in findings]
        jira_path = output_dir / "jira_tickets.json"
        with open(jira_path, "w", encoding="utf-8") as f:
            json.dump(jira_tickets, f, indent=2)

        # 3. ServiceNow Export
        snow_incidents = [cls.format_servicenow_incident(f) for f in findings]
        snow_path = output_dir / "servicenow_incidents.json"
        with open(snow_path, "w", encoding="utf-8") as f:
            json.dump(snow_incidents, f, indent=2)

        logger.info(f"[+] [DevSecOps] Exported SARIF ({sarif_path.name}), Jira ({jira_path.name}), and ServiceNow ({snow_path.name})")
        return {
            "sarif_path": str(sarif_path),
            "jira_path": str(jira_path),
            "servicenow_path": str(snow_path),
        }


def _clean_rule_name(raw_name: str) -> str:
    """Normalize rule name to valid alphanumeric identifier."""
    cleaned = re.sub(r"[^a-zA-Z0-9_\-]", "", raw_name.replace(" ", "-"))
    return cleaned[:64] or "Rule"
