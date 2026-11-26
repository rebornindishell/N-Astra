"""
Unified Orchestrator for Code Security (SAST, SCA, and IAST).
Produces structured JSON reports and OASIS SARIF v2.1.0 exports for DevSecOps pipelines.
"""
import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional

from core.code_security.models import (
    CodeSecurityReport,
    SASTFinding,
    SCAFinding,
    IASTTrace,
    Severity,
)
from core.code_security.sast_engine import SASTEngine
from core.code_security.sca_engine import SCAEngine
from core.code_security.iast_agent import IASTCorrelationManager

logger = logging.getLogger("ai_asset_discovery.code_security.orchestrator")


class CodeSecurityOrchestrator:
    """
    Main entrypoint for local codebase and repository security auditing.
    """

    def __init__(self, enable_semgrep: bool = True):
        self.sast_engine = SASTEngine(semgrep_enabled=enable_semgrep)
        self.sca_engine = SCAEngine()
        self.iast_manager = IASTCorrelationManager.get_instance()

    def run_full_audit(
        self,
        target_dir: str | Path,
        scan_sast: bool = True,
        scan_sca: bool = True,
        include_iast: bool = True,
        output_dir: Optional[Path] = None,
    ) -> CodeSecurityReport:
        target_path = Path(target_dir).resolve()
        logger.info(f"[Code Security] Launching comprehensive audit on '{target_path}' (SAST: {scan_sast}, SCA: {scan_sca}, IAST: {include_iast})")

        sast_findings: List[SASTFinding] = []
        sca_findings: List[SCAFinding] = []
        iast_traces: List[IASTTrace] = []

        if scan_sast:
            sast_findings = self.sast_engine.scan_directory(target_path)

        if scan_sca:
            sca_findings = self.sca_engine.scan_directory(target_path)

        if include_iast:
            iast_traces = self.iast_manager.get_traces()

        report = CodeSecurityReport(
            target_path=str(target_path),
            sast_findings=sast_findings,
            sca_findings=sca_findings,
            iast_traces=iast_traces,
            sink_inventory=getattr(self.sast_engine, "last_sink_inventory", []),
        )
        report.compute_summary()

        if output_dir:
            out_p = Path(output_dir)
            out_p.mkdir(parents=True, exist_ok=True)
            report_file = out_p / "code_security_report.json"
            sarif_file = out_p / "code_security_sarif.json"

            with open(report_file, "w", encoding="utf-8") as f:
                json.dump(report.to_dict(), f, indent=2)
            logger.info(f"[Code Security] Saved JSON report to {report_file}")

            # Export standard SARIF v2.1.0
            sarif_data = self.to_sarif(report)
            with open(sarif_file, "w", encoding="utf-8") as f:
                json.dump(sarif_data, f, indent=2)
            logger.info(f"[Code Security] Exported OASIS SARIF v2.1.0 to {sarif_file}")

        return report

    @classmethod
    def to_sarif(cls, report: CodeSecurityReport) -> Dict[str, Any]:
        """
        Converts SAST, SCA, and IAST findings to standard OASIS SARIF v2.1.0.
        Compatible with GitHub Security Code Scanning and DevSecOps tools.
        """
        results = []
        rules = {}

        # 1. Convert SAST findings
        for f in report.sast_findings:
            rule_id = f.cwe_id or f.category.name
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "defaultConfiguration": {
                        "level": "error" if f.severity in {Severity.CRITICAL, Severity.HIGH} else "warning"
                    },
                }

            results.append({
                "ruleId": rule_id,
                "message": {"text": f"{f.title}: {f.description} (AI Triage: {f.ai_triage_verdict.value})"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.location.file_path},
                        "region": {
                            "startLine": f.location.line_number,
                            "startColumn": f.location.column or 1,
                            "snippet": {"text": f.location.code_snippet},
                        },
                    }
                }],
            })

        # 2. Convert SCA findings
        for sca in report.sca_findings:
            rule_id = sca.advisory_id
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"Vulnerable Dependency: {sca.package_name}",
                    "shortDescription": {"text": sca.title},
                    "fullDescription": {"text": sca.description},
                    "defaultConfiguration": {"level": "error"},
                }

            results.append({
                "ruleId": rule_id,
                "message": {
                    "text": f"{sca.title}. Reachable: {sca.is_reachable}. AI: {sca.ai_reasoning}"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": sca.manifest_file},
                        "region": {"startLine": 1},
                    }
                }],
            })

        # 3. Convert IAST traces
        for trace in report.iast_traces:
            rule_id = f"IAST-{trace.vulnerability_category.name}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"Interactive Runtime Sink Taint: {trace.vulnerability_category.value}",
                    "shortDescription": {"text": f"Runtime Tainted Sink in {trace.sink_name}"},
                    "defaultConfiguration": {"level": "error"},
                }

            first_frame = trace.stack_trace[0] if trace.stack_trace else "unknown:1 in unknown"
            file_part = first_frame.split(" in ")[0] if " in " in first_frame else first_frame
            line_no = 1
            if ":" in file_part:
                try:
                    parts = file_part.rsplit(":", 1)
                    file_part = parts[0]
                    line_no = int(parts[1])
                except Exception:
                    pass

            results.append({
                "ruleId": rule_id,
                "message": {
                    "text": f"[IAST Verified Exploit] Parameter '{trace.tainted_param_name}' reached dangerous sink '{trace.sink_name}' with value '{trace.tainted_param_value}'"
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_part},
                        "region": {"startLine": line_no},
                    }
                }],
            })

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "N-Astra Code Security Engine (AI SAST/SCA/IAST)",
                        "version": "2.5.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }],
        }
        return sarif_doc
