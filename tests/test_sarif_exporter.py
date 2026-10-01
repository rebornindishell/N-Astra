import json
import tempfile
import unittest
from pathlib import Path
from core.sarif_exporter import SARIFExporter, DevSecOpsFormatter


class TestSARIFExporter(unittest.TestCase):

    def setUp(self):
        self.findings = [
            {
                "name": "SQL Injection (Error-Based)",
                "template_id": "dast_sqli",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128/mutillidae/index.php?page=user-info.php&username=admin'",
                "cve_ids": ["CWE-89"],
                "description": "SQL Injection vulnerability on username parameter.",
                "raw": {
                    "curl-command": "curl -i -s 'http://192.168.200.128/mutillidae/index.php?page=user-info.php&username=admin%27'",
                    "info": {
                        "impact": "Database extraction.",
                        "remediation": "Use prepared statements.",
                    }
                }
            },
            {
                "name": "Cross-Site Scripting (Reflected)",
                "template_id": "dast_xss",
                "severity": "MEDIUM",
                "matched_at": "http://192.168.200.128/dvwa/vulnerabilities/xss_r/?name=<script>alert(1)</script>",
                "cve_ids": ["CWE-79"],
            }
        ]

    def test_sarif_v210_generation(self):
        """Test generation and compliance of OASIS SARIF v2.1.0 output."""
        sarif = SARIFExporter.export_sarif(self.findings, target_name="Metasploitable2")

        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-schema-2.1.0.json", sarif["$schema"])
        self.assertEqual(len(sarif["runs"]), 1)

        run = sarif["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        results = run["results"]

        self.assertEqual(len(rules), 2)
        self.assertEqual(len(results), 2)

        # Check CRITICAL rule mapping to 'error'
        sqli_rule = [r for r in rules if r["id"] == "dast_sqli"][0]
        self.assertEqual(sqli_rule["defaultConfiguration"]["level"], "error")
        self.assertEqual(sqli_rule["properties"]["security-severity"], "9.5")

        # Check MEDIUM rule mapping to 'warning'
        xss_rule = [r for r in rules if r["id"] == "dast_xss"][0]
        self.assertEqual(xss_rule["defaultConfiguration"]["level"], "warning")

        # Check location URI
        self.assertIn("192.168.200.128", results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_jira_issue_formatter(self):
        """Test Jira issue creation payload formatting."""
        sqli = self.findings[0]
        jira = DevSecOpsFormatter.format_jira_issue(sqli, project_key="PRODSEC")

        fields = jira["fields"]
        self.assertEqual(fields["project"]["key"], "PRODSEC")
        self.assertEqual(fields["issuetype"]["name"], "Bug")
        self.assertEqual(fields["priority"]["name"], "Highest")
        self.assertIn("[SEC-CRITICAL]", fields["summary"])
        self.assertIn("curl -i -s", fields["description"])
        self.assertIn("cwe-89", fields["labels"])

    def test_servicenow_formatter(self):
        """Test ServiceNow SecOps SIR incident formatting."""
        sqli = self.findings[0]
        snow = DevSecOpsFormatter.format_servicenow_incident(sqli)

        self.assertIn("Security Vulnerability: SQL Injection (Error-Based)", snow["short_description"])
        self.assertEqual(snow["severity"], "1")
        self.assertEqual(snow["priority"], "1")
        self.assertEqual(snow["category"], "Security")
        self.assertEqual(snow["subcategory"], "Application Vulnerability")
        self.assertIn("curl -i -s", snow["description"])

    def test_export_devsecops_bundle(self):
        """Test full disk export of SARIF, Jira, and ServiceNow bundle."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            res = DevSecOpsFormatter.export_devsecops_bundle(self.findings, tmp_path, target_name="testapp")

            self.assertTrue(Path(res["sarif_path"]).exists())
            self.assertTrue(Path(res["jira_path"]).exists())
            self.assertTrue(Path(res["servicenow_path"]).exists())

            # Validate SARIF JSON loads cleanly
            sarif_content = json.loads(Path(res["sarif_path"]).read_text(encoding="utf-8"))
            self.assertEqual(sarif_content["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
