import unittest
from core.chaining_engine import AttackPathChainingEngine


class TestAttackPathChainingEngine(unittest.TestCase):

    def setUp(self):
        self.assets = [
            {"hostname": "metasploitable2.local", "ips": ["192.168.200.128"]},
            {"hostname": "juiceshop.local", "ips": ["192.168.200.128"]},
        ]

    def test_credential_to_rce_chain(self):
        """Test chaining harvested credentials with authenticated Command Injection."""
        findings = [
            {
                "type": "credential_leak",
                "name": "Exposed Hardcoded Credentials",
                "matched_at": "http://192.168.200.128/dvwa/login.php",
                "details": {"user": "admin", "pass": "password"},
            },
            {
                "template_id": "direct-cmdi",
                "name": "OS Command Injection",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128/dvwa/vulnerabilities/exec/",
                "details": {"payload": "127.0.0.1; id"},
            }
        ]
        chains = AttackPathChainingEngine.identify_attack_chains(self.assets, findings)
        self.assertTrue(len(chains) >= 1)
        rce_chain = [c for c in chains if c["blast_impact"] == "CRITICAL_SYSTEM_COMPROMISE"][0]
        self.assertEqual(rce_chain["severity"], "CRITICAL")
        self.assertGreaterEqual(rce_chain["blast_radius_score"], 95)
        self.assertEqual(len(rce_chain["steps"]), 3)

    def test_bfla_does_not_trigger_rce_chain(self):
        """Test that BFLA with 'executed' in description does not falsely trigger RCE chain."""
        findings = [
            {
                "type": "credential_leak",
                "name": "Exposed Hardcoded Credentials",
                "matched_at": "http://192.168.200.128:3000/login",
                "details": {"user": "admin", "pass": "admin123"},
            },
            {
                "template_id": "bfla-admin-endpoint",
                "name": "Broken Function Level Authorization (BFLA)",
                "severity": "HIGH",
                "matched_at": "http://192.168.200.128:3000/api/Users",
                "description": "Privileged administrative endpoint for user management can be successfully executed without admin role.",
                "details": {},
            }
        ]
        chains = AttackPathChainingEngine.identify_attack_chains(self.assets, findings)
        rce_chains = [c for c in chains if c["blast_impact"] == "CRITICAL_SYSTEM_COMPROMISE"]
        self.assertEqual(len(rce_chains), 0, "BFLA should not be misclassified as RCE")

    def test_sourcemap_to_bola_chain(self):
        """Test chaining exposed JS source maps with multi-tenant BOLA."""
        findings = [
            {
                "template_id": "exposed-source-map",
                "name": "Exposed JavaScript Source Map (.map)",
                "severity": "MEDIUM",
                "matched_at": "http://192.168.200.128:3000/main.js.map",
                "details": {"sources_count": 140},
            },
            {
                "template_id": "bola-cross-tenant-idor",
                "name": "Broken Object Level Authorization (BOLA)",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128:3000/rest/basket/1",
                "details": {"target_param": "basket_id"},
            }
        ]
        chains = AttackPathChainingEngine.identify_attack_chains(self.assets, findings)
        self.assertTrue(len(chains) >= 1)
        bola_chain = [c for c in chains if c["blast_impact"] == "TENANT_DATA_EXFILTRATION_AND_ATO"][0]
        self.assertEqual(bola_chain["severity"], "CRITICAL")
        self.assertGreaterEqual(bola_chain["blast_radius_score"], 90)

    def test_sqli_and_oast_chains(self):
        """Test SQL injection and Out-Of-Band blind callback chaining."""
        findings = [
            {
                "template_id": "direct-sqli",
                "name": "SQL Injection",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128/mutillidae/index.php?page=user-info.php",
                "details": {"technique": "Boolean-based SQLi"},
            },
            {
                "type": "oast_callback",
                "name": "Out-Of-Band Blind Interaction (OAST)",
                "severity": "HIGH",
                "matched_at": "http://192.168.200.128/mutillidae/index.php?page=dns-lookup.php",
                "details": {"correlation_id": "oast-1234"},
            }
        ]
        chains = AttackPathChainingEngine.identify_attack_chains(self.assets, findings)
        self.assertTrue(any(c["blast_impact"] == "DATABASE_COMPROMISE_AND_DATA_THEFT" for c in chains))
        self.assertTrue(any(c["blast_impact"] == "INTERNAL_NETWORK_PIVOT_AND_SSRF" for c in chains))

    def test_blast_radius_and_cytoscape(self):
        """Test organizational blast radius metrics and Cytoscape graph synthesis."""
        findings = [
            {
                "template_id": "direct-cmdi",
                "name": "OS Command Injection",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128/dvwa/vulnerabilities/exec/",
            },
            {
                "template_id": "direct-sqli",
                "name": "SQL Injection",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.200.128/mutillidae/index.php?page=user-info.php",
            }
        ]
        chains = AttackPathChainingEngine.identify_attack_chains(self.assets, findings)
        blast = AttackPathChainingEngine.compute_blast_radius(findings, chains)

        self.assertGreaterEqual(blast["blast_radius_score"], 80)
        self.assertEqual(blast["risk_tier"], "CRITICAL")
        self.assertEqual(blast["classification"], "CRITICAL_SYSTEM_COMPROMISE")
        self.assertIn("192.168.200.128", blast["compromised_assets"])

        # Test Cytoscape export
        cyto = AttackPathChainingEngine.build_cytoscape_attack_graph(chains)
        self.assertIn("elements", cyto)
        self.assertGreater(cyto["total_nodes"], 0)
        self.assertGreater(cyto["total_edges"], 0)
        self.assertTrue(any(n["data"].get("type") == "crown_jewel" for n in cyto["elements"]["nodes"]))


if __name__ == "__main__":
    unittest.main()
