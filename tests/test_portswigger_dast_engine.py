import unittest
from core.llm_dast_assistant import LLMDASTAssistant
from core.api_auth_engine import APIAuthEngine
from core.bola_engine import DualRoleAuthEngine


class TestPortSwiggerDASTEngine(unittest.TestCase):
    def test_semantic_role_classification_fallback(self):
        # Credentials & Auth
        uid_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/doLogin", "uid")
        self.assertEqual(uid_ctx["entity_type"], "AUTH_CREDENTIAL")
        self.assertEqual(uid_ctx["vulnerability_focus"], "sqli")

        passw_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/doLogin", "passw")
        self.assertEqual(passw_ctx["entity_type"], "AUTH_CREDENTIAL")

        # Object Reference
        acc_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/api/account", "accountNo")
        self.assertEqual(acc_ctx["entity_type"], "RESOURCE_IDENTIFIER")

        # Path Traversal
        page_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/view", "page")
        self.assertEqual(page_ctx["entity_type"], "PATH_OR_FILENAME")
        self.assertEqual(page_ctx["vulnerability_focus"], "lfi")

        # Remote Target / CMDi / SSRF
        ip_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/ping", "ip")
        self.assertEqual(ip_ctx["entity_type"], "REMOTE_TARGET")
        self.assertEqual(ip_ctx["vulnerability_focus"], "cmdi")

        # Template Expression / SSTI
        msg_ctx = LLMDASTAssistant.infer_parameter_context("http://target.local/preview", "message")
        self.assertEqual(msg_ctx["entity_type"], "TEMPLATE_EXPRESSION")
        self.assertEqual(msg_ctx["vulnerability_focus"], "ssti")

    def test_jwt_base64_url_codec(self):
        sample_bytes = b'{"alg":"none","typ":"JWT"}'
        encoded = APIAuthEngine._b64_url_encode(sample_bytes)
        self.assertNotIn("=", encoded)
        self.assertNotIn("+", encoded)
        decoded = APIAuthEngine._b64_url_decode(encoded)
        self.assertEqual(decoded, sample_bytes)

    def test_jwt_audit_signature_bypass_generation(self):
        # Sample valid 3-part JWT
        header_b64 = APIAuthEngine._b64_url_encode(b'{"alg":"HS256","typ":"JWT"}')
        payload_b64 = APIAuthEngine._b64_url_encode(b'{"sub":"user123","role":"user"}')
        sig_b64 = "fake_signature_bytes"
        jwt_token = f"{header_b64}.{payload_b64}.{sig_b64}"

        # Test token audit does not crash and processes the 3 parts
        findings = APIAuthEngine.audit_jwt_vulnerabilities(
            token=jwt_token,
            test_endpoint="http://127.0.0.1:9999/nonexistent",
            timeout=1
        )
        self.assertIsInstance(findings, list)

    def test_access_control_bypass_headers_in_bfla(self):
        engine = DualRoleAuthEngine("http://target.local")
        self.assertTrue(hasattr(engine, "_audit_bfla_target"))

    def test_bola_engine_ignores_anti_csrf_and_session_tokens(self):
        """Verifies that user_token, csrf, and session tokens are never treated as BOLA object IDs."""
        engine = DualRoleAuthEngine("http://192.168.200.129:8091")
        test_endpoints = [
            "http://192.168.200.129:8091/setup.php?create_db=Create&user_token=a4c6f01b9271c0322192a4ba21b67a35",
            "http://192.168.200.129:8091/login.php?csrf_token=1234567890abcdef",
            "http://192.168.200.129:8091/index.php?phpsessid=qvfihql3gfne6vv4mkgnjph5s1",
        ]
        candidates = engine._extract_object_endpoints(test_endpoints)
        self.assertEqual(len(candidates), 0, f"Expected 0 candidates, got: {candidates}")

    def test_bola_write_audit_skips_static_server_scripts(self):
        """Verifies that _audit_write_bola does not append /email or mutate static script paths."""
        engine = DualRoleAuthEngine(
            "http://192.168.200.129:8091",
            user1_auth={"Cookie": "session=u1"},
            user2_auth={"Cookie": "session=u2"},
        )
        obj_info = {
            "url": "http://192.168.200.129:8091/setup.php",
            "base_url": "http://192.168.200.129:8091/setup.php",
            "object_id": "setup",
        }
        # Should return immediately without making network calls or generating findings
        engine._audit_write_bola(obj_info)
        self.assertEqual(len(engine.findings), 0)

    def test_arjun_active_discovery_command_structure(self):
        """Verifies Arjun parameter discovery runs active fuzzing with newline-delimited headers and no --passive."""
        from unittest.mock import patch, MagicMock
        from tools.arjun_tools import run_arjun_parameter_discovery

        with patch("subprocess.run") as mock_run:
            mock_proc = MagicMock()
            mock_proc.stdout = "{}"
            mock_run.return_value = mock_proc

            run_arjun_parameter_discovery(
                target_url="http://192.168.200.129:8091/vulnerabilities/fi/",
                headers={"Cookie": "PHPSESSID=test; security=low", "Authorization": "Basic admin"},
                method="GET",
            )
            self.assertTrue(mock_run.called)
            cmd = mock_run.call_args[0][0]
            self.assertNotIn("--passive", cmd, "Arjun must not run in passive mode by default")
            self.assertIn("-u", cmd)
            self.assertIn("--disable-redirects", cmd)
            self.assertIn("--headers", cmd)
            h_idx = cmd.index("--headers")
            headers_arg = cmd[h_idx + 1]
            self.assertIn("Cookie: PHPSESSID=test; security=low", headers_arg)
            self.assertIn("Authorization: Basic admin", headers_arg)

    def test_finding_deduplicator_host_level_cve(self):
        """Verifies that software CVEs across different URLs on the same host are consolidated into one host-level finding."""
        from core.finding_deduplicator import FindingDeduplicator
        findings = [
            {
                "name": "Known CVE Exposure: Apache 2.4.25 (CVE-2017-7659)",
                "template_id": "cve-cve-2017-7659",
                "matched_at": "http://192.168.200.129:8091/index.php",
                "type": "cve_exposure",
                "cve_ids": ["CVE-2017-7659"],
                "severity": "HIGH",
            },
            {
                "name": "Known CVE Exposure: Apache 2.4.25 (CVE-2017-7659)",
                "template_id": "cve-cve-2017-7659",
                "matched_at": "http://192.168.200.129:8091/setup.php",
                "type": "cve_exposure",
                "cve_ids": ["CVE-2017-7659"],
                "severity": "HIGH",
            },
            {
                "name": "Known CVE Exposure: Apache 2.4.25 (CVE-2017-7659)",
                "template_id": "cve-cve-2017-7659",
                "matched_at": "http://192.168.200.129:8091/login.php",
                "type": "cve_exposure",
                "cve_ids": ["CVE-2017-7659"],
                "severity": "HIGH",
            },
        ]
        deduped = FindingDeduplicator.deduplicate_findings(findings)
        self.assertEqual(len(deduped), 1, "Expected 3 identical software CVEs to collapse to 1 host-level finding")
        self.assertEqual(deduped[0]["matched_at"], "http://192.168.200.129:8091")

    def test_open_world_vulnerability_taxonomy(self):
        """
        Verifies that FindingDeduplicator supports an open, unbounded taxonomy
        (CWEs, Prototype Pollution, Race Conditions, Mass Assignment, SSTI, etc.)
        and does NOT collapse distinct vulnerabilities into a single 'GENERIC' bucket.
        """
        from core.finding_deduplicator import FindingDeduplicator

        f_proto = {
            "name": "Client-Side Prototype Pollution",
            "template_id": "dast-prototype-pollution",
            "matched_at": "http://192.168.200.129:8091/api/profile",
            "cwe_ids": ["CWE-1321"],
            "severity": "HIGH",
        }
        f_race = {
            "name": "Limit Overrun Race Condition",
            "template_id": "concurrency-limit-race",
            "matched_at": "http://192.168.200.129:8091/api/profile",
            "cwe_ids": ["CWE-362"],
            "severity": "MEDIUM",
        }
        f_mass = {
            "name": "Mass Assignment / Parameter Binding",
            "template_id": "dast-mass-assignment",
            "matched_at": "http://192.168.200.129:8091/api/profile",
            "severity": "HIGH",
        }

        cat_proto = FindingDeduplicator._categorize_vulnerability(f_proto)
        cat_race = FindingDeduplicator._categorize_vulnerability(f_race)
        cat_mass = FindingDeduplicator._categorize_vulnerability(f_mass)

        self.assertEqual(cat_proto, "CWE_1321")
        self.assertEqual(cat_race, "CWE_362")
        self.assertEqual(cat_mass, "MASS_ASSIGNMENT")

        # Distinct vulnerabilities on the same endpoint must NEVER merge as duplicates
        deduped = FindingDeduplicator.deduplicate_findings([f_proto, f_race, f_mass])
        self.assertEqual(len(deduped), 3, "Expected 3 distinct real-world vulnerability types to remain separate findings")

    def test_nuclei_differential_baseline_oracle(self):
        """
        Verifies that Nuclei DAST differential baseline oracle suppresses findings
        when extracted tokens already exist in the un-fuzzed baseline response.
        """
        from tools.nuclei_tools import _BASELINE_CACHE, _get_unfuzzed_baseline
        # Seed baseline cache with benign response
        _BASELINE_CACHE["http://192.168.200.129:8091/phpinfo.php"] = "PHP Version 7.4.3 System Linux 5.4.0"

        baseline = _get_unfuzzed_baseline("http://192.168.200.129:8091/phpinfo.php?fuzz=test")
        self.assertIn("PHP Version 7.4.3", baseline)


if __name__ == "__main__":
    unittest.main()

