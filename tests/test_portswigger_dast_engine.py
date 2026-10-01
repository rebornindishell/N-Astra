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


if __name__ == "__main__":
    unittest.main()
