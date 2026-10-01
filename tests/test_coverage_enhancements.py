import json
import unittest
from unittest.mock import MagicMock, patch

from core.form_synthesizer import FormSynthesizer
from core.api_auth_engine import APIAuthEngine
from core.bola_engine import DualRoleAuthEngine
from tools.crawl_tools import crawl_endpoints_raw


class TestCoverageEnhancements(unittest.TestCase):
    """
    Formalized target-agnostic unit tests covering:
    1. Headless SPA dynamic crawling flag propagation in Katana
    2. JSON body mutation synthesizer for REST APIs
    3. Form synthesizer <textarea>, <select> options, and command input separators
    4. Autonomous dual-tenant account provisioning for differential authorization (BOLA)
    """

    def test_katana_headless_flag_propagation(self):
        """Verify that headless=True appends -hl, -sc, -nos flags to Katana command."""
        with patch("tools.crawl_tools.run_command_safe") as mock_run:
            mock_res = MagicMock()
            mock_res.is_success = True
            mock_res.stdout = json.dumps({
                "request": {"method": "GET", "endpoint": "https://target.local/catalog"},
                "response": {"status_code": 200, "body": "<html><body>SPA App</body></html>"}
            })
            mock_res.duration_seconds = 1.0
            mock_run.return_value = mock_res

            res = crawl_endpoints_raw(["https://target.local/"], headless=True)
            self.assertTrue(mock_run.called)
            called_cmd = mock_run.call_args[0][0]
            self.assertIn("-hl", called_cmd)
            self.assertIn("-sc", called_cmd)
            self.assertIn("-nos", called_cmd)
            self.assertEqual(len(res.endpoints), 1)

    def test_form_synthesizer_textarea_and_select_options(self):
        """Verify extraction of textarea inner text, select options, and command input separators."""
        sample_html = """
        <html><body>
            <form action="/network/ping" method="POST">
                <input type="text" name="target" value="10.0.0.1">
                <textarea name="notes">Check server status</textarea>
                <select name="count">
                    <option value="1">1 packet</option>
                    <option value="3">3 packets</option>
                    <option value="5">5 packets</option>
                </select>
                <input type="submit" name="submit" value="Ping">
            </form>
        </body></html>
        """
        forms = FormSynthesizer.extract_forms_from_html(sample_html, "http://example.local/network/ping")
        self.assertEqual(len(forms), 1)
        form = forms[0]
        self.assertEqual(form["method"], "POST")

        inputs = {i["name"]: i for i in form["inputs"]}
        self.assertEqual(inputs["target"]["value"], "10.0.0.1")
        self.assertEqual(inputs["notes"]["type"], "textarea")
        self.assertEqual(inputs["notes"]["value"], "Check server status")
        self.assertEqual(inputs["count"]["type"], "select")
        self.assertIn("1", inputs["count"]["options"])
        self.assertIn("3", inputs["count"]["options"])
        self.assertIn("5", inputs["count"]["options"])

        # Test structured request generation with command separators and select options
        requests = FormSynthesizer.synthesize_structured_requests(forms)
        self.assertGreaterEqual(len(requests), 4)

        bodies = [r["body"] for r in requests]
        # Baseline body
        self.assertTrue(any("target=10.0.0.1" in b for b in bodies))
        # Command separator variations
        self.assertTrue(any("target=127.0.0.1%3B+id" in b or "target=127.0.0.1%3B+id" in b.replace(";", "%3B") for b in bodies))
        # Select option variations
        self.assertTrue(any("count=3" in b for b in bodies))
        self.assertTrue(any("count=5" in b for b in bodies))

    def test_json_mutation_synthesizer(self):
        """Verify recursive injection of security probes into JSON body leaf keys."""
        template = {
            "username": "alice",
            "profile": {
                "bio": "Developer",
                "role_id": 1,
            }
        }
        mutations = FormSynthesizer.synthesize_json_mutations(
            template,
            method="POST",
            url="http://api.local/v1/user/update"
        )
        self.assertGreater(len(mutations), 5)

        params_mutated = set()
        probes_used = set()
        for m in mutations:
            self.assertEqual(m["method"], "POST")
            self.assertEqual(m["url"], "http://api.local/v1/user/update")
            self.assertEqual(m["headers"]["Content-Type"], "application/json")
            data = json.loads(m["body"])
            self.assertIsInstance(data, dict)
            params_mutated.add(m["mutation_param"])
            probes_used.add(m["probe"])

        # Verify leaf keys were identified and probed
        self.assertIn("username", params_mutated)
        self.assertIn("bio", params_mutated)
        self.assertIn("role_id", params_mutated)
        # Verify SQLi and Command injection probes are present
        self.assertTrue(any("OR '1'='1" in p for p in probes_used))
        self.assertTrue(any("; id" in p for p in probes_used))

    def test_api_auth_engine_dual_account_provisioning(self):
        """Verify autonomous provisioning of two distinct tenant identities."""
        engine = APIAuthEngine("http://api.local")
        with patch.object(engine, "_probe_api_docs", return_value={"register": ["/users/v1/register"], "login": ["/users/v1/login"]}):
            with patch.object(engine, "_try_register", return_value=(True, "http://api.local/users/v1/register")):
                with patch.object(engine, "_try_login", side_effect=[
                    ("jwt_token_user_a", "http://api.local/users/v1/login"),
                    ("jwt_token_user_b", "http://api.local/users/v1/login"),
                ]):
                    user_a, user_b = engine.provision_dual_accounts()
                    self.assertIsNotNone(user_a)
                    self.assertIsNotNone(user_b)
                    self.assertNotEqual(user_a["username"], user_b["username"])
                    self.assertEqual(user_a["token"], "jwt_token_user_a")
                    self.assertEqual(user_b["token"], "jwt_token_user_b")
                    self.assertEqual(user_a["auth_headers"], {"Authorization": "Bearer jwt_token_user_a"})
                    self.assertEqual(user_b["auth_headers"], {"Authorization": "Bearer jwt_token_user_b"})

    def test_bola_engine_auto_provisions_tenants_and_audits_object(self):
        """Verify DualRoleAuthEngine provisions tenants when unauthenticated and diffs access."""
        engine = DualRoleAuthEngine(base_url="http://api.local")
        self.assertEqual(engine.user1_auth, {})
        self.assertEqual(engine.user2_auth, {})

        fake_user_a = {
            "username": "tenant_alice",
            "token": "tok_alice",
            "auth_headers": {"Authorization": "Bearer tok_alice"},
        }
        fake_user_b = {
            "username": "tenant_bob",
            "token": "tok_bob",
            "auth_headers": {"Authorization": "Bearer tok_bob"},
        }

        with patch("core.api_auth_engine.APIAuthEngine.provision_dual_accounts", return_value=(fake_user_a, fake_user_b)):
            with patch("core.llm_dast_assistant.LLMDASTAssistant.adjudicate_candidate_finding", return_value=(True, 0.95, "Confirmed")):
                # Mock _send_request: User 1 and User 2 both get 200 with Alice's object
                def mock_send_request(url, method="GET", headers=None, data=None):
                    hdrs = headers or {}
                    # Base URL baseline
                    if url == "http://api.local":
                        return 200, "API Root", {}
                    # Private object /users/v1/tenant_alice
                    if "tenant_alice" in url:
                        return 200, json.dumps({"id": "1", "username": "tenant_alice", "email": "alice@corp.local"}), {}
                    return 404, "Not Found", {}

                with patch.object(engine, "_send_request", side_effect=mock_send_request):
                    findings = engine.audit_endpoints(["http://api.local/users/v1/test"], auto_provision=True)
                    self.assertEqual(engine.user1_name, "tenant_alice")
                    self.assertEqual(engine.user2_name, "tenant_bob")
                    self.assertTrue(any(f.get("template_id") == "dast_bola" or "BOLA" in f.get("name", "") for f in findings))
                    bola_f = [f for f in findings if f.get("template_id") == "dast_bola" or "BOLA" in f.get("name", "")][0]
                    self.assertIn("tenant_alice", bola_f["name"])
                    self.assertEqual(bola_f["severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()
