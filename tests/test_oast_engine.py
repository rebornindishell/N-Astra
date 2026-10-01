import unittest
import urllib.request
from core.oast_engine import OASTEngine


class TestOASTEngine(unittest.TestCase):
    def setUp(self):
        self.engine = OASTEngine(local_host="127.0.0.1", local_port=9999, advertised_host="127.0.0.1", use_collaborator=False)

    def tearDown(self):
        self.engine.stop_local_listener()

    def test_token_and_payload_generation(self):
        nonce, cb_url = self.engine.generate_token("http://example.com/test", "dest_url", "ssrf")
        self.assertIn("oast_ssrf_", nonce)
        self.assertEqual(cb_url, f"http://127.0.0.1:9999/{nonce}")

        payloads = self.engine.build_payloads(nonce, cb_url, "ssrf")
        self.assertIn(cb_url, payloads)

        cmdi_payloads = self.engine.build_payloads(nonce, cb_url, "cmdi")
        self.assertTrue(any("curl" in p for p in cmdi_payloads))

    def test_custom_oast_url_override(self):
        custom_engine = OASTEngine(custom_oast_url="https://collaborator.attacker.com")
        nonce, cb_url = custom_engine.generate_token("http://example.com/api", "url", "ssrf")
        self.assertTrue(cb_url.startswith("https://collaborator.attacker.com/"))

    def test_local_listener_and_correlation(self):
        started = self.engine.start_local_listener()
        self.assertTrue(started, "Local listener should start cleanly")

        nonce, cb_url = self.engine.generate_token("http://target.local/ssrf.php", "url", "ssrf")

        # Simulate inbound trigger from vulnerable server
        req = urllib.request.Request(cb_url, headers={"User-Agent": "VulnerableServer/1.0"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            self.assertEqual(resp.status, 200)

        # Poll callbacks
        findings = self.engine.poll_callbacks(wait_seconds=0.1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertIn("Blind Server-Side Request Forgery", findings[0]["name"])
        self.assertIn("VulnerableServer/1.0", findings[0]["raw"]["response"])


if __name__ == "__main__":
    unittest.main()
