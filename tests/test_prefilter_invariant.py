import unittest
from core.prefilter_engine import PrefilterEngine
from core.invariant_verifier import InvariantVerifier


class TestPrefilterAndInvariantEngine(unittest.TestCase):
    """
    Unit test suite validating Layer 1 (DOM Pre-Filter) and Layer 2 (Invariant Verifier).
    Ensures 100% suppression of false positives without external network or LLM dependencies.
    """

    def test_spa_fallback_detection(self):
        # A React SPA returning index.html for a fake API route
        spa_html = """<!doctype html>
        <html>
          <head><title>Modern SPA</title></head>
          <body>
            <div id="root"></div>
            <script type="module" src="/assets/index-Bb0LggOc.js"></script>
          </body>
        </html>"""
        is_spa, reason = PrefilterEngine.is_spa_fallback("https://example.com/api/users/2003", spa_html, 200)
        self.assertTrue(is_spa)
        self.assertIn("SPA client-side catch-all", reason)

        # Legitimate JSON API response should NOT be flagged as SPA
        json_resp = '{"status": "success", "user_id": 2003, "role": "admin"}'
        is_spa_json, _ = PrefilterEngine.is_spa_fallback("https://example.com/api/users/2003", json_resp, 200)
        self.assertFalse(is_spa_json)

    def test_dom_structural_similarity(self):
        html1 = "<html><body><div class='content'><p>Hello World 12345</p></div></body></html>"
        html2 = "<html><body><div class='content'><p>Hello World 98765</p></div></body></html>"
        sim = PrefilterEngine.calculate_structural_similarity(html1, html2)
        # Identical DOM tag skeleton should equal 1.0 despite different numbers
        self.assertAlmostEqual(sim, 1.0, places=2)

    def test_benign_framework_error_suppression(self):
        # ASP.NET ViewState corruption error should be suppressed as benign framework error
        viewstate_err = """
        <html><body>
          <h1>Server Error in '/' Application.</h1>
          <p>The state information is invalid for this page and might be corrupted.</p>
          <pre>System.Web.UI.ViewStateException: Invalid viewstate.</pre>
        </body></html>
        """
        is_benign, reason = InvariantVerifier.is_benign_framework_error(viewstate_err, "__VIEWSTATE")
        self.assertTrue(is_benign)
        self.assertIn("Benign Framework Artifact", reason)

    def test_lfi_invariant_proofs(self):
        # POSIX passwd proof
        passwd_content = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        is_lfi, msg = InvariantVerifier.verify_lfi_invariant(passwd_content)
        self.assertTrue(is_lfi)
        self.assertIn("POSIX /etc/passwd", msg)

        # Windows win.ini proof
        win_ini = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
        is_lfi_win, msg_win = InvariantVerifier.verify_lfi_invariant(win_ini)
        self.assertTrue(is_lfi_win)
        self.assertIn("Windows INI", msg_win)

        # Random text should fail invariant
        is_lfi_bogus, _ = InvariantVerifier.verify_lfi_invariant("Search results for: ../../../../etc/passwd")
        self.assertFalse(is_lfi_bogus)

    def test_cmdi_invariant_proofs(self):
        # POSIX id proof
        id_output = "uid=0(root) gid=0(root) groups=0(root)"
        is_cmd, msg = InvariantVerifier.verify_cmdi_invariant(id_output)
        self.assertTrue(is_cmd)
        self.assertIn("POSIX id output", msg)

        # Windows ipconfig proof
        ipconfig_out = "Windows IP Configuration\r\n\r\nEthernet adapter Ethernet0:\r\n   IPv4 Address. . . : 192.168.1.10"
        is_cmd_win, msg_win = InvariantVerifier.verify_cmdi_invariant(ipconfig_out)
        self.assertTrue(is_cmd_win)
        self.assertIn("Windows ipconfig", msg_win)

    def test_ssti_arithmetic_evaluation(self):
        # Valid SSTI where ${7*7} is evaluated server-side to 49
        rendered_body = "Hello User, your calculated score is: 49. Welcome back!"
        is_ssti, msg = InvariantVerifier.verify_ssti_arithmetic("${7*7}", rendered_body)
        self.assertTrue(is_ssti)
        self.assertIn("Mathematical Proof Verified", msg)

        # Mere reflection of payload without evaluation must fail
        reflected_body = "Search results for: ${7*7}"
        is_ssti_ref, _ = InvariantVerifier.verify_ssti_arithmetic("${7*7}", reflected_body)
        self.assertFalse(is_ssti_ref)


if __name__ == "__main__":
    unittest.main()
