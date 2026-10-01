import unittest
from unittest.mock import patch, MagicMock
from core.waf_engine import WAFEngine


class TestWAFEngine(unittest.TestCase):

    def setUp(self):
        self.target_url = "http://target.local"
        self.waf = WAFEngine(self.target_url)

    def test_cloudflare_fingerprinting(self):
        """Test detection of Cloudflare WAF via headers and server tag."""
        mock_headers = {"server": "cloudflare", "cf-ray": "7b8e12345678-IAD"}
        mock_body = b"attention required! | cloudflare"

        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 403
        mock_resp.headers = mock_headers
        mock_resp.read.return_value = mock_body

        with patch("urllib.request.urlopen", return_value=mock_resp):
            res = self.waf.fingerprint_waf(self.target_url)

        self.assertTrue(res["detected"])
        self.assertEqual(res["waf_name"], "Cloudflare")
        self.assertGreaterEqual(res["confidence"], 0.8)
        self.assertIn("double_urlencode", res["recommended_evasion"])

    def test_aws_waf_fingerprinting(self):
        """Test detection of AWS WAF via custom headers."""
        mock_headers = {"server": "awselb/2.0", "x-amzn-requestid": "1234-abcd"}
        mock_body = b"<html><body>403 Forbidden - AWSWAF</body></html>"

        mock_resp = MagicMock()
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.status = 403
        mock_resp.headers = mock_headers
        mock_resp.read.return_value = mock_body

        with patch("urllib.request.urlopen", return_value=mock_resp):
            res = self.waf.fingerprint_waf(self.target_url)

        self.assertTrue(res["detected"])
        self.assertEqual(res["waf_name"], "AWS WAF")

    def test_comment_interleaving_and_case(self):
        """Test SQL comment interleaving and case variation for ModSecurity evasion."""
        payload = "UNION SELECT * FROM users WHERE admin = 1"
        evaded = self.waf.apply_evasion(payload, technique="comment_interleaving")
        self.assertIn("UN/**/ION", evaded)
        self.assertIn("SEL/**/ECT", evaded)

        modsec_evaded = self.waf.evade_modsecurity(payload)
        self.assertIn("/**/", modsec_evaded)

    def test_double_urlencode(self):
        """Test double URL-encoding for Cloudflare evasion."""
        payload = "1' OR '1'='1"
        evaded = self.waf.double_urlencode(payload)
        self.assertIn("%2527", evaded)
        self.assertNotIn("'", evaded)

    def test_unicode_normalization(self):
        """Test Unicode normalization for AWS WAF / WAF boundary evasion."""
        payload = "<script>alert('1')</script>"
        evaded = self.waf.unicode_normalize(payload)
        self.assertIn("%u003c", evaded)
        self.assertIn("%u003e", evaded)
        self.assertIn("%u0027", evaded)

    def test_evasion_headers_and_jitter(self):
        """Test internal IP spoofing headers and adaptive rate jitter backoff."""
        headers = self.waf.get_evasion_headers()
        self.assertEqual(headers.get("X-Forwarded-For"), "127.0.0.1")
        self.assertEqual(headers.get("X-Real-IP"), "127.0.0.1")

        # Jitter on rate limit 429
        delay_429 = self.waf.calculate_jitter(429)
        self.assertGreaterEqual(delay_429, 0.5)

        # Jitter relaxation on 200 OK
        delay_200 = self.waf.calculate_jitter(200)
        self.assertLess(delay_200, delay_429)


if __name__ == "__main__":
    unittest.main()
