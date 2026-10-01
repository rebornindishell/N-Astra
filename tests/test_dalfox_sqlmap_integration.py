import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path
from urllib.parse import urlparse, parse_qs
from tools.dalfox_tools import run_dalfox_xss_scan
from tools.sqlmap_tools import run_sqlmap_smart_verification


class TestDalfoxAndSqlmapIntegration(unittest.TestCase):
    @patch("tools.dalfox_tools.config")
    @patch("tools.dalfox_tools.subprocess.run")
    def test_dalfox_command_arguments_cookie_and_headers(self, mock_run, mock_config):
        mock_config.dalfox_path = "dalfox.exe"
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = '{"findings": []}'
        mock_run.return_value = mock_res

        with patch("pathlib.Path.exists", return_value=True):
            run_dalfox_xss_scan(
                target_urls=["http://target.local/vuln?q=test"],
                headers={"Cookie": "PHPSESSID=abc123; security=low", "X-Custom": "TestValue"},
                timeout=10,
                allowed_host="target.local"
            )

        self.assertTrue(mock_run.called)
        cmd_args = mock_run.call_args[0][0]
        # Cookie must be passed via --cookies
        self.assertIn("--cookies", cmd_args)
        cookie_idx = cmd_args.index("--cookies")
        self.assertEqual(cmd_args[cookie_idx + 1], "PHPSESSID=abc123; security=low")
        # Custom header must be passed via -H
        self.assertIn("-H", cmd_args)
        h_idx = cmd_args.index("-H")
        self.assertEqual(cmd_args[h_idx + 1], "X-Custom: TestValue")

    @patch("tools.sqlmap_tools.config")
    @patch("tools.sqlmap_tools.subprocess.run")
    def test_sqlmap_command_arguments_smart_and_headers(self, mock_run, mock_config):
        mock_config.sqlmap_path = "sqlmap.py"
        mock_res = MagicMock()
        mock_res.returncode = 0
        mock_res.stdout = "sqlmap identified the following injection point"
        mock_run.return_value = mock_res

        with patch("pathlib.Path.exists", return_value=True):
            findings = run_sqlmap_smart_verification(
                target_urls=["http://target.local/vuln?id=1"],
                headers={"Cookie": "PHPSESSID=abc123; security=low", "Authorization": "Basic YWRtaW4="},
                timeout=10,
                max_targets=1,
                allowed_host="target.local"
            )

        self.assertTrue(mock_run.called)
        cmd_args = mock_run.call_args[0][0]
        # Must include --smart
        self.assertIn("--smart", cmd_args)
        # Cookie must be passed via --cookie
        self.assertIn("--cookie", cmd_args)
        self.assertEqual(cmd_args[cmd_args.index("--cookie") + 1], "PHPSESSID=abc123; security=low")
        # Non-cookie header must be passed via --header
        self.assertIn("--header", cmd_args)
        self.assertEqual(cmd_args[cmd_args.index("--header") + 1], "Authorization: Basic YWRtaW4=")
        self.assertEqual(len(findings), 1)

    def test_dast_parameter_signature_deduplication(self):
        urls = [
            "http://192.168.200.128/dvwa/vulnerabilities/view_source.php?id=csrf&security=low",
            "http://192.168.200.128/dvwa/vulnerabilities/view_source.php?id=brute&security=low",
            "http://192.168.200.128/dvwa/vulnerabilities/view_source.php?id=sqli&security=low",
            "http://192.168.200.128/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit",
            "http://192.168.200.128/dvwa/vulnerabilities/sqli/?id=2&Submit=Submit",
            "http://192.168.200.128/dvwa/vulnerabilities/xss_r/?name=test",
        ]
        seen_sigs = set()
        deduped = []
        for u in urls:
            p = urlparse(u)
            qs_keys = tuple(sorted(parse_qs(p.query).keys()))
            sig = (p.path.rstrip("/").lower(), qs_keys)
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                deduped.append(u)

        # 3 view_source URLs collapse to 1; 2 sqli URLs collapse to 1; 1 xss_r URL
        self.assertEqual(len(deduped), 3)
        self.assertEqual(deduped[0], urls[0])
        self.assertEqual(deduped[1], urls[3])
        self.assertEqual(deduped[2], urls[5])


if __name__ == "__main__":
    unittest.main()
