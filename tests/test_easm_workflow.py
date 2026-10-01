import unittest
import json
from unittest.mock import patch, MagicMock, AsyncMock
from tools.search_tools import parse_tech_and_version, search_cve_advisories
from main import parse_args
from urllib.parse import urlparse


class TestEASMWorkflow(unittest.TestCase):
    """
    Formal test suite validating the External Attack Surface Management (EASM) workflow:
    - CLI switch & profile resolution (--easm, --profile easm)
    - Route-boundary dynamic URL filtering & deduplication
    - Technology & version extraction
    - NVD / CVE mapping & advisory correlation
    """

    def test_parse_tech_and_version(self):
        """Verify target-agnostic parsing of software names and versions from server banners & tech strings."""
        test_cases = [
            ("Apache/2.4.49", ("Apache", "2.4.49")),
            ("Apache/2.4.41 (Ubuntu)", ("Apache", "2.4.41")),
            ("PHP:7.4.3", ("PHP", "7.4.3")),
            ("nginx/1.18.0", ("nginx", "1.18.0")),
            ("WordPress:5.8.1", ("WordPress", "5.8.1")),
            ("Microsoft-IIS/10.0", ("Microsoft-IIS", "10.0")),
            ("OpenSSL/1.1.1f", ("OpenSSL", "1.1.1f")),
            ("Ubuntu", ("Ubuntu", None)),
            ("Node.js", ("Node.js", None)),
            ("WordPress 5.8.1", ("WordPress", "5.8.1")),
        ]
        for raw_str, expected in test_cases:
            name, ver = parse_tech_and_version(raw_str)
            self.assertEqual(name, expected[0], f"Failed name extraction for {raw_str}")
            self.assertEqual(ver, expected[1], f"Failed version extraction for {raw_str}")

    def test_easm_cli_flag_resolution(self):
        """Verify --easm flag and --profile easm arguments are accepted by CLI parser."""
        with patch("sys.argv", ["main.py", "--domain", "example.com", "--confirm-scope", "--easm"]):
            args = parse_args()
            self.assertTrue(args.easm)

        with patch("sys.argv", ["main.py", "--domain", "example.com", "--confirm-scope", "--profile", "easm"]):
            args = parse_args()
            self.assertEqual(args.profile, "easm")

    def test_route_boundary_filtering(self):
        """Verify static asset filtering and route-boundary deduplication for crawled URLs."""
        STATIC_ROUTING_EXTS = (
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map",
            ".mp4", ".mp3", ".pdf", ".zip", ".gz", ".tar",
        )
        crawled_urls = [
            "https://app.example.com/assets/main.css",
            "https://app.example.com/assets/bundle.js",
            "https://app.example.com/images/logo.png",
            "https://app.example.com/api/users/1",
            "https://app.example.com/api/users/2",
            "https://app.example.com/api/orders/99",
            "https://app.example.com/admin/dashboard",
            "https://app.example.com/admin/settings",
            "https://app.example.com/portal/index.php",
            "https://auth.example.com/login",
            "https://auth.example.com/logout",
        ]

        # 1. Static asset & logout filter
        filtered = []
        for u in crawled_urls:
            p_p = urlparse(u).path.lower()
            if not any(p_p.endswith(ext) for ext in STATIC_ROUTING_EXTS):
                if not any(kw in p_p for kw in ("logout", "logoff", "signout", "exit")):
                    filtered.append(u)

        # Static assets and logout must be stripped
        self.assertNotIn("https://app.example.com/assets/main.css", filtered)
        self.assertNotIn("https://app.example.com/images/logo.png", filtered)
        self.assertNotIn("https://auth.example.com/logout", filtered)

        # 2. Route-boundary deduplication (netloc, top_level_directory)
        boundary_seen = set()
        probed_targets = []
        for u in filtered:
            p = urlparse(u)
            clean_path = p.path.strip("/")
            top_dir = clean_path.split("/")[0] if clean_path else ""
            b_key = (p.netloc, top_dir)
            if b_key not in boundary_seen:
                boundary_seen.add(b_key)
                probed_targets.append(u)

        # Exactly 4 distinct boundaries:
        # 1: (app.example.com, 'api')
        # 2: (app.example.com, 'admin')
        # 3: (app.example.com, 'portal')
        # 4: (auth.example.com, 'login')
        self.assertEqual(len(probed_targets), 4)
        self.assertIn("https://app.example.com/api/users/1", probed_targets)
        self.assertIn("https://app.example.com/admin/dashboard", probed_targets)
        self.assertIn("https://app.example.com/portal/index.php", probed_targets)
        self.assertIn("https://auth.example.com/login", probed_targets)

    @patch("urllib.request.urlopen")
    def test_nvd_cve_search_success(self, mock_urlopen):
        """Verify search_cve_advisories queries NVD and parses CVE list."""
        import tools.search_tools as st
        st._CVE_MEMORY_CACHE.pop("mockservice:1.2.3", None)

        mock_response = MagicMock()
        mock_response.read.return_value = json.dumps({
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2023-99999",
                        "descriptions": [{"lang": "en", "value": "Test vulnerability in MockService."}],
                        "metrics": {
                            "cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]
                        }
                    }
                }
            ]
        }).encode("utf-8")
        mock_urlopen.return_value.__enter__.return_value = mock_response

        res_str = search_cve_advisories("MockService", "1.2.3")
        data = json.loads(res_str)
        self.assertEqual(data.get("status"), "success")
        self.assertEqual(data.get("cve_count"), 1)
        cve_0 = data["cves"][0]
        self.assertEqual(cve_0["id"], "CVE-2023-99999")
        self.assertEqual(cve_0["cvss"], 9.8)

    def test_generic_token_suppression(self):
        """Verify generic non-product tokens and short strings without version return 0 CVEs."""
        import tools.search_tools as st
        for token in ("TLB", "WAF", "API", "CDN", "REST", "JSON", "DAV"):
            st._CVE_MEMORY_CACHE.pop(f"{token.lower()}:", None)
            res_str = search_cve_advisories(token, None)
            data = json.loads(res_str)
            self.assertEqual(data.get("status"), "success")
            self.assertEqual(data.get("cve_count"), 0, f"Token {token} should yield 0 CVEs without version")

    def test_out_of_scope_endpoint_filtering(self):
        """Verify external domain links (e.g. social media) are excluded from in-scope routes."""
        clean_domain = "example.com"
        candidate_urls = [
            "https://app.example.com/portal/home",
            "https://www.tiktok.com/@example",
            "https://twitter.com/example",
            "https://api.example.com/v1/health",
            "https://youtube.com/watch?v=12345",
        ]
        in_scope = []
        for u in candidate_urls:
            host = (urlparse(u).hostname or "").lower()
            if host and (host == clean_domain or host.endswith("." + clean_domain)):
                in_scope.append(u)

        self.assertEqual(len(in_scope), 2)
        self.assertIn("https://app.example.com/portal/home", in_scope)
        self.assertIn("https://api.example.com/v1/health", in_scope)
        self.assertNotIn("https://www.tiktok.com/@example", in_scope)
        self.assertNotIn("https://twitter.com/example", in_scope)

    def test_uncover_configured_engines_detection(self):
        """Verify uncover_tools parses configured provider engines and handles host output."""
        from tools.uncover_tools import get_configured_uncover_engines, discover_uncover_raw
        engines = get_configured_uncover_engines()
        self.assertIsInstance(engines, list)
        # Should detect the 5 configured engines
        for expected in ("shodan", "censys", "fofa", "zoomeye", "netlas"):
            self.assertIn(expected, engines)

        # Mock uncover execution output
        mock_output = MagicMock()
        mock_output.is_success = True
        mock_output.stdout = "admin.example.com:443\nhttps://portal.example.com\napi.example.com\n"
        with patch("tools.uncover_tools.run_command_safe", return_value=mock_output), \
             patch("shutil.which", return_value="C:\\dummy\\uncover.exe"):
            obs = discover_uncover_raw("example.com")
            hostnames = [o.hostname for o in obs]
            self.assertEqual(len(hostnames), 3)
            self.assertIn("admin.example.com", hostnames)
            self.assertIn("portal.example.com", hostnames)
            self.assertIn("api.example.com", hostnames)

    @patch("agents.orchestrator.discover_subdomains_raw")
    @patch("agents.orchestrator.discover_uncover_raw")
    @patch("agents.orchestrator.discover_dns_raw")
    @patch("agents.orchestrator.discover_ports_raw")
    @patch("agents.orchestrator.discover_live_urls_raw")
    @patch("agents.orchestrator.crawl_endpoints_raw")
    def test_easm_execute_mission_no_unbound_local_error(self, mock_crawl, mock_httpx, mock_ports, mock_dns, mock_uncover, mock_subfinder):
        """Verify execute_mission with profile='easm' executes without UnboundLocalError (oast_instance)."""
        import asyncio
        from agents.orchestrator import AutonomousSecurityOrchestrator

        mock_llm = MagicMock()
        mock_subfinder.return_value = MagicMock(subdomains=[MagicMock(hostname="app.example.com")])
        mock_uncover.return_value = []
        mock_dns.return_value = MagicMock(records=[])
        mock_ports.return_value = MagicMock(ports=[])

        mock_asset = MagicMock()
        mock_asset.url = "https://app.example.com"
        mock_asset.host = "app.example.com"
        mock_asset.scheme = "https"
        mock_asset.port = 443
        mock_asset.title = "App Title"
        mock_asset.content_type = "text/html"
        mock_asset.response_time = "0.05s"
        mock_asset.webserver = "nginx/1.18.0"
        mock_asset.technologies = ["nginx"]
        mock_asset.status_code = 200
        mock_asset.urls = ["https://app.example.com"]
        mock_httpx.return_value = MagicMock(assets=[mock_asset])
        mock_crawl.return_value = MagicMock(endpoints=[MagicMock(url="https://app.example.com/api/test")])

        orch = AutonomousSecurityOrchestrator(llm_client=mock_llm)
        orch.harness.add_scope("example.com")
        orch.harness.add_scope("app.example.com")

        # Must execute without UnboundLocalError
        res = asyncio.run(orch.execute_mission(
            target_domain="example.com",
            profile="easm",
            enable_vuln_scan=False,
            enable_cve_scan=True,
            enable_dast=False,
        ))
        self.assertIsInstance(res, dict)
        self.assertEqual(res.get("target"), "example.com")

    def test_html_report_software_version_correlation(self):
        """Verify HTML reporter displays exact URL, software name, version, and evidence for CVE findings."""
        from services.html_reporter import HTMLReporter
        mock_findings = [
            {
                "name": "Known CVE Exposure: Microsoft-IIS 8.5 (CVE-2015-1635)",
                "template_id": "cve-cve-2015-1635",
                "severity": "CRITICAL",
                "matched_at": "https://erp.example.com",
                "type": "cve_exposure",
                "cve_ids": ["CVE-2015-1635"],
                "cvss_score": 10.0,
                "description": "Remote code execution vulnerability in HTTP.sys in Microsoft Windows.",
                "details": {
                    "technology": "Microsoft-IIS",
                    "version": "8.5",
                    "target_url": "https://erp.example.com",
                    "evidence": "Server: Microsoft-IIS/8.5",
                    "cve_id": "CVE-2015-1635",
                    "summary": "Remote code execution vulnerability in HTTP.sys in Microsoft Windows.",
                    "cvss": 10.0,
                    "source": "NVD NIST + CISA KEV",
                },
                "proof": "Target endpoint https://erp.example.com was identified running Microsoft-IIS version 8.5 via 'Server: Microsoft-IIS/8.5'.",
                "raw": {
                    "matched-at": "https://erp.example.com",
                    "curl-command": "curl -i -s -k 'https://erp.example.com'",
                    "response": "HTTP/1.1 200 OK\nServer: Microsoft-IIS/8.5\n",
                }
            }
        ]
        vulns = HTMLReporter.group_findings(mock_findings)
        self.assertEqual(len(vulns), 1)
        v0 = vulns[0]
        self.assertEqual(v0["technology"], "Microsoft-IIS")
        self.assertEqual(v0["version"], "8.5")
        self.assertEqual(v0["instances"][0]["matched_at"], "https://erp.example.com")
        self.assertEqual(v0["instances"][0]["technology"], "Microsoft-IIS")
        self.assertEqual(v0["instances"][0]["version"], "8.5")
        self.assertIn("Server: Microsoft-IIS/8.5", v0["instances"][0]["evidence"])


if __name__ == "__main__":
    unittest.main()
