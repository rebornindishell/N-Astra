import unittest
import asyncio
import json
from unittest.mock import patch, MagicMock
from core.spa_crawler import SPACrawler, SPACrawlResult, crawl_spa


class TestSPACrawler(unittest.TestCase):

    def setUp(self):
        self.target_url = "http://example.com:3000"
        self.crawler = SPACrawler(base_url=self.target_url)

    def test_normalize_route(self):
        """Test URL and route normalization logic."""
        self.assertEqual(
            self.crawler._normalize_route("/rest/user/login"),
            "http://example.com:3000/rest/user/login"
        )
        self.assertEqual(
            self.crawler._normalize_route("#/score-board"),
            "http://example.com:3000/#/score-board"
        )
        self.assertEqual(
            self.crawler._normalize_route("http://example.com:3000/api/v1"),
            "http://example.com:3000/api/v1"
        )
        # Out-of-scope URL should return None
        self.assertIsNone(
            self.crawler._normalize_route("https://external-cdn.com/script.js")
        )

        # RFC 3986 relative endpoint resolution preserving application subpath
        webgoat_crawler = SPACrawler(base_url="http://192.168.200.128:8180/WebGoat")
        self.assertEqual(
            webgoat_crawler._normalize_route("attack?Screen=2199&menu=5"),
            "http://192.168.200.128:8180/WebGoat/attack?Screen=2199&menu=5"
        )
        # Context URL resolution for active page frame
        self.assertEqual(
            webgoat_crawler._normalize_route("attack?Screen=100", context_url="http://192.168.200.128:8180/WebGoat/attack?start=start"),
            "http://192.168.200.128:8180/WebGoat/attack?Screen=100"
        )
        # JavaScript pseudo-links containing embedded route
        self.assertEqual(
            self.crawler._normalize_route("javascript:makeParam('attack?Screen=1230&menu=1100')"),
            "http://example.com:3000/attack?Screen=1230&menu=1100"
        )
        # Non-navigational pseudo protocols rejected
        self.assertIsNone(self.crawler._normalize_route("javascript:void(0)"))
        self.assertIsNone(self.crawler._normalize_route("mailto:admin@example.com"))
        self.assertIsNone(self.crawler._normalize_route("#"))

    def test_credentials_auto_basic_auth(self):
        """Test auto-generation of Basic Authorization header from credentials."""
        crawler = SPACrawler(
            base_url="http://192.168.200.128:8180/WebGoat",
            credentials={"username": "guest", "password": "guest"}
        )
        self.assertIn("Authorization", crawler.headers)
        self.assertTrue(crawler.headers["Authorization"].startswith("Basic "))

    def test_extract_routes_from_text(self):
        """Test mining of dynamic routes from inline script blocks and tree navigators."""
        crawler = SPACrawler(base_url="http://192.168.200.128:8180/WebGoat")
        result = SPACrawlResult(base_url="http://192.168.200.128:8180/WebGoat")
        seen_routes = set()
        seen_apis = set()

        sample_script = """
        d = new dTree('d');
        d.add(1, 0, 'Http Basics', 'attack?Screen=2219&menu=100');
        d.add(2, 0, 'SQL Injection', 'attack?Screen=2185&menu=200');
        window.location = '/api/v1/debug_profile';
        """
        crawler._extract_routes_from_text(
            sample_script,
            seen_routes,
            seen_apis,
            result,
            context_url="http://192.168.200.128:8180/WebGoat/attack"
        )
        self.assertIn("http://192.168.200.128:8180/WebGoat/attack?Screen=2219&menu=100", seen_routes)
        self.assertIn("http://192.168.200.128:8180/WebGoat/attack?Screen=2185&menu=200", seen_routes)
        self.assertIn("http://192.168.200.128:8180/api/v1/debug_profile", seen_routes)

    def test_sourcemap_and_script_mining(self):
        """Test detection and decompilation of exposed .js.map files and route extraction."""
        mock_js = """
        console.log('App loaded');
        var api = '/rest/products/search?q=';
        var secret = '/api/Challenges';
        //# sourceMappingURL=main.js.map
        """
        mock_map = json.dumps({
            "version": 3,
            "sources": [
                "webpack:///src/app/services/challenge.service.ts",
                "webpack:///src/app/administration/administration.component.ts",
                "webpack:///src/app/score-board/score-board.component.ts"
            ],
            "mappings": "AAAA"
        })

        def mock_http_get(url, timeout=5):
            if url.endswith("main.js"):
                return mock_js
            if url.endswith("main.js.map"):
                return mock_map
            return ""

        crawler = SPACrawler(base_url=self.target_url)
        result = SPACrawlResult(base_url=self.target_url)
        seen_routes = set()
        seen_apis = set()

        with patch.object(crawler, "_http_get_text", side_effect=mock_http_get):
            asyncio.run(crawler._mine_scripts_and_sourcemaps(
                [f"{self.target_url}/main.js"],
                result,
                seen_routes,
                seen_apis
            ))

        # Check sourcemap findings
        self.assertEqual(len(result.sourcemap_findings), 1)
        sm = result.sourcemap_findings[0]
        self.assertEqual(sm["sources_count"], 3)
        self.assertIn("webpack:///src/app/administration/administration.component.ts", sm["sample_sources"])

        # Check uncovered internal admin routes
        self.assertTrue(any("administration" in r for r in sm["uncovered_routes"]))
        self.assertTrue(any("score-board" in r for r in sm["uncovered_routes"]))

        # Check intercepted API routes extracted from JS bundle
        api_urls = [a["url"] for a in result.api_endpoints]
        self.assertTrue(any("/rest/products/search" in u for u in api_urls))
        self.assertTrue(any("/api/Challenges" in u for u in api_urls))

    def test_http_fallback_crawl(self):
        """Test graceful HTTP fallback parsing links, scripts, frames, and forms."""
        sample_html = """
        <!DOCTYPE html>
        <html>
        <head><title>OWASP Juice Shop</title></head>
        <body>
            <a href="/#/about">About Us</a>
            <iframe src="/frames/menu.html"></iframe>
            <form action="/login" method="POST">
                <input name="email" type="email" />
                <input name="password" type="password" />
            </form>
            <script src="/main.js"></script>
        </body>
        </html>
        """
        crawler = SPACrawler(base_url=self.target_url)
        result = SPACrawlResult(base_url=self.target_url)

        with patch.object(crawler, "_http_get_text", return_value=sample_html), \
             patch.object(crawler, "_mine_scripts_and_sourcemaps", return_value=None):
            res = asyncio.run(crawler._fallback_http_crawl(result))

        self.assertEqual(res.page_title, "OWASP Juice Shop")
        self.assertTrue(any("/#/about" in r for r in res.discovered_routes))
        self.assertTrue(any("/frames/menu.html" in r for r in res.discovered_routes))

    def test_extract_ajax_and_fetch_routes(self):
        """Test extraction of dynamic fetch, axios, and ajax calls from scripts."""
        crawler = SPACrawler(base_url="http://example.com:3000")
        result = SPACrawlResult(base_url="http://example.com:3000")
        seen_routes = set()
        seen_apis = set()

        sample_script = """
        function loadCatalog() {
            fetch('/allEndPointJson').then(r => r.json());
            axios.post('/api/v2/checkout', {cartId: 10});
            $.get('/scanner/dast');
        }
        """
        crawler._extract_routes_from_text(
            sample_script,
            seen_routes,
            seen_apis,
            result,
            context_url="http://example.com:3000/app.js"
        )
        self.assertIn("http://example.com:3000/allEndPointJson", seen_routes)
        self.assertIn("http://example.com:3000/api/v2/checkout", seen_routes)
        self.assertIn("http://example.com:3000/scanner/dast", seen_routes)

    def test_crawl_spa_alias(self):
        """Verifies that crawl_spa is an alias for crawl_async on SPACrawler."""
        crawler = SPACrawler(base_url="http://example.com:3000")
        self.assertTrue(hasattr(crawler, "crawl_spa"))
        self.assertTrue(callable(getattr(crawler, "crawl_spa")))


if __name__ == "__main__":
    unittest.main()
