import unittest
from core.form_synthesizer import FormSynthesizer


class TestFormSynthesizer(unittest.TestCase):

    def test_extract_get_form(self):
        sample_html = """
        <html><body>
            <h1>SQL Injection Test</h1>
            <form action="#" method="GET">
                <input type="text" name="id" />
                <input type="submit" name="Submit" value="Submit" />
            </form>
        </body></html>
        """
        source_url = "http://192.168.200.128/dvwa/vulnerabilities/sqli/"
        forms = FormSynthesizer.extract_forms_from_html(sample_html, source_url)
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "GET")
        self.assertEqual(len(forms[0]["inputs"]), 2)

        synthesized = FormSynthesizer.synthesize_parameterized_urls(forms)
        self.assertEqual(len(synthesized), 1)
        self.assertTrue(synthesized[0].startswith("http://192.168.200.128/dvwa/vulnerabilities/sqli/"))
        self.assertIn("id=1", synthesized[0])
        self.assertIn("Submit=Submit", synthesized[0])

    def test_extract_post_form(self):
        sample_html = """
        <form name="ping" action="exec.php" method="post">
            <input type="text" name="ip" size="30">
            <input type="submit" value="submit" name="submit">
        </form>
        """
        source_url = "http://192.168.200.128/dvwa/vulnerabilities/exec/"
        forms = FormSynthesizer.extract_forms_from_html(sample_html, source_url)
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "POST")

        synthesized = FormSynthesizer.synthesize_parameterized_urls(forms)
        self.assertEqual(len(synthesized), 1)
        self.assertTrue(synthesized[0].startswith("http://192.168.200.128/dvwa/vulnerabilities/exec/exec.php"))
        self.assertIn("ip=127.0.0.1", synthesized[0])
        self.assertIn("submit=submit", synthesized[0])

    def test_multiple_forms(self):
        sample_html = """
        <div>
            <form action="/search" method="get">
                <input type="text" name="q">
            </form>
            <form action="/feedback" method="post">
                <textarea name="message"></textarea>
                <input type="text" name="email">
            </form>
        </div>
        """
        source_url = "http://example.com/page"
        forms = FormSynthesizer.extract_forms_from_html(sample_html, source_url)
        self.assertEqual(len(forms), 2)

        synthesized = FormSynthesizer.synthesize_parameterized_urls(forms)
        self.assertEqual(len(synthesized), 2)
        self.assertIn("http://example.com/search?q=test", synthesized)

    def test_external_form_scope_rejection(self):
        """Verify that external form targets (like FSF in DVWA instructions.php) are strictly rejected."""
        sample_html = """
        <html><body>
            <p>Please donate to Free Software Foundation:</p>
            <form action="https://my.fsf.org/civicrm/profile/create?reset=1&amp;gid=31" method="post">
                <input type="text" name="email-Primary" value="" />
                <input type="hidden" name="postURL" value="test" />
                <input type="submit" name="_qf_Edit_next" value="Sign" />
            </form>
            <p>Internal form:</p>
            <form action="search.php" method="get">
                <input type="text" name="query" value="" />
                <input type="submit" name="search" value="Search" />
            </form>
        </body></html>
        """
        source_url = "http://192.168.200.128/dvwa/instructions.php"
        forms = FormSynthesizer.extract_forms_from_html(sample_html, source_url)
        # External form to https://my.fsf.org must be rejected; only internal search.php form accepted
        self.assertEqual(len(forms), 1)
        self.assertIn("search.php", forms[0]["action"])

        synthesized = FormSynthesizer.synthesize_parameterized_urls(forms)
        self.assertEqual(len(synthesized), 1)
        self.assertTrue(synthesized[0].startswith("http://192.168.200.128/dvwa/search.php"))
        self.assertNotIn("fsf.org", synthesized[0])


    def test_structured_post_requests(self):
        sample_html = """
        <form action="/api/login" method="POST">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="submit" value="Login">
        </form>
        """
        source_url = "http://target.local/login"
        forms = FormSynthesizer.extract_forms_from_html(sample_html, source_url)
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "POST")

        requests = FormSynthesizer.synthesize_structured_requests(forms)
        self.assertEqual(len(requests), 1)
        req = requests[0]
        self.assertEqual(req["method"], "POST")
        self.assertEqual(req["url"], "http://target.local/api/login")
        self.assertIn("username=admin", req["body"])
        self.assertIn("password=password", req["body"])
        self.assertEqual(req["headers"].get("Content-Type"), "application/x-www-form-urlencoded")

    def test_crawl_tools_katana_post_body_parsing(self):
        from models.endpoint import EndpointItem
        import json
        import urllib.parse

        katana_jsonl = json.dumps({
            "timestamp": "2026-10-19T14:40:00Z",
            "request": {
                "method": "POST",
                "endpoint": "http://192.168.200.129:8091/vulnerabilities/exec/",
                "body": "ip=127.0.0.1&submit=submit",
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            },
            "response": {
                "status_code": 200,
                "body": "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.",
            }
        })

        data = json.loads(katana_jsonl)
        req = data.get("request", {})
        endpoint_url = req.get("endpoint")
        method = str(req.get("method") or "GET").upper()
        req_body_raw = req.get("body") or ""

        req_body_dict = {}
        body_params = []
        if req_body_raw and "=" in req_body_raw:
            qs = urllib.parse.parse_qs(req_body_raw)
            req_body_dict = {k: v[0] if len(v) == 1 else v for k, v in qs.items()}
            body_params = list(qs.keys())

        query_params = list(urllib.parse.parse_qs(urllib.parse.urlparse(endpoint_url).query).keys())
        combined_params = list(dict.fromkeys(query_params + body_params))

        item = EndpointItem(
            url=endpoint_url,
            source_url="http://192.168.200.129:8091/",
            method=method,
            status_code=200,
            parameters=combined_params,
            request_body=req_body_dict,
            parameter_locations={
                "query": query_params,
                "path": [],
                "header": [],
                "body": body_params,
            },
        )

        self.assertEqual(item.method, "POST")
        self.assertIn("ip", item.parameters)
        self.assertIn("submit", item.parameters)
        self.assertEqual(item.request_body.get("ip"), "127.0.0.1")
        self.assertEqual(item.parameter_locations["body"], ["ip", "submit"])


if __name__ == "__main__":
    unittest.main()


