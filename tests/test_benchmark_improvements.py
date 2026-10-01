import unittest
import json
from unittest.mock import patch, MagicMock
from core.secret_scanner import SecretScanner
from core.session_healer import SessionHealer
from core.form_synthesizer import FormSynthesizer


class TestBenchmarkImprovements(unittest.TestCase):
    """
    Test suite verifying universal, target-agnostic improvements implemented
    to close gaps identified in the benchmark testing suite.
    """

    def test_html_comment_credential_detection(self):
        """Verify SecretScanner detects cleartext credentials in HTML comments."""
        html_with_comment = """
        <!DOCTYPE html>
        <html>
        <head><title>Login</title></head>
        <body>
            <form action="/login" method="post">
                <!-- Test credentials -->
                <!-- Password: supersecret123 -->
                <input type="text" name="username" />
                <input type="password" name="password" />
            </form>
        </body>
        </html>
        """
        findings = SecretScanner.scan_content(html_with_comment, "http://target.local/login.php")
        self.assertTrue(len(findings) > 0, "Expected finding for credentials in HTML comments")
        finding_names = [f["name"] for f in findings]
        self.assertTrue(
            any("Plaintext Credentials in HTML Source Comments" in n for n in finding_names),
            f"Expected HTML comment credential leak, got: {finding_names}"
        )

    def test_anti_csrf_token_extraction(self):
        """Verify SessionHealer extracts anti-CSRF tokens regardless of attribute order."""
        html_1 = '<form action="/auth"><input type="hidden" name="token" value="84920" /><input type="submit" /></form>'
        res1 = SessionHealer.extract_anti_csrf_token(html_1)
        self.assertIsNotNone(res1)
        self.assertEqual(res1[0], "token")
        self.assertEqual(res1[1], "84920")

        html_2 = '<form><input type="hidden" value="xyz-csrf-token-123" name="_csrf" /></form>'
        res2 = SessionHealer.extract_anti_csrf_token(html_2)
        self.assertIsNotNone(res2)
        self.assertEqual(res2[0], "_csrf")
        self.assertEqual(res2[1], "xyz-csrf-token-123")

    def test_apidocjs_schema_ingestion(self):
        """Verify FormSynthesizer parses apidocjs schemas (api_data.json) into structured form operations."""
        mock_api_data = [
            {
                "type": "get",
                "url": "{auth_type}/api/comments/{comment_id}",
                "title": "Get comment",
                "parameter": {
                    "fields": {
                        "Parameter": [
                            {"field": "auth_type", "type": "String"},
                            {"field": "comment_id", "type": "Number"}
                        ]
                    }
                }
            },
            {
                "type": "post",
                "url": "api/posts",
                "title": "Create post",
                "parameter": {
                    "fields": {
                        "Parameter": [
                            {"field": "title", "type": "String"},
                            {"field": "body", "type": "String"}
                        ]
                    }
                }
            }
        ]

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(mock_api_data).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp

        with patch("urllib.request.urlopen", return_value=mock_resp):
            forms = FormSynthesizer.ingest_apidocjs_schema(
                doc_base_url="http://target.local/docs/",
                allowed_host="target.local"
            )

        self.assertEqual(len(forms), 2)
        actions = [f["action"] for f in forms]
        self.assertTrue(any("/none/api/comments/1" in a for a in actions))
        self.assertTrue(any("/api/posts" in a for a in actions))
        post_form = next(f for f in forms if "/api/posts" in f["action"])
        self.assertEqual(post_form["method"], "POST")
        input_names = [i["name"] for i in post_form["inputs"]]
        self.assertIn("title", input_names)
        self.assertIn("body", input_names)


if __name__ == "__main__":
    unittest.main()
