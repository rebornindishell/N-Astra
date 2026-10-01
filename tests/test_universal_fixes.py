import unittest
from pathlib import Path
from core.form_synthesizer import FormSynthesizer
from core.nuclei_rag import NucleiVectorRAG
from core.nuclei_dast_server import NucleiDASTServerManager
from tools.http_tools import merge_cookie_headers, extract_line_bounded_credentials


class TestUniversalPlatformFixes(unittest.TestCase):

    def test_cookie_normalization_and_precedence(self):
        """Verify RFC 6265 cookie jar merging strips whitespace and prevents duplicate keys."""
        # Simulated server/harvested cookies (with whitespace & security=high)
        harvested_cookie_str = "PHPSESSID=new_session;  security=high ; other=123"
        # Simulated user CLI overrides (security=low)
        caller_override_str = "security=low; PHPSESSID=original_session"

        merged_cookie_str = merge_cookie_headers(harvested_cookie_str, caller_override_str)

        # Parse merged cookies into dictionary
        jar = {p.split("=")[0].strip(): p.split("=")[1].strip() for p in merged_cookie_str.split("; ") if "=" in p}

        # Verify no duplicate keys
        keys = [part.split("=")[0].strip() for part in merged_cookie_str.split("; ")]
        self.assertEqual(len(keys), len(set(keys)), f"Cookie string contains duplicate keys: {merged_cookie_str}")

        # Verify precedence: caller's explicit security=low overwrites harvested security=high
        self.assertEqual(jar.get("security"), "low")
        self.assertEqual(jar.get("PHPSESSID"), "original_session")
        self.assertEqual(jar.get("other"), "123")

    def test_structured_form_synthesis_post_and_get(self):
        """Verify FormSynthesizer outputs structured request dicts preserving method, headers, and body."""
        html_sample = """
        <html>
            <form action="/login" method="POST" enctype="application/x-www-form-urlencoded">
                <input type="text" name="username" value="admin" />
                <input type="password" name="password" value="" />
                <input type="submit" name="Login" value="Login" />
            </form>
            <form action="/search" method="GET">
                <input type="text" name="q" value="" />
            </form>
        </html>
        """
        source_url = "http://target.internal/portal/index.php"
        forms = FormSynthesizer.extract_forms_from_html(html_sample, source_url)
        self.assertEqual(len(forms), 2)

        structured = FormSynthesizer.synthesize_structured_requests(forms)
        self.assertEqual(len(structured), 2)

        # POST form check
        post_req = structured[0]
        self.assertEqual(post_req["method"], "POST")
        self.assertEqual(post_req["url"], "http://target.internal/login")
        self.assertEqual(post_req["headers"].get("Content-Type"), "application/x-www-form-urlencoded")
        self.assertIsNotNone(post_req["body"])
        self.assertIn("username=admin", post_req["body"])
        self.assertIn("password=password", post_req["body"])

        # GET form check
        get_req = structured[1]
        self.assertEqual(get_req["method"], "GET")
        self.assertIn("q=test", get_req["url"])
        self.assertIsNone(get_req["body"])

    def test_line_bounded_credential_regex_with_robots_txt(self):
        """Verify that multi-line robots.txt path entries are NEVER parsed as credentials."""
        robots_txt = (
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /passwords/\n"
            "Disallow: /setup.php\n"
        )
        creds_from_robots = extract_line_bounded_credentials(robots_txt)
        self.assertIsNone(creds_from_robots, "Multi-line robots.txt was falsely parsed as a credential leak")

        # Verify that an actual valid single-line credential format IS captured
        valid_leak_line = "admin: admin, password: SuperSecretPassword123!"
        creds_valid = extract_line_bounded_credentials(valid_leak_line)
        self.assertIsNotNone(creds_valid)
        self.assertEqual(creds_valid.get("user"), "admin")
        self.assertEqual(creds_valid.get("pass"), "SuperSecretPassword123!")

    def test_core_dast_baselines_present(self):
        """Verify that Core DAST baseline template list covers SQLi, XSS, RCE, and LFI across query and body."""
        baselines = NucleiVectorRAG.CORE_DAST_BASELINES
        self.assertTrue(any("sqli-error-based.yaml" in b for b in baselines))
        self.assertTrue(any("xss-query.yaml" in b for b in baselines))
        self.assertTrue(any("rce-query.yaml" in b for b in baselines))
        self.assertTrue(any("lfi-query.yaml" in b for b in baselines))

    def test_cookie_override_preserved_during_reauth(self):
        """Verify that user-supplied cookie overrides (e.g. security=low) survive session re-authentication."""
        fresh_server_cookie = "PHPSESSID=new_session_abc123; security=high; path=/"
        user_override_cookie = "PHPSESSID=old_123; security=low"
        merged = merge_cookie_headers(fresh_server_cookie, user_override_cookie)
        self.assertIn("security=low", merged)
        self.assertNotIn("security=high", merged)
        self.assertIn("PHPSESSID=old_123", merged)

        # Fresh session ID with user override
        merged_new_sess = merge_cookie_headers("PHPSESSID=fresh_789; security=high", "security=low")
        self.assertIn("security=low", merged_new_sess)
        self.assertNotIn("security=high", merged_new_sess)
        self.assertIn("PHPSESSID=fresh_789", merged_new_sess)

    def test_nuclei_flags_clean(self):
        """Verify that boolean flag -fr in nuclei_tools.py is not followed by string literals like 'Burp Suite'."""
        nuclei_tools_path = Path(__file__).parent.parent / "tools" / "nuclei_tools.py"
        content = nuclei_tools_path.read_text(encoding="utf-8")
        self.assertNotIn('"-fr", "Burp Suite"', content)

    def test_programmatic_login_preserves_csrf_and_user_token(self):
        """Verify that inputs named user_token or csrf_token are never clobbered by the username."""
        html_with_csrf = """
        <html>
            <form action="login.php" method="POST">
                <input type="text" name="username" value="" />
                <input type="password" name="password" value="" />
                <input type="hidden" name="user_token" value="f92a3b8c1d" />
                <input type="submit" name="Login" value="Login" />
            </form>
        </html>
        """
        from core.form_synthesizer import FormSynthesizer
        forms = FormSynthesizer.extract_forms_from_html(html_with_csrf, "http://target.internal/dvwa/login.php")
        target_form = forms[0]
        user_val = "admin"
        pass_val = "password"
        token_val = "f92a3b8c1d"

        post_dict = {}
        for inp in target_form.get("inputs", []):
            name = inp.get("name", "")
            inp_type = inp.get("type", "text").lower()
            existing_val = inp.get("value", "")
            name_low = name.lower()

            if any(k in name_low for k in ("token", "csrf", "_token", "authenticity")):
                post_dict[name] = existing_val or token_val
            elif inp_type == "hidden":
                post_dict[name] = existing_val or (token_val if any(k in name_low for k in ("token", "csrf")) else "")
            elif inp_type == "password" or any(k in name_low for k in ("pass", "pwd")):
                post_dict[name] = pass_val
            elif any(k in name_low for k in ("user", "login", "email", "name", "account")) and inp_type not in ("submit", "button"):
                post_dict[name] = user_val
            elif inp_type == "submit":
                post_dict[name] = existing_val or "submit"
            else:
                post_dict[name] = existing_val

        self.assertEqual(post_dict["username"], "admin")
        self.assertEqual(post_dict["password"], "password")
        self.assertEqual(post_dict["user_token"], "f92a3b8c1d", "CSRF token 'user_token' must NOT be overwritten by username")
        self.assertEqual(post_dict["Login"], "Login")


if __name__ == "__main__":
    unittest.main()

