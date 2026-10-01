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


if __name__ == "__main__":
    unittest.main()

