"""
Unit tests for akha-xss and akha-sourcemap inspired patterns:
1. AngularJS Client-Side Template Injection (CSTI) scanner
2. XSS Context Analyzer (probe-first reflection and allowable character detection)
3. Sourcemap Analyzer (secrets, route mining, and false positive suppression)
"""

import unittest
from core.angular_csti_scanner import AngularJSScanner, CSTIFinding
from core.xss_context_analyzer import XSSContextAnalyzer, XSSContextType
from tools.sourcemap_analyzer import SourcemapAnalyzer, calculate_shannon_entropy


class TestAngularJSScanner(unittest.TestCase):
    def test_angular_detection(self):
        html_with_ng = '<html ng-app="juiceShopApp"><head><script src="angular.min.js"></script></head><body></body></html>'
        is_ng, ver = AngularJSScanner.is_angular_application(html_with_ng)
        self.assertTrue(is_ng)

        html_without_ng = "<html><head><title>Static Page</title></head><body>Hello</body></html>"
        is_ng, _ = AngularJSScanner.is_angular_application(html_without_ng)
        self.assertFalse(is_ng)

    def test_csti_evaluation(self):
        # 1. Successful mathematical evaluation: {{1337*31337}} rendered as 41897569
        response_rendered = "<div>Search results for: <span>41897569</span> (0 items)</div>"
        finding = AngularJSScanner.evaluate_csti_response(
            endpoint_url="http://target/#/search?q={{1337*31337}}",
            parameter="q",
            response_body=response_rendered,
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.evaluated_result, "41897569")
        self.assertEqual(finding.severity, "HIGH")

        # 2. Literal reflection (not evaluated)
        literal_response = "<div>Search results for: <span>{{1337*31337}}</span> (0 items)</div>"
        finding = AngularJSScanner.evaluate_csti_response(
            endpoint_url="http://target/#/search",
            parameter="q",
            response_body=literal_response,
        )
        self.assertIsNone(finding)


class TestXSSContextAnalyzer(unittest.TestCase):
    def test_html_body_context(self):
        html = "<div>Welcome, Alice!</div>"
        ctx = XSSContextAnalyzer.analyze_reflection(html, "Alice")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.context_type, XSSContextType.HTML)
        self.assertFalse(ctx.in_safe_container)

    def test_attribute_context(self):
        html = '<input type="text" name="search" value="Alice">'
        ctx = XSSContextAnalyzer.analyze_reflection(html, "Alice")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.context_type, XSSContextType.ATTRIBUTE)
        self.assertEqual(ctx.attribute_name, "value")
        self.assertEqual(ctx.quote_char, '"')

    def test_javascript_string_context(self):
        html = "<script>var user = 'Alice';</script>"
        ctx = XSSContextAnalyzer.analyze_reflection(html, "Alice")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.context_type, XSSContextType.JAVASCRIPT)
        self.assertEqual(ctx.quote_char, "'")

    def test_safe_container_detection(self):
        html = "<textarea>User input: Alice</textarea>"
        ctx = XSSContextAnalyzer.analyze_reflection(html, "Alice")
        self.assertIsNotNone(ctx)
        self.assertTrue(ctx.in_safe_container)
        self.assertEqual(ctx.enclosing_tag, "textarea")

    def test_character_sanitization_probe(self):
        html = '<div>Reflection: CANARY_TEST<>"\'/;()</div>'
        unescaped = XSSContextAnalyzer.test_character_sanitization(html, "CANARY_TEST")
        self.assertIn("<", unescaped)
        self.assertIn(">", unescaped)
        self.assertIn('"', unescaped)
        self.assertIn("'", unescaped)


class TestSourcemapAnalyzer(unittest.TestCase):
    def test_secret_detection(self):
        mock_source = (
            'const stripeSecret = "sk_live_51AbcDefGhiJklMnoPqrStuVw";\n'
            'const awsKey = "AKIAIOSFODNN7EXAMPLE";\n'
            'const dbConn = "postgres://admin:supersecret@10.0.1.5:5432/production";\n'
            'const internalUrl = "http://192.168.1.100/admin";\n'
        )
        hits = SourcemapAnalyzer.scan_source_text(mock_source, source_filename="config.ts")
        rules_found = {h["rule"] for h in hits}
        self.assertIn("Stripe Secret Key", rules_found)
        self.assertIn("AWS Access Key ID", rules_found)
        self.assertIn("Database Connection String", rules_found)
        self.assertIn("Internal IP Address (RFC1918)", rules_found)

    def test_false_positive_suppression(self):
        mock_boilerplate = (
            'import { Button } from "@mui/material";\n'
            'import { configureStore } from "@reduxjs/toolkit";\n'
            'const testHost = "127.0.0.1";\n'
            'const docUrl = "https://developer.mozilla.org/docs";\n'
            'const email = "placeholder@example.com";\n'
        )
        hits = SourcemapAnalyzer.scan_source_text(mock_boilerplate, source_filename="vendor.js")
        self.assertEqual(len(hits), 0)

    def test_shannon_entropy(self):
        low_entropy = "AAAAAAAAAAAAAAA"
        high_entropy = "k9#mP$2vL!9xQ@1z"
        self.assertLess(calculate_shannon_entropy(low_entropy), calculate_shannon_entropy(high_entropy))


if __name__ == "__main__":
    unittest.main()
