"""
Test-Driven Development (TDD) Test Suite for:
Hybrid DOM Verification (Dual-Plane HTTP + Playwright DOM Canary Oracle).
Verifies that:
1. HypothesisInvestigator and ScalpelEngine accept and wire `browser_engine`.
2. SPA hash-fragment URLs (e.g. /#/search?q=...) and standard query URLs are mutated cleanly.
3. When a backend API returns clean JSON (e.g. {"data": []}) on raw HTTP probing,
   ScalpelEngine falls back to Hybrid DOM Verification via BrowserEngine and catches
   client-side DOM rendering / execution vulnerabilities.
4. Properly escaped SPA outputs (e.g. &lt;img&gt;, dialog_fired=False) produce zero false positives.
"""

import sys
import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
)
from core.logic_auditor.investigator import HypothesisInvestigator
from core.logic_auditor.scalpel_engine import ScalpelEngine, ExecutionResult


class TestHybridDomVerification(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.mock_browser = MagicMock()
        self.investigator = HypothesisInvestigator(
            session_headers={"Authorization": "Bearer token_test"},
            browser_engine=self.mock_browser,
        )
        self.scalpel = self.investigator.scalpel

    def test_01_scalpel_receives_browser_engine(self):
        """Verify Investigator and ScalpelEngine store the browser_engine reference."""
        self.assertIs(self.investigator.browser_engine, self.mock_browser)
        self.assertIs(self.scalpel.browser_engine, self.mock_browser)

    def test_02_build_mutated_ui_url_spa_fragment_and_query(self):
        """Verify SPA hash-fragment and standard query URLs are mutated cleanly."""
        # Hash fragment without existing query
        u1 = self.scalpel._build_mutated_ui_url(
            "http://192.168.200.129:3000/#/search", "q", "<img_canary>"
        )
        self.assertIn("/#/search?", u1)
        self.assertIn("q=%3Cimg_canary%3E", u1)

        # Hash fragment with existing query
        u2 = self.scalpel._build_mutated_ui_url(
            "http://192.168.200.129:3000/#/search?q=apple&sort=asc", "q", "<img_canary>"
        )
        self.assertIn("q=%3Cimg_canary%3E", u2)
        self.assertIn("sort=asc", u2)

        # Standard query URL
        u3 = self.scalpel._build_mutated_ui_url(
            "http://192.168.200.129:8091/vulnerabilities/xss_r/?name=test", "name", "<img_canary>"
        )
        self.assertIn("name=%3Cimg_canary%3E", u3)

    async def test_03_hybrid_dom_verification_catches_spa_dom_xss(self):
        """
        Raw HTTP returns clean JSON {"status":"success","data":[]}.
        Hybrid DOM verification navigates to /#/search?q=<payload> and catches unescaped DOM canary + dialog.
        """
        envelope = ContextEnvelope(
            envelope_id="env_spa_search_01",
            source="browser",
            client_state={"url": "http://192.168.200.129:3000/#/search"},
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/rest/products/search?q=apple",
                "path": "/rest/products/search",
                "query_params": {"q": "apple"},
                "headers": {"referer": "http://192.168.200.129:3000/#/search"},
            },
            response={
                "status_code": 200,
                "body_sample": '{"status":"success","data":[]}',
            },
        )

        test_plan = DynamicTestPlan(
            plan_id="dom_canary_01",
            vulnerability_family="client_side_dom_injection",
            target_parameter="q",
            rationale="Search query parameter reflects into SPA DOM without sanitization",
            payload='<img src=x onerror=alert("na_canary_99")>',
            oracle=VerificationOracle(
                oracle_type="contains",
                expected_value='<img src=x onerror=alert("na_canary_99")>',
            ),
        )

        # Mock raw HTTP probe returning clean JSON (no reflection on wire)
        async def mock_http_probe(url, method="GET", **kwargs):
            return ExecutionResult(
                attempt_type="experiment",
                url=url,
                method=method,
                request_headers={},
                request_data=None,
                status_code=200,
                response_headers={"content-type": "application/json"},
                response_body='{"status":"success","data":[]}',
                final_url=url,
                duration_seconds=0.02,
                effective_identity="active_user",
                transport_mode="mock",
            )

        # Mock BrowserEngine DOM canary verification catching unescaped DOM render
        self.mock_browser.verify_dom_canary_async = AsyncMock(return_value={
            "url": "http://192.168.200.129:3000/#/search?q=%3Cimg...",
            "rendered_html": '<html><body><span class="mat-h2"><img src=x onerror=alert("na_canary_99")></span></body></html>',
            "dialog_fired": True,
            "dialog_messages": ["na_canary_99"],
            "canary_present_in_dom": True,
        })

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_http_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.mock_browser.verify_dom_canary_async.assert_awaited_once()
        self.assertIsNotNone(hyp)
        self.assertEqual(hyp.verdict, "confirmed")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.workflow_id, "hybrid_dom_verification")
        self.assertIn("na_canary_99", finding.proof_of_concept)

    async def test_04_hybrid_dom_verification_rejects_escaped_output(self):
        """
        When SPA framework safely HTML-encodes the canary (&lt;img...&gt;) and no dialog fires,
        Hybrid DOM verification must NOT emit a false positive.
        """
        envelope = ContextEnvelope(
            envelope_id="env_spa_search_02",
            source="browser",
            client_state={"url": "http://192.168.200.129:3000/#/search"},
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/rest/products/search?q=apple",
                "path": "/rest/products/search",
                "query_params": {"q": "apple"},
                "headers": {"referer": "http://192.168.200.129:3000/#/search"},
            },
            response={
                "status_code": 200,
                "body_sample": '{"status":"success","data":[]}',
            },
        )

        test_plan = DynamicTestPlan(
            plan_id="dom_canary_02",
            vulnerability_family="client_side_dom_injection",
            target_parameter="q",
            rationale="Search query parameter reflects into SPA DOM",
            payload='<img src=x onerror=alert("na_canary_safe")>',
            oracle=VerificationOracle(
                oracle_type="contains",
                expected_value='<img src=x onerror=alert("na_canary_safe")>',
            ),
        )

        async def mock_http_probe(url, method="GET", **kwargs):
            return ExecutionResult(
                attempt_type="experiment",
                url=url,
                method=method,
                request_headers={},
                request_data=None,
                status_code=200,
                response_headers={"content-type": "application/json"},
                response_body='{"status":"success","data":[]}',
                final_url=url,
                duration_seconds=0.02,
                effective_identity="active_user",
                transport_mode="mock",
            )

        # Safe HTML-encoded rendering
        self.mock_browser.verify_dom_canary_async = AsyncMock(return_value={
            "url": "http://192.168.200.129:3000/#/search?q=%3Cimg...",
            "rendered_html": '<html><body><span>&lt;img src=x onerror=alert("na_canary_safe")&gt;</span></body></html>',
            "dialog_fired": False,
            "dialog_messages": [],
            "canary_present_in_dom": False,
        })

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_http_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.mock_browser.verify_dom_canary_async.assert_awaited_once()
        self.assertIsNotNone(hyp)
        self.assertNotEqual(hyp.verdict, "confirmed")
        self.assertIsNone(finding)

    async def test_05_hybrid_dom_verification_ignores_plain_text_url_echo(self):
        """
        Plain-text URL reflection inside an HTML error message (e.g. redirect/SSRF probe
        echoed in error text) with dialog_fired=False and no unescaped HTML markup
        must NOT be misclassified as a DOM injection finding.
        """
        envelope = ContextEnvelope(
            envelope_id="env_redirect_01",
            source="browser",
            client_state={"url": "http://192.168.200.129:3000/redirect?to=https://github.com/juice-shop"},
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/redirect?to=https://github.com/juice-shop",
                "path": "/redirect",
                "query_params": {"to": "https://github.com/juice-shop"},
            },
            response={
                "status_code": 406,
                "body_sample": "Unrecognized target URL",
            },
        )

        test_plan = DynamicTestPlan(
            plan_id="dom_redirect_fp_01",
            vulnerability_family="open_redirect",
            target_parameter="to",
            rationale="Redirect parameter test",
            payload="https://evil-juice-shop.example.com/phish",
            oracle=VerificationOracle(
                oracle_type="contains",
                expected_value="https://evil-juice-shop.example.com/phish",
            ),
        )

        async def mock_http_probe(url, method="GET", **kwargs):
            return ExecutionResult(
                attempt_type="experiment",
                url=url,
                method=method,
                request_headers={},
                request_data=None,
                status_code=406,
                response_headers={"content-type": "text/html"},
                response_body="Unrecognized target URL",
                final_url=url,
                duration_seconds=0.02,
                effective_identity="active_user",
                transport_mode="mock",
            )

        self.mock_browser.verify_dom_canary_async = AsyncMock(return_value={
            "url": "http://192.168.200.129:3000/redirect?to=https%3A%2F%2Fevil-juice-shop.example.com%2Fphish",
            "rendered_html": "<html><body><h1>406</h1><p>Unrecognized target URL for redirect: https://evil-juice-shop.example.com/phish</p></body></html>",
            "dialog_fired": False,
            "dialog_messages": [],
            "canary_present_in_dom": True,
        })

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_http_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.assertIsNotNone(hyp)
        self.assertNotEqual(hyp.verdict, "confirmed")
        self.assertIsNone(finding)


if __name__ == "__main__":
    unittest.main()
