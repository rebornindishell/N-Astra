"""
Phase 2 TDD Suite: Probe Provenance Isolation, Bounded Dispatcher Normalization,
Multi-Cycle Envelope Deduplication, and UI-to-API Route Linking for Hybrid DOM.
"""

import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
)
from core.logic_auditor.normalizer import EndpointNormalizer
from core.logic_auditor.scalpel_engine import ScalpelEngine
from core.logic_auditor.world_model import ApplicationWorldModel


class TestPhase2ProvenanceAndUILinking(unittest.TestCase):
    def test_normalizer_does_not_promote_attack_payloads_to_dispatchers(self):
        # 1. Valid legacy dispatcher MUST stay distinct
        legit1 = EndpointNormalizer.normalize_http_operation("GET", "http://192.168.200.129:8091/index.php?page=user-info.php")
        legit2 = EndpointNormalizer.normalize_http_operation("GET", "http://192.168.200.129:8091/index.php?page=dns-lookup.php")
        self.assertNotEqual(legit1.operation_id, legit2.operation_id)

        # 2. Attack payloads with slashes, traversal, newlines, or HTTP verbs MUST collapse to parent op
        atk1 = EndpointNormalizer.normalize_http_operation(
            "GET",
            "http://192.168.200.129:3000/assets/i18n/en.json?path_id_en.json=..%2F..%2Fetc%2Fpasswd",
        )
        atk2 = EndpointNormalizer.normalize_http_operation(
            "GET",
            "http://192.168.200.129:3000/assets/i18n/en.json?path_id_en.json=....%2F%2Fetc%2Fpasswd",
        )
        self.assertIsNone(atk1.dispatcher_param)
        self.assertEqual(atk1.operation_id, "GET /assets/i18n/en.json")
        self.assertEqual(atk1.operation_id, atk2.operation_id)

        # 3. Raw HTTP method-line / CRLF in query param must not mint a new operation
        atk3 = EndpointNormalizer.normalize_http_operation(
            "GET",
            "http://192.168.200.129:3000/rest/admin/application-version?authorization=GET+%2Frest%2Fadmin%2Fapplication-version+HTTP%2F1.1%0D%0AHost%3A+x",
        )
        self.assertIsNone(atk3.dispatcher_param)
        self.assertEqual(atk3.operation_id, "GET /rest/admin/application-version")

        # 4. Open redirect payload starting with // must not mint a dispatcher operation
        redir = EndpointNormalizer.normalize_http_operation(
            "GET",
            "http://192.168.200.129:3000/redirect?to=%2F%2Fevil-attacker.example.com%2Fphish",
        )
        self.assertIsNone(redir.dispatcher_param)
        self.assertEqual(redir.operation_id, "GET /redirect")

    def test_world_model_isolates_attack_probe_provenance_and_links_ui_routes(self):
        wm = ApplicationWorldModel(target_url="http://192.168.200.129:3000")
        wm.add_ui_route("/#/search", full_url="http://192.168.200.129:3000/#/search", visited=True)
        wm.ingest_observation(
            {
                "url": "http://192.168.200.129:3000/rest/products/search?q=",
                "method": "GET",
                "status": 200,
                "response_body": '{"status":"success","data":[]}',
            },
            source="browsergym",
            provenance="observed",
            associated_ui_route="http://192.168.200.129:3000/#/search",
        )

        # Attack probe observation must NOT enter triage candidates or mutate baseline operations
        wm.ingest_observation(
            {
                "url": "http://192.168.200.129:3000/rest/products/search?q=apple%27%20OR%201%3D1--",
                "method": "GET",
                "status": 500,
                "response_body": "SQLITE_ERROR",
            },
            source="scalpel",
            provenance="attack_probe",
        )
        wm.add_http_operation(
            method="GET",
            raw_url="http://192.168.200.129:3000/assets/i18n/en.json?path_id_en.json=../../etc/passwd",
            source="scalpel",
            provenance="attack_probe",
        )

        cands = wm.get_triage_candidates()
        cand_urls = [c.get("raw_url", "") for c in cands]
        self.assertFalse(any("path_id_en.json" in u for u in cand_urls), f"Attack probe leaked into triage: {cand_urls}")
        self.assertFalse(any("SQLITE" in str(c) or "OR%201" in u or "OR 1" in u for c, u in zip(cands, cand_urls)))

        # Linked UI route resolution for Hybrid DOM Verification
        linked = wm.get_linked_ui_routes("GET /rest/products/search")
        self.assertTrue(any("/#/search" in r for r in linked), f"Expected /#/search in linked routes, got {linked}")

    def test_verify_dom_hybrid_prefers_linked_ui_route_over_api_url(self):
        mock_browser = MagicMock()
        mock_browser.verify_dom_canary_async = AsyncMock(
            return_value={
                "dialog_fired": True,
                "canary_present_in_dom": True,
                "rendered_html": "<span><iframe src=javascript:alert(1)></span>",
            }
        )
        scalpel = ScalpelEngine(browser_engine=mock_browser)

        env = ContextEnvelope(
            envelope_id="env_search_1",
            source="browser",
            client_state={
                "url": "http://192.168.200.129:3000/rest/products/search?q=",
                "linked_ui_routes": ["http://192.168.200.129:3000/#/search"],
            },
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/rest/products/search?q=",
                "path": "/rest/products/search",
                "query_params": {"q": ""},
                "headers": {},
            },
            response={"status_code": 200, "body_sample": '{"status":"success","data":[]}', "headers": {}},
        )
        plan = DynamicTestPlan(
            plan_id="plan_dom_xss",
            vulnerability_family="dom_xss",
            target_parameter="q",
            rationale="Test SPA DOM XSS on linked search view.",
            mutation_type="replace",
            payload="<iframe src=javascript:alert(1)>",
            oracle=VerificationOracle(oracle_type="dom_reflection", expected_value="<iframe src=javascript:alert(1)>"),
        )
        from core.logic_auditor.models import InvestigationHypothesis
        hyp = InvestigationHypothesis(
            hypothesis_id="h1",
            envelope_id="env_search_1",
            vulnerability_family="dom_xss",
            target_endpoint="http://192.168.200.129:3000/rest/products/search",
            target_parameter="q",
            rationale="DOM XSS",
            test_family="dom_xss",
        )

        res_hyp, finding = asyncio.run(scalpel.verify_dom_hybrid_async(env, plan, hyp))
        self.assertIsNotNone(finding, "Hybrid DOM verification should confirm when linked SPA route fires dialog.")
        called_url = mock_browser.verify_dom_canary_async.call_args[0][0]
        self.assertIn("/#/search?q=", called_url, f"Expected SPA hash route navigation, got: {called_url}")


if __name__ == "__main__":
    unittest.main()
