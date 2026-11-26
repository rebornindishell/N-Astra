"""
Phase 4 TDD Suite: Signal-Driven Multi-Turn Interactive Reasoning,
Linked UI Route Prompt Grounding, Autonomous Persona-B Self-Registration,
and Post-Primary Credential-Pivot Discipline.
"""

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.auditor import LogicAuditor
from core.logic_auditor.investigator import HypothesisInvestigator
from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    InvestigationHypothesis,
    LogicFinding,
    VerificationOracle,
)
from core.logic_auditor.prompt_synthesizer import DynamicPromptSynthesizer
from core.logic_auditor.session_manager import SessionManager
from core.logic_auditor.world_model import ApplicationWorldModel


class TestPhase4InteractiveAutonomyAndAuth(unittest.TestCase):
    def test_investigator_multi_turn_refinement_reaches_turn_3_on_diagnostic_signals(self):
        inv = HypothesisInvestigator(llm_client=None)
        plan1 = DynamicTestPlan(
            plan_id="p1",
            vulnerability_family="local_file_inclusion",
            target_parameter="page",
            rationale="Test LFI",
            mutation_type="replace",
            payload="../../etc/passwd",
            oracle=VerificationOracle(oracle_type="contains", expected_value="root:x:0:0:"),
            turn=1,
            is_refined=False,
        )
        # Should allow refinement at turn 1, 2, 3 on 500/403/divergent 200, and stop at turn >= 4
        self.assertTrue(inv._should_refine_with_feedback(500, "Error", plan1))
        plan2 = plan1.model_copy(update={"turn": 2, "is_refined": True})
        self.assertTrue(inv._should_refine_with_feedback(403, "WAF blocked", plan2))
        plan3 = plan1.model_copy(update={"turn": 3, "is_refined": True})
        self.assertTrue(inv._should_refine_with_feedback(200, "Partial diff", plan3))
        plan4 = plan1.model_copy(update={"turn": 4, "is_refined": True})
        self.assertFalse(inv._should_refine_with_feedback(500, "Error", plan4))

        # Execution loop advances Turn 1 -> Turn 2 -> Turn 3 when Turn 3 confirms
        inv._synthesize_test_plan_async = AsyncMock(return_value=plan1)
        inv._refine_test_plan_with_feedback_async = AsyncMock(
            side_effect=[
                plan1.model_copy(update={"plan_id": "p2", "payload": "..%2f..%2fetc%2fpasswd", "turn": 2, "is_refined": True}),
                plan1.model_copy(update={"plan_id": "p3", "payload": "php://filter/convert.base64-encode/resource=index.php", "turn": 3, "is_refined": True}),
            ]
        )
        h_fail = InvestigationHypothesis(
            hypothesis_id="h_fail",
            envelope_id="e1",
            vulnerability_family="local_file_inclusion",
            target_endpoint="http://192.168.200.129:8091/vulnerabilities/fi/",
            target_parameter="page",
            rationale="LFI",
            test_family="local_file_inclusion",
            verdict="disproven",
        )
        h_win = h_fail.model_copy(update={"hypothesis_id": "h_win", "verdict": "confirmed"})
        f_win = LogicFinding(
            finding_id="f1",
            title="LFI",
            severity="HIGH",
            vulnerability_type="local_file_inclusion",
            workflow_id="wf1",
            endpoint="http://192.168.200.129:8091/vulnerabilities/fi/",
            parameter="page",
            description="LFI",
            proof_of_concept="poc",
            remediation="fix",
        )
        inv.scalpel.last_probe_status = 500
        inv.scalpel.last_probe_body = "include() error"
        inv.scalpel.execute_test_plan_async = AsyncMock(
            side_effect=[(h_fail, None), (h_fail, None), (h_win, f_win)]
        )

        env = ContextEnvelope(
            envelope_id="e1",
            source="browser",
            request={"method": "GET", "url": "http://192.168.200.129:8091/vulnerabilities/fi/?page=include.php", "path": "/vulnerabilities/fi/", "query_params": {"page": "include.php"}},
            response={"status_code": 200, "body_sample": "normal", "headers": {}},
        )
        res_hyp, res_finding = asyncio.run(inv._execute_dynamic_hypothesis_async(env, "page", "local_file_inclusion", "Test LFI"))
        self.assertIsNotNone(res_finding, "Expected Turn 3 interactive refinement to confirm LFI.")
        self.assertEqual(inv.scalpel.execute_test_plan_async.call_count, 3)

    def test_prompt_synthesizer_surfaces_linked_ui_route_for_json_api(self):
        synth = DynamicPromptSynthesizer(llm_client=None)
        req = {
            "method": "GET",
            "url": "http://192.168.200.129:3000/rest/products/search?q=",
            "path": "/rest/products/search",
            "query_params": {"q": ""},
            "headers": {},
        }
        resp = {"status_code": 200, "body_sample": '{"status":"success","data":[]}', "headers": {"content-type": "application/json"}}
        features = synth.analyze_context_features(
            req,
            resp,
            client_state={"ui_url": "http://192.168.200.129:3000/#/search", "linked_ui_routes": ["http://192.168.200.129:3000/#/search"]},
        )
        prompt = synth.compose_scenario_prompt(req, resp, features)
        self.assertIn("/#/search", prompt)

    def test_auditor_autonomously_registers_persona_b_from_awm(self):
        auditor = LogicAuditor(target_url="http://192.168.200.129:3000")
        auditor.world_model.add_http_operation(
            method="POST",
            raw_url="http://192.168.200.129:3000/api/Users/",
            discovered=True,
            executed=True,
            source="browser_engine",
            sample_body={"email": "a@example.com", "password": "secret", "passwordRepeat": "secret"},
        )
        auditor.world_model.add_http_operation(
            method="POST",
            raw_url="http://192.168.200.129:3000/rest/user/login",
            discovered=True,
            executed=True,
            source="browser_engine",
            sample_body={"email": "a@example.com", "password": "secret"},
        )

        def fake_send_probe(url, method="GET", headers=None, data=None, identity_or_ref=None, **kwargs):
            if "/api/Users" in url:
                return 201, json.dumps({"status": "success", "data": {"id": 99, "email": "nastra_peer@example.local"}})
            if "/rest/user/login" in url:
                return 200, json.dumps({"authentication": {"token": "jwt_user_b_token"}})
            return 404, "{}"

        auditor.scalpel.send_probe = fake_send_probe
        ok = asyncio.run(auditor._ensure_secondary_persona_async())
        self.assertTrue(ok, "Expected LogicAuditor to autonomously register Persona B from AWM signup operation.")
        peers = auditor.session_manager.get_cross_tenant_peers("active_user")
        self.assertTrue(len(peers) >= 1)
        self.assertIn("Authorization", auditor.secondary_auth)


if __name__ == "__main__":
    unittest.main()
