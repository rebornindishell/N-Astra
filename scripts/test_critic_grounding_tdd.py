"""
Phase 1 TDD Suite: Neuro-Symbolic Critic Grounding, Unified Case 0/D Critique,
and Removal of Heuristic Keyword / Token-Substring Filters.
"""

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import core.logic_auditor.critic as critic_mod
from core.logic_auditor.critic import CognitiveResponseCritic, CriticJudgment
from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
)
from core.logic_auditor.prompt_synthesizer import DynamicPromptSynthesizer
from core.logic_auditor.scalpel_engine import ScalpelEngine
from core.logic_auditor.triage import DeterministicTriageEngine


class TestPhase1CriticGroundingAndFilters(unittest.TestCase):
    def test_verify_execution_proof_grounded_normalizes_json_and_wrappers(self):
        from core.logic_auditor.critic import verify_execution_proof_grounded

        wire_body = '{"error":{"message":"SQLITE_ERROR: incomplete input","sql":"SELECT * FROM Products WHERE name LIKE \'%apple%\'"}}'
        baseline_body = '{"status":"success","data":[]}'

        # 1. Multi-fragment proof with normalized JSON whitespace (Juice Shop L553/L574 pattern)
        ok, reason = verify_execution_proof_grounded(
            exec_proof='"message": "SQLITE_ERROR: incomplete input" with "sql": "SELECT * FROM Products"',
            probe_body=wire_body,
            probe_headers={"content-type": "application/json"},
            baseline_body=baseline_body,
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertTrue(ok, f"Expected normalized JSON/multi-fragment proof to pass, got: {reason}")

        # 2. Wrapper prefix around verbatim wire snippet (DVWA L3300 pattern)
        ok_wrap, reason_wrap = verify_execution_proof_grounded(
            exec_proof='Probe body: "<pre><br />Username and/or password incorrect.</pre>"',
            probe_body='<html><body><pre><br />Username and/or password incorrect.</pre></body></html>',
            probe_headers={},
            baseline_body='<html><body>Welcome</body></html>',
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertTrue(ok_wrap, f"Expected wrapped snippet to pass, got: {reason_wrap}")

        # 3. Hallucinated proof absent from wire must fail
        ok_halluc, _ = verify_execution_proof_grounded(
            exec_proof="SQLITE_ERROR: nonexistent table foo",
            probe_body=wire_body,
            probe_headers={},
            baseline_body=baseline_body,
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertFalse(ok_halluc, "Hallucinated execution proof must be rejected.")

        # 4. Pre-existing baseline proof must fail when baseline overlap is disallowed
        ok_base, _ = verify_execution_proof_grounded(
            exec_proof='"status":"success"',
            probe_body='{"status":"success","data":[1]}',
            probe_headers={},
            baseline_body=baseline_body,
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertFalse(ok_base, "Proof already present in baseline must be rejected.")

    def test_no_tenant_data_markers_heuristic_in_critic(self):
        # AGENTS.md Section 3.2: Zero hardcoded English entity wordlists in reasoning/verification
        import inspect
        src = inspect.getsource(critic_mod)
        self.assertNotIn("TENANT_DATA_MARKERS", src)

        critic = CognitiveResponseCritic(llm_client=None)
        judgment = critic.evaluate_sync(
            base_req={"url": "http://192.168.200.129:3000/rest/basket/1", "headers": {"Authorization": "Bearer aaa"}},
            base_resp={"status_code": 200, "body_sample": '{"data":{"id":1,"email":"a@example.com"}}', "headers": {}},
            probe_req={"url": "http://192.168.200.129:3000/rest/basket/2", "headers": {"Authorization": "Bearer bbb"}},
            probe_resp={"status_code": 200, "body_sample": '{"data":{"id":2,"email":"b@example.com","balance":500}}', "headers": {}},
            target_param="path_id_1",
            injected_payload="2",
            vulnerability_family="bola_idor",
            expected_artifact="",
        )
        self.assertFalse(
            judgment.is_vulnerable,
            "Without LLM evaluation, BOLA differential must not confirm via hardcoded TENANT_DATA_MARKERS.",
        )

    def test_token_named_data_parameters_not_dropped(self):
        triage = DeterministicTriageEngine(target_domain="192.168.200.129:8888")
        tx = {
            "url": "http://192.168.200.129:8888/identity/api/auth/verify",
            "method": "POST",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "post_data": json.dumps({"token": "eyJhbGciOiJub25lIn0.e30.", "email": "user@example.com"}),
            "response_body": '{"message":"ok"}',
            "response_headers": {"content-type": "application/json"},
        }
        env = triage.process_transaction(tx)
        self.assertIn("token", env.semantic_variables)

        synth = DynamicPromptSynthesizer(llm_client=None)
        features = synth.analyze_context_features(env.request, env.response)
        self.assertIn("token", features["all_params"])

    def test_case_d_bola_routes_through_cognitive_response_critic(self):
        mock_critic = MagicMock(spec=CognitiveResponseCritic)
        mock_critic.evaluate = AsyncMock(
            return_value=CriticJudgment(
                is_vulnerable=True,
                confidence=0.95,
                is_raw_reflection=False,
                execution_proof='"owner":"user_A_secret"',
                reasoning="Confirmed cross-tenant data access via LLM critic.",
            )
        )

        mock_sm = MagicMock()
        peer_obj = MagicMock()
        peer_obj.identity_id = "user_B"
        mock_sm.get_cross_tenant_peers.return_value = [peer_obj]
        mock_sm.get_session_headers.return_value = {}
        mock_sm.get_cookie_header.return_value = ""
        mock_sm.get_session.return_value = None

        scalpel = ScalpelEngine(session_manager=mock_sm, critic=mock_critic)
        scalpel.resolve_session_headers = MagicMock(
            side_effect=lambda ident=None: {"Authorization": f"Bearer {ident or 'active_user'}"}
            if (ident or "active_user") != "anonymous"
            else {}
        )

        def fake_handler(url, method="GET", headers=None, data=None, identity_or_ref=None, **kwargs):
            ident = (identity_or_ref or "active_user").lower()
            if ident == "anonymous":
                return 401, '{"error":"unauthorized"}'
            return 200, '{"id":42,"owner":"user_A_secret"}'

        scalpel.probe_handler = fake_handler

        env = ContextEnvelope(
            envelope_id="env_bola_1",
            source="browser",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/rest/basket/42",
                "path": "/rest/basket/42",
                "headers": {"Authorization": "Bearer active_user"},
                "path_params": {"path_id_42": "42"},
            },
            response={"status_code": 200, "body_sample": '{"id":42,"owner":"user_A_secret"}', "headers": {}},
        )
        plan = DynamicTestPlan(
            plan_id="plan_bola_1",
            vulnerability_family="bola_idor",
            target_parameter="path_id_42",
            rationale="Test cross-tenant basket access.",
            mutation_type="path_id",
            payload="42",
            oracle=VerificationOracle(oracle_type="state_mutation", expected_value=""),
        )

        hyp, finding = asyncio.run(scalpel.execute_test_plan_async(env, plan))
        self.assertTrue(mock_critic.evaluate.called, "Case D BOLA must route differential evidence through CognitiveResponseCritic.")
        self.assertEqual(hyp.verdict, "confirmed")
        self.assertIsNotNone(finding)


if __name__ == "__main__":
    unittest.main()
