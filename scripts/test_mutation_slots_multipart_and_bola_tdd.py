"""
Phase 3 TDD Suite: Slot-Safe Wire Mutation, Multipart Metadata & List JSON Parsing,
and Autonomous Single-Persona Horizontal BOLA / Persona-B Acquisition.
"""

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.critic import CognitiveResponseCritic, CriticJudgment
from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
)
from core.logic_auditor.prompt_synthesizer import DynamicPromptSynthesizer
from core.logic_auditor.scalpel_engine import ScalpelEngine
from core.logic_auditor.triage import parse_body_payload
from core.logic_auditor.world_model import ApplicationWorldModel


class TestPhase3MutationMultipartAndBOLA(unittest.TestCase):
    def test_mutate_request_rejects_jwt_and_http_verbs_in_path_id_and_headers_never_leak_to_query(self):
        wm = ApplicationWorldModel(target_url="http://192.168.200.129:4000")
        wm.entity_store.harvest_from_response('{"allocations":[{"id":1},{"id":2}]}', source_op="GET /allocations", owner="active_user")
        scalpel = ScalpelEngine(world_model=wm)

        # 1. Raw HTTP verb/method line in path_id_2 must NOT land in URL path (NodeGoat L3941)
        req_nodegoat = {
            "method": "GET",
            "url": "http://192.168.200.129:4000/allocations/2",
            "path": "/allocations/2",
            "headers": {"Cookie": "connect.sid=abc"},
            "path_params": {"path_id_2": "2"},
        }
        mut_u, _, _ = scalpel.mutate_request(req_nodegoat, "path_id_2", "DELETE /allocations/2", mutation_type="path_id")
        self.assertNotIn("DELETE", mut_u)
        self.assertNotIn("%20", mut_u)

        # 2. Full JWT in path_id_NaN must NOT land in URL path (Juice Shop L343)
        req_juice = {
            "method": "GET",
            "url": "http://192.168.200.129:3000/rest/basket/NaN",
            "path": "/rest/basket/NaN",
            "headers": {"Authorization": "Bearer abc"},
            "path_params": {"path_id_NaN": "NaN"},
        }
        fake_jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig123456"
        mut_j, _, _ = scalpel.mutate_request(req_juice, "path_id_NaN", fake_jwt, mutation_type="path_id")
        self.assertNotIn("eyJ0eXAi", mut_j)

        # Even without WorldModel EntityStore, invalid path_id payloads must not corrupt URL path
        scalpel_no_wm = ScalpelEngine(world_model=None)
        mut_no_wm, _, _ = scalpel_no_wm.mutate_request(req_nodegoat, "path_id_2", "DELETE /allocations/2", mutation_type="path_id")
        self.assertNotIn("DELETE", mut_no_wm)

        # 3. Header injection parameters must never leak into URL query parameters
        req_hdr = {
            "method": "GET",
            "url": "http://192.168.200.129:3000/rest/admin/application-version",
            "path": "/rest/admin/application-version",
            "headers": {"Authorization": "Bearer valid"},
        }
        mut_h_url, _, mut_h_hdrs = scalpel.mutate_request(
            req_hdr,
            "Host",
            "evil.attacker.com",
            mutation_type="header_inject",
        )
        self.assertNotIn("Host=", mut_h_url)
        self.assertEqual(mut_h_hdrs.get("Host"), "evil.attacker.com")

    def test_multipart_metadata_preserved_and_list_json_wrapped(self):
        raw_mp = (
            "------WebKitFormBoundary123\r\n"
            'Content-Disposition: form-data; name="MAX_FILE_SIZE"\r\n\r\n'
            "100000\r\n"
            "------WebKitFormBoundary123\r\n"
            'Content-Disposition: form-data; name="uploaded"; filename="avatar.png"\r\n'
            "Content-Type: image/png\r\n\r\n"
            "PNGDATA\r\n"
            "------WebKitFormBoundary123--\r\n"
        )
        parsed = parse_body_payload(raw_mp, "multipart/form-data; boundary=----WebKitFormBoundary123")
        self.assertIn("uploaded", parsed)
        self.assertIn("_multipart_files", parsed)
        self.assertEqual(parsed["_multipart_files"]["uploaded"]["filename"], "avatar.png")
        self.assertEqual(parsed["_multipart_files"]["uploaded"]["content_type"], "image/png")

        # Bare JSON list from LLM should wrap into candidate_hypotheses cleanly
        mock_llm = MagicMock()
        mock_resp = MagicMock()
        mock_resp.text = json.dumps([
            {
                "parameter": "uploaded",
                "vulnerability_family": "unrestricted_file_upload",
                "rationale": "File upload field accepts arbitrary extensions.",
                "suggested_probe_direction": "Upload .php polyglot filename.",
                "mutation_type": "replace",
                "probe_payload": "shell_probe.php",
                "oracle_type": "contains",
                "expected_value": "succesfully uploaded",
                "confidence": 0.9,
            }
        ])
        mock_llm.get_response = AsyncMock(return_value=mock_resp)

        synth = DynamicPromptSynthesizer(llm_client=mock_llm)
        req = {
            "method": "POST",
            "url": "http://192.168.200.129:8091/vulnerabilities/upload/",
            "path": "/vulnerabilities/upload/",
            "headers": {"Content-Type": "multipart/form-data; boundary=----WebKitFormBoundary123"},
            "body_params": parsed,
        }
        resp = {"status_code": 200, "body_sample": "<form enctype='multipart/form-data'>", "headers": {}}
        hyps = asyncio.run(synth.synthesize_hypotheses(req, resp))
        self.assertEqual(len(hyps), 1)
        self.assertEqual(hyps[0]["parameter"], "uploaded")

    def test_case_d_single_persona_runs_horizontal_and_anon_fallback_without_deadlock(self):
        mock_critic = MagicMock(spec=CognitiveResponseCritic)
        mock_critic.evaluate = AsyncMock(
            return_value=CriticJudgment(
                is_vulnerable=True,
                confidence=0.92,
                is_raw_reflection=False,
                execution_proof='"id":2,"secret":"other_user_data"',
                reasoning="Horizontal IDOR confirmed via EntityStore peer ID differential.",
            )
        )
        wm = ApplicationWorldModel(target_url="http://192.168.200.129:4000")
        wm.entity_store.harvest_from_response('{"allocations":[{"id":1},{"id":2}]}', source_op="GET /allocations", owner="active_user")

        scalpel = ScalpelEngine(world_model=wm, critic=mock_critic)
        scalpel.resolve_session_headers = MagicMock(
            side_effect=lambda ident=None: {"Cookie": "sid=user_a"} if (ident in (None, "active_user", "default")) else {}
        )

        def fake_handler(url, method="GET", headers=None, data=None, identity_or_ref=None, **kwargs):
            if (identity_or_ref or "").lower() == "anonymous":
                return 401, '{"error":"login required"}'
            if url.endswith("/1"):
                return 200, '{"id":1,"secret":"my_data"}'
            if url.endswith("/2"):
                return 200, '{"id":2,"secret":"other_user_data"}'
            return 404, '{"error":"not found"}'

        scalpel.probe_handler = fake_handler

        env = ContextEnvelope(
            envelope_id="env_alloc_1",
            source="browser",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:4000/allocations/1",
                "path": "/allocations/1",
                "headers": {"Cookie": "sid=user_a"},
                "path_params": {"path_id_1": "1"},
            },
            response={"status_code": 200, "body_sample": '{"id":1,"secret":"my_data"}', "headers": {}},
        )
        plan = DynamicTestPlan(
            plan_id="plan_horiz_1",
            vulnerability_family="bola_idor",
            target_parameter="path_id_1",
            rationale="Test horizontal allocation ID enumeration when user_B is absent.",
            mutation_type="path_id",
            payload="2",
            oracle=VerificationOracle(oracle_type="entity_boundary", expected_value=""),
        )

        hyp, finding = asyncio.run(scalpel.execute_test_plan_async(env, plan))
        self.assertEqual(hyp.verdict, "confirmed")
        self.assertIsNotNone(finding)


if __name__ == "__main__":
    unittest.main()
