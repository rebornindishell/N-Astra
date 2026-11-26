"""
Test-Driven Development (TDD) Test Suite for:
1. Autonomous Arazzo Workflow Synthesis in HypothesisInvestigator.
2. RFC 7578 Multipart/Form-Data Probe Serialization in ScalpelEngine.mutate_request.
"""

import sys
import os
import unittest

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import ContextEnvelope
from core.logic_auditor.investigator import HypothesisInvestigator
from core.logic_auditor.scalpel_engine import ScalpelEngine
from core.logic_auditor.world_model import ApplicationWorldModel
from core.logic_auditor.workflow_chainer import ArazzoWorkflow


class TestAutonomousArazzoAndMultipart(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.wm = ApplicationWorldModel(target_url="http://192.168.200.129:3000/")
        self.investigator = HypothesisInvestigator(
            session_headers={"Authorization": "Bearer tok_a"},
            secondary_auth_headers={"Authorization": "Bearer tok_b"},
            world_model=self.wm,
        )
        self.scalpel = self.investigator.scalpel

    async def test_01_synthesizes_arazzo_workflow_from_world_model_collection(self):
        """
        When world_model has a POST collection operation (POST /v2/orders -> {"order_id": "ord_555"})
        and Investigator synthesizes a state_mutation plan on GET /v2/orders/1,
        plan.arazzo_workflow must be automatically populated with a 2-step cross-tenant chain.
        """
        # Register antecedent POST creation operation in world_model
        self.wm.ingest_observation({
            "method": "POST",
            "url": "http://192.168.200.129:3000/v2/orders",
            "headers": {"Content-Type": "application/json"},
            "post_data": '{"item": "widget"}',
            "status": 201,
            "response_body": '{"order_id": "ord_555", "status": "created"}',
        }, source="browser_engine")

        envelope = ContextEnvelope(
            envelope_id="env_order_get_01",
            identity_role="standard_user",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/v2/orders/1",
                "path": "/v2/orders/1",
                "path_params": {"id": "1"},
            },
            response={"status_code": 200, "body_sample": '{"order_id": "1"}'},
        )

        cand_data = {
            "parameter": "id",
            "vulnerability_family": "broken_object_level_authorization",
            "rationale": "Cross-tenant access to dynamically created order",
            "probe_payload": "1",
            "oracle_type": "state_mutation",
            "expected_value": "ord_555",
            "mutation_type": "path_id",
        }

        plan = await self.investigator._synthesize_test_plan_async(
            envelope=envelope,
            param="id",
            vuln_family="broken_object_level_authorization",
            rationale=cand_data["rationale"],
            rag_info={},
            plan_id="plan_arazzo_auto_01",
            lab_ref="",
            cand_data=cand_data,
        )

        self.assertIsNotNone(plan.arazzo_workflow, "Expected plan.arazzo_workflow to be synthesized automatically")
        self.assertIsInstance(plan.arazzo_workflow, ArazzoWorkflow)
        self.assertEqual(len(plan.arazzo_workflow.steps), 2)
        step1, step2 = plan.arazzo_workflow.steps
        self.assertEqual(step1.method, "POST")
        self.assertIn("/v2/orders", step1.url)
        self.assertEqual(step1.output_mappings.get("entity_id"), "body.order_id")
        self.assertEqual(step2.method, "GET")
        self.assertIn("{$steps.create_entity.outputs.entity_id}", step2.url)
        self.assertEqual(step2.identity, "user_B")

    async def test_02_synthesizes_arazzo_workflow_from_explicit_cand_data(self):
        """
        When cand_data provides an explicit `arazzo_workflow` dict,
        _synthesize_test_plan_async binds it onto plan.arazzo_workflow.
        """
        envelope = ContextEnvelope(
            envelope_id="env_explicit_wf",
            request={"method": "GET", "url": "http://192.168.200.129:3000/v2/items/9", "path": "/v2/items/9"},
            response={"status_code": 200, "body_sample": "{}"},
        )
        cand_data = {
            "parameter": "id",
            "vulnerability_family": "broken_object_level_authorization",
            "rationale": "Explicit workflow chain",
            "probe_payload": "9",
            "oracle_type": "state_mutation",
            "expected_value": "secret",
            "arazzo_workflow": {
                "workflow_id": "explicit_wf_01",
                "steps": [
                    {
                        "step_id": "step_1",
                        "operation_id": "POST:/v2/items",
                        "url": "http://192.168.200.129:3000/v2/items",
                        "method": "POST",
                        "identity": "active_user",
                        "output_mappings": {"item_id": "body.id"},
                    },
                    {
                        "step_id": "step_2",
                        "operation_id": "GET:/v2/items/{id}",
                        "url": "http://192.168.200.129:3000/v2/items/{$steps.step_1.outputs.item_id}",
                        "method": "GET",
                        "identity": "user_B",
                        "depends_on": ["step_1"],
                    },
                ],
            },
        }
        plan = await self.investigator._synthesize_test_plan_async(
            envelope=envelope,
            param="id",
            vuln_family="broken_object_level_authorization",
            rationale=cand_data["rationale"],
            rag_info={},
            plan_id="plan_arazzo_explicit_01",
            lab_ref="",
            cand_data=cand_data,
        )
        self.assertIsInstance(plan.arazzo_workflow, ArazzoWorkflow)
        self.assertEqual(plan.arazzo_workflow.workflow_id, "explicit_wf_01")

    def test_03_mutate_request_serializes_rfc7578_multipart_body(self):
        """
        Verify ScalpelEngine.mutate_request produces a valid RFC 7578 multipart/form-data
        body and matching Content-Type boundary header for file upload endpoints.
        """
        req = {
            "method": "POST",
            "url": "http://192.168.200.129:3000/file-upload",
            "headers": {"Content-Type": "multipart/form-data; boundary=----OldBoundary"},
            "body_params": {"file": "sample.pdf"},
        }
        mut_url, mut_data, mut_hdrs = self.scalpel.mutate_request(
            req, var_name="file", payload="../../evil.pdf", mutation_type="replace"
        )
        self.assertEqual(mut_url, "http://192.168.200.129:3000/file-upload")
        ct_val = next((v for k, v in mut_hdrs.items() if k.lower() == "content-type"), "")
        self.assertIn("multipart/form-data; boundary=", ct_val)
        boundary = ct_val.split("boundary=", 1)[1].strip()
        self.assertIsNotNone(mut_data)
        self.assertIn(f"--{boundary}", mut_data)
        self.assertIn('filename="../../evil.pdf"', mut_data)
        self.assertIn(f"--{boundary}--", mut_data)


if __name__ == "__main__":
    unittest.main()
