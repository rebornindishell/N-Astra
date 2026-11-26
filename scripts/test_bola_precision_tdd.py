"""
Test-Driven Development (TDD) Test Suite for:
BOLA & Arazzo Precision Gating.
Verifies that:
1. _synthesize_arazzo_workflow does NOT attach POST->{id} BOLA chains to non-entity
   query parameters (e.g. 'limit'/'offset' on '/orders/all').
2. _synthesize_arazzo_workflow DOES attach POST->{id} BOLA chains when targeting
   an actual entity/path parameter (e.g. '/v2/orders/1' or mutation_type='path_id').
3. ScalpelEngine Case D does NOT misclassify a user fetching their own dashboard
   or a shared authenticated catalog (e.g. GET /dashboard or GET /products with no
   entity locator) as cross-tenant BOLA.
"""

import sys
import os
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
)
from core.logic_auditor.investigator import HypothesisInvestigator
from core.logic_auditor.scalpel_engine import ExecutionResult
from core.logic_auditor.world_model import ApplicationWorldModel
from core.logic_auditor.workflow_chainer import ArazzoWorkflow


class TestBolaPrecisionGating(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.wm = ApplicationWorldModel(target_url="http://192.168.200.129:8888/")
        self.wm.ingest_observation({
            "method": "POST",
            "url": "http://192.168.200.129:8888/workshop/api/shop/orders",
            "headers": {"Content-Type": "application/json"},
            "post_data": '{"product_id": 2, "quantity": 1}',
            "status": 200,
            "response_body": '{"id": 11, "status": "created"}',
        }, source="browser_engine")

        self.investigator = HypothesisInvestigator(
            session_headers={"Authorization": "Bearer tok_a"},
            secondary_auth_headers={"Authorization": "Bearer tok_b"},
            world_model=self.wm,
        )
        self.scalpel = self.investigator.scalpel

    async def test_01_arazzo_not_attached_to_non_entity_query_params(self):
        """
        Query parameters like 'limit' on '/workshop/api/shop/orders/all' must NOT
        auto-attach a POST /orders -> GET /orders/{id} BOLA chain.
        """
        envelope = ContextEnvelope(
            envelope_id="env_orders_all",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:8888/workshop/api/shop/orders/all?limit=30&offset=0",
                "path": "/workshop/api/shop/orders/all",
                "query_params": {"limit": "30", "offset": "0"},
            },
            response={"status_code": 200, "body_sample": '{"orders":[]}'},
        )
        cand_data = {
            "parameter": "limit",
            "vulnerability_family": "unrestricted_resource_consumption",
            "rationale": "Large limit parameter causes excessive DB fetch",
            "probe_payload": "100000",
            "oracle_type": "state_mutation",
            "expected_value": "",
            "mutation_type": "replace",
        }
        plan = await self.investigator._synthesize_test_plan_async(
            envelope=envelope,
            param="limit",
            vuln_family="unrestricted_resource_consumption",
            rationale=cand_data["rationale"],
            rag_info={},
            plan_id="plan_limit_01",
            lab_ref="",
            cand_data=cand_data,
        )
        self.assertIsNone(plan.arazzo_workflow)

    async def test_02_arazzo_still_attached_to_entity_path_params(self):
        """
        Entity path parameters like '/workshop/api/shop/orders/11' with mutation_type='path_id'
        must still synthesize the 2-step Arazzo BOLA workflow.
        """
        envelope = ContextEnvelope(
            envelope_id="env_order_id",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:8888/workshop/api/shop/orders/11",
                "path": "/workshop/api/shop/orders/11",
                "path_params": {"id": "11"},
            },
            response={"status_code": 200, "body_sample": '{"id": 11}'},
        )
        cand_data = {
            "parameter": "id",
            "vulnerability_family": "broken_object_level_authorization",
            "rationale": "Cross-tenant order access",
            "probe_payload": "11",
            "oracle_type": "state_mutation",
            "expected_value": "",
            "mutation_type": "path_id",
        }
        plan = await self.investigator._synthesize_test_plan_async(
            envelope=envelope,
            param="id",
            vuln_family="broken_object_level_authorization",
            rationale=cand_data["rationale"],
            rag_info={},
            plan_id="plan_order_id_01",
            lab_ref="",
            cand_data=cand_data,
        )
        self.assertIsInstance(plan.arazzo_workflow, ArazzoWorkflow)

    async def test_03_case_d_does_not_flag_own_dashboard_or_shared_catalog_as_bola(self):
        """
        An authenticated endpoint with no entity locator (e.g. GET /identity/api/v2/user/dashboard)
        where Tenant A gets Tenant A's dashboard and Tenant B gets Tenant B's own dashboard
        (similar length, anon=401) must NOT be misclassified as cross-tenant BOLA.
        """
        envelope = ContextEnvelope(
            envelope_id="env_dashboard",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:8888/identity/api/v2/user/dashboard",
                "path": "/identity/api/v2/user/dashboard",
            },
            response={"status_code": 200, "body_sample": '{"id": 1, "email": "a@example.com"}'},
        )
        test_plan = DynamicTestPlan(
            plan_id="bola_dash_fp",
            vulnerability_family="broken_object_level_authorization",
            target_parameter="authorization",
            rationale="Check authorization header boundary",
            mutation_type="header_inject",
            payload="Bearer tok_b",
            oracle=VerificationOracle(oracle_type="cross_tenant", expected_value=""),
        )

        async def mock_probe(url, method="GET", identity_or_ref=None, **kwargs):
            if identity_or_ref == "anonymous":
                return ExecutionResult(
                    attempt_type="experiment", url=url, method=method, request_headers={},
                    request_data=None, status_code=401, response_headers={}, response_body='{"error":"Unauthorized"}',
                    final_url=url, duration_seconds=0.01, effective_identity="anonymous", transport_mode="mock",
                )
            elif identity_or_ref == "active_user":
                return ExecutionResult(
                    attempt_type="experiment", url=url, method=method, request_headers={},
                    request_data=None, status_code=200, response_headers={}, response_body='{"id": 1, "email": "tenant_a@example.com"}',
                    final_url=url, duration_seconds=0.01, effective_identity="active_user", transport_mode="mock",
                )
            else:
                return ExecutionResult(
                    attempt_type="experiment", url=url, method=method, request_headers={},
                    request_data=None, status_code=200, response_headers={}, response_body='{"id": 2, "email": "tenant_b@example.com"}',
                    final_url=url, duration_seconds=0.01, effective_identity="user_B", transport_mode="mock",
                )

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.assertIsNone(finding)
        self.assertNotEqual(hyp.verdict, "confirmed")


if __name__ == "__main__":
    unittest.main()
