"""
Test-Driven Development (TDD) Test Suite for:
Investigator & ScalpelEngine Arazzo Stateful Workflow Integration.
Verifies that:
1. Investigator initializes ArazzoWorkflowEngine.
2. ScalpelEngine executes ArazzoWorkflow plans via execute_arazzo_workflow_async.
3. Upstream outputs ($steps.<id>.outputs.<param>) bind into downstream requests across identities.
4. Entity Boundary / BOLA oracles confirm unauthorized cross-tenant state access and generate reproducible multi-step PoCs.
5. Falsified oracles (e.g. proper 403 Forbidden on Tenant B) correctly mark hypotheses as disproven without false positives.
"""

import sys
import os
import unittest
import asyncio
from unittest.mock import AsyncMock, patch, MagicMock

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import (
    ContextEnvelope,
    DynamicTestPlan,
    VerificationOracle,
    InvestigationHypothesis,
    LogicFinding,
)
from core.logic_auditor.workflow_chainer import (
    ArazzoWorkflow,
    ArazzoStep,
    ArazzoWorkflowEngine,
)
from core.logic_auditor.investigator import HypothesisInvestigator
from core.logic_auditor.scalpel_engine import ScalpelEngine, ExecutionResult


class TestInvestigatorArazzoIntegration(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.investigator = HypothesisInvestigator(
            session_headers={"Authorization": "Bearer token_owner"},
            secondary_auth_headers={"Authorization": "Bearer token_peer"},
        )
        self.scalpel = self.investigator.scalpel

    def test_01_investigator_initializes_arazzo_engine(self):
        """Verify Investigator has an active ArazzoWorkflowEngine instance."""
        self.assertTrue(hasattr(self.investigator, "arazzo_engine"))
        self.assertIsInstance(self.investigator.arazzo_engine, ArazzoWorkflowEngine)

    async def test_02_scalpel_executes_arazzo_workflow_confirmed_bola(self):
        """
        Verify ScalpelEngine executes an ArazzoWorkflow for BOLA testing:
        - Step 1: POST /api/baskets as 'tenant_a' -> returns basket_id: 'bkt_123'
        - Step 2: GET /api/baskets/{$steps.create_bkt.outputs.bkt_id} as 'tenant_b' -> returns 200 with tenant_a data!
        Should result in a confirmed LogicFinding with multi-step PoC.
        """
        workflow = ArazzoWorkflow(
            workflow_id="bola_basket_flow",
            description="Stateful BOLA workflow for customer basket",
            steps=[
                ArazzoStep(
                    step_id="create_bkt",
                    operation_id="POST:/api/baskets",
                    url="http://192.168.200.129:3000/api/baskets",
                    method="POST",
                    request_body={"owner": "tenant_a"},
                    identity="tenant_a",
                    output_mappings={"bkt_id": "body.basket_id"},
                ),
                ArazzoStep(
                    step_id="access_bkt",
                    operation_id="GET:/api/baskets/{id}",
                    url="http://192.168.200.129:3000/api/baskets/{$steps.create_bkt.outputs.bkt_id}",
                    method="GET",
                    identity="tenant_b",
                    depends_on=["create_bkt"],
                ),
            ]
        )

        test_plan = DynamicTestPlan(
            plan_id="bola_bkt_01",
            vulnerability_family="broken_object_level_authorization",
            target_parameter="id",
            rationale="Tenant B accesses basket created by Tenant A",
            payload="bkt_123",
            oracle=VerificationOracle(
                oracle_type="state_mutation",
                expected_value="private_tenant_a_data",
            ),
            arazzo_workflow=workflow,
        )

        envelope = ContextEnvelope(
            envelope_id="env_test_01",
            request={"method": "GET", "url": "http://192.168.200.129:3000/api/baskets/1", "path": "/api/baskets/1"},
            response={"status_code": 200, "body_sample": "{}"},
        )

        # Mock send_probe_detailed_async to simulate wire responses for Step 1 and Step 2
        async def mock_send_probe(url, method="GET", headers=None, data=None, identity_or_ref=None, **kwargs):
            if "POST" in method and "api/baskets" in url:
                return ExecutionResult(
                    attempt_type="workflow_step",
                    url=url,
                    method=method,
                    request_headers=headers or {},
                    request_data=data,
                    status_code=201,
                    response_headers={"content-type": "application/json"},
                    response_body='{"basket_id": "bkt_123", "owner": "tenant_a"}',
                    final_url=url,
                    duration_seconds=0.05,
                    effective_identity=identity_or_ref or "tenant_a",
                    transport_mode="mock",
                )
            elif "GET" in method and "bkt_123" in url:
                # Vulnerable! Tenant B sees Tenant A's private data!
                return ExecutionResult(
                    attempt_type="workflow_step",
                    url=url,
                    method=method,
                    request_headers=headers or {},
                    request_data=data,
                    status_code=200,
                    response_headers={"content-type": "application/json"},
                    response_body='{"basket_id": "bkt_123", "items": ["private_tenant_a_data"]}',
                    final_url=url,
                    duration_seconds=0.05,
                    effective_identity=identity_or_ref or "tenant_b",
                    transport_mode="mock",
                )
            return ExecutionResult(
                attempt_type="workflow_step",
                url=url,
                method=method,
                request_headers=headers or {},
                request_data=data,
                status_code=404,
                response_headers={},
                response_body="{}",
                final_url=url,
                duration_seconds=0.05,
                effective_identity=identity_or_ref or "anon",
                transport_mode="mock",
            )

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_send_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.assertIsNotNone(hyp)
        self.assertEqual(hyp.verdict, "confirmed")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertIn("bkt_123", finding.proof_of_concept)
        self.assertIn("curl", finding.executable_reproduction)

    async def test_03_scalpel_falsifies_arazzo_workflow_when_access_denied(self):
        """
        Verify that when Tenant B receives HTTP 403 Forbidden on Tenant A's resource,
        the hypothesis is marked disproven and NO finding is emitted (zero false positives).
        """
        workflow = ArazzoWorkflow(
            workflow_id="bola_secure_flow",
            description="Secure BOLA workflow check",
            steps=[
                ArazzoStep(
                    step_id="create_bkt",
                    operation_id="POST:/api/baskets",
                    url="http://192.168.200.129:3000/api/baskets",
                    method="POST",
                    request_body={"owner": "tenant_a"},
                    identity="tenant_a",
                    output_mappings={"bkt_id": "body.basket_id"},
                ),
                ArazzoStep(
                    step_id="access_bkt",
                    operation_id="GET:/api/baskets/{id}",
                    url="http://192.168.200.129:3000/api/baskets/{$steps.create_bkt.outputs.bkt_id}",
                    method="GET",
                    identity="tenant_b",
                    depends_on=["create_bkt"],
                ),
            ]
        )

        test_plan = DynamicTestPlan(
            plan_id="bola_bkt_02",
            vulnerability_family="broken_object_level_authorization",
            target_parameter="id",
            rationale="Tenant B accesses basket created by Tenant A",
            payload="bkt_999",
            oracle=VerificationOracle(
                oracle_type="state_mutation",
                expected_value="private_tenant_a_data",
            ),
            arazzo_workflow=workflow,
        )

        envelope = ContextEnvelope(
            envelope_id="env_test_02",
            request={"method": "GET", "url": "http://192.168.200.129:3000/api/baskets/1", "path": "/api/baskets/1"},
            response={"status_code": 200, "body_sample": "{}"},
        )

        async def mock_secure_probe(url, method="GET", headers=None, data=None, identity_or_ref=None, **kwargs):
            if "POST" in method:
                return ExecutionResult(
                    attempt_type="workflow_step",
                    url=url,
                    method=method,
                    request_headers=headers or {},
                    request_data=data,
                    status_code=201,
                    response_headers={"content-type": "application/json"},
                    response_body='{"basket_id": "bkt_999", "owner": "tenant_a"}',
                    final_url=url,
                    duration_seconds=0.05,
                    effective_identity=identity_or_ref or "tenant_a",
                    transport_mode="mock",
                )
            else:
                # Secure! Server properly blocks Tenant B!
                return ExecutionResult(
                    attempt_type="workflow_step",
                    url=url,
                    method=method,
                    request_headers=headers or {},
                    request_data=data,
                    status_code=403,
                    response_headers={"content-type": "application/json"},
                    response_body='{"error": "Access Denied"}',
                    final_url=url,
                    duration_seconds=0.05,
                    effective_identity=identity_or_ref or "tenant_b",
                    transport_mode="mock",
                )

        with patch.object(self.scalpel, "send_probe_detailed_async", side_effect=mock_secure_probe):
            hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)

        self.assertIsNotNone(hyp)
        self.assertEqual(hyp.verdict, "disproven")
        self.assertIsNone(finding)


if __name__ == "__main__":
    unittest.main()
