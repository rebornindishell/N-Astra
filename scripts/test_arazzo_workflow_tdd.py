"""
Test-Driven Development (TDD) Test Suite for Phase 3:
Arazzo Stateful Workflow Chaining Engine.
Verifies that:
1. Arazzo runtime expressions ($steps.<id>.outputs.<path>) resolve dynamic values from previous steps.
2. Multi-step stateful workflows execute sequentially, binding upstream outputs to downstream inputs.
3. Cross-identity workflows (e.g. BOLA/IDOR User A -> User B) maintain proper identity and token isolation.
4. Circular dependencies and missing prerequisites are detected and rejected.
"""

import sys
import os
import unittest
import asyncio

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.workflow_chainer import (
    ArazzoExpressionResolver,
    ArazzoWorkflow,
    ArazzoStep,
    ArazzoWorkflowEngine,
)


class TestArazzoWorkflowChaining(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.resolver = ArazzoExpressionResolver()

    def test_01_expression_resolution(self):
        """Test resolving $steps.<id>.outputs.<field> from step context."""
        context = {
            "steps": {
                "login": {
                    "outputs": {
                        "token": "eyJhbGciOi...",
                        "user_id": 42,
                        "profile": {"company": "AcmeCorp", "tier": "admin"},
                    },
                    "response": {
                        "status": 200,
                        "headers": {"x-session-id": "sess_abc123"},
                    }
                }
            },
            "inputs": {
                "target_env": "production"
            }
        }

        # Scalar output resolution
        token = self.resolver.resolve("$steps.login.outputs.token", context)
        self.assertEqual(token, "eyJhbGciOi...")

        # Nested path resolution
        company = self.resolver.resolve("$steps.login.outputs.profile.company", context)
        self.assertEqual(company, "AcmeCorp")

        # Header resolution
        sess_id = self.resolver.resolve("$steps.login.response.headers.x-session-id", context)
        self.assertEqual(sess_id, "sess_abc123")

        # Global input resolution
        env = self.resolver.resolve("$inputs.target_env", context)
        self.assertEqual(env, "production")

        # String template interpolation
        url = self.resolver.interpolate_string("/api/users/{$steps.login.outputs.user_id}/status", context)
        self.assertEqual(url, "/api/users/42/status")

    async def test_02_sequential_arazzo_workflow_execution(self):
        """Test sequential execution of chained steps with dynamic value passing."""
        # Mock executor that captures executed calls and returns mock responses
        executed_calls = []

        async def mock_executor(step: ArazzoStep, resolved_url: str, resolved_params: dict, resolved_body: any, identity: str):
            executed_calls.append({
                "step_id": step.step_id,
                "url": resolved_url,
                "params": resolved_params,
                "body": resolved_body,
                "identity": identity,
            })
            if step.step_id == "create_asset":
                return {
                    "status": 201,
                    "body": {"asset_id": "ast_9981", "status": "created"},
                    "headers": {"content-type": "application/json"}
                }
            elif step.step_id == "inspect_asset":
                return {
                    "status": 200,
                    "body": {"id": resolved_params.get("id"), "owner": "user_a"},
                    "headers": {"content-type": "application/json"}
                }
            return {"status": 200, "body": {}}

        workflow = ArazzoWorkflow(
            workflow_id="create_and_inspect_flow",
            description="Create an asset and inspect it",
            steps=[
                ArazzoStep(
                    step_id="create_asset",
                    operation_id="POST:/api/assets",
                    url="/api/assets",
                    method="POST",
                    request_body={"title": "Test Asset"},
                    identity="user_a",
                    output_mappings={"new_id": "body.asset_id"},
                ),
                ArazzoStep(
                    step_id="inspect_asset",
                    operation_id="GET:/api/assets/{id}",
                    url="/api/assets/{$steps.create_asset.outputs.new_id}",
                    method="GET",
                    parameters={"id": "$steps.create_asset.outputs.new_id"},
                    identity="user_a",
                    depends_on=["create_asset"],
                ),
            ]
        )

        engine = ArazzoWorkflowEngine(executor=mock_executor)
        result = await engine.execute_workflow(workflow)

        self.assertTrue(result["success"])
        self.assertEqual(len(executed_calls), 2)
        # Check Step 1
        self.assertEqual(executed_calls[0]["step_id"], "create_asset")
        # Check Step 2 received resolved asset ID from Step 1
        self.assertEqual(executed_calls[1]["step_id"], "inspect_asset")
        self.assertEqual(executed_calls[1]["params"]["id"], "ast_9981")
        self.assertEqual(executed_calls[1]["url"], "/api/assets/ast_9981")

    async def test_03_cross_identity_bola_workflow(self):
        """Test BOLA workflow where User B accesses User A's newly minted resource."""
        identities_used = []

        async def mock_bola_executor(step: ArazzoStep, resolved_url: str, resolved_params: dict, resolved_body: any, identity: str):
            identities_used.append(identity)
            if step.step_id == "create_tenant_resource":
                return {
                    "status": 201,
                    "body": {"resource_id": "res_secure_777", "owner": "tenant_a"},
                    "headers": {}
                }
            elif step.step_id == "unauthorized_tenant_read":
                # Simulated server response to User B
                return {
                    "status": 200, # Vulnerable BOLA!
                    "body": {"resource_id": "res_secure_777", "data": "confidential_tenant_a"},
                    "headers": {}
                }
            return {"status": 200, "body": {}}

        workflow = ArazzoWorkflow(
            workflow_id="bola_audit_chain",
            description="BOLA IDOR Cross-Tenant Access Verification",
            steps=[
                ArazzoStep(
                    step_id="create_tenant_resource",
                    operation_id="POST:/api/tenants/resources",
                    url="/api/tenants/resources",
                    method="POST",
                    request_body={"name": "Confidential Project"},
                    identity="tenant_a",
                    output_mappings={"doc_id": "body.resource_id"},
                ),
                ArazzoStep(
                    step_id="unauthorized_tenant_read",
                    operation_id="GET:/api/tenants/resources/{id}",
                    url="/api/tenants/resources/{$steps.create_tenant_resource.outputs.doc_id}",
                    method="GET",
                    parameters={"id": "$steps.create_tenant_resource.outputs.doc_id"},
                    identity="tenant_b", # Cross-tenant swap!
                    depends_on=["create_tenant_resource"],
                ),
            ]
        )

        engine = ArazzoWorkflowEngine(executor=mock_bola_executor)
        result = await engine.execute_workflow(workflow)

        self.assertTrue(result["success"])
        self.assertEqual(identities_used, ["tenant_a", "tenant_b"])
        self.assertEqual(result["step_results"]["unauthorized_tenant_read"]["status"], 200)

    def test_04_circular_dependency_rejection(self):
        """Test that workflows with circular dependencies raise ValueError."""
        workflow = ArazzoWorkflow(
            workflow_id="cycle_flow",
            description="Cycle test",
            steps=[
                ArazzoStep(step_id="step_a", operation_id="GET:/a", url="/a", method="GET", depends_on=["step_b"]),
                ArazzoStep(step_id="step_b", operation_id="GET:/b", url="/b", method="GET", depends_on=["step_a"]),
            ]
        )
        engine = ArazzoWorkflowEngine()
        with self.assertRaises(ValueError):
            engine.validate_workflow_dag(workflow)


if __name__ == "__main__":
    unittest.main()
