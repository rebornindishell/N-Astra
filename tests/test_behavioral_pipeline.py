"""
tests/test_behavioral_pipeline.py
Unit tests for Endpoint Capability Modeling and the Three Behavioral Primitives:
- Capability A: Input Mutation (SQLi, Auth Bypass)
- Capability B: Identity Boundary (JWT alg:none, Mass Assignment)
- Capability C: Entity Exposure Analysis
"""

import json
import unittest
from core.capability_mapper import CapabilityMapper
from core.entity_profiler import EntityProfiler
from core.evidence.models import HTTPExchange, Probe, ProbePurpose
from core.experiment.planner import ExperimentPlanner
from core.invariants.authorization.auth_bypass import AuthenticationBypassInvariant
from core.invariants.authorization.jwt_invariant import JWTSignatureBypassInvariant
from core.invariants.authorization.mass_assignment import MassAssignmentInvariant
from core.invariants.base import VerificationContext, VerificationDecision
from core.invariants.exposure.entity_leak import EntityExposureInvariant
from core.invariant_verifier import InvariantVerifier
from models.endpoint import AuthProfile, SemanticRole


class TestBehavioralPipeline(unittest.TestCase):

    def _make_exchange(self, req_id: str, body: str, status: int = 200, headers: dict = None) -> HTTPExchange:
        return HTTPExchange(
            request_id=req_id,
            url="http://target.local/test",
            method="POST",
            headers=headers or {},
            body=body,
            status_code=status,
            elapsed_ms=45.0,
        )

    # -------------------------------------------------------------------------
    # 1. Capability Mapper Tests
    # -------------------------------------------------------------------------
    def test_capability_mapper_registration_classification(self):
        item = CapabilityMapper.classify_endpoint(
            url="http://target.local/api/Users",
            method="POST",
            request_body={"email": "string", "password": "string", "role": "string"},
            spec_summary="User Registration",
        )
        self.assertEqual(item.semantic_role, SemanticRole.REGISTRATION.value)
        self.assertIn("email", item.parameter_locations["body"])
        self.assertIn("password", item.parameter_locations["body"])

    def test_capability_mapper_authentication_classification(self):
        item = CapabilityMapper.classify_endpoint(
            url="http://target.local/rest/user/login",
            method="POST",
            request_body={"email": "string", "password": "string"},
            spec_summary="User Authentication",
        )
        self.assertEqual(item.semantic_role, SemanticRole.AUTHENTICATION.value)

    def test_capability_mapper_search_and_proving_ground(self):
        search_item = CapabilityMapper.classify_endpoint(
            url="http://target.local/rest/products/search?q=apple",
            method="GET",
        )
        self.assertEqual(search_item.semantic_role, SemanticRole.SEARCH.value)

        profile_item = CapabilityMapper.classify_endpoint(
            url="http://target.local/rest/user/whoami",
            method="GET",
            observed_status_unauth=401,
            observed_status_auth=200,
        )
        self.assertEqual(profile_item.semantic_role, SemanticRole.PROFILE_SELF.value)
        self.assertEqual(profile_item.auth_profile, AuthProfile.AUTH_REQUIRED.value)

        proving_grounds = CapabilityMapper.find_proving_grounds([search_item, profile_item])
        self.assertEqual(len(proving_grounds), 1)
        self.assertEqual(proving_grounds[0].url, "http://target.local/rest/user/whoami")

    # -------------------------------------------------------------------------
    # 2. Capability A: Authentication Bypass Invariant
    # -------------------------------------------------------------------------
    def test_auth_bypass_invariant_confirmed(self):
        inv = AuthenticationBypassInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/login",
            parameter="email",
            vuln_type="auth_bypass",
            control=Probe("p_ctrl", ProbePurpose.CONTROL, "invalid", self._make_exchange("e_ctrl", '{"error": "Invalid credentials"}', 401)),
            probes=[
                Probe("p_ctrl", ProbePurpose.CONTROL, "invalid", self._make_exchange("e_ctrl", '{"error": "Invalid credentials"}', 401)),
                Probe("p_atk", ProbePurpose.TRUE_CONDITION, "admin'--", self._make_exchange("e_atk", '{"status": "success", "token": "jwt_tok_12345"}', 200)),
                Probe("p_conf", ProbePurpose.CONFIRMATION, "admin'--", self._make_exchange("e_conf", '{"status": "success", "token": "jwt_tok_12345"}', 200)),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)

    # -------------------------------------------------------------------------
    # 3. Capability B: JWT alg: none Invariant
    # -------------------------------------------------------------------------
    def test_jwt_signature_bypass_invariant_confirmed(self):
        inv = JWTSignatureBypassInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/rest/user/whoami",
            parameter="Authorization",
            vuln_type="jwt_signature_bypass",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "none", self._make_exchange("e_base", '{"error": "Missing token"}', 401)),
            control=Probe("p_ctrl", ProbePurpose.CONTROL, "valid", self._make_exchange("e_ctrl", '{"status": "success", "user": {"id": 1, "role": "admin"}}', 200, {"Authorization": "Bearer valid_jwt"})),
            probes=[
                Probe("p_base", ProbePurpose.BASELINE, "none", self._make_exchange("e_base", '{"error": "Missing token"}', 401)),
                Probe("p_ctrl", ProbePurpose.CONTROL, "valid", self._make_exchange("e_ctrl", '{"status": "success", "user": {"id": 1, "role": "admin"}}', 200, {"Authorization": "Bearer valid_jwt"})),
                Probe("p_atk", ProbePurpose.DETECTION, "alg_none", self._make_exchange("e_atk", '{"status": "success", "user": {"id": 1, "role": "admin"}}', 200, {"Authorization": "Bearer none_jwt"})),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)

    # -------------------------------------------------------------------------
    # 4. Capability B: Mass Assignment Invariant
    # -------------------------------------------------------------------------
    def test_mass_assignment_invariant_confirmed(self):
        inv = MassAssignmentInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/Users",
            parameter="role",
            vuln_type="mass_assignment",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "norm", self._make_exchange("e_base", '{"status": "success", "data": {"id": 10, "email": "u@test.com", "role": "customer"}}', 201)),
            probes=[
                Probe("p_base", ProbePurpose.BASELINE, "norm", self._make_exchange("e_base", '{"status": "success", "data": {"id": 10, "email": "u@test.com", "role": "customer"}}', 201)),
                Probe("p_atk", ProbePurpose.DETECTION, "role:admin", self._make_exchange("e_atk", '{"status": "success", "data": {"id": 11, "email": "admin@test.com", "role": "admin"}}', 201)),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)

    # -------------------------------------------------------------------------
    # 5. Capability C: Entity Exposure Profiler & Invariant
    # -------------------------------------------------------------------------
    def test_entity_exposure_profiler_and_invariant(self):
        user_list_body = json.dumps({
            "status": "success",
            "data": [
                {"id": 1, "email": "admin@juice-sh.op", "role": "admin"},
                {"id": 2, "email": "bender@juice-sh.op", "role": "customer"},
                {"id": 3, "email": "jim@juice-sh.op", "role": "customer"},
            ]
        })
        profile = EntityProfiler.profile_response(
            url="http://target.local/api/Users",
            status_code=200,
            headers={},
            body=user_list_body,
        )
        self.assertTrue(profile["is_collection"])
        self.assertEqual(profile["entity_type"], "USER_IDENTITY_COLLECTION")
        self.assertTrue(profile["is_sensitive_exposure"])

        inv = EntityExposureInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/Users",
            parameter="unauthenticated_endpoint",
            vuln_type="entity_exposure",
            baseline=Probe("p_unauth", ProbePurpose.BASELINE, "read", self._make_exchange("e_unauth", user_list_body, 200)),
            probes=[
                Probe("p_unauth", ProbePurpose.BASELINE, "read", self._make_exchange("e_unauth", user_list_body, 200)),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)

from core.invariants.authorization.bfla import BFLAFunctionInvariant


class TestBFLAInvariant(unittest.TestCase):
    """Unit tests for the BFLAFunctionInvariant evaluator (mocked HTTP — no live network I/O)."""

    def _make_exchange(self, req_id: str, status: int, body: str = "", headers: dict = None) -> HTTPExchange:
        return HTTPExchange(
            request_id=req_id,
            url="http://target.local/api/resource/1",
            method="PUT",
            headers=headers or {},
            body=body,
            status_code=status,
            elapsed_ms=30.0,
        )

    # -------------------------------------------------------------------------
    # BFLA CONFIRMED: Server accepts unauthenticated state mutation
    # -------------------------------------------------------------------------
    def test_bfla_confirmed_when_server_returns_2xx(self):
        inv = BFLAFunctionInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/resource/1",
            parameter="authorization_boundary",
            vuln_type="bfla",
            probes=[
                Probe(
                    "p_attack",
                    ProbePurpose.DETECTION,
                    "unauthenticated_state_mutation",
                    # No auth headers — simulates unauthenticated request
                    self._make_exchange("e_attack", status=200, body='{"status": "success"}'),
                ),
                Probe(
                    "p_confirm",
                    ProbePurpose.CONFIRMATION,
                    "unauthenticated_state_mutation_repeat",
                    self._make_exchange("e_confirm", status=200, body='{"status": "success"}'),
                ),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)
        self.assertGreater(res.confidence, 0.85)
        self.assertIn("unauthenticated_principal", [c.name for c in res.invariants if c.passed])
        self.assertIn("state_mutation_succeeded", [c.name for c in res.invariants if c.passed])

    # -------------------------------------------------------------------------
    # BFLA REFUTED: Server correctly returns 401 (authorization enforced)
    # -------------------------------------------------------------------------
    def test_bfla_refuted_when_server_rejects_with_401(self):
        inv = BFLAFunctionInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/resource/1",
            parameter="authorization_boundary",
            vuln_type="bfla",
            probes=[
                Probe(
                    "p_attack",
                    ProbePurpose.DETECTION,
                    "unauthenticated_state_mutation",
                    self._make_exchange("e_attack", status=401, body='{"error": "Unauthorized"}'),
                ),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.REJECTED)
        self.assertFalse(res.is_confirmed)

    # -------------------------------------------------------------------------
    # BFLA REFUTED: Server correctly returns 403 (forbidden)
    # -------------------------------------------------------------------------
    def test_bfla_refuted_when_server_returns_403(self):
        inv = BFLAFunctionInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/resource/1",
            parameter="authorization_boundary",
            vuln_type="bfla",
            probes=[
                Probe(
                    "p_attack",
                    ProbePurpose.DETECTION,
                    "unauthenticated_state_mutation",
                    self._make_exchange("e_attack", status=403, body='{"error": "Forbidden"}'),
                ),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.REJECTED)
        self.assertFalse(res.is_confirmed)

    # -------------------------------------------------------------------------
    # Planner: plan_bfla_mutation emits correct ExperimentPlan structure
    # -------------------------------------------------------------------------
    def test_plan_bfla_mutation_structure(self):
        plan = ExperimentPlanner.plan_bfla_mutation(
            target_url="http://target.local/api/resource/1",
            method="PUT",
        )
        self.assertEqual(plan.vulnerability, "bfla")
        self.assertEqual(plan.target, "http://target.local/api/resource/1")
        # Must have at least one attack probe and one confirmation probe
        purposes = {p.purpose for p in plan.probes}
        self.assertIn(ProbePurpose.DETECTION, purposes)
        self.assertIn(ProbePurpose.CONFIRMATION, purposes)
        # All required success criteria present
        self.assertIn("unauthenticated_principal", plan.success_criteria)
        self.assertIn("state_mutation_succeeded", plan.success_criteria)

    # -------------------------------------------------------------------------
    # Target-Agnostic Verification & RFC 6570 Template Tests
    # -------------------------------------------------------------------------
    def test_bola_target_agnostic_structural_oracle(self):
        """Verify BOLA verification succeeds on arbitrary non-standard domain entities without keyword guessing."""
        from core.invariants.authorization.bola import BOLAObjectInvariant
        inv = BOLAObjectInvariant()
        telemetry_entity = json.dumps({"device_uuid": "fa71-bc99", "pressure_kpa": 101.3, "status": "active"})
        ctx = VerificationContext(
            target_url="http://iot.corp.local/api/telemetry/fa71-bc99",
            parameter="device_uuid",
            vuln_type="bola",
            identities={"request_user": "operator_b"},
            resources={"owner": "operator_a"},
            probes=[
                Probe("p_attack", ProbePurpose.DETECTION, "fa71-bc99", self._make_exchange("e_attack", telemetry_entity, 200)),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)
        self.assertIn("structured entity dictionary", res.invariants[1].evidence)

    def test_mass_assignment_arbitrary_domain_attribute(self):
        """Verify Mass Assignment verification succeeds for arbitrary business properties without 'admin' keywords."""
        inv = MassAssignmentInvariant()
        ctx = VerificationContext(
            target_url="http://target.local/api/register",
            parameter="tier",
            vuln_type="mass_assignment",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "standard", self._make_exchange("e_base", '{"id": 101, "tier": "free"}', 201)),
            probes=[
                Probe("p_base", ProbePurpose.BASELINE, "standard", self._make_exchange("e_base", '{"id": 101, "tier": "free"}', 201)),
                Probe("p_atk", ProbePurpose.DETECTION, "tier:enterprise", self._make_exchange("e_atk", '{"id": 102, "tier": "enterprise"}', 201)),
            ],
        )
        res = inv.evaluate(ctx)
        self.assertEqual(res.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(res.is_confirmed)

    def test_mass_assignment_rfc6570_uri_template(self):
        """Verify proving ground URL resolution supports RFC 6570 and colon-style URI templates."""
        plan = ExperimentPlanner.plan_mass_assignment(
            registration_url="http://target.local/api/v1/accounts",
            proving_ground_url="http://target.local/api/v1/accounts/{user_id}",
            escalation_param="credit_limit",
            base_body={"username": "test_account"},
        )
        confirm_probes = [p for p in plan.probes if p.purpose == ProbePurpose.CONFIRMATION]
        self.assertEqual(len(confirm_probes), 1)
        self.assertNotIn("{user_id}", confirm_probes[0].url_override)
        self.assertIn("http://target.local/api/v1/accounts/", confirm_probes[0].url_override)


if __name__ == "__main__":
    unittest.main()
