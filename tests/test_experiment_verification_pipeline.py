import json
import unittest
from core.evidence.models import HTTPExchange, Probe, ProbePurpose
from core.experiment.planner import ExperimentPlanner
from core.invariants.base import VerificationContext, VerificationDecision
from core.invariant_verifier import InvariantVerifier


class TestExperimentVerificationPipeline(unittest.TestCase):

    def _make_exchange(self, req_id: str, body: str, status: int = 200) -> HTTPExchange:
        return HTTPExchange(
            request_id=req_id,
            url="http://testapp.local/api/resource",
            method="GET",
            headers={"Content-Type": "application/json"},
            body=body,
            status_code=status,
            elapsed_ms=45.0,
        )

    def test_sqli_boolean_differential_confirmed(self):
        base_body = json.dumps({"status": "ok", "records": [{"id": 1}], "ts": 1000})
        control_body = json.dumps({"status": "ok", "records": [], "ts": 1001})
        true_body = json.dumps({"status": "ok", "records": [{"id": 1}, {"id": 2}], "ts": 1002})
        false_body = json.dumps({"status": "ok", "records": [], "ts": 1003})
        confirm_body = json.dumps({"status": "ok", "records": [{"id": 1}, {"id": 2}], "ts": 1004})

        ctx = VerificationContext(
            target_url="http://testapp.local/api/resource",
            parameter="id",
            vuln_type="sqli",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "1", self._make_exchange("e_base", base_body)),
            control=Probe("p_ctrl", ProbePurpose.CONTROL, "999", self._make_exchange("e_ctrl", control_body)),
            probes=[
                Probe("p_true", ProbePurpose.TRUE_CONDITION, "1' OR 1=1--", self._make_exchange("e_true", true_body)),
                Probe("p_false", ProbePurpose.FALSE_CONDITION, "1' OR 1=2--", self._make_exchange("e_false", false_body)),
                Probe("p_conf", ProbePurpose.CONFIRMATION, "1' OR 1=1--", self._make_exchange("e_conf", confirm_body)),
            ],
        )

        result = InvariantVerifier.verify(ctx)

        self.assertEqual(result.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(result.is_confirmed)
        self.assertIsNotNone(result.causal_evidence)
        self.assertTrue(result.causal_evidence.repeatable)
        self.assertEqual(len(result.failed_invariants), 0)

    def test_sqli_rejected_on_benign_framework_error(self):
        viewstate_err = (
            "<html><body>The state information is invalid for this page and might be corrupted. "
            "System.Web.UI.ViewStateException: Invalid_Viewstate</body></html>"
        )
        ctx = VerificationContext(
            target_url="http://testapp.local/form.aspx",
            parameter="__VIEWSTATE",
            vuln_type="sqli",
            probes=[
                Probe("p_true", ProbePurpose.TRUE_CONDITION, "' OR 1=1--", self._make_exchange("e_true", viewstate_err, 500)),
                Probe("p_false", ProbePurpose.FALSE_CONDITION, "' OR 1=2--", self._make_exchange("e_false", "<html>normal</html>", 200)),
            ],
        )

        result = InvariantVerifier.verify(ctx)
        self.assertEqual(result.decision, VerificationDecision.REJECTED)
        self.assertFalse(result.is_confirmed)
        self.assertTrue(any("negative_filter" in inv.name and not inv.passed for inv in result.invariants))

    def test_ssti_arithmetic_evaluation(self):
        base_body = "Hello Guest! Welcome to our store."
        probe_body = "Hello 131072! Welcome to our store."

        ctx = VerificationContext(
            target_url="http://testapp.local/greet",
            parameter="name",
            vuln_type="ssti",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "Guest", self._make_exchange("e_base", base_body)),
            probes=[
                Probe("p_det", ProbePurpose.DETECTION, "${65536*2}", self._make_exchange("e_det", probe_body)),
            ],
        )

        result = InvariantVerifier.verify(ctx)
        self.assertEqual(result.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(result.is_confirmed)
        self.assertEqual(len(result.failed_invariants), 0)

    def test_ssti_rejected_if_already_in_baseline(self):
        # Baseline already contains 131072 (e.g. zip code or product ID)
        base_body = "Zip code: 131072 | Welcome!"
        probe_body = "Search result for ${65536*2}: 131072 items"

        ctx = VerificationContext(
            target_url="http://testapp.local/search",
            parameter="q",
            vuln_type="ssti",
            baseline=Probe("p_base", ProbePurpose.BASELINE, "test", self._make_exchange("e_base", base_body)),
            probes=[
                Probe("p_det", ProbePurpose.DETECTION, "${65536*2}", self._make_exchange("e_det", probe_body)),
            ],
        )

        result = InvariantVerifier.verify(ctx)
        self.assertEqual(result.decision, VerificationDecision.REJECTED)
        self.assertFalse(result.is_confirmed)

    def test_bola_multi_identity_principal_ownership(self):
        user_a_resource = json.dumps({"order_id": 9942, "owner": "alice@corp.local", "credit_card": "4111111111111111"})

        # Request executed under Bob's session targeting Alice's resource
        ctx = VerificationContext(
            target_url="http://testapp.local/api/orders/9942",
            parameter="order_id",
            vuln_type="bola",
            identities={"request_user": "bob@corp.local"},
            resources={
                "owner": "alice@corp.local",
                "resource_data": {"order_id": 9942, "credit_card": "4111111111111111"},
            },
            probes=[
                Probe("p_attack", ProbePurpose.DETECTION, "9942", self._make_exchange("e_attack", user_a_resource, 200)),
            ],
        )

        result = InvariantVerifier.verify(ctx)
        self.assertEqual(result.decision, VerificationDecision.CONFIRMED)
        self.assertTrue(result.is_confirmed)

    def test_experiment_planner_generates_typed_probes(self):
        plan = ExperimentPlanner.plan_boolean_sqli("http://target.local/item", "id")
        self.assertEqual(plan.vulnerability, "sqli")
        self.assertEqual(plan.injection_point, "id")
        purposes = [p.purpose for p in plan.probes]
        self.assertIn(ProbePurpose.BASELINE, purposes)
        self.assertIn(ProbePurpose.CONTROL, purposes)
        self.assertIn(ProbePurpose.TRUE_CONDITION, purposes)
        self.assertIn(ProbePurpose.FALSE_CONDITION, purposes)
        self.assertIn(ProbePurpose.CONFIRMATION, purposes)


if __name__ == "__main__":
    unittest.main()
