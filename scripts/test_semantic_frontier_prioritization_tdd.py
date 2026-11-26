"""
Test-Driven Development (TDD) Test Suite for:
Semantic & Structural Frontier Prioritization.
Verifies that:
1. LogicAuditor exposes `prioritize_and_stratify_candidates(candidates, max_candidates)`.
2. Structural/protocol signals (parameterized paths {id}, multipart/form-data, authenticated context,
   structured bodies, reflected params) rank higher than unparameterized public endpoints.
3. Metadata/static endpoints are deprioritized.
4. Tight candidate budgets (e.g. max_candidates=4) preserve structural diversity across all 4 archetypes.
5. Prioritization is 100% target-agnostic and works on opaque/non-English routes (zero wordlists).
"""

import sys
import os
import unittest

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.models import ContextEnvelope
from core.logic_auditor.auditor import LogicAuditor


class TestSemanticFrontierPrioritization(unittest.TestCase):
    def setUp(self):
        self.auditor = LogicAuditor(target_url="http://192.168.200.129:3000/")

    def test_01_structural_scoring_ranks_high_risk_candidates_above_public_reads(self):
        """
        Verify authenticated parameterized endpoints and multipart uploads score higher
        than unauthenticated read-only endpoints and metadata/static routes.
        """
        env_static = ContextEnvelope(
            envelope_id="env_static",
            request={"method": "GET", "url": "http://192.168.200.129:3000/swagger.json", "path": "/swagger.json"},
            response={"status_code": 200, "body_sample": "{}"},
        )
        env_public_read = ContextEnvelope(
            envelope_id="env_public_read",
            identity_role="anonymous",
            request={"method": "GET", "url": "http://192.168.200.129:3000/v2/k11_list", "path": "/v2/k11_list"},
            response={"status_code": 200, "body_sample": "[]"},
        )
        env_auth_param = ContextEnvelope(
            envelope_id="env_auth_param",
            identity_role="standard_user",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/v2/x99_obj/42",
                "path": "/v2/x99_obj/42",
                "path_params": {"id": "42"},
                "headers": {"Authorization": "Bearer tok_123"},
            },
            response={"status_code": 200, "body_sample": '{"id":42}'},
        )
        env_multipart = ContextEnvelope(
            envelope_id="env_multipart",
            identity_role="standard_user",
            request={
                "method": "POST",
                "url": "http://192.168.200.129:3000/v2/z88_blob",
                "path": "/v2/z88_blob",
                "headers": {"Content-Type": "multipart/form-data; boundary=---123", "Authorization": "Bearer tok_123"},
                "body_params": {"file": "data.bin"},
            },
            response={"status_code": 201, "body_sample": '{"ok":true}'},
        )

        ranked = self.auditor.prioritize_and_stratify_candidates(
            [env_static, env_public_read, env_auth_param, env_multipart],
            max_candidates=10,
        )

        # All 4 returned, verify relative scores
        self.assertGreater(env_auth_param.priority_score, env_public_read.priority_score)
        self.assertGreater(env_multipart.priority_score, env_public_read.priority_score)
        self.assertLess(env_static.priority_score, env_public_read.priority_score)
        self.assertEqual(ranked[-1].envelope_id, "env_static")

    def test_02_stratification_preserves_diversity_under_tight_budget(self):
        """
        With 8 scalar candidates and 1 each of structured/modifying/parameterized,
        a budget of 4 must include 1 from each archetype so scalars don't starve mutations/BOLA.
        """
        candidates = []
        for i in range(8):
            candidates.append(ContextEnvelope(
                envelope_id=f"scalar_{i}",
                request={
                    "method": "GET",
                    "url": f"http://192.168.200.129:3000/v2/search_{i}?q=test",
                    "path": f"/v2/search_{i}",
                    "query_params": {"q": "test"},
                },
                response={"status_code": 200, "body_sample": "[]"},
            ))

        candidates.append(ContextEnvelope(
            envelope_id="struct_1",
            identity_role="standard_user",
            request={
                "method": "POST",
                "url": "http://192.168.200.129:3000/v2/ingest",
                "path": "/v2/ingest",
                "headers": {"Content-Type": "application/json", "Authorization": "Bearer tok"},
                "body_params": {"nested": {"a": 1}},
            },
            response={"status_code": 200, "body_sample": "{}"},
        ))
        candidates.append(ContextEnvelope(
            envelope_id="mod_1",
            identity_role="standard_user",
            request={
                "method": "DELETE",
                "url": "http://192.168.200.129:3000/v2/action",
                "path": "/v2/action",
                "headers": {"Authorization": "Bearer tok"},
                "query_params": {"confirm": "1"},
            },
            response={"status_code": 200, "body_sample": "{}"},
        ))
        candidates.append(ContextEnvelope(
            envelope_id="param_1",
            identity_role="standard_user",
            request={
                "method": "GET",
                "url": "http://192.168.200.129:3000/v2/items/{item_id}",
                "path": "/v2/items/{item_id}",
                "path_params": {"item_id": "99"},
                "headers": {"Authorization": "Bearer tok"},
            },
            response={"status_code": 200, "body_sample": "{}"},
        ))

        selected = self.auditor.prioritize_and_stratify_candidates(candidates, max_candidates=4)
        selected_ids = {c.envelope_id for c in selected}

        self.assertEqual(len(selected), 4)
        self.assertIn("struct_1", selected_ids)
        self.assertIn("mod_1", selected_ids)
        self.assertIn("param_1", selected_ids)


if __name__ == "__main__":
    unittest.main()
