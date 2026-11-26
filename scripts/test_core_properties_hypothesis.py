"""
Property-Based Testing Suite (Hypothesis) for N-Astra Core Deterministic Infrastructure:
1. ScalpelEngine._build_mutated_ui_url: preserves origin/path and encodes payloads safely
   for both standard query URLs and SPA hash-fragment routes.
2. ScalpelEngine.mutate_request: handles arbitrary JSON, form, and multipart/form-data
   payloads without unhandled exceptions and preserves Content-Type boundary integrity.
3. ArazzoExpressionResolver: safely resolves or interpolates arbitrary templates and nested
   dictionaries without crashing on missing paths or special characters.
"""

import sys
import os
import json
import unittest
from hypothesis import given, settings, strategies as st

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.critic import verify_execution_proof_grounded
from core.logic_auditor.scalpel_engine import ScalpelEngine
from core.logic_auditor.workflow_chainer import ArazzoExpressionResolver


SAFE_IDENT = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_", min_size=1, max_size=16)
ARBITRARY_PAYLOAD = st.text(min_size=0, max_size=120)


class TestCorePropertiesHypothesis(unittest.TestCase):
    def setUp(self):
        self.scalpel = ScalpelEngine()
        self.resolver = ArazzoExpressionResolver()

    @given(param=SAFE_IDENT, payload=ARBITRARY_PAYLOAD, use_hash=st.booleans())
    @settings(max_examples=60)
    def test_build_mutated_ui_url_preserves_origin_and_encodes(self, param: str, payload: str, use_hash: bool):
        base = "http://192.168.200.129:3000/#/search" if use_hash else "http://192.168.200.129:3000/search"
        mutated = self.scalpel._build_mutated_ui_url(base, param, payload)
        self.assertTrue(mutated.startswith("http://192.168.200.129:3000/"))
        if use_hash:
            self.assertIn("/#/search?", mutated)
        self.assertIn(f"{param}=", mutated)

    @given(param=SAFE_IDENT, payload=ARBITRARY_PAYLOAD, mode=st.sampled_from(["json", "form", "multipart"]))
    @settings(max_examples=60)
    def test_mutate_request_never_crashes_and_preserves_content_type(self, param: str, payload: str, mode: str):
        ct_map = {
            "json": "application/json",
            "form": "application/x-www-form-urlencoded",
            "multipart": "multipart/form-data; boundary=----Init",
        }
        req = {
            "method": "POST",
            "url": "http://192.168.200.129:3000/api/v1/submit",
            "headers": {"Content-Type": ct_map[mode]},
            "body_params": {param: "baseline"},
        }
        mut_url, mut_data, mut_hdrs = self.scalpel.mutate_request(req, param, payload)
        self.assertEqual(mut_url, req["url"])
        self.assertIsNotNone(mut_data)
        ct_out = next((v for k, v in mut_hdrs.items() if k.lower() == "content-type"), "")
        if mode == "json":
            self.assertEqual(ct_out, "application/json")
            parsed = json.loads(mut_data)
            self.assertIn(param, parsed)
        elif mode == "form":
            self.assertEqual(ct_out, "application/x-www-form-urlencoded")
        elif mode == "multipart":
            self.assertTrue(ct_out.startswith("multipart/form-data; boundary="))
            boundary = ct_out.split("boundary=", 1)[1].strip()
            self.assertIn(f"--{boundary}--", mut_data)

    @given(key=SAFE_IDENT, val=ARBITRARY_PAYLOAD, missing=SAFE_IDENT)
    @settings(max_examples=60)
    def test_arazzo_expression_resolver_handles_present_and_missing_paths(self, key: str, val: str, missing: str):
        ctx = {
            "inputs": {key: val},
            "steps": {"s1": {"outputs": {key: val}, "response": {"status": 200, "headers": {}, "body": {}}}},
        }
        self.assertEqual(self.resolver.resolve(f"$inputs.{key}", ctx), val)
        self.assertEqual(self.resolver.resolve(f"$steps.s1.outputs.{key}", ctx), val)
        # Missing step never raises
        self.assertIsNone(self.resolver.resolve(f"$steps.nonexistent_{missing}.outputs.{key}", ctx))
        resolved_obj = self.resolver.resolve_data({"a": f"$steps.s1.outputs.{key}", "b": [1, "$inputs." + key]}, ctx)
        self.assertEqual(resolved_obj["a"], val)
        self.assertEqual(resolved_obj["b"][1], val)

    @given(key=SAFE_IDENT, val=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=5, max_size=24))
    @settings(max_examples=60)
    def test_verify_execution_proof_grounded_json_spacing_invariance(self, key: str, val: str):
        wire_compact = json.dumps({key: val}, separators=(",", ":"))
        proof_pretty = f'"{key}": "{val}"'
        ok, _ = verify_execution_proof_grounded(
            exec_proof=proof_pretty,
            probe_body=wire_compact,
            probe_headers={},
            baseline_body='{"status":"ok"}',
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertTrue(ok)
        # Same proof present in baseline must fail when baseline overlap is disallowed
        ok_overlap, _ = verify_execution_proof_grounded(
            exec_proof=proof_pretty,
            probe_body=wire_compact,
            probe_headers={},
            baseline_body=wire_compact,
            baseline_headers={},
            allow_baseline_overlap=False,
        )
        self.assertFalse(ok_overlap)


if __name__ == "__main__":
    unittest.main()
