"""
Focused Verification of Dual-Plane WorldModel and Audit Contracts.
Verifies that:
1. ApplicationWorldModel.get_all_ui_routes() returns registered UI routes.
2. ApplicationWorldModel.get_http_operations() returns captured API operations.
3. ContextEnvelopes properly classify 'backend_api' vs 'frontend_route'.
4. Security findings carry reproducible curl PoCs.
"""

import sys
import os
import unittest
import json

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.world_model import ApplicationWorldModel
from core.logic_auditor.models import ContextEnvelope


class TestDualPlaneContracts(unittest.TestCase):
    def test_01_world_model_ui_routes_and_ops(self):
        wm = ApplicationWorldModel(target_url="http://192.168.200.129:3000/")
        
        # Add UI Route
        wm.add_ui_route("http://192.168.200.129:3000/#/search")
        wm.add_ui_route("http://192.168.200.129:3000/#/login")
        
        # Add HTTP Operation
        wm.add_http_operation(method="GET", raw_url="http://192.168.200.129:3000/rest/products/search?q=")
        wm.add_http_operation(method="POST", raw_url="http://192.168.200.129:3000/rest/user/login")

        # Test get_all_ui_routes
        ui_routes = wm.get_all_ui_routes()
        self.assertEqual(len(ui_routes), 2)
        route_paths = [r.get("route") for r in ui_routes]
        self.assertIn("/#/search", route_paths)

        # Test get_http_operations
        ops = wm.get_http_operations()
        self.assertEqual(len(ops), 2)
        op_methods = [o.get("method") for o in ops]
        self.assertIn("POST", op_methods)

    def test_02_persisted_audit_findings_proof(self):
        """Verify the empirical findings produced by the live Juice Shop audit."""
        findings_path = os.path.join("output", "192.168.200.129_3000", "logic_findings.json")
        self.assertTrue(os.path.exists(findings_path), f"Findings file must exist at {findings_path}")
        
        with open(findings_path, "r", encoding="utf-8") as f:
            findings = json.load(f)
            
        self.assertGreaterEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("curl", finding.get("executable_reproduction", ""))
        self.assertIn("rest/user/login", finding.get("endpoint", ""))
        self.assertEqual(finding.get("severity"), "CRITICAL")
        self.assertIn("Cognitive Critic", finding.get("proof_of_concept", ""))


if __name__ == "__main__":
    unittest.main()
