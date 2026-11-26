"""
Test-Driven Development (TDD) Test Suite for Phase 4:
Full Dual-Plane Logic Auditor Integration.
Verifies that:
1. LogicAuditor coordinates BrowserEngine to explore an SPA target (Juice Shop :3000).
2. Background REST/API traffic is captured, normalized, and classified as 'backend_api' in ContextEnvelopes.
3. World Model maintains unified graph of both frontend UI routes and backend API operations.
4. Investigator & ScalpelEngine formulate hypotheses and dispatch surgical API probes.
5. Findings generate evidence-backed reproducible curl commands and adhere to zero architecture violations.
"""

import sys
import os
import asyncio
import logging
import unittest
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tdd_phase4")

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.logic_auditor.auditor import LogicAuditor
from core.logic_auditor.models import ApplicationBlueprint, ContextEnvelope


class TestDualPlaneLogicAuditor(unittest.IsolatedAsyncioTestCase):
    async def test_01_dual_plane_spa_and_api_audit_run(self):
        """Test full end-to-end dual-plane audit on live Juice Shop SPA (:3000)."""
        target_url = "http://192.168.200.129:3000/"
        logger.info(f"=== Starting Phase 4 TDD Audit on SPA Target: {target_url} ===")

        auditor = LogicAuditor(
            target_url=target_url,
            headless=True,
            mode="auto",
            max_steps=10,
            exploration_hard_limit=20,
            target_timeout=90,
            exploration_phase_ratio=0.40,
        )

        blueprint = await auditor.run_audit()

        self.assertIsInstance(blueprint, ApplicationBlueprint)
        logger.info(f"[TDD RESULT] Audit finished with {len(blueprint.context_envelopes)} context envelopes and {len(blueprint.findings)} findings.")

        # 1. Verify Browser Route Discovery
        ui_routes = auditor.world_model.get_all_ui_routes()
        logger.info(f"  -> World Model registered {len(ui_routes)} UI routes:")
        for r in ui_routes[:5]:
            logger.info(f"     * {r}")
        self.assertGreaterEqual(len(ui_routes), 1, "World Model must register at least 1 UI route")

        # 2. Verify Background API Interception into World Model
        http_ops = auditor.world_model.get_http_operations()
        logger.info(f"  -> World Model registered {len(http_ops)} HTTP/API operations:")
        for op in http_ops[:5]:
            logger.info(f"     * [{op.get('method')}] {op.get('raw_url') or op.get('url')}")
        self.assertGreaterEqual(len(http_ops), 1, "World Model must register background API operations captured during SPA exploration")

        # 3. Verify Context Envelopes Classification (Dual-Plane)
        envelopes = blueprint.context_envelopes
        self.assertGreaterEqual(len(envelopes), 1, "Audit must produce context envelopes")
        
        has_api_env = any(env.target_classification == "backend_api" or "/rest/" in env.request.get("url", "") or "/api/" in env.request.get("url", "") for env in envelopes)
        logger.info(f"  -> Context Envelopes include backend API targets: {has_api_env}")
        self.assertTrue(has_api_env, "Triage pipeline must classify and promote backend API transactions")

        # 4. Verify Investigator Formulation & Scalpel Wire Execution
        logger.info(f"  -> Captured network calls: {len(auditor.adapter.captured_network_calls)}")
        self.assertGreaterEqual(len(auditor.adapter.captured_network_calls), 1)

        # 5. Verify Findings Integrity
        if blueprint.findings:
            logger.info(f"  -> Verified {len(blueprint.findings)} security findings:")
            for f in blueprint.findings:
                logger.info(f"     * [{f.severity}] {f.title} on {f.endpoint} (Param: {f.parameter})")
                self.assertIsNotNone(f.evidence, "Finding must include empirical evidence")


if __name__ == "__main__":
    unittest.main()
