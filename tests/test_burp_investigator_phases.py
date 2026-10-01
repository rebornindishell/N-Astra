"""
tests/test_burp_investigator_phases.py

Phase 9: Comprehensive Regression Test Suite for Autonomous Burp Investigator.
Validates all 9 phases of the Burp Agent architecture using deterministic fixtures,
verifying that the end-to-end investigation loop executes reliably without human intervention.
"""

import json
import unittest
from unittest.mock import MagicMock, patch

from core.burp_adapter import BurpAdapter, NormalizedRequest, NormalizedResponse
from core.investigation_state import (
    Hypothesis,
    HypothesisStatus,
    InvestigationPhase,
    InvestigationSession,
    Observation,
)
from core.semantic_diff import SemanticDiffEngine, SemanticDiff
from core.burp_knowledge_interface import BurpKnowledgeInterface
from core.hypothesis_engine import BurpHypothesisEngine
from core.pentest_controller import PentestController
from core.burp_validator import BurpValidator
from agents.burp_agent import BurpInvestigatorAgent


class TestBurpInvestigatorPhases(unittest.TestCase):

    def setUp(self):
        self.raw_baseline_req = (
            "GET /api/v1/accounts?id=1001 HTTP/1.1\r\n"
            "Host: lab.internal:8080\r\n"
            "Authorization: Bearer test_token_user_a\r\n"
            "Accept: application/json\r\n\r\n"
        )
        self.raw_baseline_resp = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n\r\n"
            '{"id": 1001, "name": "Alice", "updated_at": "2026-09-18T10:00:00Z", "request_id": "req-001"}'
        )

    # --- Phase 1 & 2: Adapter & Normalization ---

    def test_phase2_adapter_parsing_and_mutation(self):
        req = BurpAdapter.parse_raw_http_request(self.raw_baseline_req, scheme="http")
        self.assertEqual(req.method, "GET")
        self.assertEqual(req.path, "/api/v1/accounts?id=1001")
        self.assertEqual(req.query_params.get("id"), ["1001"])
        self.assertIn("Bearer test_token_user_a", req.headers.get("Authorization", ""))

        # Test Minimum Effective Delta clone
        mutated = req.clone_with_mutation("id", "1002")
        self.assertEqual(mutated.query_params.get("id"), ["1002"])
        self.assertIn("id=1002", mutated.path)
        self.assertEqual(mutated.headers.get("Authorization"), req.headers.get("Authorization"))

    def test_phase2_truncated_json_repair(self):
        truncated_mcp_output = '{"request": "GET / HTTP/1.1\\r\\n\\r\\n", "response": "HTTP/1.1 200 OK\\r\\n\\r\\nHello'
        repaired = BurpAdapter.repair_truncated_json_string(truncated_mcp_output)
        self.assertIn("request", repaired)
        self.assertIn("response", repaired)

    # --- Phase 3: Investigation State Machine ---

    def test_phase3_fsm_transitions_and_budget(self):
        session = InvestigationSession("ENG-1", "EP-1", "http://lab.internal:8080/api/v1/accounts?id=1001")
        self.assertEqual(session.phase, InvestigationPhase.NEW)

        # Transition to HYPOTHESIS_CREATED
        ok = session.transition_to(InvestigationPhase.HYPOTHESIS_CREATED, "Formulated hypotheses")
        self.assertTrue(ok)
        self.assertEqual(session.phase, InvestigationPhase.HYPOTHESIS_CREATED)

        # Transition to TESTING
        self.assertTrue(session.transition_to(InvestigationPhase.TESTING, "Executing probe"))
        # Invalid transition directly to COMPLETED from TESTING
        self.assertFalse(session.transition_to(InvestigationPhase.COMPLETED, "Illegal skip"))

        # Test budget enforcement
        for i in range(session.budget.max_hypotheses_per_endpoint):
            hyp = Hypothesis(f"H{i+1}", "BOLA", "id", "query", [], 0.8, "Inv", "Strat", [], [])
            self.assertTrue(session.add_hypothesis(hyp))

        # Attempting to exceed max hypotheses per endpoint
        overflow_hyp = Hypothesis("H_OVERFLOW", "SQLI", "q", "query", [], 0.5, "Inv", "Strat", [], [])
        self.assertFalse(session.add_hypothesis(overflow_hyp))

    # --- Phase 4: Deterministic Baseline & Semantic Diff Engine ---

    def test_phase4_semantic_diff_filters_dynamic_tokens(self):
        resp_a = NormalizedResponse(
            status_code=200,
            json_body={"id": 1001, "name": "Alice", "updated_at": "2026-09-18T10:00:00Z", "request_id": "abc"},
            body='{"id": 1001, "name": "Alice", "updated_at": "2026-09-18T10:00:00Z", "request_id": "abc"}',
        )
        resp_b = NormalizedResponse(
            status_code=200,
            json_body={"id": 1002, "name": "Bob", "updated_at": "2026-09-18T10:05:00Z", "request_id": "xyz"},
            body='{"id": 1002, "name": "Bob", "updated_at": "2026-09-18T10:05:00Z", "request_id": "xyz"}',
        )

        diff = SemanticDiffEngine.compare(resp_a, resp_b)
        # Should detect id and name change
        self.assertIn("id", diff.meaningful_changes)
        self.assertIn("name", diff.meaningful_changes)
        # Should ignore updated_at and request_id
        self.assertIn("updated_at", diff.dynamic_fields_ignored)
        self.assertIn("request_id", diff.dynamic_fields_ignored)

    def test_phase4_sql_error_detection(self):
        resp_base = NormalizedResponse(status_code=200, body="Normal page")
        resp_error = NormalizedResponse(
            status_code=500,
            body="Fatal: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server",
        )
        diff = SemanticDiffEngine.compare(resp_base, resp_error)
        self.assertTrue(diff.error_triggered)
        self.assertEqual(diff.error_type, "SQL_SYNTAX_ERROR")

    # --- Phase 5: Knowledge Interface ---

    def test_phase5_knowledge_playbook_generation(self):
        kb = BurpKnowledgeInterface()
        playbooks = kb.get_playbooks_for_context(
            method="GET",
            path="/api/v1/accounts",
            param_name="id",
            param_value="1001",
            param_location="query",
        )
        categories = [p.category for p in playbooks]
        self.assertIn("BOLA", categories)
        self.assertIn("SQLI", categories)
        bola_pb = next(p for p in playbooks if p.category == "BOLA")
        self.assertIn("User A must not access", bola_pb.security_invariant)

    # --- Phase 6: Hypothesis Engine ---

    def test_phase6_hypothesis_generation(self):
        session = InvestigationSession("ENG-1", "EP-1", "http://lab.internal:8080/api/v1/accounts?id=1001")
        req = BurpAdapter.parse_raw_http_request(self.raw_baseline_req)
        resp = BurpAdapter.parse_raw_http_response(self.raw_baseline_resp)
        session.set_baseline(req, resp)

        kb = BurpKnowledgeInterface()
        hypotheses = BurpHypothesisEngine.formulate_hypotheses(session, kb)
        self.assertGreaterEqual(len(hypotheses), 1)
        self.assertEqual(hypotheses[0].id, "H1")
        self.assertEqual(session.phase, InvestigationPhase.HYPOTHESIS_CREATED)

    # --- Phase 7: Pentest Controller & Minimum Effective Delta ---

    def test_phase7_minimum_effective_delta_enforcement(self):
        controller = PentestController()
        req = BurpAdapter.parse_raw_http_request(self.raw_baseline_req)

        # 1 valid single mutation
        mut_single = req.clone_with_mutation("id", "1002")
        allowed_single, msg, _ = controller.validate_minimum_effective_delta(req, mut_single)
        self.assertTrue(allowed_single)

        # 2 invalid multi-variable mutation (id AND another param)
        mut_multi = req.clone_with_mutation("id", "1002").clone_with_mutation("filter", "admin", location="query")
        allowed_multi, msg, _ = controller.validate_minimum_effective_delta(req, mut_multi)
        self.assertFalse(allowed_multi)
        self.assertIn("Minimum Effective Delta violated", msg)

    # --- Phase 8 & 9: End-to-End Regression Cycle ---

    def test_phase8_and_9_end_to_end_autonomous_investigation(self):
        """
        Simulates end-to-end autonomous pentesting workflow on an intentionally vulnerable target:
        Ingest -> Hypothesize -> Controlled Test -> Semantic Diff -> Confirm Finding -> Repeater Handoff.
        """
        mock_mcp = MagicMock()
        mock_mcp.is_available.return_value = True

        # Baseline response for id=1001
        resp_1001 = NormalizedResponse(
            status_code=200,
            json_body={"id": 1001, "name": "Alice", "balance": 500},
            body='{"id": 1001, "name": "Alice", "balance": 500}',
        )
        # Mutated response for id=1002 (unauthorized foreign object returned)
        resp_1002 = NormalizedResponse(
            status_code=200,
            json_body={"id": 1002, "name": "Bob", "balance": 9999},
            body='{"id": 1002, "name": "Bob", "balance": 9999}',
        )

        def mock_send(req, timeout=10):
            if "id=1002" in req.path:
                return resp_1002
            return resp_1001

        mock_mcp.send_normalized_request.side_effect = mock_send
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = BurpInvestigatorAgent(mcp_client=mock_mcp)
        req_base = BurpAdapter.parse_raw_http_request(self.raw_baseline_req)

        # Run autonomous investigation
        session = investigator.investigate_endpoint(req_base, resp_1001)

        # Verify investigation completed
        self.assertEqual(session.phase, InvestigationPhase.EVIDENCE)
        self.assertEqual(len(session.confirmed_findings), 1)

        finding = session.confirmed_findings[0]
        self.assertEqual(finding["category"], "BOLA")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertTrue(finding["repeater_tab_created"])
        self.assertIn("User A must not access", finding["security_invariant_violated"])
        self.assertIn("reproduction_steps", finding)

        # Verify Repeater handoff was invoked with notes
        mock_mcp.create_annotated_repeater_tab.assert_called_once()

    def test_path_parameter_mutation_and_delta_enforcement(self):
        controller = PentestController()
        req = BurpAdapter.parse_raw_http_request("GET /api/users/1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        self.assertEqual(req.path, "/api/users/1")

        # Mutate path parameter
        mutated = req.clone_with_mutation("id", "2", location="path")
        self.assertEqual(mutated.path, "/api/users/2")

        # Verify Minimum Effective Delta approves path mutation
        allowed, msg, details = controller.validate_minimum_effective_delta(req, mutated)
        self.assertTrue(allowed)
        self.assertIn("path:id", details)

    def test_collection_endpoint_hypothesis_generation(self):
        kb = BurpKnowledgeInterface()
        session = InvestigationSession("ENG-1", "EP-COLLECTION", "http://127.0.0.1:3000/api/Users/")
        req = BurpAdapter.parse_raw_http_request("GET /api/Users/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        session.set_baseline(req, None)

        hyps = BurpHypothesisEngine.formulate_hypotheses(session, kb)
        self.assertGreaterEqual(len(hyps), 1)
        categories = [h.category for h in hyps]
        self.assertIn("BOLA", categories)

    def test_post_request_form_and_json_handling(self):
        controller = PentestController()

        # 1. URL-Encoded Form POST
        raw_form_post = (
            "POST /login HTTP/1.1\r\n"
            "Host: lab.internal:8080\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Content-Length: 33\r\n\r\n"
            "username=admin&password=secret123"
        )
        req_form = BurpAdapter.parse_raw_http_request(raw_form_post)
        self.assertEqual(req_form.method, "POST")
        self.assertEqual(req_form.form_params.get("username"), ["admin"])
        self.assertEqual(req_form.form_params.get("password"), ["secret123"])

        # Mutate single form field
        mut_form = req_form.clone_with_mutation("username", "admin' OR 1=1 -- ")
        self.assertEqual(mut_form.form_params.get("username"), ["admin' OR 1=1 -- "])
        self.assertEqual(mut_form.form_params.get("password"), ["secret123"])
        self.assertIn("username=admin%27+OR+1%3D1+--+", mut_form.body_raw)
        allowed, msg, details = controller.validate_minimum_effective_delta(req_form, mut_form)
        self.assertTrue(allowed)
        self.assertIn("form:username", details)

        # 2. JSON POST Request
        raw_json_post = (
            "POST /api/v1/users HTTP/1.1\r\n"
            "Host: lab.internal:8080\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 47\r\n\r\n"
            '{"email": "user@example.com", "role": "viewer"}'
        )
        req_json = BurpAdapter.parse_raw_http_request(raw_json_post)
        self.assertEqual(req_json.method, "POST")
        self.assertIsInstance(req_json.json_body, dict)
        self.assertEqual(req_json.json_body.get("email"), "user@example.com")
        self.assertEqual(req_json.json_body.get("role"), "viewer")

        # Mutate JSON field (Privilege Escalation / Mass Assignment)
        mut_json = req_json.clone_with_mutation("role", "admin", location="json_body")
        self.assertEqual(mut_json.json_body.get("role"), "admin")
        self.assertEqual(mut_json.json_body.get("email"), "user@example.com")
        allowed_json, msg_json, details_json = controller.validate_minimum_effective_delta(req_json, mut_json)
        self.assertTrue(allowed_json)
        self.assertIn("json:role", details_json)

    def test_file_inclusion_vs_path_traversal_decoupling(self):
        """Verifies that file parameters generate both FILE_INCLUSION (direct paths & stream wrappers) and PATH_TRAVERSAL (relative paths)."""
        kb = BurpKnowledgeInterface()
        playbooks = kb.get_playbooks_for_context(
            method="GET",
            path="/dvwa/vulnerabilities/fi/?page=include.php",
            param_name="page",
            param_value="include.php",
            param_location="query",
            content_type="text/html",
            headers={"Server": "Apache/2.2.8 (Ubuntu)", "X-Powered-By": "PHP/5.2.4"},
        )
        categories = [p.category for p in playbooks]
        self.assertIn("FILE_INCLUSION", categories)
        self.assertIn("PATH_TRAVERSAL", categories)

        # 1. Inspect FILE_INCLUSION mutations
        fi_pb = next(p for p in playbooks if p.category == "FILE_INCLUSION")
        fi_vals = [m["value"] for m in fi_pb.mutations]
        # Must have direct paths
        self.assertIn("/etc/passwd", fi_vals)
        self.assertIn("/etc/hosts", fi_vals)
        # Must have PHP stream wrapper
        self.assertTrue(any("php://filter/convert.base64-encode" in str(v) for v in fi_vals))
        # Must have dynamic SecLists vectors
        self.assertTrue(any(m["label"].startswith("seclists_lfi_") for m in fi_pb.mutations))
        # Must have RFI collaborator placeholder
        self.assertIn("<COLLABORATOR_URL>", fi_vals)

        # 2. Inspect PATH_TRAVERSAL mutations
        pt_pb = next(p for p in playbooks if p.category == "PATH_TRAVERSAL")
        pt_vals = [m["value"] for m in pt_pb.mutations]
        # Must have relative dot-dot-slash
        self.assertIn("../../../../etc/passwd", pt_vals)
        # Must have nested stripping bypass
        self.assertIn("....//....//....//....//etc/passwd", pt_vals)

    def test_invariant_verifier_php_wrapper_and_hosts(self):
        """Verifies symbolic verification of PHP stream wrapper base64 disclosure and system hosts files."""
        import base64
        from core.invariant_verifier import InvariantVerifier

        # 1. Base64 PHP source code disclosure
        php_source = "<?php\n// Sensitive app code\n$flag = 'SECRET_TOKEN_XYZ';\ninclude($file);\n?>"
        b64_encoded = base64.b64encode(php_source.encode()).decode()
        resp_with_wrapper = f"<html><body>Output: {b64_encoded} </body></html>"

        b64_ok, b64_msg, decoded = InvariantVerifier.verify_php_wrapper_base64(resp_with_wrapper)
        self.assertTrue(b64_ok)
        self.assertIn("SECRET_TOKEN_XYZ", decoded)

        # 2. Hosts file verification
        hosts_content = "# Host Database\n127.0.0.1 localhost\n::1 localhost ip6-localhost"
        h_ok, h_msg = InvariantVerifier.verify_lfi_invariant(hosts_content)
        self.assertTrue(h_ok)
        self.assertIn("hosts file", h_msg)

    def test_pentest_controller_lfi_verdict_and_validator(self):
        """Verifies that PentestController marks LFI/Traversal observations as SUPPORTED and BurpValidator produces confirmed findings."""
        from unittest.mock import MagicMock
        from core.burp_validator import BurpValidator
        from core.investigation_state import Hypothesis, HypothesisStatus

        mock_mcp = MagicMock()
        mock_mcp.is_available.return_value = True
        # Mock MCP returning /etc/passwd content
        mock_mcp.send_normalized_request.return_value = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:/usr/sbin:/bin/sh\nbin:x:2:2:/bin:/bin/sh",
        )

        controller = PentestController(mcp_client=mock_mcp)
        session = InvestigationSession("ENG-1", "EP-FI", "http://lab.internal/dvwa/vulnerabilities/fi/?page=include.php")
        req_base = BurpAdapter.parse_raw_http_request(
            "GET /dvwa/vulnerabilities/fi/?page=include.php HTTP/1.1\r\nHost: lab.internal\r\n\r\n"
        )
        resp_base = NormalizedResponse(status_code=200, headers={"Content-Type": "text/html"}, body="Normal Page Content")
        session.set_baseline(req_base, resp_base)

        hyp = Hypothesis(
            id="H1",
            category="FILE_INCLUSION",
            target_param="page",
            param_location="query",
            reason=["Observed page param"],
            confidence=0.86,
            security_invariant="Application runtime must never include arbitrary local files",
            test_strategy="Inject direct file paths",
            expected_secure=["404 Not Found"],
            expected_insecure=["POSIX /etc/passwd root account"],
            status=HypothesisStatus.PENDING,
        )
        session.add_hypothesis(hyp)

        mut_req = req_base.clone_with_mutation("page", "/etc/passwd", location="query")
        obs, diff = controller.execute_controlled_test(
            session=session,
            hypothesis=hyp,
            mutated_req=mut_req,
            mutation_description="Mutate page to '/etc/passwd'",
            injected_token="/etc/passwd",
        )

        self.assertIsNotNone(obs)
        self.assertEqual(obs.eval_verdict, "SUPPORTED")

        # BurpValidator
        validator = BurpValidator(controller=controller, mcp_client=mock_mcp)
        finding = validator.validate_and_finalize(session, hyp, obs)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, "FILE_INCLUSION")
        self.assertEqual(finding.severity, "HIGH")
        self.assertIn("/etc/passwd", finding.reproduction_steps[1])

    def test_boolean_blind_sqli_detection(self):
        """Verifies that Boolean-based Blind SQL Injection is detected and validated via differential analysis."""
        from unittest.mock import MagicMock
        from core.burp_validator import BurpValidator
        from core.investigation_state import Hypothesis, HypothesisStatus

        mock_mcp = MagicMock()
        mock_mcp.is_available.return_value = True

        controller = PentestController(mcp_client=mock_mcp)
        session = InvestigationSession("ENG-1", "EP-SQLI", "http://lab.internal/dvwa/vulnerabilities/sqli_blind/?id=1&Submit=Submit")
        req_base = BurpAdapter.parse_raw_http_request(
            "GET /dvwa/vulnerabilities/sqli_blind/?id=1&Submit=Submit HTTP/1.1\r\nHost: lab.internal\r\n\r\n"
        )
        resp_base = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body><pre>User ID exists in the database.</pre></body></html>",
        )
        session.set_baseline(req_base, resp_base)

        hyp = Hypothesis(
            id="H1",
            category="SQLI",
            target_param="id",
            param_location="query",
            reason=["Observed id param in query"],
            confidence=0.85,
            security_invariant="Database query structure must remain invariant under untrusted user input",
            test_strategy="Inject boolean true/false conditions",
            expected_secure=["Input validation rejection (400)"],
            expected_insecure=["Result suppression on 1=2"],
            status=HypothesisStatus.PENDING,
        )
        session.add_hypothesis(hyp)

        # 1. Test boolean_true: returns existing user data (+277 bytes)
        mock_mcp.send_normalized_request.return_value = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body><pre>User ID exists in the database. Extra records returned admin, user2, user3.</pre></body></html>",
        )
        mut_true = req_base.clone_with_mutation("id", "1' OR 1=1 -- ", location="query")
        obs_true, diff_true = controller.execute_controlled_test(
            session=session,
            hypothesis=hyp,
            mutated_req=mut_true,
            mutation_description="Mutating id to '1' OR 1=1 -- ' (boolean_true)",
            injected_token="1' OR 1=1 -- ",
        )
        self.assertIsNotNone(obs_true)
        session.observations.append(obs_true)

        # 2. Test boolean_false: returns missing message (-55 bytes)
        mock_mcp.send_normalized_request.return_value = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body><pre>User ID is MISSING from the database.</pre></body></html>",
        )
        mut_false = req_base.clone_with_mutation("id", "1' AND 1=2 -- ", location="query")
        obs_false, diff_false = controller.execute_controlled_test(
            session=session,
            hypothesis=hyp,
            mutated_req=mut_false,
            mutation_description="Mutating id to '1' AND 1=2 -- ' (boolean_false)",
            injected_token="1' AND 1=2 -- ",
        )
        self.assertIsNotNone(obs_false)
        self.assertEqual(obs_false.eval_verdict, "SUPPORTED")
        session.observations.append(obs_false)

        # 3. BurpValidator confirms Boolean Blind SQLi
        validator = BurpValidator(controller=controller, mcp_client=mock_mcp)
        finding = validator.validate_and_finalize(session, hyp, obs_false)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.category, "SQLI")
        self.assertIn("Boolean-based Blind SQL Injection verified", finding.evidence_summary)

    def test_declarative_skills_and_categories(self):
        """
        Step 1 Verification: Verifies SkillRegistry loads 20+ declarative skills from skills/
        and properly matches context across diverse protocols (CORS, XXE, SSTI, GraphQL, NoSQL).
        """
        from core.skill_registry import SkillRegistry
        from core.burp_knowledge_interface import BurpKnowledgeInterface

        skills = SkillRegistry.get_all()
        self.assertGreaterEqual(len(skills), 20)
        categories = set(s.category for s in skills)
        self.assertIn("CORS", categories)
        self.assertIn("XXE", categories)
        self.assertIn("SSTI", categories)
        self.assertIn("GRAPHQL", categories)
        self.assertIn("NOSQLI", categories)

        kb = BurpKnowledgeInterface()
        # XML body should trigger XXE
        pb_xml = kb.get_playbooks_for_context("POST", "/stock", "xml", "<data/>", "form_body", "application/xml")
        self.assertIn("XXE", [p.category for p in pb_xml])

        # Header with origin should trigger CORS
        pb_cors = kb.get_playbooks_for_context("GET", "/api/user", "origin", "https://example.com", "header")
        self.assertIn("CORS", [p.category for p in pb_cors])

        # Template param should trigger SSTI
        pb_ssti = kb.get_playbooks_for_context("GET", "/render", "template", "welcome", "query")
        self.assertIn("SSTI", [p.category for p in pb_ssti])

    def test_portswigger_knowledge_miner(self):
        """
        Step 2 Verification: Verifies that PortSwigger Academy database mining extracts
        lab scenarios, solutions, and tactical techniques for arbitrary categories.
        """
        from core.burp_knowledge_interface import BurpKnowledgeInterface

        kb = BurpKnowledgeInterface()
        cors_info = kb.mine_portswigger_knowledge_for_category("cors")
        self.assertEqual(cors_info["category"], "cors")
        self.assertGreaterEqual(cors_info["total_matching_labs"], 3)
        self.assertGreaterEqual(len(cors_info["sample_solutions"]), 1)

        sqli_info = kb.mine_portswigger_knowledge_for_category("sql-injection")
        self.assertGreaterEqual(sqli_info["total_matching_labs"], 10)

    def test_clue_driven_hypothesis_branching_waf_and_nested(self):
        """
        Step 3 Verification: Verifies adaptive clue-driven branching on WAF blocks,
        stripping filters, attribute reflections, and template arithmetic proofs.
        """
        from core.hypothesis_engine import BurpHypothesisEngine
        from core.investigation_state import (
            Hypothesis,
            HypothesisStatus,
            InvestigationSession,
            Observation,
        )

        session = InvestigationSession(
            engagement_id="ENG-TEST",
            endpoint_id="EP-TEST",
            target_url="http://target/search",
            method="GET",
        )
        base_req = NormalizedRequest(method="GET", url="http://target/search?q=test", query_params={"q": ["test"]})
        base_resp = NormalizedResponse(status_code=200, body="<html>Search results</html>")
        session.set_baseline(base_req, base_resp)

        # 1. Test WAF 403 Clue Branching
        hyp_sqli = Hypothesis(
            id="H1",
            category="SQLI",
            target_param="q",
            param_location="query",
            reason=["q param test"],
            confidence=0.8,
            security_invariant="SQL invariant",
            test_strategy="test quote",
            expected_secure=["400"],
            expected_insecure=["500"],
            status=HypothesisStatus.ACTIVE,
        )
        session.add_hypothesis(hyp_sqli)

        obs_waf = Observation(
            test_id="t1",
            hypothesis_id="H1",
            mutation_description="Mutate q to '",
            mutated_param="q",
            original_val="test",
            mutated_val="'",
            request_sent=base_req,
            response_received=NormalizedResponse(status_code=403, body="Access Denied: Cloudflare WAF Blocked Request"),
            diff_summary={"auth_barrier_hit": True},
        )
        branched_waf = BurpHypothesisEngine.evaluate_response_clues_and_branch(session, hyp_sqli, obs_waf)
        self.assertIsNotNone(branched_waf)
        self.assertEqual(branched_waf.category, "WAF_EVASION")
        self.assertTrue(any("/*!50000OR*/" in m["value"] or "waf" in m["label"] for m in branched_waf.custom_mutations))

        # 2. Test Stripping Filter Clue Branching (LFI)
        hyp_lfi = Hypothesis(
            id="H2",
            category="PATH_TRAVERSAL",
            target_param="file",
            param_location="query",
            reason=["file param test"],
            confidence=0.8,
            security_invariant="Traversal invariant",
            test_strategy="test ../",
            expected_secure=["400"],
            expected_insecure=["root:"],
            status=HypothesisStatus.ACTIVE,
        )
        session.add_hypothesis(hyp_lfi)

        obs_stripped = Observation(
            test_id="t2",
            hypothesis_id="H2",
            mutation_description="Mutate file to ../../../../etc/passwd",
            mutated_param="file",
            original_val="home",
            mutated_val="../../../../etc/passwd",
            request_sent=base_req,
            response_received=NormalizedResponse(status_code=200, body="Warning: include(etc/passwd): failed to open stream: No such file"),
            diff_summary={},
        )
        branched_nested = BurpHypothesisEngine.evaluate_response_clues_and_branch(session, hyp_lfi, obs_stripped)
        self.assertIsNotNone(branched_nested)
        self.assertEqual(branched_nested.category, "NESTED_TRAVERSAL")
        self.assertTrue(any("....//" in m["value"] for m in branched_nested.custom_mutations))

        # 3. Test HTML Attribute Reflection Clue Branching (XSS)
        hyp_xss = Hypothesis(
            id="H3",
            category="XSS",
            target_param="q",
            param_location="query",
            reason=["q param test"],
            confidence=0.8,
            security_invariant="XSS invariant",
            test_strategy="test canary",
            expected_secure=["encoded"],
            expected_insecure=["reflected"],
            status=HypothesisStatus.ACTIVE,
        )
        session.add_hypothesis(hyp_xss)

        obs_attr = Observation(
            test_id="t3",
            hypothesis_id="H3",
            mutation_description="Mutate q to canary",
            mutated_param="q",
            original_val="test",
            mutated_val="ai_sec_test<xss_probe>1337",
            request_sent=base_req,
            response_received=NormalizedResponse(status_code=200, body='<html><input type="text" name="q" value="ai_sec_test&lt;xss_probe&gt;1337"></html>'),
            diff_summary={},
        )
        branched_attr = BurpHypothesisEngine.evaluate_response_clues_and_branch(session, hyp_xss, obs_attr)
        self.assertIsNotNone(branched_attr)
        self.assertEqual(branched_attr.category, "XSS_ATTRIBUTE_BREAKOUT")
        self.assertTrue(any("onfocus=" in m["value"] or "onmouseover=" in m["value"] for m in branched_attr.custom_mutations))

    def test_new_invariant_verifications(self):
        """
        Verifies mathematical/symbolic proofs for CORS, XXE, GraphQL, and SSTI invariants.
        """
        from core.invariant_verifier import InvariantVerifier

        # CORS: Positive
        cors_pos, msg = InvariantVerifier.verify_cors_invariant(
            "https://evil.com",
            {"Access-Control-Allow-Origin": "https://evil.com", "Access-Control-Allow-Credentials": "true"}
        )
        self.assertTrue(cors_pos)
        self.assertIn("evil.com", msg)

        # CORS: Negative (standard origin without credentials)
        cors_neg, _ = InvariantVerifier.verify_cors_invariant(
            "https://evil.com",
            {"Access-Control-Allow-Origin": "https://good.com"}
        )
        self.assertFalse(cors_neg)

        # XXE: Positive
        xxe_pos, _ = InvariantVerifier.verify_xxe_invariant("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
        self.assertTrue(xxe_pos)

        # GraphQL Introspection: Positive
        gql_pos, _ = InvariantVerifier.verify_graphql_introspection(
            '{"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "User"}]}}}'
        )
        self.assertTrue(gql_pos)

        # GraphQL Introspection: Negative
        gql_neg, _ = InvariantVerifier.verify_graphql_introspection('{"data": {"user": {"id": 1}}}')
        self.assertFalse(gql_neg)

    def test_stored_xss_two_step_verification(self):
        """
        Verifies 2-step Stored XSS verification: mutate state via POST,
        then verify unencoded canary persistence via follow-up GET.
        """
        from core.burp_validator import BurpValidator
        from core.investigation_state import InvestigationSession, Hypothesis, Observation

        mock_mcp = MagicMock()
        # Follow-up GET response contains unencoded canary
        mock_read_resp = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body>Feedback list: <xss_stored_canary_1337></body></html>",
        )
        mock_mcp.send_normalized_request.return_value = mock_read_resp

        validator = BurpValidator(mcp_client=mock_mcp)
        session = InvestigationSession("ENG-1", "EP-XSS", "http://127.0.0.1:3000/api/feedbacks")
        hyp = Hypothesis(
            id="HYP-1",
            category="XSS",
            target_param="comment",
            param_location="json_body",
            reason=["Parameter accepts user text"],
            confidence=0.85,
            security_invariant="User comment must not execute scripts",
            test_strategy="Inject script canary via POST and verify persistence via GET",
            expected_secure=["Encoded HTML entities"],
            expected_insecure=["Unencoded canary rendered in response"],
        )

        req_sent = NormalizedRequest(
            method="POST",
            url="http://127.0.0.1:3000/api/feedbacks",
            headers={"Content-Type": "application/json"},
            body_raw='{"comment": "<xss_stored_canary_1337>"}',
        )
        # Server accepts mutation with 201 Created but does not reflect in POST response
        post_resp = NormalizedResponse(
            status_code=201,
            headers={"Content-Type": "application/json"},
            body='{"status": "success", "id": 42}',
        )
        obs = Observation(
            test_id="TEST-1",
            hypothesis_id="HYP-1",
            mutation_description="stored_xss_probe",
            mutated_param="comment",
            original_val="nice",
            mutated_val="<xss_stored_canary_1337>",
            request_sent=req_sent,
            response_received=post_resp,
            diff_summary={"reflection_detected": False},
        )

        confirmed, evidence, impact = validator._validate_xss(session, hyp, obs)
        self.assertTrue(confirmed)
        self.assertIn("Stored XSS confirmed (2-step verification)", evidence)
        self.assertIn("victim browsers", impact)


if __name__ == "__main__":
    unittest.main()

