import unittest
from core.hybrid_graph_rag import hybrid_graph_rag
from core.bounty_prompt_engine import bounty_prompt_engine
from core.hexstrike_decision_engine import HexStrikeDecisionEngine


class TestHybridGraphRAG(unittest.TestCase):
    def test_rag_is_indexed(self):
        self.assertTrue(hybrid_graph_rag.is_indexed(), "HybridGraphRAG must be indexed.")
        self.assertGreaterEqual(len(hybrid_graph_rag.metadata), 800)
        self.assertEqual(hybrid_graph_rag.vectors.shape[1], 384)

    def test_semantic_search_retrieval(self):
        # Query PortSwigger / Request Smuggling
        results = hybrid_graph_rag.search("HTTP request smuggling H2.CL desync", top_k=5)
        self.assertGreater(len(results), 0)
        top_res = results[0]
        self.assertIn("similarity", top_res)
        self.assertGreater(top_res["similarity"], 0.60)
        self.assertTrue(any("PortSwigger" in r.get("source", "") for r in results))

    def test_owasp_api_retrieval(self):
        # Query OWASP API BOLA
        results = hybrid_graph_rag.search("Broken Object Level Authorization BOLA IDOR", top_k=3)
        self.assertGreater(len(results), 0)
        sources = [r.get("source") for r in results]
        self.assertTrue(any("OWASP API Top 10" in s for s in sources))

    def test_attack_graph_traversal(self):
        # Traversal for Node.js / Express
        graph = hybrid_graph_rag.get_attack_graph(tech="express", param="id")
        self.assertIn("suggested_vulnerabilities", graph)
        self.assertIn("relevant_portswigger_labs", graph)
        self.assertTrue(len(graph["relevant_portswigger_labs"]) > 0)
        self.assertTrue(any("id" in p.lower() or "bola" in p.lower() for p in graph["suggested_vulnerabilities"]))

    def test_owasp_wstg_retrieval(self):
        # Query OWASP WSTG Business Logic or Authentication
        results = hybrid_graph_rag.search("testing business logic data validation integrity", top_k=3)
        self.assertGreater(len(results), 0)
        sources = [r.get("source") for r in results]
        self.assertTrue(any("WSTG" in s for s in sources), f"WSTG should be retrieved. Found: {sources}")


class TestBountyPromptEngine(unittest.TestCase):
    def test_templates_loaded(self):
        templates = bounty_prompt_engine.list_templates()
        self.assertEqual(len(templates), 18, "All 18 BountyPrompt templates should be loaded.")

    def test_render_prompt_token_substitution(self):
        rendered = bounty_prompt_engine.render_prompt(
            "vulnerable_parameters_issue",
            parameters_data="URL: /api/user?id=10 | Param: id"
        )
        self.assertIsNotNone(rendered)
        self.assertIn("URL: /api/user?id=10", rendered["user_prompt"])
        self.assertNotIn("[HTTP_Requests_Parameters]", rendered["user_prompt"])


class TestHexStrikeIntegration(unittest.TestCase):
    def test_hexstrike_includes_hybrid_graph_insights(self):
        plan = HexStrikeDecisionEngine.optimize_scan_strategy(
            target="http://192.168.200.128:3000",
            detected_techs=["Express", "Node.js"],
            endpoints=["/rest/basket/1"]
        )
        self.assertIn("hybrid_graph_insights", plan)
        insights = plan["hybrid_graph_insights"]
        self.assertIn("portswigger_labs", insights)
        self.assertGreater(len(insights["portswigger_labs"]), 0)


if __name__ == "__main__":
    unittest.main()
