import unittest
from pathlib import Path
from core.nuclei_rag import NucleiVectorRAG, nuclei_vector_rag


class TestNucleiRAGTargeted(unittest.TestCase):
    def test_synthesize_parameter_intents(self):
        # 1. SQL injection parameter heuristics
        sql_params = ["id", "user_id", "cat", "item", "bid", "select"]
        intents = NucleiVectorRAG.synthesize_parameter_intents(sql_params)
        self.assertTrue(any("SQL injection" in i for i in intents))

        # 2. Command injection heuristics
        cmd_params = ["ip", "host", "ping", "lookup", "target_host"]
        intents = NucleiVectorRAG.synthesize_parameter_intents(cmd_params)
        self.assertTrue(any("command injection" in i.lower() for i in intents))

        # 3. Local file inclusion heuristics
        lfi_params = ["page", "file", "doc", "view", "include"]
        intents = NucleiVectorRAG.synthesize_parameter_intents(lfi_params)
        self.assertTrue(any("file inclusion" in i.lower() for i in intents))

        # 4. SSRF heuristics
        ssrf_params = ["url", "redirect", "redirect_uri", "callback"]
        intents = NucleiVectorRAG.synthesize_parameter_intents(ssrf_params)
        self.assertTrue(any("SSRF" in i for i in intents))

        # Empty parameters
        self.assertEqual(NucleiVectorRAG.synthesize_parameter_intents([]), [])
        self.assertEqual(NucleiVectorRAG.synthesize_parameter_intents(None), [])

    def test_extract_target_constraints(self):
        # Linux / PHP / MySQL
        c1 = NucleiVectorRAG.extract_target_constraints(["Apache 2.2", "PHP 5.2", "Ubuntu Linux", "MySQL"])
        self.assertEqual(c1["os"], "linux")
        self.assertEqual(c1["db"], "mysql")
        self.assertEqual(c1["runtime"], "php")

        # Windows / IIS / MSSQL / ASP.NET
        c2 = NucleiVectorRAG.extract_target_constraints(["Microsoft IIS 10.0", "Windows Server", "MSSQL", "ASP.NET"])
        self.assertEqual(c2["os"], "windows")
        self.assertEqual(c2["db"], "mssql")
        self.assertEqual(c2["runtime"], "dotnet")

        # Node / Express / SQLite
        c3 = NucleiVectorRAG.extract_target_constraints(["Node.js", "Express", "SQLite"])
        self.assertEqual(c3["db"], "sqlite")
        self.assertEqual(c3["runtime"], "node")

    def test_filter_and_diversify_templates(self):
        # Mock candidates
        candidates = [
            # Linux target should drop these Windows/router templates
            {"id": "win-powershell", "filepath": "windows/powershell-rce.yaml", "tags": "windows,rce", "severity": "high"},
            {"id": "dlink-router", "filepath": "cves/dlink-rce.yaml", "tags": "cve,dlink,rce,router", "severity": "critical"},
            # MSSQL template should drop on MySQL target
            {"id": "mssql-fuzz", "filepath": "dast/mssql-rce-body.yaml", "tags": "dast,mssql,rce", "severity": "high"},
            # Valid MySQL SQLi
            {"id": "mysql-sqli", "filepath": "dast/sqli-error.yaml", "tags": "dast,sqli,mysql", "severity": "high"},
            # Valid PHP LFI
            {"id": "php-lfi", "filepath": "dast/lfi-query.yaml", "tags": "dast,lfi,php", "severity": "high"},
            # OAST template MUST BE PRESERVED
            {"id": "blind-oast-ssrf", "filepath": "dast/ssrf-oast.yaml", "tags": "dast,ssrf,oast,blind", "severity": "medium"},
        ]

        constraints = {"os": "linux", "db": "mysql", "runtime": "php"}
        filtered = NucleiVectorRAG.filter_and_diversify_templates(candidates, constraints, max_per_category=2, limit=10)
        filtered_ids = [c["id"] for c in filtered]

        # Windows and MSSQL templates MUST be dropped
        self.assertNotIn("win-powershell", filtered_ids)
        self.assertNotIn("mssql-fuzz", filtered_ids)

        # MySQL SQLi and PHP LFI MUST be included
        self.assertIn("mysql-sqli", filtered_ids)
        self.assertIn("php-lfi", filtered_ids)

        # OAST template MUST be preserved (Fix 3 excluded)
        self.assertIn("blind-oast-ssrf", filtered_ids)

    def test_rag_recommend_for_target_live(self):
        # Live test against active in-memory / on-disk vector index
        recs = nuclei_vector_rag.recommend_for_target(
            technologies=["Apache 2.2", "PHP 5.2", "Ubuntu Linux", "MySQL"],
            parameters=["id", "Submit", "page"],
            limit=10,
        )
        self.assertIsInstance(recs, list)
        if recs:
            # Verify no Windows-specific or MSSQL-specific template leaked into Linux PHP/MySQL recommendations
            for r in recs:
                r_low = r.lower()
                self.assertNotIn("powershell", r_low)
                self.assertNotIn("mssql-rce", r_low)


if __name__ == "__main__":
    unittest.main()
