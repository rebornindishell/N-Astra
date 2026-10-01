import json
import unittest
from pathlib import Path
from core.triage_store import TriageStore

class TestTriageSystem(unittest.TestCase):
    def setUp(self):
        self.store = TriageStore()
        # Backup existing rules
        self.orig_rules = self.store._load_rules()

    def tearDown(self):
        # Restore original rules
        self.store._save_rules(self.orig_rules)

    def test_record_and_match_precision_rule(self):
        test_finding = {
            "name": "Sensitive Endpoint Discovered: /backup.sql",
            "template_id": "brainstorm-path-discovery",
            "matched_at": "https://test-target.com/backup.sql",
            "details": {
                "path": "/backup.sql",
                "status_code": 403,
                "content_length": 153,
            }
        }

        rule = self.store.record_decision(
            target_domain="test-target.com",
            finding=test_finding,
            status="FALSE_POSITIVE",
            reason="Generic Cloudflare 403 error page",
            scope="target",
            length_tolerance=10,
        )
        self.assertIsNotNone(rule)
        self.assertEqual(rule["status_code"], 403)
        self.assertEqual(rule["content_length"], 153)

        # 1. Exact match should be suppressed
        is_supp, match_r = self.store.is_suppressed(test_finding, "test-target.com")
        self.assertTrue(is_supp)
        self.assertEqual(match_r["id"], rule["id"])

        # 2. Similar length within tolerance (+5 bytes) should be suppressed
        similar_finding = {
            "name": "Sensitive Endpoint Discovered: /backup.sql",
            "template_id": "brainstorm-path-discovery",
            "matched_at": "https://test-target.com/backup.sql",
            "details": {
                "path": "/backup.sql",
                "status_code": 403,
                "content_length": 158,  # diff of 5 <= 10
            }
        }
        is_supp, _ = self.store.is_suppressed(similar_finding, "test-target.com")
        self.assertTrue(is_supp)

        # 3. CRITICAL: A real leak with status 200 and large content length MUST NOT be suppressed!
        real_leak = {
            "name": "Sensitive Endpoint Discovered: /backup.sql",
            "template_id": "brainstorm-path-discovery",
            "matched_at": "https://test-target.com/backup.sql",
            "details": {
                "path": "/backup.sql",
                "status_code": 200,
                "content_length": 52428800,  # 50MB dump
            }
        }
        is_supp, _ = self.store.is_suppressed(real_leak, "test-target.com")
        self.assertFalse(is_supp, "Real 200 OK leak must NEVER be suppressed by a 403 rule!")

        # 4. Target scope isolation: Same path on another domain must NOT be suppressed if rule is target-scoped
        is_supp, _ = self.store.is_suppressed(test_finding, "other-domain.com")
        self.assertFalse(is_supp, "Target-scoped rule must not bleed into other domains!")

    def test_global_scope_rule(self):
        test_finding = {
            "name": "Brainstorm Path: /robots.txt",
            "template_id": "brainstorm-path-discovery",
            "details": {
                "path": "/robots.txt",
                "status_code": 404,
                "content_length": 0,
            }
        }

        rule = self.store.record_decision(
            target_domain="any",
            finding=test_finding,
            status="FALSE_POSITIVE",
            reason="Global non-sensitive 404",
            scope="global",
        )
        self.assertIsNotNone(rule)
        self.assertEqual(rule["target_domain"], "*")

        # Suppressed across any domain
        is_supp, _ = self.store.is_suppressed(test_finding, "sub1.domain1.com")
        self.assertTrue(is_supp)
        is_supp, _ = self.store.is_suppressed(test_finding, "client2.org")
        self.assertTrue(is_supp)

    def test_delete_rule(self):
        test_finding = {
            "name": "Test Finding",
            "template_id": "test-template",
            "details": {"path": "/test", "status_code": 500, "content_length": 50}
        }
        rule = self.store.record_decision("del-test.com", test_finding, "FALSE_POSITIVE", "Delete me")
        self.assertIsNotNone(rule)
        rule_id = rule["id"]

        is_supp, _ = self.store.is_suppressed(test_finding, "del-test.com")
        self.assertTrue(is_supp)

        deleted = self.store.delete_rule(rule_id)
        self.assertTrue(deleted)

        is_supp_after, _ = self.store.is_suppressed(test_finding, "del-test.com")
        self.assertFalse(is_supp_after)

if __name__ == "__main__":
    unittest.main()
