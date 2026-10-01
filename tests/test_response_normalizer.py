import json
import unittest
from core.comparison.normalizer import ResponseNormalizer
from core.comparison.structural_diff import StructuralDiffEngine
from core.comparison.semantic_diff import SemanticDiffEngine


class TestResponseNormalizer(unittest.TestCase):
    def test_strips_uuids_and_iso_timestamps(self):
        raw = "User 123e4567-e89b-12d3-a456-426614174000 logged in at 2026-09-19T11:45:00.123Z."
        norm = ResponseNormalizer.normalize_text(raw)
        self.assertNotIn("123e4567-e89b-12d3-a456-426614174000", norm)
        self.assertNotIn("2026-09-19T11:45:00.123Z", norm)
        self.assertIn("[UUID_NORMALIZED]", norm)
        self.assertIn("[DATE_NORMALIZED]", norm)

    def test_strips_csrf_and_viewstate_tokens(self):
        raw = '<form><input type="hidden" name="csrf_token" value="abc123xyz789SECRET" /><input type="hidden" name="__VIEWSTATE" value="/wEPDwUKLTcyMzM1MzIz" /></form>'
        norm = ResponseNormalizer.normalize_text(raw)
        self.assertNotIn("abc123xyz789SECRET", norm)
        self.assertIn("[CSRF_NORMALIZED]", norm)
        self.assertIn("[VIEWSTATE_NORMALIZED]", norm)

    def test_normalizes_volatile_json_keys(self):
        raw_json_1 = json.dumps({"status": "ok", "timestamp": "2026-09-19T11:00:00Z", "nonce": 982713, "data": [1, 2, 3]})
        raw_json_2 = json.dumps({"nonce": 111111, "data": [1, 2, 3], "status": "ok", "timestamp": "2026-09-19T11:00:05Z"})

        norm_1 = ResponseNormalizer.normalize_body(raw_json_1)
        norm_2 = ResponseNormalizer.normalize_body(raw_json_2)

        # After normalization, volatile fields are uniform and keys sorted deterministically
        self.assertEqual(norm_1, norm_2)

    def test_structural_diff_stability(self):
        body_1 = json.dumps({"items": ["apple", "banana"], "timestamp": 1600000000})
        body_2 = json.dumps({"items": ["apple", "banana"], "timestamp": 1600000010})

        diff = StructuralDiffEngine.compare(body_1, body_2)
        self.assertTrue(diff.is_identical)
        self.assertEqual(diff.instability_score, 0.0)

    def test_semantic_diff_record_suppression(self):
        true_body = json.dumps({"data": [{"id": 1, "name": "Admin"}, {"id": 2, "name": "User"}]})
        false_body = json.dumps({"data": []})

        shift = SemanticDiffEngine.evaluate_shift(true_body, false_body)
        self.assertTrue(shift.has_meaningful_shift)
        self.assertEqual(shift.shift_type, "record_suppression")
        self.assertIn("2 items", shift.summary)


if __name__ == "__main__":
    unittest.main()
