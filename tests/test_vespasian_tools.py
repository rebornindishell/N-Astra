import unittest
from pathlib import Path
from config import config
from tools.vespasian_tools import import_capture_to_json, generate_api_specification


class TestVespasianTools(unittest.TestCase):

    def test_vespasian_binary_exists(self):
        """Verify that the vespasian binary was discovered by config."""
        self.assertTrue(Path(config.vespasian_path).exists(), f"Vespasian binary not found at {config.vespasian_path}")

    def test_import_nonexistent_file_returns_false(self):
        """Verify that importing a nonexistent file fails gracefully without crashing."""
        result = import_capture_to_json("nonexistent_file.har", "output_capture.json")
        self.assertFalse(result)

    def test_generate_nonexistent_file_returns_none(self):
        """Verify that generating a spec from a nonexistent capture file returns None."""
        result = generate_api_specification("nonexistent_capture.json", "output_spec.json")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
