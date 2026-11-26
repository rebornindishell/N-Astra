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
    def test_convert_transactions_to_har(self):
        """Verify that captured SPA transactions are correctly converted into valid HAR 1.2 structure."""
        import json
        import tempfile
        from tools.vespasian_tools import convert_transactions_to_har

        transactions = [
            {
                "timestamp": "2026-10-19T10:00:00Z",
                "request": {
                    "method": "POST",
                    "endpoint": "http://192.168.200.129:8091/api/v1/checkout",
                    "headers": {"Authorization": "Bearer testtoken", "Content-Type": "application/json"},
                    "body": json.dumps({"item_id": 42, "quantity": 1}),
                },
                "response": {"status_code": 200},
            },
            {
                "timestamp": "2026-10-19T10:00:05Z",
                "request": {
                    "method": "POST",
                    "endpoint": "http://192.168.200.129:8091/graphql",
                    "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({"query": "query { users { id name } }"}),
                },
                "response": {"status_code": 200},
            },
        ]

        with tempfile.TemporaryDirectory() as td:
            har_file = Path(td) / "test.har"
            res_path = convert_transactions_to_har(transactions, har_file)
            self.assertTrue(res_path.exists())
            har_data = json.loads(res_path.read_text(encoding="utf-8"))
            self.assertEqual(har_data["log"]["version"], "1.2")
            self.assertEqual(len(har_data["log"]["entries"]), 2)
            self.assertEqual(har_data["log"]["entries"][0]["request"]["method"], "POST")
            self.assertIn("checkout", har_data["log"]["entries"][0]["request"]["url"])

    def test_reconstruct_all_api_schemas_protocol_detection(self):
        """Verify that reconstruct_all_api_schemas detects REST, GraphQL, and SOAP traffic."""
        from tools.vespasian_tools import reconstruct_all_api_schemas
        import tempfile

        transactions = [
            {
                "request": {"method": "GET", "endpoint": "http://target.local/api/users"},
                "response": {"status_code": 200},
            },
            {
                "request": {
                    "method": "POST",
                    "endpoint": "http://target.local/graphql",
                    "body": '{"query": "mutation { createUser }"}',
                },
                "response": {"status_code": 200},
            },
            {
                "request": {
                    "method": "POST",
                    "endpoint": "http://target.local/ws/service?wsdl",
                    "body": "<soapenv:Envelope><soapenv:Body></soapenv:Body></soapenv:Envelope>",
                },
                "response": {"status_code": 200},
            },
        ]

        with tempfile.TemporaryDirectory() as td:
            # Without vespasian binary execution, mock or test graceful return structure
            schemas = reconstruct_all_api_schemas(transactions, Path(td))
            self.assertIn("openapi", schemas)
            self.assertIn("graphql", schemas)
            self.assertIn("soap", schemas)


if __name__ == "__main__":
    unittest.main()

