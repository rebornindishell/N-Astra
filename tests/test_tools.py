import json
import unittest
from unittest.mock import patch, MagicMock

from models.domain import validate_domain, SubdomainDiscoveryResult
from models.asset import Asset, LiveURLResult
from models.observation import (
    SubdomainObservation,
    HTTPObservation,
    DNSObservation,
    PortObservation,
    TechnologyObservation,
    EndpointObservation,
)
from correlation.asset_correlator import AssetCorrelator
from llm.ollama_client import LocalOllamaChatClient

from tools.subdomain_tools import discover_subdomains_raw
from tools.http_tools import discover_live_urls_raw
from tools.dns_tools import discover_dns_raw
from tools.port_tools import discover_ports_raw
from tools.nuclei_tools import detect_technologies_raw
from tools.crawl_tools import crawl_endpoints_raw

from services.command_runner import CommandResult, run_command_safe
from services.inventory_store import InventoryStore
from pathlib import Path
import tempfile


class TestV2Architecture(unittest.TestCase):

    def test_domain_validation(self):
        self.assertEqual(validate_domain("example.com"), "example.com")
        self.assertEqual(validate_domain("  HTTPS://API.EXAMPLE.COM/path "), "api.example.com")
        with self.assertRaises(ValueError):
            validate_domain("invalid_domain_name!!")
        with self.assertRaises(ValueError):
            validate_domain("")

    def test_ollama_client_tool_conversion(self):
        client = LocalOllamaChatClient(host="http://localhost:11434", model="qwen3:8b")
        tool_spec = {
            "name": "sample_tool",
            "description": "Sample test tool",
            "parameters": {"type": "object", "properties": {"input": {"type": "string"}}},
        }
        converted = client._convert_tools([tool_spec])
        self.assertEqual(len(converted), 1)
        self.assertEqual(converted[0]["function"]["name"], "sample_tool")

    def test_asset_correlator(self):
        correlator = AssetCorrelator(root_domain="example.com")
        
        # Add subdomain obs
        correlator.add_subdomain_observations([
            SubdomainObservation(run_id="run_1", source_tool="subfinder", target="example.com", hostname="api.example.com", root_domain="example.com")
        ])
        
        # Add http obs
        correlator.add_http_observations([
            HTTPObservation(run_id="run_1", source_tool="httpx", target="api.example.com", host="api.example.com", url="https://api.example.com", status_code=200, ip_addresses=["1.2.3.4"], technologies=["Nginx"])
        ])

        # Add port obs
        correlator.add_port_observations([
            PortObservation(run_id="run_1", source_tool="naabu", target="api.example.com", host="api.example.com", ip="1.2.3.4", port=443)
        ])

        assets = correlator.get_canonical_assets()
        self.assertEqual(len(assets), 1)
        asset = assets[0]
        self.assertEqual(asset.hostname, "api.example.com")
        self.assertEqual(asset.ips, ["1.2.3.4"])
        self.assertEqual(asset.ports, [443])
        self.assertIn("Nginx", asset.technologies)
        self.assertIn("subfinder", asset.sources)
        self.assertIn("httpx", asset.sources)
        self.assertIn("naabu", asset.sources)

    @patch("tools.subdomain_tools.run_command_safe")
    def test_subfinder_tool_parsing(self, mock_run):
        mock_run.return_value = CommandResult(
            command=["subfinder"],
            exit_code=0,
            stdout="api.example.com\nmail.example.com\n",
            stderr="",
            duration_seconds=1.0,
        )

        res = discover_subdomains_raw("example.com")
        self.assertEqual(res.count, 2)
        self.assertEqual(res.get_hostnames(), ["api.example.com", "mail.example.com"])
        self.assertIn("-all", mock_run.call_args[0][0])

    @patch("tools.http_tools.run_command_safe")
    def test_httpx_tool_parsing(self, mock_run):
        jsonl_output = (
            '{"host":"api.example.com","url":"https://api.example.com","status_code":200,"title":"API","webserver":"nginx","host_ip":"1.2.3.4"}\n'
        )
        mock_run.return_value = CommandResult(
            command=["httpx"],
            exit_code=0,
            stdout=jsonl_output,
            stderr="",
            duration_seconds=1.5,
        )

        res = discover_live_urls_raw(["api.example.com"], root_domain="example.com")
        self.assertEqual(res.total_live_assets, 1)
        self.assertEqual(res.assets[0].hostname, "api.example.com")

    def test_inventory_serialization(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            store = InventoryStore(base_output_dir=tmp_path)
            asset = Asset(
                asset_id="asset_example.com_api.example.com",
                root_domain="example.com",
                hostname="api.example.com",
                urls=["https://api.example.com"],
                ips=["1.2.3.4"],
                ports=[443],
                technologies=["React"],
                sources=["subfinder", "httpx"],
            )
            live_res = LiveURLResult(
                root_domain="example.com",
                total_subdomains_scanned=1,
                total_live_assets=1,
                assets=[asset],
            )

            output_file = store.save_inventory("example.com", live_res, subdomains_count=1)
            self.assertTrue(output_file.exists())

            with open(output_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                self.assertEqual(len(data), 1)
                self.assertEqual(data[0]["hostname"], "api.example.com")


    @patch("tools.crawl_tools.run_command_safe")
    def test_katana_proxy_support(self, mock_run):
        mock_run.return_value = CommandResult(
            command=["katana"],
            exit_code=0,
            stdout='{"request":{"endpoint":"https://api.example.com/v1/users","source":"https://api.example.com"},"response":{"status_code":200}}\n',
            stderr="",
            duration_seconds=1.0,
        )

        res = crawl_endpoints_raw(["https://api.example.com"], root_domain="example.com", proxy="127.0.0.1:8080")
        self.assertEqual(len(res.endpoints), 1)
        # Verify Katana was invoked with -proxy http://127.0.0.1:8080
        called_cmd = mock_run.call_args[0][0]
        self.assertIn("-proxy", called_cmd)
        self.assertIn("http://127.0.0.1:8080", called_cmd)


if __name__ == "__main__":
    unittest.main()
