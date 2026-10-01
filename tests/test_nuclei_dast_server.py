import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

from core.nuclei_dast_server import NucleiDASTServerManager


class TestNucleiDASTServer(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.report_path = Path(self.tmp_dir.name) / "dast_report.json"
        self.mgr = NucleiDASTServerManager(
            host="127.0.0.1",
            port=9055,
            token="test-token",
            report_path=self.report_path,
        )

    def tearDown(self):
        self.mgr.stop()
        self.tmp_dir.cleanup()

    @patch.object(NucleiDASTServerManager, "is_listening", side_effect=[False, True, True])
    @patch("subprocess.Popen")
    def test_start_and_stop_daemon(self, mock_popen, mock_listening):
        mock_proc = MagicMock()
        mock_proc.poll.return_value = None
        mock_popen.return_value = mock_proc

        started = self.mgr.start(timeout_sec=1)
        self.assertTrue(started)
        self.assertTrue(self.mgr.is_running())

        # Stop
        self.mgr.stop()
        mock_proc.terminate.assert_called_once()

    def test_report_ingestion_jsonl(self):
        sample_finding = {
            "template-id": "dast-sqli-error",
            "info": {"name": "SQL Injection Detected", "severity": "critical"},
            "matched-at": "http://127.0.0.1:8000/test.php?id=1",
        }
        with open(self.report_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(sample_finding) + "\n")

        findings = self.mgr.get_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["template-id"], "dast-sqli-error")

    def test_report_ingestion_empty(self):
        findings = self.mgr.get_findings()
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
