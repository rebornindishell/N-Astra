"""
Unit tests for agents/file_upload_xxe_agent.py.
Verifies file upload probing, XXE injection vectors, and agent initialization.
"""

import unittest
from unittest.mock import MagicMock

from agents.file_upload_xxe_agent import (
    FileUploadXXEInvestigator,
    create_file_upload_xxe_agent,
)
from core.burp_adapter import NormalizedResponse


class TestFileUploadXXEAgent(unittest.TestCase):

    def test_file_upload_svg_xxe_detection(self):
        mock_mcp = MagicMock()
        mock_resp = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        )
        mock_mcp.send_normalized_request.return_value = mock_resp
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = FileUploadXXEInvestigator(mcp_client=mock_mcp)
        findings = investigator.test_file_upload("http://target.local/upload")

        self.assertTrue(len(findings) >= 1)
        xxe_f = next((f for f in findings if f["category"] == "XXE_VIA_FILE_UPLOAD"), None)
        self.assertIsNotNone(xxe_f)
        self.assertEqual(xxe_f["severity"], "CRITICAL")
        self.assertTrue(mock_mcp.create_annotated_repeater_tab.called)

    def test_xml_xxe_injection_detection(self):
        mock_mcp = MagicMock()
        mock_resp = NormalizedResponse(
            status_code=200,
            headers={"Content-Type": "application/xml"},
            body="<response><result>root:x:0:0:root:/root:/bin/bash</result></response>",
        )
        mock_mcp.send_normalized_request.return_value = mock_resp
        mock_mcp.generate_collaborator_context.return_value = None
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = FileUploadXXEInvestigator(mcp_client=mock_mcp)
        findings = investigator.test_xxe("http://target.local/api/xml")

        self.assertTrue(len(findings) >= 1)
        xxe_f = next((f for f in findings if f["category"] == "XXE_INJECTION"), None)
        self.assertIsNotNone(xxe_f)
        self.assertEqual(xxe_f["severity"], "CRITICAL")

    def test_executable_file_upload_verification(self):
        """Test detection and verification of PHP file upload across candidate/crawled directories."""
        mock_mcp = MagicMock()

        def mock_send(req, timeout=5):
            if req.method == "POST":
                return NormalizedResponse(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    body='{"message": "File successfully uploaded"}',
                )
            elif req.method == "GET" and req.url.endswith(".php"):
                # Simulates server executing the PHP canary
                return NormalizedResponse(
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body="Output: AI_SEC_CANARY_2026",
                )
            return NormalizedResponse(status_code=404, headers={}, body="Not Found")

        mock_mcp.send_normalized_request.side_effect = mock_send
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = FileUploadXXEInvestigator(mcp_client=mock_mcp)
        crawled_dirs = ["http://target.local/app", "http://target.local/uploads"]
        findings = investigator.test_file_upload(
            "http://target.local/upload",
            crawled_directories=crawled_dirs,
        )

        php_finding = next((f for f in findings if "PHP" in f.get("category", "")), None)
        self.assertIsNotNone(php_finding)
        self.assertEqual(php_finding["severity"], "CRITICAL")
        self.assertIn("AI_SEC_CANARY_2026", php_finding["evidence"])
        self.assertTrue(php_finding["file_url"].endswith(".php"))

    def test_analyze_upload_response_rejection_and_success(self):
        # 1. Rejection test cases
        err_cases = [
            (200, {}, "Error: File extension is not allowed!"),
            (200, {}, "Your file was not uploaded. Only JPEG and PNG images are allowed."),
            (403, {}, "Forbidden file format detected"),
            (500, {}, "Upload failed: dangerous file rejected"),
        ]
        for sc, hdrs, body in err_cases:
            accepted, reason = FileUploadXXEInvestigator.analyze_upload_response(sc, hdrs, body, "shell.php")
            self.assertFalse(accepted, f"Expected rejection for: {body}")
            self.assertIn("rejected", reason.lower())

        # 2. Success test cases
        succ_cases = [
            (200, {}, "File has been uploaded successfully!"),
            (200, {}, '{"status": "ok", "url": "/media/uploads/test.png"}'),
            (302, {"Location": "/files/view?id=42"}, ""),
            (200, {}, "Your profile picture was successfully saved."),
            (200, {}, "<html><body>Upload ok: shell.php</body></html>"),
        ]
        for sc, hdrs, body in succ_cases:
            accepted, reason = FileUploadXXEInvestigator.analyze_upload_response(sc, hdrs, body, "shell.php")
            self.assertTrue(accepted, f"Expected acceptance for: {body}")

    def test_filter_bypass_with_magic_bytes_and_mime_mutation(self):
        """Test that when standard upload is rejected, magic byte + MIME spoofing bypasses filter."""
        mock_mcp = MagicMock()

        def mock_send(req, timeout=5):
            if req.method == "POST":
                # Standard extension or non-image MIME is rejected
                if "application/x-php" in req.headers.get("Content-Type", "") or "GIF89a" not in req.body_raw:
                    return NormalizedResponse(
                        status_code=200,
                        headers={"Content-Type": "text/html"},
                        body="Error: File extension not allowed. Only valid images allowed.",
                    )
                # Magic bytes GIF + image/gif MIME accepted!
                return NormalizedResponse(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    body='{"message": "File successfully uploaded", "path": "/uploads/valid.php"}',
                )
            elif req.method == "GET" and ".php" in req.url:
                # Simulates server executing the PHP canary
                return NormalizedResponse(
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body="Evaluated: AI_SEC_CANARY_2026",
                )
            return NormalizedResponse(status_code=404, headers={}, body="Not Found")

        mock_mcp.send_normalized_request.side_effect = mock_send
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = FileUploadXXEInvestigator(mcp_client=mock_mcp)
        findings = investigator.test_file_upload(
            "http://target.local/upload",
            crawled_directories=["http://target.local/uploads"],
        )

        bypass_f = next((f for f in findings if f.get("status") == "CONFIRMED" and "PHP" in f.get("category", "")), None)
        self.assertIsNotNone(bypass_f)
        self.assertEqual(bypass_f["severity"], "CRITICAL")
        self.assertEqual(bypass_f["strategy"], "MAGIC_BYTES_GIF")
        self.assertIn("AI_SEC_CANARY_2026", bypass_f["evidence"])

    def test_tentative_finding_when_get_probe_not_found(self):
        """Test that an accepted upload is marked as a SUSPECTED finding even if candidate GET probe returns 404."""
        mock_mcp = MagicMock()

        def mock_send(req, timeout=5):
            if req.method == "POST":
                # Server confirms upload, but stores it in an unguessable private directory
                return NormalizedResponse(
                    status_code=200,
                    headers={"Content-Type": "application/json"},
                    body='{"status": "success", "message": "File uploaded successfully"}',
                )
            # All candidate GET probes return 404
            return NormalizedResponse(status_code=404, headers={}, body="Not Found")

        mock_mcp.send_normalized_request.side_effect = mock_send
        mock_mcp.create_annotated_repeater_tab.return_value = True

        investigator = FileUploadXXEInvestigator(mcp_client=mock_mcp)
        findings = investigator.test_file_upload("http://target.local/upload")

        tentative_f = next((f for f in findings if f.get("status") == "SUSPECTED"), None)
        self.assertIsNotNone(tentative_f)
        self.assertEqual(tentative_f["severity"], "HIGH")
        self.assertIn("POTENTIAL_FILE_UPLOAD_ACCEPTED", tentative_f["category"])
        self.assertIn("Server response indicated successful upload", tentative_f["evidence"])

    def test_agent_creation(self):
        mock_client = MagicMock()
        agent = create_file_upload_xxe_agent(mock_client)
        self.assertEqual(agent.name, "FileUploadXXEAgent")
        self.assertIsNotNone(agent)


if __name__ == "__main__":
    unittest.main()
