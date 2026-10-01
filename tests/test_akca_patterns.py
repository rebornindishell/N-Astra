"""
Unit tests for AKCA-inspired architectural patterns:
1. Session Healer (atomic pause & re-auth on session loss)
2. Differential Baseline Engine (volatile normalization & negative controls)
3. Second-Order Tracker (stored reflection verification)
"""

import unittest
from core.session_healer import SessionHealer, SessionLossDetector
from core.differential_engine import (
    DifferentialEngine,
    ResponseSnapshot,
    normalize_volatile_fields,
    hash_body,
)
from core.second_order_tracker import SecondOrderTracker
import tempfile
from pathlib import Path


class TestSessionHealer(unittest.TestCase):
    def test_session_loss_detection(self):
        # 1. HTTP 401
        lost, reason = SessionLossDetector.detect(401, {}, "")
        self.assertTrue(lost)
        self.assertEqual(reason, "http_401")

        # 2. Redirect to login
        lost, reason = SessionLossDetector.detect(302, {"Location": "/app/login.php"}, "")
        self.assertTrue(lost)
        self.assertEqual(reason, "login_redirect")

        # 3. JSON expiration notice
        lost, reason = SessionLossDetector.detect(403, {}, '{"error": "jwt expired"}')
        self.assertTrue(lost)
        self.assertEqual(reason, "token_expired")

        # 4. Normal 200 OK
        lost, _ = SessionLossDetector.detect(200, {}, "<html><body>Dashboard</body></html>")
        self.assertFalse(lost)

    def test_atomic_reauth(self):
        reauth_called = 0

        def mock_reauth():
            nonlocal reauth_called
            reauth_called += 1
            return {"Cookie": "PHPSESSID=healed_session_999"}

        healer = SessionHealer(
            initial_headers={"Cookie": "PHPSESSID=old_expired_session"},
            reauth_callback=mock_reauth,
        )

        # Trigger session loss
        healed = healer.handle_response_sync(
            status_code=302,
            headers={"Location": "/login.php"},
            body="",
            trigger_url="http://target/vulnerabilities/sqli/",
        )
        self.assertTrue(healed)
        self.assertEqual(reauth_called, 1)
        self.assertEqual(healer.get_headers().get("Cookie"), "PHPSESSID=healed_session_999")


class TestDifferentialEngine(unittest.TestCase):
    def test_volatile_normalization(self):
        body_with_noise = (
            '<html><body>'
            '<input type="hidden" name="user_token" value="abc123xyz789">'
            '<div id="time">2026-09-28T08:00:00Z</div>'
            '<div id="uuid">123e4567-e89b-12d3-a456-426614174000</div>'
            '<div id="content">User Profile: Alice</div>'
            '</body></html>'
        )
        normalized = normalize_volatile_fields(body_with_noise)
        self.assertIn('value="__CSRF_HIDDEN__"', normalized)
        self.assertIn("__TS__", normalized)
        self.assertIn("__UUID__", normalized)
        self.assertIn("User Profile: Alice", normalized)

    def test_negative_control_verification(self):
        # Baseline response
        baseline = ResponseSnapshot(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body>Found: 1 user (Alice)</body></html>",
        )

        # True condition probe (' OR 1=1 --) returns extra data (Bob, Charlie)
        true_probe = ResponseSnapshot(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body>Found: 3 users (Alice, Bob, Charlie)</body></html>",
        )

        # False condition probe (' AND 1=2 --) returns baseline structure (Alice)
        false_probe = ResponseSnapshot(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body>Found: 1 user (Alice)</body></html>",
        )

        verified, reason = DifferentialEngine.verify_negative_control(
            baseline, true_probe, false_probe
        )
        self.assertTrue(verified)
        self.assertEqual(reason, "differential_verified")

    def test_waf_suppression(self):
        baseline = ResponseSnapshot(200, {}, "Normal content")
        waf_probe = ResponseSnapshot(
            403,
            {"cf-ray": "123456789"},
            "<html><body>Attention Required! | Cloudflare</body></html>",
        )
        false_probe = ResponseSnapshot(200, {}, "Normal content")

        verified, reason = DifferentialEngine.verify_negative_control(
            baseline, waf_probe, false_probe
        )
        self.assertFalse(verified)
        self.assertIn("waf_block", reason)


class TestSecondOrderTracker(unittest.TestCase):
    def test_marker_lifecycle(self):
        db_path = Path("tests") / "test_second_order_scratch.db"
        if db_path.exists():
            try:
                db_path.unlink()
            except Exception:
                pass

        try:
            tracker = SecondOrderTracker(db_path=db_path)

            # Register marker from a form POST
            marker = tracker.register_marker(
                injection_endpoint="http://target/guestbook.php",
                parameter="comment",
                payload_template="<script>alert(1)</script>",
            )
            self.assertTrue(marker.startswith("SO_"))

            # Downstream GET response containing the stored marker
            downstream_html = f"<html><body>Comments: <div>Hello world! {marker}</div></body></html>"
            hits = tracker.scan_response_for_reflections(
                current_endpoint="http://target/view_comments.php",
                response_body=downstream_html,
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0].marker, marker)
            self.assertEqual(hits[0].injection_endpoint, "http://target/guestbook.php")
            self.assertEqual(hits[0].reflection_endpoint, "http://target/view_comments.php")
        finally:
            if db_path.exists():
                try:
                    db_path.unlink()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
