import unittest
from core.bola_engine import DualRoleAuthEngine


class TestDualRoleAuthEngine(unittest.TestCase):
    def setUp(self):
        self.engine = DualRoleAuthEngine(
            base_url="http://api.example.com",
            user1_auth={"Authorization": "Bearer token_user1"},
            user2_auth={"Authorization": "Bearer token_user2"},
            user1_name="alice",
            user2_name="bob",
        )

    def test_object_endpoint_extraction(self):
        sample_endpoints = [
            "http://api.example.com/users/v1/alice",
            "http://api.example.com/rest/basket/42",
            "http://api.example.com/api/orders/999",
            "http://api.example.com/api/projects/550e8400-e29b-41d4-a716-446655440000",
            "http://api.example.com/view?doc_id=123",
            "http://api.example.com/login",
            "http://api.example.com/register",
        ]
        extracted = self.engine._extract_object_endpoints(sample_endpoints)
        extracted_urls = [x["base_url"] for x in extracted]

        self.assertIn("http://api.example.com/users/v1/alice", extracted_urls)
        self.assertIn("http://api.example.com/rest/basket/42", extracted_urls)
        self.assertIn("http://api.example.com/api/orders/999", extracted_urls)
        self.assertIn("http://api.example.com/api/projects/550e8400-e29b-41d4-a716-446655440000", extracted_urls)
        self.assertIn("http://api.example.com/view", extracted_urls)
        self.assertNotIn("http://api.example.com/login", extracted_urls)

    def test_admin_endpoint_extraction(self):
        sample_endpoints = [
            "http://api.example.com/users/v1/_debug",
            "http://api.example.com/api/admin/settings",
            "http://api.example.com/manage/users",
            "http://api.example.com/products/view",
        ]
        admin_routes = self.engine._extract_admin_endpoints(sample_endpoints)
        self.assertIn("http://api.example.com/users/v1/_debug", admin_routes)
        self.assertIn("http://api.example.com/api/admin/settings", admin_routes)
        self.assertIn("http://api.example.com/manage/users", admin_routes)
        self.assertNotIn("http://api.example.com/products/view", admin_routes)

    def test_auth_error_filtering(self):
        err_msg = '{"status": "error", "message": "Unauthorized access denied"}'
        valid_msg = '{"user": "alice", "email": "alice@example.com", "balance": 500}'
        self.assertTrue(self.engine._is_auth_error_message(err_msg))
        self.assertFalse(self.engine._is_auth_error_message(valid_msg))

    def test_semantic_body_leak_check(self):
        owner_body = '{"id": 1, "basket": [{"product": "Apple Juice", "price": 2.5}]}'
        attacker_body = '{"id": 1, "basket": [{"product": "Apple Juice", "price": 2.5}]}'
        denied_body = '{"error": "Access Denied"}'

        self.assertTrue(self.engine._bodies_leak_same_object(owner_body, attacker_body))
        self.assertFalse(self.engine._bodies_leak_same_object(owner_body, denied_body))


if __name__ == "__main__":
    unittest.main()
