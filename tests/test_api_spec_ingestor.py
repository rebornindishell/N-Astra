import unittest
from core.api_spec_ingestor import APISpecIngestor


class TestAPISpecIngestor(unittest.TestCase):
    def setUp(self):
        self.sample_openapi = {
            "openapi": "3.0.0",
            "info": {"title": "Test API", "version": "1.0"},
            "paths": {
                "/users/{username}": {
                    "get": {
                        "summary": "Get user profile",
                        "parameters": [
                            {"name": "username", "in": "path", "required": True, "schema": {"type": "string"}},
                            {"name": "details", "in": "query", "schema": {"type": "boolean"}},
                        ],
                    },
                    "put": {
                        "summary": "Update user",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {"type": "string"},
                                            "age": {"type": "integer"},
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "/orders": {
                    "post": {
                        "summary": "Create order",
                        "parameters": [
                            {"name": "discount_code", "in": "query", "schema": {"type": "string"}}
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "item_id": {"type": "integer"},
                                            "quantity": {"type": "integer"}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        self.sample_postman = {
            "info": {
                "_postman_id": "12345",
                "name": "Sample Collection",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "item": [
                {
                    "name": "Get User",
                    "request": {
                        "method": "GET",
                        "url": "http://api.local/users?id=1"
                    }
                },
                {
                    "name": "Create Item",
                    "request": {
                        "method": "POST",
                        "url": {"raw": "http://api.local/items"},
                        "body": {
                            "mode": "raw",
                            "raw": '{"name": "Widget", "price": 9.99}'
                        }
                    }
                }
            ]
        }

    def test_openapi_endpoint_synthesis(self):
        endpoints = APISpecIngestor.extract_endpoints_from_openapi(
            self.sample_openapi,
            base_url="http://192.168.200.128:5000"
        )
        self.assertEqual(len(endpoints), 3)

        get_user = [e for e in endpoints if e["method"] == "GET" and "/users/" in e["url"]][0]
        self.assertEqual(get_user.get("raw_url", get_user["url"]), "http://192.168.200.128:5000/users/admin")
        self.assertEqual(len(get_user["query_params"]), 1)
        self.assertEqual(get_user["query_params"][0][0], "details")

        put_user = [e for e in endpoints if e["method"] == "PUT" and "/users/" in e["url"]][0]
        self.assertIsNotNone(put_user["body"])
        self.assertIn("email", put_user["body"])
        self.assertIn("age", put_user["body"])

    def test_postman_endpoint_synthesis(self):
        endpoints = APISpecIngestor.extract_endpoints_from_postman(
            self.sample_postman,
            base_url_override="http://target.local:8080"
        )
        self.assertEqual(len(endpoints), 2)
        urls = [e["url"] for e in endpoints]
        self.assertIn("http://target.local:8080/users", urls)
        self.assertIn("http://target.local:8080/items", urls)

        post_item = [e for e in endpoints if e["method"] == "POST"][0]
        self.assertIn("Widget", post_item["body"])
    def test_extract_spec_url_from_html(self):
        sample_swagger_html = """
        <!DOCTYPE html>
        <html>
        <head>
          <title>Swagger UI</title>
          <script>
            window.onload = function() {
              const ui = SwaggerUIBundle({
                url: "properties.json",
                dom_id: '#swagger-ui',
              });
            };
          </script>
        </head>
        </html>
        """
        extracted = APISpecIngestor._extract_spec_url_from_html(
            sample_swagger_html,
            source_url="http://demo.testfire.net/swagger/index.html"
        )
        self.assertEqual(extracted, "http://demo.testfire.net/swagger/properties.json")


if __name__ == "__main__":
    unittest.main()

