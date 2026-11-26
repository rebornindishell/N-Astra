"""
Deterministic Unit Tests for APISpecIngestor (DARPA SHERPA Pattern).
Strictly adheres to AGENTS.md Invariant 5:
- Zero external network calls.
- Deterministic synthetic OpenAPI & GraphQL schemas.
"""

import unittest
from core.logic_auditor.api_spec_ingestor import APISpecIngestor


class TestAPISpecIngestor(unittest.TestCase):

    def test_parse_openapi_3_spec(self):
        """Verifies ingestion of OpenAPI 3.0 paths, parameters, and JSON request bodies."""
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "http://api.target.local/v4"}],
            "paths": {
                "/users/{userId}": {
                    "parameters": [
                        {"name": "userId", "in": "path", "required": True, "schema": {"type": "integer", "default": 42}}
                    ],
                    "get": {
                        "summary": "Get User Profile",
                        "operationId": "getUserProfile",
                        "parameters": [
                            {"name": "includeDetails", "in": "query", "schema": {"type": "boolean", "default": True}}
                        ]
                    },
                    "put": {
                        "summary": "Update User Profile",
                        "operationId": "updateUserProfile",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "email": {"type": "string", "format": "email"},
                                            "role": {"type": "string", "enum": ["user", "admin"]}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        envelopes = APISpecIngestor.parse_openapi_spec(spec, "http://api.target.local")
        self.assertEqual(len(envelopes), 2)

        # GET envelope
        get_env = next(e for e in envelopes if e.request["method"] == "GET")
        self.assertEqual(get_env.request["url"], "http://api.target.local/v4/users/42")
        self.assertEqual(get_env.request["query_params"], {"includeDetails": "True"})
        self.assertEqual(get_env.semantic_variables["userId"], "numeric_metric")
        self.assertEqual(get_env.priority_score, 68.0)

        # PUT envelope
        put_env = next(e for e in envelopes if e.request["method"] == "PUT")
        self.assertEqual(put_env.request["method"], "PUT")
        self.assertEqual(put_env.request["headers"]["Content-Type"], "application/json")
        self.assertIn("auditor@test.local", put_env.request["raw_body"])
        self.assertEqual(put_env.priority_score, 80.0)

    def test_parse_swagger_2_spec(self):
        """Verifies backward compatibility with Swagger 2.0 definitions."""
        spec = {
            "swagger": "2.0",
            "basePath": "/api/v2",
            "paths": {
                "/orders": {
                    "post": {
                        "summary": "Place Order",
                        "parameters": [
                            {"name": "order_id", "in": "formData", "type": "string", "format": "uuid"},
                            {"name": "amount", "in": "formData", "type": "integer", "default": 100}
                        ]
                    }
                }
            }
        }

        envelopes = APISpecIngestor.parse_openapi_spec(spec, "http://store.local")
        self.assertEqual(len(envelopes), 1)
        post_env = envelopes[0]
        self.assertEqual(post_env.request["method"], "POST")
        self.assertEqual(post_env.request["path"], "/api/v2/orders")
        self.assertEqual(post_env.request["body_params"]["amount"], 100)
        self.assertEqual(post_env.priority_score, 80.0)

    def test_parse_graphql_schema(self):
        """Verifies ingestion of GraphQL queries and mutations from introspection schema."""
        gql_schema = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "types": [
                        {
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "user",
                                    "args": [{"name": "id", "type": {"name": "ID"}}]
                                }
                            ]
                        },
                        {
                            "name": "Mutation",
                            "fields": [
                                {
                                    "name": "transferFunds",
                                    "args": [
                                        {"name": "recipient", "type": {"name": "String"}},
                                        {"name": "amount", "type": {"name": "Int"}}
                                    ]
                                }
                            ]
                        }
                    ]
                }
            }
        }

        envelopes = APISpecIngestor.parse_graphql_schema(gql_schema, "http://api.local/graphql")
        self.assertEqual(len(envelopes), 2)

        # Query
        q_env = next(e for e in envelopes if "user" in e.request["raw_body"])
        self.assertEqual(q_env.priority_score, 65.0)
        self.assertIn('"operationName": "user"', q_env.request["raw_body"])

        # Mutation
        m_env = next(e for e in envelopes if "transferFunds" in e.request["raw_body"])
        self.assertEqual(m_env.priority_score, 82.0)
        self.assertIn('"operationName": "transferFunds"', m_env.request["raw_body"])

    def test_load_spec_wordlist(self):
        """Verifies dynamic wordlist loading from data/api_spec_paths.txt without hardcoded tuples."""
        paths = APISpecIngestor.load_spec_wordlist()
        self.assertGreater(len(paths), 20)
        self.assertIn("/openapi.json", paths)
        self.assertIn("/api/swagger.json", paths)

    def test_extract_spec_pointers_from_wire(self):
        """Verifies passive extraction of API spec URLs from Link headers, HTML, and JS bundles."""
        headers = {"Link": '<https://api.example.com/v3/openapi.json>; rel="service-desc"'}
        body = """
        <html>
            <head>
                <link rel="swagger" href="/docs/swagger.yaml">
                <script>const ui = SwaggerUIBundle({url: "/swagger/v1/swagger.json"});</script>
            </head>
        </html>
        """
        urls = APISpecIngestor.extract_spec_pointers_from_wire(body, headers, "https://api.example.com/app")
        self.assertIn("https://api.example.com/v3/openapi.json", urls)
        self.assertIn("https://api.example.com/docs/swagger.yaml", urls)
        self.assertIn("https://api.example.com/swagger/v1/swagger.json", urls)

    def test_ingest_from_file_greybox(self):
        """Verifies direct Greybox ingestion of local spec file."""
        import tempfile
        import json
        spec_content = {
            "openapi": "3.0.0",
            "paths": {
                "/health": {
                    "get": {"summary": "Health check"}
                }
            }
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(spec_content, tf)
            tf_path = tf.name

        envelopes = APISpecIngestor.ingest_from_file_or_url(tf_path, "http://api.local")
        self.assertEqual(len(envelopes), 1)
        self.assertEqual(envelopes[0].request["path"], "/health")

    def test_graphql_fallback_on_get_failure(self):
        """Verifies that an HTTP 400 on GET for a GraphQL spec URL retries via POST introspection."""
        from unittest.mock import patch, MagicMock
        import urllib.error

        sample_gql_schema = {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {
                        "name": "Query",
                        "fields": [{"name": "systemStatus", "args": [], "type": {"name": "String"}}]
                    }
                ]
            }
        }

        with patch.object(APISpecIngestor, "fetch_graphql_introspection", return_value=sample_gql_schema) as mock_fetch:
            with patch("urllib.request.urlopen", side_effect=urllib.error.HTTPError("http://api.local/graphql", 400, "Bad Request", {}, None)):
                envelopes = APISpecIngestor.ingest_from_file_or_url("http://api.local/graphql", "http://api.local")
                self.assertEqual(len(envelopes), 1)
                self.assertIn("systemStatus", envelopes[0].request["raw_body"])
                mock_fetch.assert_called_once_with("http://api.local/graphql")

    def test_parse_postman_collection_ingestion(self):
        """Verifies ingestion of Postman Collection v2.1 specs with path cleaning and normalization."""
        spec = {
            "info": {
                "name": "Test Collection",
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "item": [
                {
                    "name": "Register User",
                    "request": {
                        "method": "POST",
                        "url": {
                            "raw": "http://localhost:5000/api/v1/users",
                            "path": ["localhost:5000", "api", "v1", "users"]
                        },
                        "body": {
                            "mode": "raw",
                            "raw": '{"username": "admin", "password": "secret"}'
                        }
                    }
                },
                {
                    "name": "Get Profile",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": "{{baseUrl}}/api/v1/profile?id=123",
                            "path": ["api", "v1", "profile"],
                            "query": [{"key": "id", "value": "123"}]
                        }
                    }
                }
            ]
        }
        envelopes = APISpecIngestor.parse_postman_collection(spec, "http://api.target.local:5005")
        self.assertEqual(len(envelopes), 2)

        # First envelope (POST /api/v1/users anchored to base URL, host:port segment stripped)
        post_env = envelopes[0]
        self.assertEqual(post_env.request["method"], "POST")
        self.assertEqual(post_env.request["url"], "http://api.target.local:5005/api/v1/users")
        self.assertEqual(post_env.request["path"], "/api/v1/users")
        self.assertEqual(post_env.request["body_params"], {"username": "admin", "password": "secret"})

        # Second envelope (GET /api/v1/profile with query parameters preserved)
        get_env = envelopes[1]
        self.assertEqual(get_env.request["method"], "GET")
        self.assertEqual(get_env.request["url"], "http://api.target.local:5005/api/v1/profile?id=123")
        self.assertEqual(get_env.request["path"], "/api/v1/profile")
        self.assertIn("id", get_env.request["query_params"])


if __name__ == "__main__":
    unittest.main()

