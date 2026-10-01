"""
Formal Unit Tests for Client-Side JavaScript AST Extractor and OpenAPI Normalizer
Verifies target-agnostic parsing of REST/GraphQL/WebSocket endpoints, true HTTP methods,
request body schemas, BOLA candidate detection, secret extraction, role flags, and OpenAPI 3.0 generation.
"""

import unittest
from core.js_ast_extractor import JSASTExtractor, SchemaNormalizer, ExtractedEndpoint


class TestJSASTExtractor(unittest.TestCase):
    def setUp(self):
        self.extractor = JSASTExtractor()

    def test_axios_post_with_body_extraction(self):
        code = """
        function submitFeedback(comment, rating) {
            axios.post('/api/feedbacks', {
                comment: comment,
                rating: 5,
                metadata: {
                    source: "web"
                }
            });
        }
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/app.js")
        self.assertTrue(len(result.endpoints) >= 1)
        ep = next(e for e in result.endpoints if e.path == "/api/feedbacks")
        self.assertEqual(ep.method, "POST")
        self.assertEqual(ep.category, "REST")
        self.assertIn("comment", ep.request_body)
        self.assertEqual(ep.request_body["rating"], 5)
        self.assertIsInstance(ep.request_body.get("metadata"), dict)

    def test_template_literal_and_bola_detection(self):
        code = """
        function getBasket(id) {
            return axios.get(`/rest/basket/${id}`);
        }
        function updateBasket(id, item) {
            return axios.put(`/rest/basket/${id}`, { itemId: item.id, quantity: 2 });
        }
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/basket.js")
        self.assertTrue(len(result.endpoints) >= 1)
        get_ep = next((e for e in result.endpoints if "basket" in e.path and e.method == "GET"), None)
        self.assertIsNotNone(get_ep)
        self.assertTrue(get_ep.is_bola_candidate)
        self.assertIn("{id}", get_ep.path)

        put_ep = next((e for e in result.endpoints if "basket" in e.path and e.method == "PUT"), None)
        self.assertIsNotNone(put_ep)
        self.assertTrue(put_ep.is_bola_candidate)
        self.assertIn("itemId", put_ep.request_body)

    def test_fetch_call_parsing(self):
        code = """
        fetch('/api/v1/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'user@example.com', password: 'secretpassword' })
        });
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/auth.js")
        login_ep = next((e for e in result.endpoints if "/login" in e.path), None)
        self.assertIsNotNone(login_ep)
        self.assertEqual(login_ep.method, "POST")
        self.assertIn("email", login_ep.request_body)
        self.assertIn("password", login_ep.request_body)

    def test_angular_route_extraction(self):
        code = """
        $stateProvider
            .state('administration', {
                url: '/administration',
                templateUrl: 'views/administration.html',
                controller: 'AdministrationController'
            })
            .state('scoreBoard', {
                url: '/score-board',
                templateUrl: 'views/scoreBoard.html',
                controller: 'ScoreBoardController'
            });
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/routes.js")
        admin_ep = next((e for e in result.endpoints if e.path == "/administration"), None)
        self.assertIsNotNone(admin_ep)
        self.assertEqual(admin_ep.category, "Angular Route")

    def test_modern_angular_and_react_routes(self):
        code = """
        const routes: Routes = [
            { path: 'basket', component: BasketComponent },
            { path: 'order-completion/:id', component: OrderCompletionComponent },
            { path: 'administration', component: AdministrationComponent }
        ];
        // Template navigation
        const template = `<a routerLink="/score-board">Score</a><button routerLink="['/contact']">Contact</button>`;
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/app-routing.module.js")
        paths = {e.path for e in result.endpoints}
        self.assertIn("/basket", paths)
        self.assertIn("/order-completion/{id}", paths)
        self.assertIn("/score-board", paths)
        self.assertIn("/contact", paths)

    def test_false_positive_exclusions(self):
        code = """
        var ns1 = "http://www.w3.org/1999/xhtml";
        var ns2 = "http://schemas.xmlsoap.org/soap/envelope/";
        var script = "/static/vendor.js";
        var img = "/assets/logo.png";
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/noise.js")
        for ep in result.endpoints:
            self.assertNotIn("w3.org", ep.path)
            self.assertNotIn("schemas.xmlsoap.org", ep.path)
            self.assertFalse(ep.path.endswith(".png"))

    def test_secret_and_role_flag_extraction(self):
        code = """
        const stripeKey = "pk_live_51A2B3C4D5E6F7G8H9I0J1K2L3M4N5O6P";
        localStorage.setItem('access_token', token);
        if (user.isAdmin() || hasRole('ADMIN')) {
            loadAdminPanel();
        }
        """
        result = self.extractor.parse_code(code, source_url="http://target.local/secrets.js")
        self.assertTrue(any(s.secret_type == "Stripe Key" for s in result.secrets))
        self.assertTrue(any(s.secret_type == "JWT Storage" for s in result.secrets))
        self.assertTrue(any("isAdmin" in f.snippet or "ADMIN" in f.name for f in result.flags))

    def test_openapi_3_schema_generation(self):
        endpoints = [
            ExtractedEndpoint(
                method="POST",
                path="/rest/user/login",
                source_url="http://target.local/main.js",
                parameters=[],
                request_body={"email": "<string>", "password": "<string>"},
                category="REST",
                is_bola_candidate=False,
            ),
            ExtractedEndpoint(
                method="GET",
                path="/rest/basket/{id}",
                source_url="http://target.local/main.js",
                parameters=["id"],
                category="REST",
                is_bola_candidate=True,
            ),
        ]
        openapi = SchemaNormalizer.to_openapi(endpoints, title="Test Target API")
        self.assertEqual(openapi["openapi"], "3.0.3")
        self.assertIn("/rest/user/login", openapi["paths"])
        self.assertIn("post", openapi["paths"]["/rest/user/login"])
        self.assertIn("requestBody", openapi["paths"]["/rest/user/login"]["post"])

        self.assertIn("/rest/basket/{id}", openapi["paths"])
        self.assertIn("get", openapi["paths"]["/rest/basket/{id}"])
        self.assertEqual(openapi["paths"]["/rest/basket/{id}"]["get"]["parameters"][0]["name"], "id")

    def test_api_spec_ingestor_synthesis(self):
        from core.api_spec_ingestor import APISpecIngestor
        js_code = """
        function placeOrder(orderData) {
            axios.post('/api/orders', {
                productId: orderData.id,
                quantity: 3
            });
        }
        """
        synthesized = APISpecIngestor.synthesize_from_js_content(js_code, "http://192.168.200.128:3000", source_url="http://192.168.200.128:3000/main.js")
        self.assertTrue(len(synthesized) >= 1)
        order_ep = next((e for e in synthesized if "/api/orders" in e["url"]), None)
        self.assertIsNotNone(order_ep)
        self.assertEqual(order_ep["method"], "POST")
        self.assertEqual(order_ep["url"], "http://192.168.200.128:3000/api/orders")


if __name__ == "__main__":
    unittest.main()
