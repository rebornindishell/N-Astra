"""
Dual-Context Multi-Role Access Control Auditing Engine (BOLA / BFLA Matrix)
Implements true dual-session differential authorization analysis to detect:
- OWASP API1:2023 Broken Object Level Authorization (BOLA / IDOR)
- OWASP API5:2023 Broken Function Level Authorization (BFLA / Privilege Escalation)
- OWASP API3:2023 Broken Object Property Level Authorization
"""

import json
import logging
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("ai_asset_discovery.core.bola_engine")


class DualRoleAuthEngine:
    """
    Automated dual-session matrix engine.
    Audits object-level and function-level authorization boundaries across REST,
    GraphQL, and dynamic web endpoints by diffing responses across distinct identities.
    """

    SENSITIVE_OBJECT_PATTERNS = [
        # Numeric REST object IDs across any entity collection (e.g. /resource/1, /orders/102, /api/item/5)
        re.compile(r"/[a-zA-Z0-9_\-\.]+/([0-9]{1,16})(?:/|$)", re.I),
        # UUIDs (e.g. /api/v1/projects/550e8400-e29b-41d4-a716-446655440000)
        re.compile(r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)", re.I),
        # Usernames, Tenant slugs, and identity routes (e.g. /users/alice, /profile/bob, /tenants/corp-123)
        re.compile(r"/(?:users?/v1|users?|profiles?|tenants?|accounts?|members?)/([a-zA-Z0-9_\-\.]+)(?:/|$)", re.I),
    ]

    CLIENT_TEMPLATE_PATTERN = re.compile(
        r"(\{\{.*?\}\}|\$\{.*?\}|\[\[.*?\]\]|<%.*?%>|<#.*?#>|%7B%7B.*?%7D%7D|%24%7B.*?%7D)",
        re.IGNORECASE,
    )

    def __init__(
        self,
        base_url: str,
        user1_auth: Optional[Dict[str, str]] = None,
        user2_auth: Optional[Dict[str, str]] = None,
        user1_name: str = "user1",
        user2_name: str = "user2",
        timeout: int = 5,
    ):
        p = urllib.parse.urlparse(base_url)
        self.base_url = f"{p.scheme}://{p.netloc}"
        self.user1_auth = dict(user1_auth or {})
        self.user2_auth = dict(user2_auth or {})
        self.user1_name = user1_name
        self.user2_name = user2_name
        self.timeout = timeout
        self.findings: List[Dict[str, Any]] = []
        self.seen_vulns: Set[Tuple[str, str]] = set()
        self._baseline_status = 0
        self._baseline_len = 0
        self._baseline_body = ""
        self._consecutive_failures = 0
        self.MAX_CONSECUTIVE_FAILURES = 6

    def audit_endpoints(
        self,
        endpoints: List[str],
        auto_provision: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        Execute full dual-role access control matrix across candidate endpoints.
        If user2_auth is missing and auto_provision=True, autonomously registers
        a second tenant user to perform true cross-account authorization diffing.
        """
        if (not self.user2_auth or not self.user1_auth) and auto_provision:
            self._auto_provision_second_tenant(endpoints=endpoints)

        logger.info(
            f"[BOLA Engine] Auditing {len(endpoints)} endpoints with Dual-Role Matrix: "
            f"User1={'[AUTH]' if self.user1_auth else '[ANON]'} ({self.user1_name}) vs "
            f"User2={'[AUTH]' if self.user2_auth else '[ANON]'} ({self.user2_name})"
        )

        # Establish baseline response from base_url to detect catch-all / soft-404
        try:
            b_status, b_body, _ = self._send_request(self.base_url)
            self._baseline_status = b_status
            self._baseline_len = len(b_body)
            self._baseline_body = b_body
        except Exception:
            pass

        candidate_objects = self._extract_object_endpoints(endpoints)
        admin_routes = self._extract_admin_endpoints(endpoints)

        # 1. Audit Horizontal Authorization (BOLA / IDOR)
        for obj in candidate_objects:
            if self._consecutive_failures >= self.MAX_CONSECUTIVE_FAILURES:
                logger.warning(f"[BOLA Engine] Target at {self.base_url} is unresponsive ({self._consecutive_failures} consecutive network failures). Aborting BOLA object audit.")
                break
            self._audit_bola_target(obj)

        # 2. Audit Vertical Authorization (BFLA / Privilege Escalation)
        for adm in admin_routes:
            if self._consecutive_failures >= self.MAX_CONSECUTIVE_FAILURES:
                logger.warning(f"[BOLA Engine] Target at {self.base_url} is unresponsive ({self._consecutive_failures} consecutive network failures). Aborting BFLA admin audit.")
                break
            self._audit_bfla_target(adm)

        return list(self.findings)

    def _auto_provision_second_tenant(self, endpoints: Optional[List[str]] = None):
        """Autonomously register tenant accounts if API registration is supported."""
        try:
            from core.api_auth_engine import APIAuthEngine
            engine = APIAuthEngine(self.base_url)

            # If User 1 is unauthenticated / anonymous, provision dual accounts
            if not self.user1_auth:
                user_a, user_b = engine.provision_dual_accounts(discovered_endpoints=endpoints)
                if user_a and user_a.get("auth_headers"):
                    self.user1_auth = user_a["auth_headers"]
                    self.user1_name = user_a.get("username", "tenant_a")
                    logger.info(f"[BOLA Engine] Autonomously provisioned Tenant 1: '{self.user1_name}'")
                if user_b and user_b.get("auth_headers"):
                    self.user2_auth = user_b["auth_headers"]
                    self.user2_name = user_b.get("username", "tenant_b")
                    logger.info(f"[BOLA Engine] Autonomously provisioned Tenant 2: '{self.user2_name}'")
            elif not self.user2_auth:
                res = engine.provision_account(discovered_endpoints=endpoints)
                if res and res.get("auth_headers"):
                    self.user2_auth = res["auth_headers"]
                    if res.get("username"):
                        self.user2_name = res["username"]
                    logger.info(f"[BOLA Engine] Autonomously provisioned Tenant 2 credentials: '{self.user2_name}'")
        except Exception as exc:
            logger.debug(f"[BOLA Engine] Tenant auto-provisioning note: {exc}")

    def _extract_object_endpoints(self, endpoints: List[str]) -> List[Dict[str, Any]]:
        """Identify endpoints containing object identifiers, entity keys, or user paths."""
        results = []
        seen = set()

        # If tenant identity was provisioned, inject candidate object endpoints for that tenant
        if self.user1_name:
            for cand_pfx in ("/users/v1/", "/api/v1/users/", "/api/users/", "/users/"):
                cand_u = f"{self.base_url}{cand_pfx}{self.user1_name}"
                if cand_u not in seen:
                    if any(cand_pfx in ep for ep in endpoints):
                        seen.add(cand_u)
                        results.append({
                            "url": cand_u,
                            "base_url": cand_u,
                            "object_id": self.user1_name,
                            "pattern": "auto_provisioned_tenant",
                        })

        for u in endpoints:
            clean_u = u.split("?")[0]
            if clean_u in seen:
                continue

            if self.CLIENT_TEMPLATE_PATTERN.search(clean_u):
                continue

            clean_path = urllib.parse.urlparse(clean_u).path.lower()
            # Ignore common public presentation, auth, or static pages
            if any(ign in clean_path for ign in (
                "login", "signin", "register", "signup", "logout", "forgot",
                "search", "index", "home", "contact", "about", "terms", "privacy",
                "help", "faq", "jobs", "careers", "disclaimer", "feedback"
            )):
                continue

            for pat in self.SENSITIVE_OBJECT_PATTERNS:
                m = pat.search(clean_u)
                if m:
                    extracted_id = m.group(1)
                    # Ignore common static or non-entity words
                    if extracted_id.lower() in ("login", "register", "logout", "auth", "token", "password", "reset", "email", "_debug", "test", "admin"):
                        continue
                    seen.add(clean_u)
                    results.append({
                        "url": u,
                        "base_url": clean_u,
                        "object_id": extracted_id,
                        "pattern": pat.pattern,
                    })
                    break

            # Synthesize numeric ID probes for REST collection endpoints (e.g. /rest/basket -> /rest/basket/1, /rest/basket/2)
            path_segments = [s for s in clean_path.strip("/").split("/") if s]
            if path_segments and not clean_path.endswith((".js", ".css", ".png", ".jpg", ".svg", ".json", ".html")):
                last_seg = path_segments[-1]
                if not last_seg.isdigit() and not re.match(r"^[0-9a-fA-F-]{8,}$", last_seg):
                    if any(clean_path.startswith(pfx) for pfx in ("/api/", "/rest/", "/v1/", "/v2/")):
                        action_words = ("apply", "change", "reset", "update", "delete", "create", "login", "logout", "register", "auth", "status", "health", "whoami", "save", "mapping", "details", "captcha", "search")
                        if not any(v in last_seg for v in action_words):
                            for syn_id in ("1", "2"):
                                syn_url = f"{clean_u.rstrip('/')}/{syn_id}"
                                if syn_url not in seen:
                                    seen.add(syn_url)
                                    results.append({
                                        "url": syn_url,
                                        "base_url": syn_url,
                                        "object_id": syn_id,
                                        "pattern": "synthesized_collection_id",
                                    })

            # Also inspect query parameters for object references (e.g. ?id=1, ?user_id=5, ?account_no=100)
            if "?" in u:
                parsed = urllib.parse.urlparse(u)
                qs = urllib.parse.parse_qsl(parsed.query)
                for k, v in qs:
                    k_low = k.lower()
                    # Skip form field names and non-object credentials
                    if any(ign in k_low for ign in (
                        "login", "user_login", "username", "password", "user_password",
                        "user_remember_me", "submit", "btn", "action", "search", "query",
                        "searchterm", "email", "txtemail", "comments", "cfile", "subject",
                        "job", "content", "page", "view", "tab", "lang", "locale",
                        # Anti-CSRF, session, and technical nonce tokens (never entity object IDs)
                        "token", "user_token", "csrf", "_csrf", "xsrf", "_xsrf",
                        "nonce", "authenticity_token", "sig", "signature", "hash",
                        "session", "phpsessid", "jsessionid", "aspsessionid", "auth_token"
                    )):
                        continue
                    if (v.isdigit() or re.match(r'^[0-9a-fA-F-]{8,}$', v) or k_low.endswith("id") or k_low == "id") and v and len(v) <= 64:
                        if clean_u not in seen:
                            seen.add(clean_u)
                            results.append({
                                "url": u,
                                "base_url": clean_u,
                                "object_id": v,
                                "param_key": k,
                            })
                            break

        return results

    def _extract_admin_endpoints(self, endpoints: List[str]) -> List[str]:
        """Identify potential administrative, management, or debug routes."""
        admin_routes = []
        seen_canonical = set()
        for u in endpoints:
            u_lower = u.lower()
            parsed = urllib.parse.urlparse(u)
            path_clean = parsed.path.rstrip("/") or "/"
            canonical_key = f"{parsed.scheme}://{parsed.netloc}{path_clean}"

            # Skip common non-admin informational queries like job postings or career links
            if any(ign in u_lower for ign in ("jobs.htm", "job=", "careers", "search.jsp", "search.html", "about")):
                continue

            if canonical_key not in seen_canonical:
                seen_canonical.add(canonical_key)
                admin_routes.append(u)
        return admin_routes

    def _send_request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
    ) -> Tuple[int, str, Dict[str, str]]:
        """Safely execute HTTP request with custom headers, returning (status_code, body, resp_headers)."""
        req_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/115.0.0.0 Safari/537.36",
            "Accept": "application/json, text/html, */*",
        }
        if headers:
            req_headers.update(headers)

        body_bytes = data.encode("utf-8") if data else None
        if data and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json" if (data.startswith("{") or data.startswith("[")) else "application/x-www-form-urlencoded"

        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
        try:
            import ssl
            from config import config
            effective_proxy = getattr(config, "proxy", None)
            handlers = []
            if effective_proxy:
                p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
                handlers.append(urllib.request.ProxyHandler({"http": p_val, "https": p_val}))
            ssl_ctx = ssl._create_unverified_context()
            handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(req, timeout=self.timeout) as resp:
                resp_body = resp.read().decode("utf-8", errors="ignore")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                self._consecutive_failures = 0
                return resp.status, resp_body, resp_headers
        except urllib.error.HTTPError as he:
            err_body = he.read().decode("utf-8", errors="ignore") if hasattr(he, "read") else ""
            resp_headers = {k.lower(): v for k, v in he.headers.items()} if hasattr(he, "headers") else {}
            self._consecutive_failures = 0
            return he.code, err_body, resp_headers
        except Exception:
            self._consecutive_failures += 1
            return 0, "", {}

    def _audit_bola_target(self, obj_info: Dict[str, Any]):
        """
        Execute dual-role cross-tenant differential test for a specific object endpoint.
        Compares:
        1. Owner Request (User 1)
        2. Non-Owner Request (User 2)
        3. Anonymous Request (Unauthenticated)
        """
        target_url = obj_info["url"]
        object_id = obj_info.get("object_id", "")

        # Baseline: Request as User 1 (Owner)
        status_u1, body_u1, _ = self._send_request(target_url, headers=self.user1_auth)
        if status_u1 != 200 or not body_u1.strip():
            # If User 1 cannot access it, try baseline GET with standard headers
            return

        # Test 1: Cross-Tenant Access as User 2 (Alternate Tenant)
        if self.user2_auth:
            status_u2, body_u2, _ = self._send_request(target_url, headers=self.user2_auth)
            if status_u2 == 200 and body_u2.strip() and not self._is_auth_error_message(body_u2):
                # Verify that response data contains meaningful object state
                if self._bodies_leak_same_object(body_u1, body_u2):
                    self._record_finding(
                        name=f"OWASP API1: Broken Object Level Authorization (BOLA/IDOR) on '{object_id}'",
                        vuln_type="bola",
                        severity="CRITICAL",
                        cvss_score=9.1,
                        cve_id="CWE-639",
                        method="GET",
                        target_url=target_url,
                        request_headers=self.user2_auth,
                        response_snippet=body_u2[:600],
                        description=(
                            f"Endpoint '{target_url}' allows User 2 (session '{self.user2_name}') "
                            f"to access and extract sensitive object records belonging to User 1 (ID: '{object_id}') "
                            "without authorization verification."
                        ),
                        impact="Complete unauthorized cross-tenant data exposure. Attackers can iterate object IDs to exfiltrate all tenant records.",
                        remediation="Enforce strict object ownership validation on the server side by checking whether the requesting user's identity owns the requested object ID.",
                    )

        # Test 2: Insecure Direct Object Reference by Anonymous User (only meaningful if User 1 is authenticated)
        if self.user1_auth:
            status_anon, body_anon, _ = self._send_request(target_url, headers={})
            if status_anon == 200 and body_anon.strip() and not self._is_auth_error_message(body_anon):
                # Public Content Guard: Exclude public CMS pages, articles, posts, and public catalogs
                # unless the object contains sensitive private tenant properties
                p_url = urllib.parse.urlparse(target_url).path.lower()
                is_public_content_path = any(
                    pfx in p_url for pfx in (
                        "/pages/", "/posts/", "/articles/", "/products/", "/categories/",
                        "/tags/", "/media/", "/comments/", "/feed/", "/public/", "/catalog/", "/content/"
                    )
                )
                contains_sensitive_tenant_data = any(
                    marker in body_anon.lower() for marker in (
                        "email", "password", "hash", "secret", "token", "ssn",
                        "credit_card", "phone", "private_key", "api_key", "credential",
                        "balance", "invoice #", "account number", "billing address"
                    )
                )
                if is_public_content_path and not contains_sensitive_tenant_data:
                    logger.debug(f"[BOLA Engine] Suppressing public CMS/catalog content on {target_url} from unauth BOLA.")
                elif self._bodies_leak_same_object(body_u1, body_anon):
                    self._record_finding(
                        name=f"OWASP API1: Unauthenticated Object Data Leak (BOLA) on '{object_id}'",
                        vuln_type="bola_unauth",
                        severity="HIGH",
                        cvss_score=8.6,
                        cve_id="CWE-284",
                        method="GET",
                        target_url=target_url,
                        request_headers={},
                        response_snippet=body_anon[:600],
                        description=(
                            f"Private object endpoint '{target_url}' (ID: '{object_id}') is accessible to unauthenticated "
                            "anonymous requests without requiring any authentication tokens."
                        ),
                        impact="Unauthorized public access to private tenant objects and sensitive personal data.",
                        remediation="Apply authentication gateway middleware and enforce access tokens for all private resource endpoints.",
                    )

        # Test 3: State-Modifying / Account Takeover BOLA (e.g. email/profile updates)
        self._audit_write_bola(obj_info)

    def _audit_write_bola(self, obj_info: Dict[str, Any]):
        """Test if User 2 can execute PUT/POST to overwrite User 1's entity data."""
        base_u = obj_info.get("base_url", "")
        obj_id = obj_info.get("object_id", "")

        # Non-REST / Static Script Guard: Static server scripts (.php, .asp, .jsp, etc.)
        # do not implement RESTful sub-resource routing. Appending sub-paths like /email
        # triggers server AcceptPathInfo behavior and merely re-serves the script with HTTP 200.
        clean_path = urllib.parse.urlparse(base_u).path.lower()
        if any(clean_path.endswith(ext) for ext in (".php", ".asp", ".aspx", ".jsp", ".html", ".htm", ".cgi", ".pl")):
            return

        # Dual-context invariant: must have User 2 credentials to test unauthorized modification of User 1's entity
        if not self.user2_auth:
            return

        test_payload_val = "takeover_audit@target.internal"
        sub_actions = [
            (f"{base_u}/email", "PUT", {"email": test_payload_val}),
            (f"{base_u}/email", "POST", {"email": test_payload_val}),
            (base_u, "PUT", {"email": test_payload_val, "name": "AuditTakeover"}),
            (base_u, "PATCH", {"email": test_payload_val}),
        ]

        for u_cand, meth, payload in sub_actions:
            data_str = json.dumps(payload)
            # Replay with User 2's session
            headers = dict(self.user2_auth)
            headers["Content-Type"] = "application/json"
            status, body, resp_headers = self._send_request(u_cand, method=meth, headers=headers, data=data_str)

            if status in (200, 201, 204) and not self._is_auth_error_message(body):
                # 1. Reject HTML catch-all/static responses (e.g. Apache/PHP returning 200 with standard HTML page)
                content_type = resp_headers.get("content-type", "").lower()
                body_lower = body.lower()
                if "text/html" in content_type and any(tag in body_lower for tag in ("<!doctype", "<html", "<head", "<body")):
                    continue

                # 2. State Mutation Oracle: Verify that the entity state actually changed
                # Either direct structured response proof (JSON containing the modified value)
                # or read-back verification confirming state modification
                state_mutated = False
                try:
                    resp_json = json.loads(body)
                    if test_payload_val in body:
                        state_mutated = True
                except Exception:
                    pass

                if not state_mutated:
                    # Read-back verification: Request the resource as User 1 to check if email was updated
                    rb_status, rb_body, _ = self._send_request(base_u, headers=self.user1_auth)
                    if rb_status == 200 and test_payload_val in rb_body:
                        state_mutated = True

                if not state_mutated:
                    logger.debug(f"[BOLA Engine] Write BOLA candidate on {u_cand} rejected: status {status} but no verified state mutation.")
                    continue

                self._record_finding(
                    name=f"OWASP API1: BOLA State-Modification & Account Takeover on '{obj_id}'",
                    vuln_type="bola_write",
                    severity="CRITICAL",
                    cvss_score=9.8,
                    cve_id="CWE-284",
                    method=meth,
                    target_url=u_cand,
                    request_headers=headers,
                    request_body=data_str,
                    response_snippet=body[:600],
                    description=(
                        f"State-modifying endpoint '{u_cand}' allows User 2 to modify User 1's profile/credentials "
                        f"using {meth} requests without verifying that User 2 owns the target account."
                    ),
                    impact="Full Account Takeover (ATO). Attackers can overwrite victim email addresses or credentials to seize account control.",
                    remediation="Verify user ownership on all state-modifying requests (PUT/POST/PATCH/DELETE) and reject operations against external tenant IDs.",
                )
                break

    def _audit_bfla_target(self, admin_url: str):
        """
        Execute vertical privilege escalation test (BFLA):
        Test if unprivileged User 2 or Anonymous can invoke administrative endpoints,
        and apply PortSwigger Access Control bypass transforms (header overrides and verb tampering).
        """
        parsed_url = urllib.parse.urlparse(admin_url)
        path = parsed_url.path or "/"

        # Test A: Direct Request with User 2 (Standard / Unprivileged role)
        headers = dict(self.user2_auth)
        status, body, _ = self._send_request(admin_url, headers=headers)

        if status == 200 and body.strip() and not self._is_auth_error_message(body):
            # Soft-404 / baseline check: ignore responses that match root welcome page length or title
            if self._baseline_len > 0 and abs(len(body) - self._baseline_len) <= 25:
                return
            low_b = body.lower()
            if any(t in low_b for t in ("<title>damn vulnerable", "<title>welcome", "welcome to ")):
                return

            # Exclude login forms or authentication portals (e.g. /admin/login or admin page presenting login form)
            is_login_form = any(lp in low_b for lp in (
                '<input type="password"', "<input type='password'", 'name="password"', "name='password'",
                "<title>login", "<title>sign in", "<title>log in", "action=\"login", "action='login"
            ))
            admin_data_markers = ("ssn", "password", "hash", "creditcard", "database", "system info", "config dump", "all users", "user management")
            has_admin_data = any(m in low_b for m in admin_data_markers)

            if self.user2_auth:
                # Privileged Function Level Authorization Bypass with authenticated unprivileged user
                if not is_login_form and (has_admin_data or any(k in body.lower() for k in ("users", "config", "token", "database", "system"))):
                    self._record_finding(
                        name=f"OWASP API5: Broken Function Level Authorization (BFLA) on '{path}'",
                        vuln_type="bfla",
                        severity="CRITICAL",
                        cvss_score=9.1,
                        cve_id="CWE-285",
                        method="GET",
                        target_url=admin_url,
                        request_headers=headers,
                        response_snippet=body[:600],
                        description=(
                            f"Privileged administrative endpoint '{admin_url}' can be successfully executed by a standard, "
                            "unprivileged user account without enforcing role-based access control (RBAC)."
                        ),
                        impact="Vertical privilege escalation. Standard users can execute admin functions, view all database records, or alter system configurations.",
                        remediation="Enforce strict role-based access control (RBAC) middleware verifying that the caller holds administrative privileges.",
                    )
                    return
            else:
                # Unauthenticated anonymous access: only flag if actual sensitive administrative data (like passwords/SSNs/tables) is exposed
                if not is_login_form and has_admin_data:
                    self._record_finding(
                        name=f"Sensitive Exposure: Unauthenticated Administrative Data Disclosure on '{path}'",
                        vuln_type="bfla",
                        severity="HIGH",
                        cvss_score=8.5,
                        cve_id="CWE-284",
                        method="GET",
                        target_url=admin_url,
                        request_headers={},
                        response_snippet=body[:600],
                        description=(
                            f"Privileged administrative endpoint '{admin_url}' discloses sensitive administrative or user records "
                            "to anonymous requests without requiring any authentication."
                        ),
                        impact="Unauthorized exposure of sensitive internal system records, credentials, or user tables.",
                        remediation="Enforce mandatory authentication gateway controls on all administrative endpoints.",
                    )
                    return

        # Test B: PortSwigger Protocol & Header Tampering Bypasses on Restricted Routes
        if status in (401, 403, 404) or self._is_auth_error_message(body):
            root_url = f"{parsed_url.scheme}://{parsed_url.netloc}/"
            baseline_root_status, baseline_root_body, _ = self._send_request(root_url, method="GET", headers=self.user2_auth)

            bypass_attempts = [
                # 1. Reverse proxy URL rewrite headers
                ({"X-Original-URL": path}, "GET", root_url),
                ({"X-Rewrite-URL": path}, "GET", root_url),
                # 2. Localhost spoofing / Trusted proxy headers
                ({"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1", "X-Custom-IP-Authorization": "127.0.0.1"}, "GET", admin_url),
                # 3. HTTP Verb tampering
                ({}, "POST", admin_url),
                ({}, "PUT", admin_url),
                ({"X-HTTP-Method-Override": "POST"}, "GET", admin_url),
            ]

            for extra_headers, probe_method, probe_url in bypass_attempts:
                probe_headers = dict(self.user2_auth)
                probe_headers.update(extra_headers)
                b_status, b_body, _ = self._send_request(probe_url, method=probe_method, headers=probe_headers)

                if b_status == 200 and b_body.strip() and not self._is_auth_error_message(b_body):
                    # Invariant 1: If testing URL rewrite on root_url, verify response actually changed from baseline root
                    if probe_url == root_url and baseline_root_status == 200:
                        if abs(len(b_body) - len(baseline_root_body)) < 100 or b_body[:300] == baseline_root_body[:300]:
                            continue

                    # Invariant 2: Suppress public login / setup screens (which contain word password/admin but are unauthenticated public pages)
                    b_low = b_body.lower()
                    if any(f in b_low for f in ('<input type="password"', "<input type='password'", 'name="password"', "setup-config.php", "install.php")) and not any(k in b_low for k in ("token", "jwt", "apikey", "secret_key", "dump", "users_list")):
                        continue

                    if any(k in b_body.lower() for k in ("users", "admin", "config", "token", "password", "hash", "database", "system")):
                        bypass_name = "Header Tampering" if extra_headers else "HTTP Verb Tampering"
                        self._record_finding(
                            name=f"Access Control Bypass via {bypass_name} on '{path}'",
                            vuln_type="access_control_bypass",
                            severity="CRITICAL",
                            cvss_score=9.6,
                            cve_id="CWE-285",
                            method=probe_method,
                            target_url=admin_url,
                            request_headers=probe_headers,
                            response_snippet=b_body[:600],
                            description=(
                                f"Access control restriction on '{admin_url}' was bypassed using {bypass_name} "
                                f"(Headers: {extra_headers}, Method: {probe_method}). The backend processed the request "
                                "without validating front-end proxy enforcement."
                            ),
                            impact="Complete administrative boundary bypass, permitting unprivileged or external actors to access restricted administrative functions.",
                            remediation="Ensure authorization is enforced consistently on the application server rather than solely at the reverse proxy layer. Reject untrusted X-Original-URL, X-Rewrite-URL, and client IP spoofing headers.",
                        )
                        break

    def _is_auth_error_message(self, body: str) -> bool:
        """Check if response text indicates an authentication or authorization failure."""
        b_lower = body.lower()
        err_signatures = (
            "unauthorized", "access denied", "forbidden", "invalid token",
            "token expired", "not permitted", "unauthenticated", "please login",
            "session expired", "authentication required", "permission denied"
        )
        return any(sig in b_lower for sig in err_signatures)

    def _bodies_leak_same_object(self, body_owner: str, body_target: str) -> bool:
        """Semantic check verifying both responses return legitimate application data."""
        if len(body_target.strip()) < 10 or not body_owner:
            return False

        # If JSON responses, check key overlap and non-trivial dictionary content
        try:
            d_owner = json.loads(body_owner)
            d_target = json.loads(body_target)
            if isinstance(d_target, dict) and len(d_target) > 0:
                if "error" in d_target and not any(k for k in d_target if k != "error"):
                    return False
                if isinstance(d_owner, dict) and set(d_target.keys()) & set(d_owner.keys()):
                    return True
                return len(d_target) > 2
            if isinstance(d_target, list) and len(d_target) > 0:
                return True
        except Exception:
            pass

        # HTML / Text check:
        # Generic web pages, login forms, or search tips are NOT private object leaks.
        if any(lp in body_target.lower() for lp in (
            '<input type="password"', "<input type='password'", 'name="password"', "name='password'",
            "<title>log in", "<title>sign in", "<title>login", "<title>search", "<title>welcome"
        )):
            return False

        sensitive_entity_markers = (
            "account number", "ssn", "social security", "balance", "credit card",
            "routing number", "invoice #", "private key", "billing address", "order total"
        )
        if any(marker in body_target.lower() and marker in body_owner.lower() for marker in sensitive_entity_markers):
            return True

        return False

    def _record_finding(
        self,
        name: str,
        vuln_type: str,
        severity: str,
        cvss_score: float,
        cve_id: str,
        method: str,
        target_url: str,
        request_headers: Dict[str, str],
        response_snippet: str,
        description: str,
        impact: str,
        remediation: str,
        request_body: Optional[str] = None,
        baseline_body: str = "",
    ):
        key = (name, target_url)
        if key in self.seen_vulns:
            return

        self.seen_vulns.add(key)

        curl_cmd = f"curl -i -s -X {method}"
        for hk, hv in request_headers.items():
            curl_cmd += f" -H '{hk}: {hv}'"
        if request_body:
            curl_cmd += f" -d '{request_body}'"
        curl_cmd += f" '{target_url}'"

        parsed = urllib.parse.urlparse(target_url)
        req_headers_str = "\n".join(f"{k}: {v}" for k, v in request_headers.items())
        req_snippet = f"{method} {parsed.path or '/'} HTTP/1.1\nHost: {parsed.netloc}\n{req_headers_str}"
        if request_body:
            req_snippet += f"\n\n{request_body}"



        self.findings.append({
            "name": name,
            "template_id": f"dast_{vuln_type}",
            "severity": severity,
            "matched_at": target_url,
            "cve_ids": [cve_id],
            "description": description,
            "raw": {
                "template-id": f"dast_{vuln_type}",
                "info": {
                    "name": name,
                    "severity": severity.lower(),
                    "description": description,
                    "impact": impact,
                    "remediation": remediation,
                    "classification": {
                        "cvss-score": cvss_score,
                        "cwe-id": [cve_id],
                    },
                },
                "matched-at": target_url,
                "curl-command": curl_cmd,
                "request": req_snippet,
                "response": response_snippet,
            },
        })
        logger.info(f"[BOLA Engine] Detected: {name} on {target_url}")
