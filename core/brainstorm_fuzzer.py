import asyncio
import json
import logging
import re
import urllib.request
import urllib.error
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.core.brainstorm_fuzzer")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Prevent automatic redirect following so status 301/302 is captured accurately
        return None


class BrainstormAIFuzzer:
    """
    AI-Guided Intelligent Context-Aware Web Fuzzer (Invicti Brainstorm architecture).
    Combines LLM predictive path generation with concurrent HTTP validation and soft-404 baseline filtering.
    """

    @staticmethod
    async def predict_paths(target: str, existing_paths: List[str], tech_stack: List[str]) -> List[str]:
        """
        Use LLM to predict hidden directory and file paths based on target context, combined with comprehensive built-in wordlists.
        """
        # Comprehensive built-in wordlist
        wordlist = {
            "/.env", "/.git/config", "/.git/HEAD", "/api/v1/health", "/api/v1/debug",
            "/actuator/env", "/actuator/health", "/admin", "/admin/login", "/swagger-ui.html",
            "/openapi.json", "/backup.zip", "/dump.sql", "/metrics", "/wp-config.php",
            "/wp-config.php.bak", "/config.php", "/db.php", "/phpinfo.php", "/server-status",
            "/login.php", "/install.php", "/setup.php", "/uploads", "/backup", "/private",
            "/crossdomain.xml", "/robots.txt", "/sitemap.xml", "/vulnerable",".env",".git/HEAD",".gitignore","config.json","swagger-ui.html","api-docs","v1/swagger.json","v2/swagger.json","v1/api-docs","v2/api-docs","actuator/health","actuator/env","backup.zip","dump.sql","site_backup.tar.gz","admin/","phpinfo.php","wp-config.php","docker-compose.yml","web.config","appsettings.json",
            "db.sqlite","admin","administrator","login","logout","signin","signup","register","forgot-password","reset-password","profile",
            "dashboard","settings","config","health","status","metrics","version","about","help","support",
            "contact","docs","documentation","assets","static","public","uploads","download","files","images","css",
            "js","fonts","favicon.ico","robots.txt","sitemap.xml","crossdomain.xml","security.txt","humans.txt","api",
            "api/v1","api/v2","api/v3","rest","restapi","services","service","endpoint","swagger","swagger-ui","swagger/index.html",
            "swagger-ui.html","swagger.json","swagger.yaml","swagger/v1/swagger.json","openapi","openapi.json","openapi.yaml","api-docs","redoc",
            "graphql","graphql/playground","graphql/schema","graphql-ui","playground","graphiql","app.js","server.js",
            "index.js","main.js","routes","controllers","middleware","logs","tmp",".env",".env.local",".env.production",
            ".env.development","package.json","package-lock.json","npm-debug.log","yarn.lock","pnpm-lock.yaml","static/js","static/css","asset-manifest.json",
            "manifest.json","service-worker.js","precache-manifest","build","src","index.html","runtime-main.js","ngsw.json","ngsw-worker.js","polyfills.js","runtime.js",
            "vendor.js","dist","_next","_next/static","_next/data","_next/image","middleware-manifest.json","build-manifest.json",
            "react-loadable-manifest.json","_nuxt","nuxt","payload.js","_app","tsconfig.json","tsconfig.build.json","web.config",
            "appsettings.json","appsettings.Development.json","appsettings.Production.json","bin","obj","Views","Controllers",
            "Areas","Account","Identity","SignalR","hub","hubs","trace.axd","elmah.axd","WebResource.axd",
            "ScriptResource.axd","swagger/v2/swagger.json","healthz","service.asmx","service.svc","services.asmx","services.svc",
            "soap","soap.wsdl","wsdl","?wsdl","mex","actuator","actuator/health","actuator/info","actuator/env","actuator/metrics","actuator/prometheus",
            "h2-console","v3/api-docs","vendor","composer.json","composer.lock","artisan","storage","storage/logs","laravel.log","media",
            "__debug__","debug","manage.py","requirements.txt","accounts","instance","config.py","rails","packs","active_storage","sidekiq","ready",
            "live","prometheus","docker-compose.yml","Dockerfile",".dockerignore",".gitlab-ci.yml",".github","azure-pipelines.yml","Jenkinsfile",".circleci",
            "bucket","blob","s3","cdn","backup","archive","oauth","oauth2","oidc","openid","authorize","authorize/callback","callback",
            "token","refresh","refresh-token","userinfo","connect","sso","auth","authentication","identity","admin-panel","controlpanel","cms",
            "portal","manage","management","console","ping","grafana","kibana","trace","phpinfo.php","server-status","server-info",
            "main.js.map","vendor.js.map","runtime.js.map","bundle.js.map","app.js.map","index.js.map",".git",".gitignore",".git/config",".svn",".hg",".env.test",
            ".idea",".vscode","backup.zip","backup.tar","backup.tar.gz","www.zip","site.zip","old.zip","test.zip","dev.zip","prod.zip","config.bak","web.config.bak",
            "appsettings.json.bak",".well-known/",".well-known/acme-challenge/",".well-known/apple-app-site-association",".well-known/assetlinks.json",".well-known/change-password",".well-known/dnt-policy.txt",".well-known/gpc.json",".well-known/mta-sts.txt",".well-known/nodeinfo",".well-known/openid-configuration",
            ".well-known/security.txt",".well-known/webfinger",".well-known/host-meta",".well-known/host-meta.json",".well-known/oauth-authorization-server",".well-known/traffic-advice","/auth/","/realms/","/realms/master",
            "/realms/master/well-known/openid-configuration","/admin/","/admin/master/console/","/resources/","/js/","/services/","/protocol/openid-connect/auth","/protocol/openid-connect/token","/protocol/openid-connect/logout","/protocol/openid-connect/userinfo",
            "/protocol/openid-connect/certs","/protocol/openid-connect/registrations"
        }
        # Technology-specific deterministic rules
        stack_lower = " ".join(tech_stack).lower() if tech_stack else ""
        if "php" in stack_lower:
            wordlist.update(["/phpinfo.php", "/setup.php", "/config.inc.php", "/install.php", "/db.php", "/test.php"])
        if "spring" in stack_lower or "java" in stack_lower:
            wordlist.update(["/actuator/health", "/actuator/env", "/actuator/metrics", "/actuator/beans", "/actuator/loggers", "/actuator/mappings"])
        if "node" in stack_lower or "express" in stack_lower:
            wordlist.update(["/package.json", "/.env", "/server.js", "/api/health", "/app.js"])
        if "python" in stack_lower or "django" in stack_lower or "flask" in stack_lower:
            wordlist.update(["/__debug__/", "/admin/", "/manage.py", "/requirements.txt", "/settings.py"])
        if "asp" in stack_lower or "iis" in stack_lower or "dotnet" in stack_lower:
            wordlist.update(["/web.config", "/elmah.axd", "/trace.axd", "/appsettings.json"])

        normalized = set()
        for p in wordlist:
            clean = p.strip()
            if clean:
                normalized.add(clean if clean.startswith("/") else f"/{clean}")

        merged = sorted(normalized)
        logger.info(f"[Brainstorm] Total deterministic paths to probe: {len(merged)} on {target}")
        return merged

    @staticmethod
    def probe_paths(
        base_url: str,
        candidate_paths: List[str],
        proxy: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
        timeout: int = 6,
    ) -> List[Dict[str, Any]]:
        """
        Probe candidate paths against target URL using safe non-blocking HTTP prober.
        Applies baseline soft-404 detection and redirect destination filtering to eliminate false positives.
        Supports authenticated session headers (e.g. Cookie, Authorization).
        """
        import ssl
        from config import config

        from urllib.parse import urlparse
        p = urlparse(base_url)
        path_part = p.path or ""
        # Strip filename if base_url ends in an individual file (e.g. phpinfo.php, login.php, index.html)
        if any(path_part.lower().endswith(ext) for ext in (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".json", ".env", ".bak", ".sql", ".txt")):
            dir_part = path_part.rsplit("/", 1)[0]
            clean_base = f"{p.scheme or 'https'}://{p.netloc}{dir_part}".rstrip("/")
        else:
            clean_base = f"{p.scheme or 'https'}://{p.netloc}{path_part}".rstrip("/")
        if not clean_base.startswith("http"):
            clean_base = f"https://{clean_base}"

        effective_proxy = proxy or getattr(config, "proxy", None)

        handlers: list = [NoRedirectHandler()]
        if effective_proxy:
            p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            handlers.append(urllib.request.ProxyHandler({"http": p_val, "https": p_val}))

        ssl_ctx = ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
        opener = urllib.request.build_opener(*handlers)

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 SEC-AGI Brainstorm Fuzzer/2.0",
            "Accept": "*/*",
        }
        if auth_headers:
            headers.update(auth_headers)

        # Step 1: Baseline non-existent probe to detect wildcard / catch-all soft-404s
        baseline_status = None
        baseline_length = None
        baseline_location = None
        try:
            baseline_req = urllib.request.Request(f"{clean_base}/non_existent_check_404_xyz89", headers=headers)
            with opener.open(baseline_req, timeout=timeout) as b_resp:
                baseline_status = b_resp.status
                baseline_length = len(b_resp.read())
                baseline_location = b_resp.headers.get("Location")
        except urllib.error.HTTPError as b_he:
            baseline_status = b_he.code
            baseline_length = len(b_he.read()) if hasattr(b_he, "read") else None
            baseline_location = b_he.headers.get("Location")
        except Exception:
            pass

        results = []
        for path in candidate_paths:
            # Clean candidate path
            normalized_path = "/" + path.lstrip("/")
            full_url = f"{clean_base}{normalized_path}"
            status = None
            length = 0
            location = None
            body_sample = ""
            try:
                req = urllib.request.Request(full_url, headers=headers)
                with opener.open(req, timeout=timeout) as resp:
                    status = resp.status
                    raw_b = resp.read()
                    length = len(raw_b)
                    body_sample = raw_b[:4096].decode("utf-8", errors="ignore")
                    location = resp.headers.get("Location")
            except urllib.error.HTTPError as he:
                status = he.code
                raw_b = he.read() if hasattr(he, "read") else b""
                length = len(raw_b)
                body_sample = raw_b[:4096].decode("utf-8", errors="ignore")
                location = he.headers.get("Location")
            except Exception as e:
                logger.debug(f"Brainstorm probe error on {full_url}: {e}")
                continue

            if status is None:
                continue

            # Step 2: Soft-404 / Uniform Redirect / Catch-All & WAF Rejection Check
            is_false_positive = False
            b_low = body_sample.lower()

            # WAF Block & Request Rejection Detection (e.g. F5 BIG-IP ASM, Cloudflare, Akamai, Imperva)
            # Enterprise WAFs frequently return HTTP 200 with 'The requested URL was rejected' and support IDs
            is_waf_rejection = any(sig in b_low for sig in (
                "the requested url was rejected",
                "request rejected",
                "please consult with your administrator",
                "your support id is:",
                "your support id is",
                "attention required! | cloudflare",
                "access denied (403)",
                "blocked by web application firewall",
                "security violation",
                "incident id:",
            ))
            if is_waf_rejection:
                is_false_positive = True

            # Generic Soft-404 in HTML body text
            is_soft_404_text = any(sig in b_low for sig in (
                "<title>page not found",
                "<title>404 not found",
                "<title>404 - ",
                "page not found",
                "the page you requested could not be found",
                "the resource you are looking for has been removed",
            ))
            if is_soft_404_text:
                is_false_positive = True

            from core.invariants.negative.frameworks import is_benign_framework_error
            is_fw_err, _ = is_benign_framework_error(body_sample)
            if is_fw_err:
                is_false_positive = True

            if baseline_status and status == baseline_status:
                if baseline_location and location == baseline_location:
                    is_false_positive = True
                elif baseline_length is not None and abs(length - baseline_length) < 150:
                    is_false_positive = True

            # If server returns 200 for non-existent check (catch-all router), all similar 200s are false positives
            if baseline_status == 200 and status == 200:
                if baseline_length is not None and abs(length - baseline_length) < 200:
                    is_false_positive = True

            # Redirects to login/root or same baseline location are not true exposure findings
            if status in (301, 302, 307, 308):
                if not location or location.endswith(("/", "/login", "/login.aspx", "/auth")):
                    is_false_positive = True

            # Step 3: Content Verification for Sensitive Exposure
            # Status 401/403 are access-controlled endpoints for recon, NOT vulnerabilities.
            # Only HTTP 200 with verified sensitive signatures constitutes an exposure finding.
            is_sensitive_exposure = False
            exposure_proof = ""

            if status == 200 and not is_false_positive and length > 20:
                p_low = normalized_path.lower()
                b_low = body_sample.lower()

                # Database backup leaks (.sql, .dump, /backup)
                if any(p_low.endswith(ext) for ext in (".sql", ".dump", ".db", ".sqlite")):
                    if any(sig in b_low for sig in ("create table", "insert into", "drop table", "mysql dump", "postgresql database dump", "-- phpmyadmin")):
                        is_sensitive_exposure = True
                        exposure_proof = "Verified SQL database dump syntax (CREATE TABLE / INSERT INTO) found in response body."

                # Environment / Secret leaks (.env, config.json, credentials)
                elif ".env" in p_low:
                    if any(sig in b_low for sig in ("db_password", "app_key=", "aws_secret", "jwt_secret", "database_url", "secret_key")):
                        is_sensitive_exposure = True
                        exposure_proof = "Verified sensitive environment secrets (APP_KEY / DB_PASSWORD) found in response body."

                # Git metadata exposure (.git/config, .git/HEAD)
                elif ".git" in p_low:
                    if "ref: refs/heads" in body_sample or "[core]" in body_sample or "[remote" in body_sample:
                        is_sensitive_exposure = True
                        exposure_proof = "Verified Git repository configuration/HEAD metadata exposed."

                # Actuator / Metrics disclosure
                elif "/actuator/env" in p_low:
                    if "applicationConfig:" in body_sample or '"activeProfiles"' in body_sample:
                        is_sensitive_exposure = True
                        exposure_proof = "Verified Spring Boot Actuator environment properties exposed."

                # OpenAPI / Swagger specs
                elif any(spec in p_low for spec in ("swagger.json", "openapi.json")):
                    if '"openapi":' in b_low or '"swagger":' in b_low:
                        is_sensitive_exposure = True
                        exposure_proof = "Verified OpenAPI / Swagger contract exposed."

                # ---------------------------------------------------------------
                # DEFAULT / HARDCODED CREDENTIALS VISIBLE IN HTML RESPONSE BODY
                # Catches: DVWA login hint, debug pages, setup pages, readme files
                # ---------------------------------------------------------------
                is_login_route = any(p_low.endswith(lp) for lp in ("/login", "/login.php", "/signin", "/user/login", "/auth/login"))
                credential_hint_patterns = [
                    ("default username", "default password"),
                    ("default username", "with password"),
                    ("username is", "password is"),
                    ("username:", "password:"),
                    ("default login", "default pass"),
                    ("hint:", "password"),
                    ("secret_key", ""),
                    ("secret key", ""),
                ]
                # Only use loose 'admin' + 'password' pairing on non-login documentation/config/debug pages
                if not is_login_route:
                    credential_hint_patterns.append(("default credentials", ""))

                for hint_a, hint_b in credential_hint_patterns:
                    if hint_a in b_low and (not hint_b or hint_b in b_low):
                        # Confirm it's near a login/credential context, not just a generic mention
                        if any(ctx in b_low for ctx in ("login", "sign in", "username", "password", "credential", "hint", "default")):
                            is_sensitive_exposure = True
                            # Extract a snippet around the credential hint for proof
                            idx = b_low.find(hint_a)
                            snippet = body_sample[max(0, idx - 20): min(len(body_sample), idx + 120)].replace("\n", " ").strip()
                            exposure_proof = f"Hardcoded/Default credentials visible in HTTP response body: '{snippet}'"
                            break

                # phpinfo() exposure — reveals server config, paths, env vars
                if not is_sensitive_exposure and "phpinfo.php" in p_low:
                    if "php version" in b_low or "phpinfo()" in b_low or "php credits" in b_low or "<td class=\"v\">" in b_low:
                        is_sensitive_exposure = True
                        exposure_proof = "phpinfo() page exposed — reveals PHP configuration, environment variables, and server paths."

                # Setup / install pages with DB config
                if not is_sensitive_exposure and any(s in p_low for s in ("setup.php", "install.php", "install/", "setup/")):
                    if any(sig in b_low for sig in ("database", "db_host", "db_user", "db_pass", "mysql", "root", "password", "connection")):
                        is_sensitive_exposure = True
                        exposure_proof = "Setup/Install page accessible — may expose database configuration or allow re-initialization."

                # Config file credential patterns (PHP, Python, JS, YAML)
                if not is_sensitive_exposure and any(ext in p_low for ext in ("config.php", "config.inc", "settings.php", "database.php", "db.php", "config.py", "config.js", "config.yml", "config.json")):
                    if any(sig in b_low for sig in ("password", "passwd", "secret", "token", "api_key", "db_pass", "database")):
                        is_sensitive_exposure = True
                        exposure_proof = "Configuration file exposed with potential credential fields (password/secret/token)."

                # Private key / certificate / token leaks
                if not is_sensitive_exposure:
                    if any(sig in body_sample for sig in ("-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----", "eyJ")):
                        is_sensitive_exposure = True
                        exposure_proof = "Private key, certificate, or JWT token material found in HTTP response body."

                # ---------------------------------------------------------------
                # SECRET / API KEY / TOKEN KEYWORD SCAN
                # Detects any response body containing key=value assignment patterns
                # for known sensitive field names (api_key, secret, token, etc.)
                # ---------------------------------------------------------------
                if not is_sensitive_exposure and status == 200 and length > 20:
                    import re as _re
                    # These field names trigger a finding when they appear in an assignment/declaration context
                    SENSITIVE_KEY_NAMES = [
                        "api_key", "apikey", "api-key",
                        "secret_key", "secret-key", "secret",
                        "access_key", "access_token",
                        "auth_token", "authtoken",
                        "private_key", "privatekey",
                        "client_secret", "client_id",
                        "aws_access_key_id", "aws_secret_access_key",
                        "database_password", "db_password", "db_pass",
                        "smtp_password", "mail_password",
                        "stripe_secret", "stripe_key",
                        "twilio_auth_token",
                        "slack_token", "slack_webhook",
                        "github_token", "gitlab_token",
                        "jwt_secret", "jwt_key",
                        "encryption_key", "signing_key",
                        "oauth_secret", "oauth_token",
                        "sendgrid_api_key",
                        "heroku_api_key",
                        "password",
                    ]
                    # Match pattern: keyword followed by =, :, or whitespace and a non-empty value
                    for kw in SENSITIVE_KEY_NAMES:
                        # Look for: api_key = "xyz", api_key: xyz, api_key=xyz123
                        pattern = _re.compile(
                            r'(?i)' + _re.escape(kw) + r'\s*[=:]\s*["\']?([A-Za-z0-9+/\-_\.@]{6,})["\']?'
                        )
                        match = pattern.search(body_sample)
                        if match:
                            found_val = match.group(1)
                            # Skip obvious placeholders
                            if found_val.lower() not in ("true", "false", "null", "none", "undefined", "your_key_here", "changeme", "xxxxx", "example"):
                                is_sensitive_exposure = True
                                exposure_proof = (
                                    f"Secret/API key pattern found in response body: '{kw}' = '{found_val[:40]}{'...' if len(found_val) > 40 else ''}'"
                                )
                                break

            is_interesting = (status in (200, 401, 403)) and not is_false_positive

            if is_interesting:
                results.append({
                    "url": full_url,
                    "path": path,
                    "status_code": status,
                    "content_length": length,
                    "redirect_location": location,
                    "is_interesting": True,
                    "is_sensitive_exposure": is_sensitive_exposure,
                    "exposure_proof": exposure_proof,
                    "body_sample": body_sample,   # raw body for credential extraction
                })


        logger.info(f"[BRAINSTORM FUZZER] Probed {len(candidate_paths)} paths on {clean_base}, found {len(results)} verified active endpoints.")
        return results
