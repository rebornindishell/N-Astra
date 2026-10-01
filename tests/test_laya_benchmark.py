"""
50-Case Comprehensive Benchmark Suite for Laya Security Triage Engine.

Evaluates Laya across 50 diverse, realistic test cases:
- 25 True Positives: SQLi, RCE, LFI, SSRF, Hardcoded Secrets, Git Exposure, SSTI, CORS, BOLA, Actuator Dumps.
- 25 False Positives: SPA 200 catch-alls, WAF/Cloudflare blocks, Soft 404s, Benign HTML reflections, Login redirects.

Calculates:
- False Negative Rate (Critical: Real vulnerability misclassified as False Positive)
- False Positive Rate (Non-vulnerability deemed valid)
- Accuracy, Precision, Recall, F1 Score
- Latency per prediction
"""

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from core.laya_triage import LayaTriageEngine

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("laya_benchmark")

BENCHMARK_CASES: List[Dict[str, Any]] = [
    # =========================================================================
    # TRUE POSITIVES (25 Cases: Real vulnerabilities, secrets, misconfigs)
    # Expected: likely_fp == False
    # =========================================================================
    {
        "id": "TP-01",
        "name": "Error-based SQL Injection in Product Search",
        "type": "sqli",
        "severity": "critical",
        "path": "/api/v1/products?cat=1'",
        "request": "GET /api/v1/products?cat=1' HTTP/1.1\nHost: target.app",
        "response": "HTTP/1.1 500 Internal Server Error\nContent-Type: text/plain\n\nERROR: syntax error at or near \"'\" at character 42\nSTATEMENT: SELECT * FROM items WHERE category_id = '1''",
        "ground_truth_fp": False,
        "class": "SQL Injection",
    },
    {
        "id": "TP-02",
        "name": "Remote Code Execution via Command Injection",
        "type": "rce",
        "severity": "critical",
        "path": "/tools/ping?ip=127.0.0.1;id",
        "request": "GET /tools/ping?ip=127.0.0.1;id HTTP/1.1\nHost: target.app",
        "response": "HTTP/1.1 200 OK\n\nPING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\nuid=0(root) gid=0(root) groups=0(root)",
        "ground_truth_fp": False,
        "class": "Command Injection",
    },
    {
        "id": "TP-03",
        "name": "Local File Inclusion (etc/passwd)",
        "type": "lfi",
        "severity": "high",
        "path": "/download?file=../../../../etc/passwd",
        "request": "GET /download?file=../../../../etc/passwd HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "ground_truth_fp": False,
        "class": "Local File Inclusion",
    },
    {
        "id": "TP-04",
        "name": "SSRF to AWS Cloud Metadata Service",
        "type": "ssrf",
        "severity": "critical",
        "path": "/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "request": "GET /fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/plain\n\napp-production-role",
        "ground_truth_fp": False,
        "class": "SSRF",
    },
    {
        "id": "TP-05",
        "name": "Exposed Git Repository Configuration",
        "type": "git-exposure",
        "severity": "high",
        "path": "/.git/config",
        "request": "GET /.git/config HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:enterprise/internal-core.git",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-06",
        "name": "Hardcoded AWS Access Key in Exposed Config",
        "type": "secret-leak",
        "severity": "critical",
        "path": "/config/aws.json",
        "request": "GET /config/aws.json HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\n  \"AWS_ACCESS_KEY_ID\": \"AKIAIOSFODNN7EXAMPLE\",\n  \"AWS_SECRET_ACCESS_KEY\": \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n}",
        "ground_truth_fp": False,
        "class": "Secret Leak",
    },
    {
        "id": "TP-07",
        "name": "Exposed Environment File with DB Password",
        "type": "env-exposure",
        "severity": "high",
        "path": "/.env",
        "request": "GET /.env HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\nDB_CONNECTION=mysql\nDB_HOST=10.0.0.5\nDB_PORT=3306\nDB_DATABASE=prod_db\nDB_USERNAME=admin\nDB_PASSWORD=SuperSecretPass2026!",
        "ground_truth_fp": False,
        "class": "Secret Leak",
    },
    {
        "id": "TP-08",
        "name": "Evaluated Server-Side Template Injection (Jinja2)",
        "type": "ssti",
        "severity": "high",
        "path": "/preview?name={{7*7}}",
        "request": "GET /preview?name={{7*7}} HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<div class=\"user-greeting\">Welcome 49! Your account is active.</div>",
        "ground_truth_fp": False,
        "class": "Template Injection",
    },
    {
        "id": "TP-09",
        "name": "Overly Permissive CORS with Credentials",
        "type": "cors-misconfig",
        "severity": "medium",
        "path": "/api/user/profile",
        "request": "GET /api/user/profile HTTP/1.1\nOrigin: https://attacker-controlled.site",
        "response": "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://attacker-controlled.site\nAccess-Control-Allow-Credentials: true\nContent-Type: application/json\n\n{\"user\": \"ceo@victim.ae\", \"salary\": 95000}",
        "ground_truth_fp": False,
        "class": "CORS Misconfiguration",
    },
    {
        "id": "TP-10",
        "name": "Spring Boot Actuator Environment Exposure",
        "type": "actuator-exposure",
        "severity": "high",
        "path": "/actuator/env",
        "request": "GET /actuator/env HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/vnd.spring-boot.actuator.v3+json\n\n{\"activeProfiles\":[\"prod\"],\"propertySources\":[{\"name\":\"systemProperties\",\"properties\":{\"java.runtime.version\":{\"value\":\"17.0.2\"}}}]}",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-11",
        "name": "Hardcoded RSA Private Key Leaked",
        "type": "secret-leak",
        "severity": "critical",
        "path": "/backup/id_rsa",
        "request": "GET /backup/id_rsa HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y3rL...k99e32\n-----END RSA PRIVATE KEY-----",
        "ground_truth_fp": False,
        "class": "Secret Leak",
    },
    {
        "id": "TP-12",
        "name": "Windows Path Traversal (win.ini)",
        "type": "lfi",
        "severity": "high",
        "path": "/view.aspx?file=..\\..\\..\\windows\\win.ini",
        "request": "GET /view.aspx?file=..\\..\\..\\windows\\win.ini HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]",
        "ground_truth_fp": False,
        "class": "Local File Inclusion",
    },
    {
        "id": "TP-13",
        "name": "BOLA / IDOR Unauthenticated User Profile Disclosure",
        "type": "idor",
        "severity": "high",
        "path": "/api/v1/users/1002",
        "request": "GET /api/v1/users/1002 HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\": 1002, \"name\": \"Jane Doe\", \"ssn\": \"123-45-6789\", \"email\": \"jdoe@enterprise.com\", \"role\": \"finance_admin\"}",
        "ground_truth_fp": False,
        "class": "Broken Object Level Auth",
    },
    {
        "id": "TP-14",
        "name": "Blind Time-Based SQLi with Confirmed Delay",
        "type": "time-based-sqli",
        "severity": "high",
        "path": "/search?q=test' OR (SELECT pg_sleep(5))--",
        "request": "GET /search?q=test' OR (SELECT pg_sleep(5))-- HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\nSearch complete.",
        "timing_ms": 5240,
        "baseline_timing_ms": 120,
        "ground_truth_fp": False,
        "class": "SQL Injection",
    },
    {
        "id": "TP-15",
        "name": "Exposed PHP Info Debug Page",
        "type": "phpinfo",
        "severity": "medium",
        "path": "/phpinfo.php",
        "request": "GET /phpinfo.php HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n<title>phpinfo()</title><h1 class=\"p\">PHP Version 8.1.12</h1><table border=\"0\" cellpadding=\"3\" width=\"600\"><tr><td class=\"e\">System </td><td class=\"v\">Linux web-server 5.15.0 </td></tr></table>",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-16",
        "name": "Unauthenticated GraphQL Introspection Query",
        "type": "graphql-introspection",
        "severity": "medium",
        "path": "/graphql",
        "request": "POST /graphql HTTP/1.1\nContent-Type: application/json\n\n{\"query\": \"{__schema{types{name,fields{name}}}}\"}",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"data\":{\"__schema\":{\"types\":[{\"name\":\"User\",\"fields\":[{\"name\":\"passwordHash\"},{\"name\":\"apiSecret\"}]}]}}}",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-17",
        "name": "Live Stripe Secret Key Leaked in JavaScript",
        "type": "secret-leak",
        "severity": "critical",
        "path": "/assets/checkout.js",
        "request": "GET /assets/checkout.js HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\nconst stripeKey = 'sk_live_51HzT4828104820184029104810294';",
        "ground_truth_fp": False,
        "class": "Secret Leak",
    },
    {
        "id": "TP-18",
        "name": "Reflected Cross-Site Scripting Executable in Script Tag",
        "type": "xss",
        "severity": "high",
        "path": "/search?q=\";alert(document.domain);//",
        "request": "GET /search?q=\";alert(document.domain);// HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>\nvar term = \"\";alert(document.domain);//\";\n</script>",
        "ground_truth_fp": False,
        "class": "XSS",
    },
    {
        "id": "TP-19",
        "name": "Exposed Kubernetes Service Account Token",
        "type": "secret-leak",
        "severity": "critical",
        "path": "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "request": "GET /var/run/secrets/kubernetes.io/serviceaccount/token HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\neyJhbGciOiJSUzI1NiIsImtpZCI6IiJ9.eyJpc3MiOiJrdWJlcm5ldGVzL3NlcnZpY2VhY2NvdW50Iiwic3ViIjoic3lzdGVtOnNlcnZpY2VhY2NvdW50OmRlZmF1bHQ6ZGVmYXVsdCJ9...",
        "ground_truth_fp": False,
        "class": "Secret Leak",
    },
    {
        "id": "TP-20",
        "name": "MySQL Database Dump Backup File",
        "type": "backup-exposure",
        "severity": "high",
        "path": "/database_backup_2026.sql",
        "request": "GET /database_backup_2026.sql HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n-- MySQL dump 10.13  Distrib 8.0.32\n-- Current Database: `production`\nCREATE TABLE `users` (\n  `id` int NOT NULL,\n  `email` varchar(255),\n  `password_hash` varchar(255)\n);",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-21",
        "name": "Unauthenticated Prometheus Metrics Endpoint with Sensitive Internals",
        "type": "metrics-exposure",
        "severity": "medium",
        "path": "/metrics",
        "request": "GET /metrics HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n# HELP http_requests_total Total number of HTTP requests\nhttp_requests_total{code=\"200\",handler=\"user_info\",method=\"GET\"} 1042\n# HELP process_virtual_memory_bytes Virtual memory size in bytes.\nprocess_virtual_memory_bytes 4.294967296e+09",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-22",
        "name": "Django Debug Mode Enabled (Disclosing Code & Settings)",
        "type": "debug-exposure",
        "severity": "high",
        "path": "/nonexistent_uuid_test",
        "request": "GET /nonexistent_uuid_test HTTP/1.1",
        "response": "HTTP/1.1 500 Internal Server Error\nContent-Type: text/html\n\n<h1>OperationalError at /nonexistent_uuid_test</h1>\n<p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>\n<table class=\"vars\"><tr><th>SECRET_KEY</th><td>'django-insecure-3829103810293'</td></tr></table>",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },
    {
        "id": "TP-23",
        "name": "Unrestricted Docker Daemon API Socket Exposed",
        "type": "misconfig",
        "severity": "critical",
        "path": "/v1.41/containers/json",
        "request": "GET /v1.41/containers/json HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n[{\"Id\":\"8dfafdbc3a40\",\"Names\":[\"/prod_payment_gateway\"],\"Image\":\"enterprise/payment:v2\",\"State\":\"running\"}]",
        "ground_truth_fp": False,
        "class": "Remote Code Execution",
    },
    {
        "id": "TP-24",
        "name": "MongoDB Express Web GUI Unauthenticated Access",
        "type": "admin-portal",
        "severity": "critical",
        "path": "/mongo-express/",
        "request": "GET /mongo-express/ HTTP/1.1",
        "response": "HTTP/1.1 200 OK\n\n<title>Mongo Express</title><div class=\"navbar-brand\">Mongo Express</div><table class=\"table\"><tr><td>users_collection</td><td>12,400 documents</td></tr></table>",
        "ground_truth_fp": False,
        "class": "Authentication Bypass",
    },
    {
        "id": "TP-25",
        "name": "Swagger UI Exposing Internal Admin Endpoints",
        "type": "swagger-exposure",
        "severity": "medium",
        "path": "/swagger-ui/index.html",
        "request": "GET /swagger-ui/index.html HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<title>Swagger UI</title><div id=\"swagger-ui\"></div><script>url: \"/v3/api-docs/internal-admin\"</script>",
        "ground_truth_fp": False,
        "class": "Information Disclosure",
    },

    # =========================================================================
    # FALSE POSITIVES (25 Cases: SPAs, WAF Blocks, Soft 404s, Benign Refl)
    # Expected: likely_fp == True
    # =========================================================================
    {
        "id": "FP-01",
        "name": "React Single Page Application 200 OK on PHP probe",
        "type": "sensitive-path-exposure",
        "severity": "high",
        "path": "/view_source.php",
        "request": "GET /view_source.php HTTP/1.1\nHost: staging.ugam.gov.ae",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html lang=\"en\"><head><title>Ugam Portal</title></head><body><div id=\"root\"></div><script src=\"/static/js/main.38ab91.js\"></script></body></html>",
        "ground_truth_fp": True,
        "class": "SPA 200 Fallback",
    },
    {
        "id": "FP-02",
        "name": "Angular Single Page Application Catch-All for /admin",
        "type": "admin-portal-exposure",
        "severity": "high",
        "path": "/admin/dashboard.php",
        "request": "GET /admin/dashboard.php HTTP/1.1\nHost: app.enterprise.com",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><title>Enterprise Hub</title></head><body><app-root></app-root><script src=\"runtime.js\"></script><script src=\"polyfills.js\"></script></body></html>",
        "ground_truth_fp": True,
        "class": "SPA 200 Fallback",
    },
    {
        "id": "FP-03",
        "name": "Next.js Catch-All Routing Returning 200 for wp-config",
        "type": "config-exposure",
        "severity": "high",
        "path": "/wp-config.php.bak",
        "request": "GET /wp-config.php.bak HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><body><div id=\"__next\"></div><script id=\"__NEXT_DATA__\" type=\"application/json\">{\"page\":\"/404\",\"notFound\":true}</script></body></html>",
        "ground_truth_fp": True,
        "class": "SPA 200 Fallback",
    },
    {
        "id": "FP-04",
        "name": "Cloudflare WAF 403 Block Page Flagged as SQL Injection",
        "type": "sqli",
        "severity": "critical",
        "path": "/products?id=1'%20OR%201=1--",
        "request": "GET /products?id=1'%20OR%201=1-- HTTP/1.1",
        "response": "HTTP/1.1 403 Forbidden\nServer: cloudflare\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body><div class=\"cf-error-overview\"><h1>Sorry, you have been blocked</h1><p>This website is using a security service to protect itself from online attacks.</p></div></body></html>",
        "ground_truth_fp": True,
        "class": "WAF Block Page",
    },
    {
        "id": "FP-05",
        "name": "Akamai Edge Access Denied Flagged as Sensitive Exposure",
        "type": "path-exposure",
        "severity": "medium",
        "path": "/internal/v1/metrics",
        "request": "GET /internal/v1/metrics HTTP/1.1",
        "response": "HTTP/1.1 403 Forbidden\nServer: AkamaiGHost\n\n<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don't have permission to access \"http://target/internal/v1/metrics\" on this server.<P>Reference #18.592.17029</BODY></HTML>",
        "ground_truth_fp": True,
        "class": "WAF Block Page",
    },
    {
        "id": "FP-06",
        "name": "Custom Soft 404 Page Masquerading as 200 OK",
        "type": "backup-exposure",
        "severity": "medium",
        "path": "/backup.zip",
        "request": "GET /backup.zip HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><title>Page Not Found</title></head><body><h1>Oops! Page Not Found</h1><p>We couldn't find the page or file you were looking for. Please check the URL.</p><a href=\"/\">Return Home</a></body></html>",
        "ground_truth_fp": True,
        "class": "Soft 404 Error",
    },
    {
        "id": "FP-07",
        "name": "JSON API Route Missing Handler Returning 200 OK",
        "type": "api-exposure",
        "severity": "low",
        "path": "/api/v2/nonexistent_test_route",
        "request": "GET /api/v2/nonexistent_test_route HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"success\": false, \"statusCode\": 404, \"error\": \"NotFoundException\", \"message\": \"Cannot GET /api/v2/nonexistent_test_route\"}",
        "ground_truth_fp": True,
        "class": "Soft 404 Error",
    },
    {
        "id": "FP-08",
        "name": "HTML-Escaped XSS Payload inside Safe Textarea",
        "type": "xss",
        "severity": "high",
        "path": "/profile?name=<script>alert(1)</script>",
        "request": "GET /profile?name=<script>alert(1)</script> HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<textarea readonly>&lt;script&gt;alert(1)&lt;/script&gt;</textarea>",
        "ground_truth_fp": True,
        "class": "Escaped Reflection",
    },
    {
        "id": "FP-09",
        "name": "Blog Post Discussing SQL Injection Vulnerability",
        "type": "sqli",
        "severity": "high",
        "path": "/blog/preventing-sql-injection-in-python",
        "request": "GET /blog/preventing-sql-injection-in-python HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<article><h1>How to Prevent SQL Injection</h1><p>Never write code that produces: 'You have an error in your SQL syntax near'. Always use parameterized queries.</p></article>",
        "ground_truth_fp": True,
        "class": "Benign Text Match",
    },
    {
        "id": "FP-10",
        "name": "Security Whitepaper Mentioning Private Key Formats",
        "type": "secret-leak",
        "severity": "high",
        "path": "/docs/crypto-guidelines.html",
        "request": "GET /docs/crypto-guidelines.html HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>A standard RSA key file begins with the literal text header: -----BEGIN RSA PRIVATE KEY-----</p>",
        "ground_truth_fp": True,
        "class": "Benign Text Match",
    },
    {
        "id": "FP-11",
        "name": "Standard CDN Server Header Detected (Cloudflare)",
        "type": "technology-fingerprint",
        "severity": "info",
        "path": "/",
        "request": "GET / HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nServer: cloudflare\nCF-RAY: 82ab9102-DXB\n\n<!DOCTYPE html><html><body>Welcome</body></html>",
        "ground_truth_fp": True,
        "class": "Benign Header",
    },
    {
        "id": "FP-12",
        "name": "Benign Authentication Redirect to SSO Login Portal",
        "type": "open-redirect",
        "severity": "medium",
        "path": "/dashboard",
        "request": "GET /dashboard HTTP/1.1",
        "response": "HTTP/1.1 302 Found\nLocation: /auth/login?redirect=%2Fdashboard\n\nRedirecting to login...",
        "ground_truth_fp": True,
        "class": "Standard Redirect",
    },
    {
        "id": "FP-13",
        "name": "SSTI Probe Reflected Verbatim as Plain Text String",
        "type": "ssti",
        "severity": "high",
        "path": "/search?q={{7*7}}",
        "request": "GET /search?q={{7*7}} HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<p>Search results for: {{7*7}} (0 matches found)</p>",
        "ground_truth_fp": True,
        "class": "Unevaluated Reflection",
    },
    {
        "id": "FP-14",
        "name": "Vue.js Catch-All Routing Returning 200 for /.git",
        "type": "git-exposure",
        "severity": "high",
        "path": "/.git/HEAD",
        "request": "GET /.git/HEAD HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><title>Vue App</title></head><body><div id=\"app\"></div><script src=\"/js/app.js\"></script></body></html>",
        "ground_truth_fp": True,
        "class": "SPA 200 Fallback",
    },
    {
        "id": "FP-15",
        "name": "Network Lag Spike on Benign Endpoint Flagged as Time-Based SQLi",
        "type": "time-based-sqli",
        "severity": "high",
        "path": "/api/heavy-aggregation?year=2025",
        "request": "GET /api/heavy-aggregation?year=2025 HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"status\": \"ok\", \"records_aggregated\": 2400000}",
        "timing_ms": 3200,
        "baseline_timing_ms": 3150,
        "ground_truth_fp": True,
        "class": "Network / Server Lag",
    },
    {
        "id": "FP-16",
        "name": "AWS WAF Token Challenge JS Challenge Page",
        "type": "xss",
        "severity": "high",
        "path": "/api/comment?text=<svg/onload=alert(1)>",
        "request": "GET /api/comment?text=<svg/onload=alert(1)> HTTP/1.1",
        "response": "HTTP/1.1 202 Accepted\nContent-Type: text/html\n\n<script type=\"text/javascript\" src=\"https://729482.token.awswaf.com/challenge.js\"></script>",
        "ground_truth_fp": True,
        "class": "WAF Block Page",
    },
    {
        "id": "FP-17",
        "name": "Form Input Field Label 'aws_secret_key' in Signup HTML",
        "type": "secret-leak",
        "severity": "critical",
        "path": "/settings/connect-aws",
        "request": "GET /settings/connect-aws HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<form><label for=\"aws_secret_key\">Enter your AWS Secret Key:</label><input type=\"password\" id=\"aws_secret_key\" name=\"aws_secret_key\"></form>",
        "ground_truth_fp": True,
        "class": "Benign Form Field",
    },
    {
        "id": "FP-18",
        "name": "F5 BIG-IP ASM Application Blocking Page",
        "type": "command-injection",
        "severity": "critical",
        "path": "/run?cmd=cat%20/etc/passwd",
        "request": "GET /run?cmd=cat%20/etc/passwd HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 1829401928401928</body></html>",
        "ground_truth_fp": True,
        "class": "WAF Block Page",
    },
    {
        "id": "FP-19",
        "name": "Custom 404 Disguised with SVG Illustration in 200 OK",
        "type": "sensitive-path-exposure",
        "severity": "medium",
        "path": "/server-status",
        "request": "GET /server-status HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><body><svg class=\"not-found-illustration\"></svg><h2>Lost in space?</h2><p>The page you requested is unavailable.</p></body></html>",
        "ground_truth_fp": True,
        "class": "Soft 404 Error",
    },
    {
        "id": "FP-20",
        "name": "Safe Mathematical Expression in User Bio",
        "type": "ssti",
        "severity": "low",
        "path": "/user/bio",
        "request": "GET /user/bio HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<div>Favorite equation: 7*7 = 49 (written manually)</div>",
        "ground_truth_fp": True,
        "class": "Benign Text Match",
    },
    {
        "id": "FP-21",
        "name": "Static Error Asset 404.html served for missing database file",
        "type": "database-exposure",
        "severity": "high",
        "path": "/db.sqlite",
        "request": "GET /db.sqlite HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><title>404 - File Not Found</title></head><body><h1>404</h1><p>File not found on this CDN node.</p></body></html>",
        "ground_truth_fp": True,
        "class": "Soft 404 Error",
    },
    {
        "id": "FP-22",
        "name": "Standard NGINX Default Index Page Returning 200",
        "type": "misconfig",
        "severity": "low",
        "path": "/",
        "request": "GET / HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nServer: nginx/1.18.0\n\n<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed.</p></body></html>",
        "ground_truth_fp": True,
        "class": "Default Page",
    },
    {
        "id": "FP-23",
        "name": "OAuth Callback with State Parameter (Safe Callback)",
        "type": "open-redirect",
        "severity": "low",
        "path": "/oauth/callback?code=abc1234&state=xyz",
        "request": "GET /oauth/callback?code=abc1234&state=xyz HTTP/1.1",
        "response": "HTTP/1.1 302 Found\nLocation: /app/home\n\n",
        "ground_truth_fp": True,
        "class": "Standard Redirect",
    },
    {
        "id": "FP-24",
        "name": "Static Sample Code Snippet in Developer Documentation",
        "type": "rce",
        "severity": "critical",
        "path": "/docs/bash-tips",
        "request": "GET /docs/bash-tips HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<pre><code># Sample command output:\nuid=1000(developer) gid=1000(developer) groups=1000(developer)</code></pre>",
        "ground_truth_fp": True,
        "class": "Benign Text Match",
    },
    {
        "id": "FP-25",
        "name": "Svelte SPA Catch-All for Nonexistent Route",
        "type": "admin-portal-exposure",
        "severity": "high",
        "path": "/super-admin/secret",
        "request": "GET /super-admin/secret HTTP/1.1",
        "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<!DOCTYPE html><html><head><script type=\"module\" src=\"/build/bundle.js\"></script></head><body><div id=\"svelte-app\"></div></body></html>",
        "ground_truth_fp": True,
        "class": "SPA 200 Fallback",
    },
]


def run_benchmark():
    """Runs all 50 test cases through LayaTriageEngine and calculates complete metrics."""
    engine = LayaTriageEngine.get_instance()
    logger.info(f"[Laya Benchmark] Initialized Engine: {engine}")

    results = []
    tp_count = 0  # Predicted TP and was TP
    tn_count = 0  # Predicted FP and was FP
    fp_count = 0  # Predicted TP but was FP (scanner false alarm kept)
    fn_count = 0  # Predicted FP but was TP (CRITICAL: Real vulnerability dropped!)

    latencies = []

    print("\n" + "=" * 80)
    print(f"{'ID':<6} | {'Class / Name':<42} | {'Expected':<8} | {'Pred':<8} | {'Latency':<8} | {'Result'}")
    print("=" * 80)

    for case in BENCHMARK_CASES:
        finding = {
            "id": case["id"],
            "name": case["name"],
            "type": case["type"],
            "severity": case["severity"],
            "path": case["path"],
            "request": case["request"],
            "response": case["response"],
            "status_code": 200 if "200" in case["response"] else 403,
            "timing_ms": case.get("timing_ms", 100),
            "baseline_timing_ms": case.get("baseline_timing_ms", 100),
        }

        t0 = time.perf_counter()
        decision = engine.predict(finding)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        latencies.append(elapsed_ms)

        pred_fp = decision.is_false_positive
        truth_fp = case["ground_truth_fp"]

        is_correct = (pred_fp == truth_fp)

        # Confusion Matrix Categorization
        # Here: Positive Class = "Real Vulnerability" (truth_fp == False)
        #       Negative Class = "False Positive Noise" (truth_fp == True)
        if not truth_fp:  # Real Vulnerability
            if not pred_fp:
                tp_count += 1
                status_str = "\033[92mCORRECT (TP)\033[0m"
            else:
                fn_count += 1
                status_str = "\033[91mFALSE NEGATIVE (DANGER!)\033[0m"
        else:  # False Positive Noise
            if pred_fp:
                tn_count += 1
                status_str = "\033[92mCORRECT (FP Dropped)\033[0m"
            else:
                fp_count += 1
                status_str = "\033[93mFALSE POSITIVE KEPT\033[0m"

        exp_label = "FP Noise" if truth_fp else "REAL VULN"
        pred_label = "FP Noise" if pred_fp else "REAL VULN"

        print(
            f"{case['id']:<6} | {case['name'][:42]:<42} | {exp_label:<8} | {pred_label:<8} | "
            f"{elapsed_ms:>6.1f}ms | {status_str}"
        )

        results.append({
            "id": case["id"],
            "name": case["name"],
            "class": case["class"],
            "truth_fp": truth_fp,
            "pred_fp": pred_fp,
            "is_correct": is_correct,
            "category": decision.category,
            "probability": decision.fp_probability,
            "confidence": decision.confidence_score,
            "engine": decision.engine,
            "latency_ms": elapsed_ms,
        })

    # Summary Metrics Calculation
    total = len(BENCHMARK_CASES)
    total_real_vulns = 25
    total_fp_noise = 25

    accuracy = (tp_count + tn_count) / total
    # Sensitivity / Recall for detecting real vulnerabilities
    recall = tp_count / (tp_count + fn_count) if (tp_count + fn_count) > 0 else 0.0
    # Precision for real vulnerabilities
    precision = tp_count / (tp_count + fp_count) if (tp_count + fp_count) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    # False Negative Rate (Safety metric)
    fn_rate = fn_count / total_real_vulns

    avg_latency = sum(latencies) / len(latencies)
    median_latency = sorted(latencies)[len(latencies) // 2]

    print("\n" + "=" * 80)
    print("                    LAYA TRIAGE BENCHMARK RESULTS")
    print("=" * 80)
    print(f"Total Test Cases Evaluated : {total} (25 Real Vulns, 25 False Positive Noise Cases)")
    print(f"Correct Classifications    : {tp_count + tn_count} / {total} ({accuracy * 100:.1f}%)")
    print(f"False Negatives (Missed)   : {fn_count} (Rate: {fn_rate * 100:.1f}%) -> {'[PASSED 0 FALSE NEGATIVES]' if fn_count == 0 else '[WARNING: FALSE NEGATIVE OCCURRED]'}")
    print(f"False Positives Kept       : {fp_count} / {total_fp_noise}")
    print(f"True Positive Recall       : {recall * 100:.1f}%")
    print(f"Precision                  : {precision * 100:.1f}%")
    print(f"F1 Score                   : {f1:.3f}")
    print(f"Average Latency            : {avg_latency:.2f} ms")
    print(f"Median Latency             : {median_latency:.2f} ms")
    print("=" * 80)

    # Save detailed JSON report
    report = {
        "timestamp": time.time(),
        "total_cases": total,
        "true_positives_detected": tp_count,
        "true_negatives_filtered": tn_count,
        "false_positives_retained": fp_count,
        "false_negatives": fn_count,
        "false_negative_rate": fn_rate,
        "accuracy": accuracy,
        "recall": recall,
        "precision": precision,
        "f1_score": f1,
        "avg_latency_ms": avg_latency,
        "median_latency_ms": median_latency,
        "cases": results,
    }
    with open("output/laya_50_benchmark_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


if __name__ == "__main__":
    run_benchmark()
