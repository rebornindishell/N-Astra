"""
core/secret_scanner.py

Passive API Key, Access Token & Secret Exposure Scanner.
Performs regex analysis over crawled response bodies, client-side JavaScript bundles,
and HTML sources without sending active intrusive probes.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.secret_scanner")

# Curated High-Confidence Secret Signatures
SECRET_PATTERNS: List[Tuple[str, str, str, str]] = [
    # (Rule Name, Severity, Template ID, Regex Pattern)
    (
        "AWS Access Key ID Leaked",
        "CRITICAL",
        "secret-aws-access-key",
        r"(?<![A-Z0-9])(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
    ),
    (
        "Google Cloud / Maps API Key Exposed",
        "HIGH",
        "secret-google-api-key",
        r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9_\-])",
    ),
    (
        "GitHub Personal Access Token Exposed",
        "CRITICAL",
        "secret-github-token",
        r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,60}",
    ),
    (
        "Slack API Token Exposed",
        "HIGH",
        "secret-slack-token",
        r"xox[baprs]-[0-9A-Za-z\-_]{10,48}",
    ),
    (
        "Stripe Live/Test API Key Exposed",
        "CRITICAL",
        "secret-stripe-key",
        r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,34}",
    ),
    (
        "RSA / OpenSSH Private Key Exposed",
        "CRITICAL",
        "secret-private-key",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    ),
    (
        "Database Connection String with Password",
        "CRITICAL",
        "secret-database-uri",
        r"(?i)(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis):\/\/[a-zA-Z0-9_\-\.]+:[^@\s]{3,}@[a-zA-Z0-9_\-\.]+",
    ),
    (
        "Hardcoded API Secret / Key Assignment",
        "HIGH",
        "secret-generic-api-key",
        r'(?i)(?:api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret)\s*[:=]\s*["\']([A-Za-z0-9+/\-_]{20,64})["\']',
    ),
    (
        "Exposed JWT Bearer Token in Source",
        "MEDIUM",
        "secret-jwt-token",
        r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{15,}',
    ),
    (
        "AWS Secret Access Key Exposed",
        "CRITICAL",
        "secret-aws-secret-key",
        r'(?i)(?:aws_secret_access_key|secret_access_key|secretkey|secret_key)\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']',
    ),
    (
        "Plaintext Credentials in HTML Source Comments",
        "HIGH",
        "secret-html-comment-credentials",
        r'(?i)<!--(?:(?!-->)[\s\S])*?\b(?:password|passwd|creds|credentials)\b\s*[:=]\s*["\']?([^\s"\'\->]{4,64})["\']?(?:(?!-->)[\s\S])*?-->',
    ),
    (
        "Hardcoded Password Assignment in Source",
        "HIGH",
        "secret-hardcoded-password",
        r'(?i)(?:password|passwd|user_password|admin_password)\s*[:=]\s*["\']([^"\'\s]{6,64})["\']',
    ),
]


def _mask_secret(secret: str) -> str:
    """Masks secret to prevent leaking full value into reports."""
    s = secret.strip()
    if len(s) <= 8:
        return s[:2] + "****"
    return s[:4] + ("*" * (len(s) - 8)) + s[-4:]


class SecretScanner:
    """
    Passive secret analysis engine.
    Scans responses for exposed credentials, directory listings, and sensitive headers.
    """

    @classmethod
    def scan_content(
        cls,
        content: str,
        source_url: str,
    ) -> List[Dict[str, Any]]:
        """
        Scans a single document / response body for secret leaks.
        """
        if not content or len(content) < 15:
            return []

        findings: List[Dict[str, Any]] = []

        for name, severity, template_id, pattern in SECRET_PATTERNS:
            try:
                matches = re.finditer(pattern, content)
                for match in matches:
                    raw_match = match.group(0)
                    extracted = match.group(1) if match.groups() else raw_match

                    ext_lower = extracted.lower()
                    if ext_lower in ("example", "sample", "your_key", "your-key", "my_secret", "changeme", "placeholder", "undefined", "null", "false", "true"):
                        continue
                    if len(set(ext_lower)) <= 3:  # e.g. "0000000000" or "xxxxxxxxx"
                        continue

                    # Filter: Exclude session/bearer tokens issued by legitimate authentication or token endpoints (RFC 6749 / RFC 7519)
                    if template_id == "secret-jwt-token" and source_url:
                        parsed_src = urllib.parse.urlparse(source_url)
                        p_lower = parsed_src.path.lower()
                        if any(auth_kw in p_lower for auth_kw in ("/login", "/token", "/auth", "/session", "/oauth")):
                            continue

                    start = max(0, match.start() - 30)
                    end = min(len(content), match.end() + 30)
                    context_snippet = content[start:end].replace("\n", " ").replace("\r", " ").strip()

                    masked = _mask_secret(extracted)

                    finding = {
                        "name": f"Exposed Secret Leaked: {name}",
                        "template_id": template_id,
                        "severity": severity,
                        "matched_at": source_url,
                        "type": "secret_exposure",
                        "description": (
                            f"Identified high-confidence exposed secret pattern ({name}) "
                            f"in response body or JavaScript source at '{source_url}'."
                        ),
                        "remediation": (
                            "Immediately revoke and rotate the exposed credential. "
                            "Ensure secrets are stored in environment variables or a secure secrets manager."
                        ),
                        "proof": f"Matched pattern: {masked} | Context: ...{context_snippet[:150]}...",
                        "details": {
                            "secret_type": name,
                            "masked_value": masked,
                            "source_url": source_url,
                        },
                    }
                    findings.append(finding)
                    logger.warning(f"[Secret Found] {name} at {source_url} ({masked})")
                    break
            except Exception as e:
                logger.debug(f"[Secret Scanner] Pattern match error for {name}: {e}")

        return findings

    @classmethod
    def scan_directory_listing(cls, body: str, source_url: str) -> Optional[Dict[str, Any]]:
        """
        Checks if response body contains directory indexing signatures.
        """
        if not body or len(body) < 20:
            return None

        body_low = body.lower()
        if any(sig in body_low for sig in ("<title>index of /", "<h1>index of /", "alt=\"[dir]\"", "[to parent directory]")):
            return {
                "name": "OWASP A05: Sensitive Directory Listing Exposed",
                "template_id": "directory-listing-enabled",
                "severity": "LOW",
                "matched_at": source_url,
                "cve_ids": ["CWE-548"],
                "type": "information_disclosure",
                "description": f"Directory listing is enabled on '{source_url}', exposing server file structures and sensitive artifacts.",
                "remediation": "Disable directory indexing (e.g., 'Options -Indexes' in Apache, 'autoindex off;' in Nginx).",
                "proof": body[:250].strip(),
                "details": {"verified": True, "source_url": source_url},
            }
        return None

    @classmethod
    def scan_sensitive_headers(cls, headers: Dict[str, str], source_url: str) -> List[Dict[str, Any]]:
        """
        Identifies sensitive internal proxy/gateway headers revealing internal infrastructure routing.
        """
        findings: List[Dict[str, Any]] = []
        if not headers:
            return findings

        sensitive_headers = []
        for h_name, h_val in headers.items():
            h_low = h_name.lower()
            if any(k in h_low for k in ("x-kong-proxy", "x-envoy-upstream", "x-backend-server", "x-internal-routing", "x-forwarded-for-internal")):
                sensitive_headers.append(f"{h_name}: {h_val}")

        if sensitive_headers:
            findings.append({
                "name": "OWASP A05: Internal Gateway / Proxy Header Disclosure",
                "template_id": "internal-gateway-header-leak",
                "severity": "LOW",
                "matched_at": source_url,
                "cve_ids": ["CWE-200"],
                "type": "information_disclosure",
                "description": f"Target discloses internal gateway/proxy headers revealing infrastructure routing details.",
                "remediation": "Strip sensitive internal headers at edge reverse proxies before sending responses to clients.",
                "proof": "\n".join(sensitive_headers[:5]),
                "details": {"headers": sensitive_headers, "source_url": source_url},
            })

        return findings

    @classmethod
    def scan_corpus(
        cls,
        response_corpus: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Scans an entire collection of (url, body, headers) pairs.
        """
        all_findings = []
        seen_header_hosts = set()
        for item in response_corpus:
            url = item.get("url", "")
            body = item.get("body", "")
            headers = item.get("headers", {})
            if url and body:
                all_findings.extend(cls.scan_content(body, url))
                dir_finding = cls.scan_directory_listing(body, url)
                if dir_finding:
                    all_findings.append(dir_finding)
            if url and headers:
                import urllib.parse
                host = urllib.parse.urlparse(url).netloc
                if host not in seen_header_hosts:
                    h_findings = cls.scan_sensitive_headers(headers, url)
                    if h_findings:
                        seen_header_hosts.add(host)
                        all_findings.extend(h_findings)
        return all_findings
