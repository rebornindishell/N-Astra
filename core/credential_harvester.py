"""
Credential Harvester
Autonomous discovery of hardcoded credentials, login hints, and sensitive tokens
from HTTP responses, HTML comments, placeholders, debug endpoints, and configuration files.

Designed for high speed and minimal memory footprint (<20MB RAM, zero system bloat).
"""

import re
import json
import logging
from typing import List, Dict, Any, Optional, Set
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)

# Common regex patterns for credentials in comments, text, or debug outputs
CREDENTIAL_PATTERNS = [
    # user/pass or username/password hints: "user: admin, pass: password"
    re.compile(r'(?:user(?:name)?|login|account)\s*[:=\-]\s*[\'"]?([a-zA-Z0-9_\-\.@]+)[\'"]?\s*(?:,|;|\||\band\b)?\s*(?:pass(?:word)?|secret|pin)\s*[:=\-]\s*[\'"]?([^\s\'";,\r\n]+)[\'"]?', re.IGNORECASE),
    # "admin / password" or "guest:guest" style pairs
    re.compile(r'\b(admin|root|guest|test|bee|demo|user|msfadmin)\s*[:/|]\s*([a-zA-Z0-9_\-\.@!#%]+)\b', re.IGNORECASE),
    # HTML comments mentioning login: <!-- login with admin / password -->
    re.compile(r'<!--.*?login(?:\s+with)?\s+([a-zA-Z0-9_\-\.@]+)\s*(?:/|:|\band\b|,)\s*([a-zA-Z0-9_\-\.@!#%]+).*?-->', re.IGNORECASE | re.DOTALL),
    # Default credentials pattern: default: admin/admin
    re.compile(r'default\s*(?:credentials?|login)?\s*[:=\-]\s*([a-zA-Z0-9_\-\.@]+)\s*[:/]\s*([a-zA-Z0-9_\-\.@!#%]+)', re.IGNORECASE),
]

# Sensitive endpoint keywords likely to expose credentials
SENSITIVE_ENDPOINTS = [
    "/passwords/accounts.txt",
    "/passwords/",
    "/_debug",
    "/users/v1/_debug",
    "/api/_debug",
    "/config.inc",
    "/config.php.bak",
    "/.env",
    "/credentials.json",
    "/swagger.json",
    "/openapi.json"
]


class CredentialHarvester:
    """
    Scans crawled responses, HTML elements, and candidate debug endpoints
    to autonomously detect and harvest credentials.
    """

    @staticmethod
    def extract_from_html(html_content: str, source_url: str = "") -> List[Dict[str, str]]:
        """
        Extract credentials from HTML comments, placeholder attributes, and visible hints.
        """
        if not html_content or len(html_content) > 10_000_000:
            return []

        harvested: List[Dict[str, str]] = []
        seen_pairs: Set[str] = set()

        def add_cred(u: str, p: str, src: str):
            u_clean = u.strip().strip("'\"")
            p_clean = p.strip().strip("'\"")
            if 2 <= len(u_clean) <= 50 and 2 <= len(p_clean) <= 60:
                pair_key = f"{u_clean.lower()}:{p_clean}"
                if pair_key not in seen_pairs:
                    seen_pairs.add(pair_key)
                    harvested.append({
                        "user": u_clean,
                        "pass": p_clean,
                        "source": src,
                        "source_url": source_url
                    })

        # 1. Inspect HTML comments
        comments = re.findall(r'<!--(.*?)-->', html_content, re.DOTALL)
        for comment in comments:
            c_text = comment.strip()
            if any(k in c_text.lower() for k in ("login", "user", "pass", "cred", "account", "default")):
                for pat in CREDENTIAL_PATTERNS:
                    for m in pat.finditer(c_text):
                        add_cred(m.group(1), m.group(2), "HTML Comment")

        # 2. Inspect input placeholder attributes (e.g., placeholder="admin" or placeholder="password")
        placeholders = re.findall(r'<input[^>]+placeholder=[\'"]([^\'"]+)[\'"][^>]*>', html_content, re.IGNORECASE)
        potential_user = None
        for ph in placeholders:
            ph_low = ph.lower()
            if ph_low in ("admin", "guest", "bee", "root", "test", "demo"):
                potential_user = ph
            elif potential_user and ph_low in ("password", "admin", "guest", "bug", "root", "p@ssword", "123456"):
                add_cred(potential_user, ph, "Input Placeholder Hint")
                potential_user = None

        # 3. Inspect raw text snippets around "default credentials"
        for pat in CREDENTIAL_PATTERNS:
            for m in pat.finditer(html_content[:50000]):  # check initial 50KB for fast detection
                add_cred(m.group(1), m.group(2), "Page Text Hint")

        # 4. Check for comma or pipe-delimited account lists (like Mutillidae accounts.txt)
        lines = html_content.splitlines()
        for line in lines:
            line_str = line.strip()
            if "'" in line_str or '"' in line_str:
                parts = re.findall(r'[\'"]([^\'"]+)[\'"]', line_str)
                if len(parts) >= 2:
                    if parts[0].lower() in ("admin", "adrian", "john", "ed", "guest", "bee", "root", "test"):
                        add_cred(parts[0], parts[1], "Exposed Account List")

        return harvested

    @staticmethod
    def extract_from_json(json_data: Any, source_url: str = "") -> List[Dict[str, str]]:
        """
        Inspect JSON responses (e.g. from /_debug or /users) for credentials and sensitive tokens.
        """
        harvested: List[Dict[str, str]] = []
        if isinstance(json_data, dict):
            # Check for direct user list (e.g. VAmPI /users/v1/_debug: {"users": [{"username": "...", "password": "..."}]})
            users_list = json_data.get("users") or json_data.get("data") or json_data.get("accounts")
            if isinstance(users_list, list):
                for u in users_list:
                    if isinstance(u, dict):
                        uname = u.get("username") or u.get("user") or u.get("login") or u.get("name")
                        pwd = u.get("password") or u.get("pass") or u.get("hash")
                        if uname and pwd:
                            harvested.append({
                                "user": str(uname),
                                "pass": str(pwd),
                                "source": "API Debug Exposure",
                                "source_url": source_url
                            })
        elif isinstance(json_data, list):
            for item in json_data:
                if isinstance(item, dict):
                    uname = item.get("username") or item.get("user")
                    pwd = item.get("password") or item.get("pass")
                    if uname and pwd:
                        harvested.append({
                            "user": str(uname),
                            "pass": str(pwd),
                            "source": "API Endpoint User List",
                            "source_url": source_url
                        })
        return harvested

    @staticmethod
    def check_wellknown_credential_files(base_url: str) -> List[Dict[str, str]]:
        """
        Directly check high-value known sensitive locations (e.g. /passwords/accounts.txt).
        Handles both root domains and subpath application roots.
        """
        import urllib.request
        clean_base = base_url.rstrip("/")
        harvested: List[Dict[str, str]] = []
        for path in SENSITIVE_ENDPOINTS:
            rel_path = path.lstrip("/")
            # Check both application subpath and domain root
            candidate_urls = [f"{clean_base}/{rel_path}"]
            p = urlparse(clean_base)
            root_url = f"{p.scheme}://{p.netloc}/{rel_path}"
            if root_url not in candidate_urls:
                candidate_urls.append(root_url)

            for target in candidate_urls:
                try:
                    req = urllib.request.Request(
                        target,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
                    )
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        if resp.status == 200:
                            body = resp.read().decode("utf-8", errors="ignore")
                            # Try JSON first
                            try:
                                data = json.loads(body)
                                creds = CredentialHarvester.extract_from_json(data, target)
                                harvested.extend(creds)
                            except Exception:
                                # Try HTML/Text
                                creds = CredentialHarvester.extract_from_html(body, target)
                                harvested.extend(creds)
                except Exception:
                    pass
        return harvested
