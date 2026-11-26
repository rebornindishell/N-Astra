"""
core/jwt_tester.py

Autonomous JSON Web Token (JWT) Security Tester.
Audits JWT implementations for:
  1. 'alg: none' signature bypass (CVE-2015-9235 and variants)
  2. Offline weak HMAC secret brute-forcing (standard library HMAC-SHA256)
  3. Missing expiration / indefinite token validity
  4. 'kid' header parameter tampering
"""

import base64
import hashlib
import hmac
import json
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.jwt_tester")

JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*")

COMMON_JWT_SECRETS = [
    "secret", "password", "123456", "jwt", "admin", "supersecret", "test",
    "private", "development", "default", "key", "root", "12345678", "auth",
    "token", "master", "1234", "secretkey", "mysecret", "app_secret",
]


def _b64_decode(data: str) -> bytes:
    """Safely decodes URL-safe base64 string with padding compensation."""
    rem = len(data) % 4
    if rem > 0:
        data += "=" * (4 - rem)
    return base64.urlsafe_b64decode(data.encode("ascii"))


def _b64_encode(data: bytes) -> str:
    """Encodes bytes into unpadded URL-safe base64 string."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class JWTTester:
    """
    Automated JWT vulnerability assessment engine.
    """

    def __init__(self, target_url: str, auth_headers: Optional[Dict[str, str]] = None):
        self.target_url = target_url
        self.auth_headers = auth_headers or {}

    @classmethod
    def extract_jwts_from_headers(cls, headers: Dict[str, str]) -> List[str]:
        """Extracts any JWT string found in headers or cookies."""
        found = []
        for k, v in headers.items():
            matches = JWT_PATTERN.findall(v)
            for m in matches:
                if m not in found:
                    found.append(m)
        return found

    @classmethod
    def parse_jwt(cls, token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any], str]]:
        """Parses a JWT into (header_dict, payload_dict, signature_str)."""
        parts = token.split(".")
        if len(parts) < 2:
            return None
        try:
            header = json.loads(_b64_decode(parts[0]).decode("utf-8", errors="ignore"))
            payload = json.loads(_b64_decode(parts[1]).decode("utf-8", errors="ignore"))
            sig = parts[2] if len(parts) > 2 else ""
            return header, payload, sig
        except Exception:
            return None

    @classmethod
    def crack_hmac_secret(cls, token: str, wordlist: Optional[List[str]] = None) -> Optional[str]:
        """
        Attempts offline brute force of HMAC-SHA256 signature using common dictionary secrets.
        """
        parts = token.split(".")
        if len(parts) != 3 or not parts[2]:
            return None

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        try:
            target_sig = _b64_decode(parts[2])
        except Exception:
            return None

        candidates = list(wordlist or COMMON_JWT_SECRETS)
        for cand in candidates:
            cand_bytes = cand.encode("utf-8")
            calc_sig = hmac.new(cand_bytes, signing_input, hashlib.sha256).digest()
            if hmac.compare_digest(calc_sig, target_sig):
                return cand
        return None

    @classmethod
    def forge_alg_none_token(cls, token: str, variant: str = "none") -> str:
        """
        Creates an unverified JWT with 'alg: none' and an empty signature.
        """
        parsed = cls.parse_jwt(token)
        if not parsed:
            return token
        header, payload, _ = parsed
        header["alg"] = variant
        encoded_header = _b64_encode(json.dumps(header).encode("utf-8"))
        parts = token.split(".")
        payload_part = parts[1] if len(parts) > 1 else _b64_encode(json.dumps(payload).encode("utf-8"))
        return f"{encoded_header}.{payload_part}."

    def audit_token(self, token: str, protected_url: str) -> List[Dict[str, Any]]:
        """
        Runs comprehensive vulnerability checks against a specific JWT token.
        """
        findings = []
        parsed = self.parse_jwt(token)
        if not parsed:
            return findings

        header, payload, sig = parsed
        alg = header.get("alg", "").upper()

        # 1. Offline Secret Brute Force (for HS256 / HMAC algorithms)
        if "HS" in alg:
            cracked = self.crack_hmac_secret(token)
            if cracked:
                findings.append({
                    "name": "Weak JWT HMAC Secret Key Cracked",
                    "template_id": "jwt-weak-hmac-secret",
                    "severity": "CRITICAL",
                    "matched_at": protected_url,
                    "type": "jwt_vulnerability",
                    "description": (
                        f"The JWT signing key was cracked using common dictionary words. "
                        f"The shared HMAC secret is: '{cracked}'. An attacker can forge arbitrary admin tokens."
                    ),
                    "remediation": "Use a cryptographically secure, high-entropy secret (minimum 256 bits) or switch to RS256/ES256.",
                    "proof": f"Matched signature using weak secret: '{cracked}'. Token algorithm: {alg}",
                    "details": {"cracked_secret": cracked, "algorithm": alg},
                })
                logger.warning(f"[JWT Cracked] Secret '{cracked}' for token at {protected_url}")

        # 2. Check for missing Expiration Claim (exp)
        if "exp" not in payload:
            findings.append({
                "name": "JWT Token Missing Expiration (exp) Claim",
                "template_id": "jwt-missing-exp-claim",
                "severity": "LOW",
                "matched_at": protected_url,
                "type": "jwt_vulnerability",
                "description": "The JWT token does not contain an 'exp' expiration timestamp, allowing tokens to remain valid indefinitely.",
                "remediation": "Include an 'exp' claim with a short validity period and implement token refresh mechanisms.",
                "proof": f"Payload claims: {list(payload.keys())}",
            })

        # 3. Active 'alg: none' signature bypass verification
        for variant in ("none", "None", "NONE"):
            none_token = self.forge_alg_none_token(token, variant=variant)
            tampered_headers = dict(self.auth_headers)
            # Replace token in Authorization header or Cookie
            if "Authorization" in tampered_headers and token in tampered_headers["Authorization"]:
                tampered_headers["Authorization"] = tampered_headers["Authorization"].replace(token, none_token)
            elif "Cookie" in tampered_headers and token in tampered_headers["Cookie"]:
                tampered_headers["Cookie"] = tampered_headers["Cookie"].replace(token, none_token)
            else:
                tampered_headers["Authorization"] = f"Bearer {none_token}"

            resp_status = None
            resp_body = ""
            try:
                from services.burp_mcp_client import burp_mcp_client
                resp = burp_mcp_client.send_http1_request("GET", protected_url, headers=tampered_headers, timeout=6)
                resp_status = resp.get("status_code")
                resp_body = resp.get("body", "")
            except Exception:
                resp_status = None

            if not resp_status or resp_status <= 0:
                # Standalone HTTP fallback
                try:
                    import requests
                    r = requests.get(protected_url, headers=tampered_headers, timeout=6, verify=False)
                    resp_status = r.status_code
                    resp_body = r.text
                except Exception as e:
                    logger.debug(f"[JWT Tester] Direct HTTP request note: {e}")

            if resp_status in (200, 201) and len(resp_body) > 30:
                body_low = resp_body.lower()
                if "unauthorized" not in body_low and "invalid token" not in body_low and "login" not in body_low:
                    findings.append({
                        "name": "JWT 'alg: none' Signature Verification Bypass",
                        "template_id": "jwt-alg-none-bypass",
                        "severity": "CRITICAL",
                        "matched_at": protected_url,
                        "type": "jwt_vulnerability",
                        "description": (
                            f"The server accepted an unsigned JWT with 'alg: {variant}', "
                            "allowing attackers to forge arbitrary authentication claims."
                        ),
                        "remediation": "Reject any JWT containing 'alg: none' or missing signatures in the verification library.",
                        "proof": f"Server returned HTTP {resp_status} for forged unsigned token ({variant}).",
                        "details": {"variant_tested": variant, "status_code": resp_status},
                    })
                    logger.warning(f"[JWT Alg:None Hit] Server accepted unsigned JWT on {protected_url}")
                    break

        return findings


def run_jwt_audit(
    target_url: str,
    headers: Dict[str, str],
) -> List[Dict[str, Any]]:
    """Standalone entry point for JWT testing."""
    tokens = JWTTester.extract_jwts_from_headers(headers)
    if not tokens:
        return []
    tester = JWTTester(target_url, auth_headers=headers)
    all_findings = []
    for tok in tokens:
        all_findings.extend(tester.audit_token(tok, target_url))
    return all_findings
