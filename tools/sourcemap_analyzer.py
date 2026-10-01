"""
Sourcemap Deep Route & Secret Analyzer
Inspired by akha-sourcemap architecture.

Analyzes exposed JavaScript source maps (.js.map) and unminified frontend bundles
to uncover hardcoded cloud tokens, API keys, database connection strings,
internal RFC1918 infrastructure endpoints, and hidden REST/GraphQL routes,
while applying extensive false-positive suppression filters.
"""

import math
import re
from typing import Dict, List, Any, Optional

SECRET_PATTERNS: Dict[str, str] = {
    "AWS Access Key ID": r"(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
    "AWS Secret Access Key": r"(?i)(aws_secret_access_key|aws_secret|AWS_SECRET)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
    "Google Cloud API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Google OAuth Token": r"ya29\.[0-9A-Za-z\-_]+",
    "Azure Connection String": r"(?i)DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]+;?",
    "GitHub Token": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,}",
    "Slack Webhook / Token": r"xox[baprs]\-[0-9A-Za-z\-]+|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}",
    "Stripe Secret Key": r"sk_(?:test|live)_[0-9a-zA-Z]{24,}",
    "JSON Web Token (JWT)": r"eyJ[A-Za-z0-9\-_=]+\.eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*",
    "Database Connection String": r"(?i)(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|mssql):\/\/[^\s'\"]+",
    "Private Key Block": r"-{5}BEGIN\s+(?:RSA |EC |PGP |DSA |OPENSSH |ENCRYPTED )?PRIVATE\s+KEY-{5}",
    "Internal IP Address (RFC1918)": r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
    "Internal/Staging/Dev URL": r"(?i)https?://(?:localhost|127\.0\.0\.1|staging|dev|internal|admin|debug|sandbox)[.\-:][^\s'\"]*",
    "REST API Route Pattern": r"""(?i)['\"]\/(?:api|v[0-9]+|rest|graphql|internal|admin|auth|user|order|webhook)\/[a-zA-Z0-9/_\-{}:]+['\"]""",
    "GraphQL Introspection / Query": r"(?i)__schema|__type\s*\(|(?:query|mutation|subscription)\s+\w+\s*\{",
    "File Upload Handler Reference": r"(?i)['\"](?:https?://[^\s'\"]*)?/(?:upload|file|media|attachment|document)s?/[^\s'\"]*['\"]",
}

# Exhaustive false-positive suppression dictionary matching akha-sourcemap
FALSE_POSITIVE_PATTERNS = [
    r"@mui",
    r"@reduxjs",
    r"@webpack",
    r"@eslint",
    r"@prettier",
    r"@testing-library",
    r"example\.com",
    r"placeholder",
    r"your-email",
    r"0\.0\.0\.0",
    r"127\.0\.0\.1",
    r"developer\.mozilla",
    r"developer\.android",
    r"devtools",
    r"test-utils",
    r"spdx\.org",
    r"npmjs\.(org|com)",
]

COMPILED_FP = [re.compile(p, re.IGNORECASE) for p in FALSE_POSITIVE_PATTERNS]


def calculate_shannon_entropy(data: str) -> float:
    """Calculates the Shannon entropy of a string to detect high-entropy keys."""
    if not data:
        return 0.0
    entropy = 0.0
    for x in set(data):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log(p_x, 2)
    return entropy


class SourcemapAnalyzer:
    """
    Scans unminified JavaScript source files extracted from source maps.
    """

    @staticmethod
    def is_false_positive(candidate_text: str) -> bool:
        return any(fp.search(candidate_text) for fp in COMPILED_FP)

    @classmethod
    def scan_source_text(
        cls,
        source_code: str,
        source_filename: str = "",
        min_entropy: float = 4.2,
    ) -> List[Dict[str, Any]]:
        findings = []
        if not source_code:
            return findings

        # Check for matching secret and endpoint patterns
        for rule_name, pattern_str in SECRET_PATTERNS.items():
            for match in re.finditer(pattern_str, source_code):
                matched_val = match.group(0)
                if cls.is_false_positive(matched_val):
                    continue

                # For generic un-prefixed secrets, verify Shannon entropy to eliminate repetitive variable names
                if "Generic" in rule_name or "Entropy" in rule_name:
                    if len(matched_val) >= 16 and calculate_shannon_entropy(matched_val) < min_entropy:
                        continue

                snippet_start = max(0, match.start() - 40)
                snippet_end = min(len(source_code), match.end() + 40)
                snippet = source_code[snippet_start:snippet_end].replace("\n", " ").strip()

                findings.append({
                    "rule": rule_name,
                    "matched": matched_val[:80],
                    "file": source_filename,
                    "snippet": snippet,
                    "severity": "HIGH" if any(k in rule_name for k in ("Key", "Secret", "Token", "Password", "Private Key")) else "INFO",
                })

        return findings
