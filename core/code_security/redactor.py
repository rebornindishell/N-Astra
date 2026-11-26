"""
Pre-Flight Enterprise Secret Redaction Layer for N-Astra Code Security.

Strips live API keys, credentials, private keys, database passwords, and tokens
from source code snippets before transmitting them to LLM APIs (Laya, OpenAI, etc.).
Prevents client credential leakage while preserving code AST structure and line count.
"""
import re
from typing import Tuple, List, Pattern

REDACTED_PLACEHOLDER = "<REDACTED>"

# 1. High-confidence specific provider key patterns
PROVIDER_PATTERNS: List[Pattern] = [
    # AWS Access Key ID
    re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
    # OpenAI API Key
    re.compile(r'\b(sk-[a-zA-Z0-9_\-]{20,})\b'),
    # GitHub Tokens
    re.compile(r'\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b'),
    re.compile(r'\b(github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9_]{59})\b'),
    # Slack Tokens
    re.compile(r'\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b'),
    # Stripe Secret Keys
    re.compile(r'\b([sr]k_live_[0-9a-zA-Z]{24,})\b'),
    # Google API Key
    re.compile(r'\b(AIza[0-9A-Za-z\-_]{35})\b'),
    # JWT Tokens (standard 3-part base64)
    re.compile(r'\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b'),
]

# 2. PEM Private Key Blocks
PRIVATE_KEY_PATTERN = re.compile(
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----'
)

# 3. Connection URIs with embedded passwords (e.g. postgres://user:password@host/db)
URI_PASSWORD_PATTERN = re.compile(
    r'((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^\s:]+:)([^@\s]+)(@[^\s\/]+)',
    re.IGNORECASE
)

# 4. Quoted secret assignments in source code: key = "value" or key: "value"
QUOTED_SECRET_PATTERN = re.compile(
    r'((?:password|passwd|pwd|secret|api_key|apikey|access_key|access_token|auth_token'
    r'|client_secret|private_key|token)\s*[=:]\s*["\'])([^"\']{4,})(["\'])',
    re.IGNORECASE
)

# 5. Unquoted secret assignments (.env, .properties, config files)
UNQUOTED_SECRET_PATTERN = re.compile(
    r'^(\s*(?:password|passwd|pwd|secret|api_key|apikey|access_key|access_token|auth_token'
    r'|client_secret|private_key|token)\s*=\s*)([^\s#"\'`]{4,})',
    re.IGNORECASE | re.MULTILINE
)

# Common non-secret placeholder tokens to avoid over-redacting harmless demo code
EXCLUDED_PLACEHOLDERS = {
    "<redacted>", "example", "placeholder", "your_api_key", "your-api-key",
    "your_password", "changeme", "password", "secret", "null", "none",
    "true", "false", "undefined", "xxx", "test", "dummy"
}


def redact_secrets(content: str) -> Tuple[str, int]:
    """
    Scans code or prompt text, redacts sensitive secrets, and returns:
    (redacted_content, count_of_redactions).
    
    Preserves line count and code formatting so line-numbered SAST snippets
    remain accurate.
    """
    if not content or not isinstance(content, str):
        return content, 0

    redacted = content
    count = 0

    # 1. Redact PEM private keys
    def replace_pem(match):
        nonlocal count
        count += 1
        lines = match.group(0).count('\n')
        # Preserve newlines to keep line numbers aligned
        return f"-----BEGIN PRIVATE KEY-----\n{REDACTED_PLACEHOLDER}\n" + ("\n" * max(0, lines - 2)) + "-----END PRIVATE KEY-----"

    redacted = PRIVATE_KEY_PATTERN.sub(replace_pem, redacted)

    # 2. Redact URI passwords
    def replace_uri_password(match):
        nonlocal count
        password = match.group(2)
        if password.lower() in EXCLUDED_PLACEHOLDERS:
            return match.group(0)
        count += 1
        return f"{match.group(1)}{REDACTED_PLACEHOLDER}{match.group(3)}"

    redacted = URI_PASSWORD_PATTERN.sub(replace_uri_password, redacted)

    # 3. Redact high-confidence provider tokens
    for pattern in PROVIDER_PATTERNS:
        def replace_provider(match):
            nonlocal count
            token = match.group(1)
            if token.lower() in EXCLUDED_PLACEHOLDERS:
                return token
            count += 1
            return REDACTED_PLACEHOLDER

        redacted = pattern.sub(replace_provider, redacted)

    # 4. Redact quoted secret variable assignments
    def replace_quoted(match):
        nonlocal count
        prefix = match.group(1)
        val = match.group(2)
        suffix = match.group(3)
        if val.lower() in EXCLUDED_PLACEHOLDERS or len(val.strip()) < 3:
            return match.group(0)
        count += 1
        return f"{prefix}{REDACTED_PLACEHOLDER}{suffix}"

    redacted = QUOTED_SECRET_PATTERN.sub(replace_quoted, redacted)

    # 5. Redact unquoted .env / properties assignments
    def replace_unquoted(match):
        nonlocal count
        prefix = match.group(1)
        val = match.group(2)
        if val.lower() in EXCLUDED_PLACEHOLDERS or len(val.strip()) < 3:
            return match.group(0)
        count += 1
        return f"{prefix}{REDACTED_PLACEHOLDER}"

    redacted = UNQUOTED_SECRET_PATTERN.sub(replace_unquoted, redacted)

    return redacted, count


def has_secrets(content: str) -> bool:
    """Checks whether the text contains detectable unredacted secrets."""
    _, count = redact_secrets(content)
    return count > 0
