import re
from typing import List, Tuple

# Negative Framework Errors (NOT Injection Vulnerabilities)
BENIGN_FRAMEWORK_ERRORS = [
    re.compile(r"The state information is invalid for this page and might be corrupted", re.I),
    re.compile(r"System\.Web\.UI\.ViewStateException", re.I),
    re.compile(r"Invalid viewstate", re.I),
    re.compile(r"MAC validation of input could not be performed", re.I),
    re.compile(r"Attention Required! \| Cloudflare", re.I),
    re.compile(r"Cloudflare Ray ID:", re.I),
    re.compile(r"Access Denied \(403\)", re.I),
    re.compile(r"Whitelabel Error Page", re.I),
    re.compile(r"Request Rejected.*The requested URL was rejected", re.I),  # F5 BIG-IP ASM
    re.compile(r"The requested URL was rejected\. Please consult with your administrator", re.I),
    re.compile(r"MethodArgumentNotValidException", re.I),
    re.compile(r"DisallowedHost at /", re.I),
    re.compile(r"django\.core\.exceptions\.ValidationError", re.I),
]

# Comprehensive SQL Database Syntax & Runtime Error Signatures
LEGITIMATE_SQL_ERRORS = [
    # MySQL / MariaDB
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"check the manual that corresponds to your (?:mysql|mariadb) server version", re.I),
    re.compile(r"com\.mysql\.jdbc\.exceptions", re.I),
    # PostgreSQL
    re.compile(r"psqlexception", re.I),
    re.compile(r"unterminated quoted string at or near", re.I),
    re.compile(r"syntax error at or near", re.I),
    re.compile(r"pg_query\(\): Query failed", re.I),
    # SQLite
    re.compile(r"sqlite3::query", re.I),
    re.compile(r"sqlite3\.OperationalError", re.I),
    re.compile(r"unrecognized token:", re.I),
    re.compile(r"near \".*?\": syntax error", re.I),
    # Oracle
    re.compile(r"ora-\d{4,5}", re.I),
    re.compile(r"quoted string not properly terminated", re.I),
    # Microsoft SQL Server
    re.compile(r"Microsoft OLE DB Provider for SQL Server", re.I),
    re.compile(r"Unclosed quotation mark after the character string", re.I),
    re.compile(r"Driver.*?SQL[\-\_]Server", re.I),
    re.compile(r"com\.microsoft\.sqlserver\.jdbc", re.I),
    # ORMs / Modern Frameworks
    re.compile(r"SequelizeDatabaseError", re.I),
    re.compile(r"PrismaClientKnownRequestError", re.I),
    re.compile(r"org\.hibernate\.QueryException", re.I),
]


def is_benign_framework_error(response_body: str, param_name: str = "") -> Tuple[bool, str]:
    """
    Negative verification: Identifies known framework validation/deserialization exceptions
    that mimic SQL syntax or command injection errors (e.g., ASP.NET ViewState corruption).
    Returns (True, reason) if response is confirmed as a benign framework exception
    WITHOUT any legitimate database syntax errors.
    """
    if not response_body:
        return False, ""

    body_low = response_body.lower()

    for err_sig in BENIGN_FRAMEWORK_ERRORS:
        if err_sig.search(response_body):
            # Check if accompanied by legitimate database syntax errors
            has_legit_sql = any(sql_sig.search(response_body) for sql_sig in LEGITIMATE_SQL_ERRORS)
            if not has_legit_sql:
                return True, f"Benign Framework Artifact: Detected {err_sig.pattern} on parameter '{param_name}', not injection."

    return False, ""
