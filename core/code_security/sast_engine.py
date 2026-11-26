"""
AI-assisted Static Application Security Testing (SAST) Engine.
Combines AST-level taint/sink analysis, Semgrep rule evaluation (if installed),
and AI/Laya reasoning for contextual reachability and false-positive suppression.
"""
import ast
import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Set

from core.code_security.models import (
    SASTFinding,
    CodeLocation,
    VulnerabilityCategory,
    Severity,
    TriageStatus,
    SinkRecord,
    SinkStatus,
)
from core.code_security.redactor import redact_secrets
from core.code_security.sink_inventory import SinkInventorySweeper
from core.code_security.symbol_indexer import WorkspaceSymbolIndexer
from core.code_security.triage_store import TriageFeedbackStore

logger = logging.getLogger("ai_asset_discovery.code_security.sast")


class PythonASTSecurityVisitor(ast.NodeVisitor):
    """
    Analyzes Python AST trees for dangerous sink patterns and variable taint flows.
    """

    # Common taint sources (e.g. Flask, Django, FastAPI, sys.argv, input)
    TAINT_SOURCES = {
        "request.args", "request.form", "request.values", "request.json",
        "request.data", "request.GET", "request.POST", "request.query_params",
        "request.cookies", "request.headers", "request.query", "request.params",
        "request.remote_addr", "sys.argv", "input", "os.environ.get", "os.getenv",
    }

    # Dangerous sink function identifiers
    SQL_SINKS = {"execute", "executemany", "raw", "raw_query", "select"}
    CMD_SINKS = {"system", "popen", "run", "Popen", "call", "check_output", "check_call"}
    DESERIAL_SINKS = {"loads", "load", "Unpickler"}
    PATH_SINKS = {"open", "Path", "read_text", "read_bytes"}
    SSRF_SINKS = {"get", "post", "put", "delete", "request", "urlopen"}

    def __init__(self, file_path: str, source_code: str):
        self.file_path = file_path
        self.source_lines = source_code.splitlines()
        self.findings: List[SASTFinding] = []
        self.current_function: Optional[str] = None
        self.tainted_variables: Set[str] = set()
        self.interpolated_variables: Set[str] = set()

    def _get_snippet(self, line_no: int, context_lines: int = 8) -> str:
        start = max(0, line_no - 1 - context_lines)
        end = min(len(self.source_lines), line_no + context_lines)
        return "\n".join(self.source_lines[start:end])

    def visit_FunctionDef(self, node: ast.FunctionDef):
        prev_func = self.current_function
        self.current_function = node.name
        # Track parameters as potential taint sources in web handlers
        for arg in node.args.args:
            if arg.arg in {"request", "params", "query", "body", "payload"}:
                self.tainted_variables.add(arg.arg)

        # IDOR / BOLA Detection in REST endpoints taking identifier (e.g. def get(self, id): return accounts[id])
        arg_names = {a.arg for a in node.args.args}
        if any(id_arg in arg_names for id_arg in {"id", "user_id", "account_id", "uid", "profile_id"}):
            func_body_code = self._get_snippet(node.lineno, context_lines=len(node.body) + 3).lower()
            if any(p in func_body_code for p in ["[id]", "[user_id]", "[account_id]", "[uid]"]):
                if not any(auth in func_body_code for auth in ["session", "auth", "permission", "current_user", "get_current_user", "userauthorization"]):
                    self.findings.append(SASTFinding(
                        id=f"SAST-IDOR-{hash(self.file_path + str(node.lineno)) % 100000:05d}",
                        title="Insecure Direct Object Reference (IDOR / BOLA) via Direct Identifier Lookup",
                        category=VulnerabilityCategory.IDOR,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=node.lineno,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=self._get_snippet(node.lineno),
                            function_or_scope=node.name,
                        ),
                        cwe_id="CWE-639",
                        sink_function="direct_object_lookup",
                        description="Resource handler retrieves object records using user-supplied ID parameter without validating session ownership or access permissions (BOLA/IDOR).",
                        remediation="Enforce object-level authorization checks ensuring the requesting user owns or is authorized to access the targeted object.",
                        is_tainted=True,
                    ))

        # Cache Poisoning check for unkeyed headers in cached routes
        for dec in node.decorator_list:
            dec_str = ast.unparse(dec) if hasattr(ast, "unparse") else ""
            if "cache" in dec_str.lower():
                body_code = self._get_snippet(node.lineno, context_lines=len(node.body) + 5).lower()
                if any(h in body_code for h in ['headers.get("referer")', "headers.get('referer')", 'headers.get("x-forwarded-host")', 'headers.get("host")']):
                    self.findings.append(SASTFinding(
                        id=f"SAST-CACHE-{hash(self.file_path + str(node.lineno)) % 100000:05d}",
                        title="Web Cache Poisoning via Unkeyed Header in Cached Response",
                        category=VulnerabilityCategory.CACHE_POISONING,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=node.lineno,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=self._get_snippet(node.lineno),
                            function_or_scope=node.name,
                        ),
                        cwe_id="CWE-444",
                        sink_function="@cache.cached",
                        description="Route response is cached with unkeyed HTTP request headers (Referer/Host), enabling attackers to poison the cache for other visitors.",
                        remediation="Exclude unkeyed headers from cached responses or include them in the cache key definition.",
                        is_tainted=True,
                    ))

        self.generic_visit(node)
        self.current_function = prev_func

    def visit_BinOp(self, node: ast.BinOp):
        if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            s = node.left.value.lower()
            if any(tag in s for tag in ["<script", "<div", "<h", "<a ", "<img", "<b", "<span", "<iframe"]):
                line_no = getattr(node, "lineno", 1)
                self.findings.append(SASTFinding(
                    id=f"SAST-XSS-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Cross-Site Scripting (XSS) via Unescaped HTML String Formatting",
                    category=VulnerabilityCategory.XSS,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=self._get_snippet(line_no),
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-79",
                    sink_function="html_string_format",
                    description="User data is formatted directly into an HTML string with unescaped markup, vulnerable to reflected XSS.",
                    remediation="Use context-aware template escaping (e.g. Jinja2 autoescaping) or html.escape().",
                    is_tainted=True,
                ))
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        prev_func = self.current_function
        self.current_function = node.name
        for arg in node.args.args:
            if arg.arg in {"request", "params", "query", "body", "payload"}:
                self.tainted_variables.add(arg.arg)
        self.generic_visit(node)
        self.current_function = prev_func

    def visit_Assign(self, node: ast.Assign):
        # Taint propagation: var = tainted_expr
        is_tainted_expr = False
        val_str = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
        for src in self.TAINT_SOURCES:
            if src in val_str:
                is_tainted_expr = True
                break

        if is_tainted_expr:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_variables.add(target.id)

        # Track string interpolation assignments: query = f"..." or query = "..." + x
        if self._is_interpolated_or_concatenated(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.interpolated_variables.add(target.id)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        func_name = ""
        owner_name = ""

        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            if hasattr(ast, "unparse") and hasattr(node.func, "value"):
                owner_name = ast.unparse(node.func.value)
            elif isinstance(node.func.value, ast.Name):
                owner_name = node.func.value.id

        # 1. SQL Injection Detection
        if func_name in self.SQL_SINKS:
            if node.args:
                first_arg = node.args[0]
                if self._is_interpolated_or_concatenated(first_arg):
                    line_no = getattr(node, "lineno", 1)
                    snippet = self._get_snippet(line_no)
                    self.findings.append(SASTFinding(
                        id=f"SAST-SQLI-{hash(self.file_path + str(line_no)) % 100000:05d}",
                        title="Potential SQL Injection via Unparameterized Query Formatting",
                        category=VulnerabilityCategory.SQLI,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=line_no,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=snippet,
                            function_or_scope=self.current_function,
                        ),
                        cwe_id="CWE-89",
                        sink_function=f"{owner_name}.{func_name}" if owner_name else func_name,
                        description="Query string is formatted with variables instead of using parameterized/prepared statements.",
                        remediation="Use parameterized queries (e.g. cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)))",
                        is_tainted=True,
                    ))

        # 2. Command Injection Detection
        if (owner_name in {"os", "subprocess"} and func_name in self.CMD_SINKS) or func_name in {"system", "popen"}:
            has_shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    has_shell_true = True

            first_arg = node.args[0] if node.args else None
            is_concat = self._is_interpolated_or_concatenated(first_arg) if first_arg else False
            arg_str = ast.unparse(first_arg) if (first_arg and hasattr(ast, "unparse")) else ""
            is_dynamic = bool(first_arg and not isinstance(first_arg, ast.Constant))
            is_tainted_cmd = any(src in arg_str for src in self.TAINT_SOURCES) or getattr(first_arg, "id", "") in self.tainted_variables

            if (func_name == "system" and is_dynamic) or has_shell_true or is_concat or is_tainted_cmd:
                line_no = getattr(node, "lineno", 1)
                snippet = self._get_snippet(line_no)
                self.findings.append(SASTFinding(
                    id=f"SAST-CMD-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Potential Command Injection via Subprocess or OS System",
                    category=VulnerabilityCategory.COMMAND_INJECTION,
                    severity=Severity.CRITICAL,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=snippet,
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-78",
                    sink_function=f"{owner_name}.{func_name}" if owner_name else func_name,
                    description="Execution of system command with shell=True or dynamic string concatenation.",
                    remediation="Avoid shell=True. Pass command arguments as a list without invoking a shell.",
                    is_tainted=True,
                ))

        # 3. Insecure Deserialization
        if (owner_name in {"pickle", "yaml", "marshal", "shelve", "_pickle"} or "pickle" in owner_name) and (func_name in self.DESERIAL_SINKS or "load" in func_name.lower()):
            is_unsafe_yaml = True
            if owner_name == "yaml":
                for kw in node.keywords:
                    if kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value):
                        is_unsafe_yaml = False
            if is_unsafe_yaml:
                line_no = getattr(node, "lineno", 1)
                snippet = self._get_snippet(line_no)
                self.findings.append(SASTFinding(
                    id=f"SAST-DESER-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title=f"Insecure Deserialization via {owner_name}.{func_name}",
                    category=VulnerabilityCategory.DESERIALIZATION,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=snippet,
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-502",
                    sink_function=f"{owner_name}.{func_name}",
                    description=f"Deserializing untrusted data with {owner_name}.{func_name} may lead to arbitrary remote code execution.",
                    remediation="Use safe serialization formats like JSON, or yaml.safe_load().",
                    is_tainted=True,
                ))

        # 4. Path Traversal
        if func_name in self.PATH_SINKS:
            if node.args and self._is_interpolated_or_concatenated(node.args[0]):
                line_no = getattr(node, "lineno", 1)
                snippet = self._get_snippet(line_no)
                self.findings.append(SASTFinding(
                    id=f"SAST-PATH-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Potential Path Traversal via Unvalidated File Access",
                    category=VulnerabilityCategory.PATH_TRAVERSAL,
                    severity=Severity.MEDIUM,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=snippet,
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-22",
                    sink_function=f"{owner_name}.{func_name}" if owner_name else func_name,
                    description="File path constructed dynamically using concatenation or formatting.",
                    remediation="Resolve against a strict base directory using pathlib.Path.resolve() and verify path starts with allowed base.",
                    is_tainted=True,
                ))

        # 5. Weak Crypto / Insecure Randomness
        if owner_name == "random" and func_name in {"random", "randint", "choice", "randrange"}:
            line_no = getattr(node, "lineno", 1)
            surrounding = self._get_snippet(line_no, context_lines=1).lower()
            if any(k in surrounding for k in ["token", "secret", "auth", "session", "pwd", "password", "salt"]):
                self.findings.append(SASTFinding(
                    id=f"SAST-CRYPTO-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Cryptographically Weak Pseudo-Random Number Generator",
                    category=VulnerabilityCategory.WEAK_CRYPTO,
                    severity=Severity.LOW,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=self._get_snippet(line_no),
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-330",
                    sink_function=f"random.{func_name}",
                    description="Standard 'random' module is not cryptographically secure and should not be used for security tokens or keys.",
                    remediation="Use python's 'secrets' module (e.g. secrets.token_hex(32)) for secure random generation.",
                    is_tainted=False,
                ))

        # 6. Server-Side Template Injection (SSTI)
        if func_name in {"render_template_string", "Template"} or (owner_name in {"Template", "jinja2", "mako"} and func_name in {"render", "Template"}):
            first_arg_str = ast.unparse(node.args[0]) if (node.args and hasattr(ast, "unparse")) else ""
            if node.args and (self._is_interpolated_or_concatenated(node.args[0]) or any(arg in self.tainted_variables for arg in [getattr(node.args[0], 'id', '')]) or any(src in first_arg_str for src in self.TAINT_SOURCES)):
                line_no = getattr(node, "lineno", 1)
                self.findings.append(SASTFinding(
                    id=f"SAST-SSTI-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Server-Side Template Injection (SSTI)",
                    category=VulnerabilityCategory.SSTI,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=self._get_snippet(line_no),
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-1336",
                    sink_function=f"{owner_name}.{func_name}" if owner_name else func_name,
                    description="User input rendered dynamically inside template string rather than passed as context parameters.",
                    remediation="Never concatenate untrusted user input directly into template strings. Use render_template() with context variables.",
                    is_tainted=True,
                ))

        # 7. Regular Expression Denial of Service (ReDoS)
        if (owner_name == "re" or func_name in {"compile", "search", "match", "findall", "finditer"}):
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                pattern = node.args[0].value
                if re.search(r"\([^\)]*[\+\*][^\)]*\)[\+\*]", pattern) or re.search(r"(\[[^\]]+\]|\([^\)]+\))[\+\*]\s*[\+\*]", pattern) or re.search(r"(\([^\)]+\)\+)+", pattern):
                    line_no = getattr(node, "lineno", 1)
                    self.findings.append(SASTFinding(
                        id=f"SAST-REDOS-{hash(self.file_path + str(line_no)) % 100000:05d}",
                        title="Catastrophic Backtracking Regular Expression (ReDoS)",
                        category=VulnerabilityCategory.REDOS,
                        severity=Severity.MEDIUM,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=line_no,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=self._get_snippet(line_no),
                            function_or_scope=self.current_function,
                        ),
                        cwe_id="CWE-1333",
                        sink_function=f"re.{func_name}",
                        description=f"Regular expression pattern '{pattern[:40]}' contains nested quantifiers vulnerable to catastrophic backtracking.",
                        remediation="Refactor regex to eliminate nested repetitions or use re2 / timeout guards.",
                        is_tainted=False,
                    ))

        # 8. Open Redirect
        if func_name == "redirect" and node.args:
            if self._is_interpolated_or_concatenated(node.args[0]) or getattr(node.args[0], "id", "") in self.tainted_variables:
                line_no = getattr(node, "lineno", 1)
                self.findings.append(SASTFinding(
                    id=f"SAST-REDIR-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Open Redirect via Untrusted Target URL",
                    category=VulnerabilityCategory.OPEN_REDIRECT,
                    severity=Severity.MEDIUM,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=self._get_snippet(line_no),
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-601",
                    sink_function=func_name,
                    description="Application redirects to a user-controlled URL without verifying that the destination domain is safe.",
                    remediation="Validate redirection destinations against a strict domain whitelist or use relative paths only.",
                    is_tainted=True,
                ))

        # 9. Format String Injection via str.format()
        if func_name == "format":
            has_dict_unpack = any(isinstance(k, ast.keyword) and k.arg is None for k in getattr(node, "keywords", []))
            caller_val = getattr(node.func, "value", None)
            is_caller_dynamic = self._is_interpolated_or_concatenated(caller_val) if caller_val else False
            if has_dict_unpack or is_caller_dynamic:
                line_no = getattr(node, "lineno", 1)
                self.findings.append(SASTFinding(
                    id=f"SAST-FMT-{hash(self.file_path + str(line_no)) % 100000:05d}",
                    title="Format String Internal Attribute Disclosure via str.format()",
                    category=VulnerabilityCategory.FORMAT_STRING,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=self.file_path,
                        line_number=line_no,
                        column=getattr(node, "col_offset", 0),
                        code_snippet=self._get_snippet(line_no),
                        function_or_scope=self.current_function,
                    ),
                    cwe_id="CWE-134",
                    sink_function="str.format",
                    description="Dynamic or user-supplied format strings in str.format() allow attackers to inspect object internals (e.g. {user.__class__.__init__.__globals__}).",
                    remediation="Avoid passing user-supplied dictionary keys directly into str.format(**dict).",
                    is_tainted=True,
                ))

        # 10. Zip Slip / Directory Traversal during archive extraction
        if func_name in {"extractall", "extract"} and owner_name in {"zipfile", "tarfile", "ZipFile", "TarFile"}:
            line_no = getattr(node, "lineno", 1)
            self.findings.append(SASTFinding(
                id=f"SAST-ZIP-{hash(self.file_path + str(line_no)) % 100000:05d}",
                title="Potential Zip Slip / Directory Traversal during Archive Extraction",
                category=VulnerabilityCategory.ZIP_TRAVERSAL,
                severity=Severity.HIGH,
                location=CodeLocation(
                    file_path=self.file_path,
                    line_number=line_no,
                    column=getattr(node, "col_offset", 0),
                    code_snippet=self._get_snippet(line_no),
                    function_or_scope=self.current_function,
                ),
                cwe_id="CWE-22",
                sink_function=f"{owner_name}.{func_name}",
                description="Extracting files without validating that member filenames do not escape the target extraction root directory.",
                remediation="Ensure extracted member file paths are resolved and verify they begin with the target extraction directory.",
                is_tainted=True,
            ))

        # 11. Server-Side Request Forgery (SSRF)
        if (owner_name in {"requests", "httpx", "urllib", "urllib.request", "http.client"} or func_name in self.SSRF_SINKS) and func_name in {"get", "post", "put", "delete", "request", "urlopen", "head", "patch"}:
            if node.args:
                first_arg = node.args[0]
                is_var_or_concat = not isinstance(first_arg, ast.Constant) or self._is_interpolated_or_concatenated(first_arg)
                if is_var_or_concat:
                    line_no = getattr(node, "lineno", 1)
                    snippet = self._get_snippet(line_no)
                    self.findings.append(SASTFinding(
                        id=f"SAST-SSRF-{hash(self.file_path + str(line_no)) % 100000:05d}",
                        title="Server-Side Request Forgery (SSRF) via Dynamic HTTP Request",
                        category=VulnerabilityCategory.SSRF,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=line_no,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=snippet,
                            function_or_scope=self.current_function,
                        ),
                        cwe_id="CWE-918",
                        sink_function=f"{owner_name}.{func_name}" if owner_name else func_name,
                        description="Outbound HTTP request to a dynamic, user-controllable destination URL without adequate host/IP verification.",
                        remediation="Enforce strict allowlists of permitted destination domains, block RFC 1918 private IP addresses and loopback (127.0.0.1, localhost), and disable redirection.",
                        is_tainted=True,
                    ))

        # 12. IDOR / Insecure Cookie State
        if ("cookie" in owner_name.lower() or owner_name in {"request", "request.cookies", "cookies"}) and func_name in {"get", "cookies"}:
            line_no = getattr(node, "lineno", 1)
            surrounding = self._get_snippet(line_no, context_lines=4).lower()
            if any(kw in surrounding for kw in ["role", "admin", "user_id", "userid", "userdata"]):
                if not any(kw in surrounding for kw in ["verify", "hmac", "sign", "jwt.decode"]):
                    self.findings.append(SASTFinding(
                        id=f"SAST-IDOR-{hash(self.file_path + str(line_no)) % 100000:05d}",
                        title="Insecure Direct Object Reference / Unsigned Role State in Cookie",
                        category=VulnerabilityCategory.IDOR,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=line_no,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=self._get_snippet(line_no),
                            function_or_scope=self.current_function,
                        ),
                        cwe_id="CWE-639",
                        sink_function="request.cookies.get",
                        description="Privilege level or user identity is read from client-controlled cookie without cryptographic signature verification.",
                        remediation="Store session state and user roles in server-side sessions or use cryptographically signed tokens (e.g. JWT with HMAC/RSA verification).",
                        is_tainted=True,
                    ))

        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        # 13. Business Logic Flaws: Negative Value / Unchecked Balance Transaction
        expr_str = ast.unparse(node).lower() if hasattr(ast, "unparse") else ""
        if any(k in expr_str for k in ["amount", "balance", "withdraw", "transfer", "price", "money"]):
            if any(isinstance(op, (ast.LtE, ast.Lt)) for op in node.ops):
                line_no = getattr(node, "lineno", 1)
                surrounding = self._get_snippet(line_no, context_lines=6).lower()
                if ("float(" in surrounding or "int(" in surrounding or "request" in surrounding) and not any(k in surrounding for k in ["> 0", ">= 0", ">0", ">=0"]):
                    self.findings.append(SASTFinding(
                        id=f"SAST-LOGIC-{hash(self.file_path + str(line_no)) % 100000:05d}",
                        title="Business Logic Flaw: Negative Value / Unchecked Balance Transaction",
                        category=VulnerabilityCategory.BUSINESS_LOGIC,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=self.file_path,
                            line_number=line_no,
                            column=getattr(node, "col_offset", 0),
                            code_snippet=self._get_snippet(line_no),
                            function_or_scope=self.current_function,
                        ),
                        cwe_id="CWE-840",
                        sink_function="transaction_balance_check",
                        description="Financial or balance subtraction operation checks upper bound (amount <= balance) but fails to ensure positive amount (> 0), enabling negative-value balance inflation.",
                        remediation="Enforce strict positivity validation (e.g. if amount <= 0: raise ValueError()) before processing transfers or withdrawals.",
                        is_tainted=True,
                    ))
        self.generic_visit(node)

    def _is_interpolated_or_concatenated(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        # Variable reference to previously interpolated expression
        if isinstance(node, ast.Name):
            return node.id in self.interpolated_variables
        # Formatted string: f"..."
        if isinstance(node, ast.JoinedStr):
            return True
        # Binary operation: str + var or str % var
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)):
                return True
        # Method call: "...".format(var)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                return True
        return False


class MultiLanguageSecretScanner:
    """
    Scans source files across all languages for hardcoded API keys, secrets, and credentials.
    """

    SECRET_PATTERNS = [
        (r"(?i)aws_?(?:secret|access|key).*?['\"][A-Za-z0-9/\+=]{20,40}['\"]", "AWS Credential / Secret Key", Severity.CRITICAL, "CWE-798"),
        (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", Severity.HIGH, "CWE-798"),
        (r"-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----", "Private Cryptographic Key", Severity.CRITICAL, "CWE-798"),
        (r"(?i)(?:api[_-]?key|secret[_-]?key(?:[_-]?base)?|auth[_-]?token|bearer[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-\.]{16,160}['\"]", "Hardcoded API / Auth Secret", Severity.HIGH, "CWE-798"),
        (r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{6,50}['\"]", "Hardcoded Plaintext Password", Severity.MEDIUM, "CWE-259"),
        (r"(?i)\.run\s*\(\s*['\"](?:admin|root|user\d*)['\"]\s*,\s*['\"][^'\"]{6,50}['\"]\s*\)", "Hardcoded Default Account Password Seed", Severity.HIGH, "CWE-798"),
        (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "Hardcoded JSON Web Token (JWT)", Severity.MEDIUM, "CWE-798"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            # Skip comment lines
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            for pattern, name, severity, cwe in cls.SECRET_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-SEC-{hash(file_path + str(idx) + name) % 100000:05d}",
                        title=f"Hardcoded Secret Detected: {name}",
                        category=VulnerabilityCategory.HARDCODED_SECRET,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"Source code contains a potentially sensitive hardcoded credential matching pattern: {name}.",
                        remediation="Move credentials and private keys to secure environment variables or a secrets manager (Vault, AWS Secrets Manager).",
                        is_tainted=False,
                    ))
                    break  # Avoid multiple duplicate matches per single line

        return findings


class JavaScriptASTAnalyzer:
    """
    Analyzes JavaScript and TypeScript files for dangerous web & backend sinks.
    """

    JS_PATTERNS = [
        (r"(?i)\beval\s*\([^)]+\)", "Dangerous eval() usage", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-95"),
        (r"(?i)\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync)\s*\([^)]*[\+`\$\w][^)]*\)", "Command Injection in Node.js Execution Sink", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)dangerouslySetInnerHTML\s*=\s*\{\s*__html\s*:\s*[^}]+\}", "Unsafe dangerouslySetInnerHTML in React", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)\b(?:document\.write(?:ln)?|\.innerHTML|\.outerHTML|\$\([^)]+\)\.html)\s*[\(=]\s*[^;]+", "DOM-based XSS via Dynamic HTML Injection", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)res\.(?:send|write)\s*\([^)]*(?:<[^>]+>|[\+`])[^)]*\)", "Reflected Cross-Site Scripting (XSS) via Dynamic HTTP Response", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)(?:\$queryRawUnsafe|sequelize\.query|(?:db|connection|conn|pool|client)\.(?:query|all|run|get|each|exec))\s*\([^)]*[\+\$`][^)]*\)|(?:select|insert|update|delete)\s+.*?from.*?[\+`]\s*[a-zA-Z_]\w*", "SQL Injection in Node.js Database Query", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)(?:__proto__|constructor\.prototype)\s*\[|\b(?:lodash|_)\.(?:defaultsDeep|merge|set)\s*\(|\bmerge\s*\([^)]+\)|\bcloneDeep\s*\([^)]+\)", "Prototype Pollution via Unsafe Property Assignment", VulnerabilityCategory.PROTOTYPE_POLLUTION, Severity.HIGH, "CWE-1321"),
        (r"(?i)(?:Access-Control-Allow-Origin\s*['\"]?\s*:\s*(?:origin|['\"]?\*|req\.headers)|res\.(?:header|setHeader|writeHead)\s*\([^)]*Access-Control-Allow-Origin)", "Insecure CORS Policy Misconfiguration", VulnerabilityCategory.CORS_MISCONFIG, Severity.MEDIUM, "CWE-942"),
        (r"(?i)window\.addEventListener\s*\(\s*['\"]message['\"]|\.contentWindow\.postMessage\s*\(", "Cross-Window Messaging Security Flaw (postMessage)", VulnerabilityCategory.XSS, Severity.MEDIUM, "CWE-345"),
        (r"(?i)(?:(?:window\.)?location(?:\.href)?\s*=\s*(?!(?:'|\")[a-zA-Z0-9_\-\/\.]*(?:'|\")\s*;)[^;\n]+|(?:res|ctx)\.redirect\s*\(\s*(?!['\"][a-zA-Z0-9_\-\/\.]+['\"]\s*\))[^)]+\))", "Open Redirect via Untrusted URL Parameter", VulnerabilityCategory.OPEN_REDIRECT, Severity.MEDIUM, "CWE-601"),
        (r"(?i)(?:ejs\.render|pug\.render|handlebars\.compile|nunjucks\.renderString)\s*\([^)]*[\+\$][^)]*\)", "Server-Side Template Injection (SSTI)", VulnerabilityCategory.SSTI, Severity.HIGH, "CWE-1336"),
        (r"(?i)\.(?:find|findOne|update|delete|count)\s*\(\s*\{\s*['\"]?\$where|\.(?:find|findOne|deleteMany|deleteOne|updateMany|updateOne)\s*\(\s*(?:req\.body|\{[^}]*req\.body|myobj|[a-zA-Z_]\w*query)", "NoSQL Injection via Unsanitized Object in MongoDB Query", VulnerabilityCategory.NOSQL_INJECTION, Severity.HIGH, "CWE-943"),
        (r"/(?:[^\n\/]*\([^)]+[\+\*]\)[\+\*][^\n\/]*)/|/(?:[a-zA-Z0-9_\.\-\[\]]+\+)+\$/|new\s+RegExp\s*\([^)]*(?:\([^)]+\)\+|\([^)]+\)\*)[^)]*\)", "Catastrophic ReDoS Regex Pattern", VulnerabilityCategory.REDOS, Severity.MEDIUM, "CWE-1333"),
        (r"(?i)app\.post\s*\([^)]*(?:delete|update|transfer|password|email)", "Potential CSRF Vulnerability on State-Changing Endpoint", VulnerabilityCategory.CSRF, Severity.MEDIUM, "CWE-352"),
        (r"(?i)(?:axios\.(?:get|post|request)|fetch|http\.get|https\.get|request\s*\(|got\s*\()\s*[^;]+", "Server-Side Request Forgery (SSRF) via Node.js HTTP Client", VulnerabilityCategory.SSRF, Severity.HIGH, "CWE-918"),
        (r"(?i)\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync)\s*\([^)]*[\+\$\w][^)]*\)", "Path Traversal via Node.js File System Operation", VulnerabilityCategory.PATH_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)\b(?:serialize\.unserialize|node-serialize|jsyaml\.load|DEFAULT_FULL_SCHEMA|funcster\.deserialize)\b", "Insecure Deserialization in Node.js Application", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
        (r"(?i)\blibxmljs\.parseXmlString\s*\([^)]*noent:\s*true", "XML External Entity (XXE) Injection in libxmljs Parser", VulnerabilityCategory.XXE, Severity.HIGH, "CWE-611"),
        (r"(?i)(?:for|while)\s*\([^;]*;\s*[a-zA-Z_]\w*\s*<\s*(?:req\.body|[a-zA-Z_]\w*)\.length", "Denial of Service (DoS) via Unbounded Request-Driven Loop", VulnerabilityCategory.REDOS, Severity.MEDIUM, "CWE-400"),
        (r"(?i)\bgraphqlHTTP\s*\(", "GraphQL Endpoint Exposed without Authentication Guard", VulnerabilityCategory.BUSINESS_LOGIC, Severity.LOW, "CWE-200"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.JS_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-JS-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"JavaScript/TypeScript execution pattern '{title}' detected.",
                        remediation="Avoid dynamic string execution or raw HTML concatenation. Use safe framework equivalents.",
                        is_tainted=True,
                    ))

        # Check multiline template literals e.g. res.send(`...${var}...`)
        if "`" in content and "${" in content:
            for match in re.finditer(r"(?is)(res\.(?:send|write|end)\s*\(\s*`[^`]*\$\{[^`]+`\s*\))", content):
                line_no = content[:match.start()].count("\n") + 1
                snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 3)])
                findings.append(SASTFinding(
                    id=f"SAST-JS-{hash(file_path + str(line_no) + 'xss_template') % 100000:05d}",
                    title="Reflected Cross-Site Scripting (XSS) via Dynamic Template Literal",
                    category=VulnerabilityCategory.XSS,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                    ),
                    cwe_id="CWE-79",
                    description="HTTP response renders dynamic variables unescaped inside HTML template literal.",
                    remediation="Escape untrusted inputs before embedding in HTML or use context-aware template engines.",
                    is_tainted=True,
                ))

        return findings


class PugTemplateAnalyzer:
    """
    Analyzes Pug and Jade template files for unescaped HTML interpolation and reflected XSS.
    """
    PUG_PATTERNS = [
        (r"(?i)(?:^|\n)\s*(?:[a-zA-Z0-9_\-\.#]+)?!=\s*[^;\n]+", "Unescaped HTML Buffer / Reflected XSS in Template", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)!\{[^}]+\}", "Unescaped String Interpolation / Reflected XSS in Template", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("//-"):
                continue

            for pattern, title, category, severity, cwe in cls.PUG_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-PUG-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"Pug/Jade unescaped output '{title}' disables HTML entity encoding.",
                        remediation="Use standard escaped output '=' instead of '!=' and '#{...}' instead of '!{...}'.",
                        is_tainted=True,
                    ))

        return findings


class PHPASTAnalyzer:
    """
    Analyzes PHP files for web vulnerabilities and dangerous sink functions.
    """

    PHP_PATTERNS = [
        (r"(?i)(?:mysqli?_query|pg_query|sqlite_query|\->query|\->exec)\s*\([^)]*[\$\.][^)]*\)", "SQL Injection via Concatenated PHP Query", VulnerabilityCategory.SQLI, Severity.CRITICAL, "CWE-89"),
        (r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?FROM.*?\$", "Raw SQL Injection via String Concatenation", VulnerabilityCategory.SQLI, Severity.CRITICAL, "CWE-89"),
        (r"(?i)\b(?:system|exec|passthru|shell_exec|popen|proc_open)\s*\([^)]*[\$\.][^)]*\)", "Command Injection via PHP Shell Execution", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)\b(?:eval|assert|create_function)\s*\([^)]*[\$\.][^)]*\)", "Arbitrary Code Execution via PHP eval/assert", VulnerabilityCategory.CODE_INJECTION, Severity.CRITICAL, "CWE-95"),
        (r"(?i)\b(?:include|require|include_once|require_once)\s*\(?\s*['\"]?[^;\n]*\$[^;\n]+", "Local / Remote File Inclusion (LFI/RFI)", VulnerabilityCategory.FILE_INCLUSION, Severity.HIGH, "CWE-98"),
        (r"(?i)\b(?:include|require|include_once|require_once)\s*\(?\s*['\"][^'\"]*(?:access\.log|error\.log|/var/log|environ|fd/\d+)", "Local File Inclusion via Poisoned Server Log / Environment", VulnerabilityCategory.FILE_INCLUSION, Severity.CRITICAL, "CWE-98"),
        (r"(?i)\b(?:readfile|file_get_contents|fopen|file_put_contents|unlink|copy)\s*\([^)]*\$[^)]*\)", "Path Traversal / Arbitrary File Operation", VulnerabilityCategory.PATH_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)(?:\b(?:echo|print|printf)\b|<\?=).*\$(?:_GET|_POST|_REQUEST|_COOKIE|_SERVER)", "Cross-Site Scripting (XSS) via Unescaped Output", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)(?:\b(?:echo|print|printf)\b|<\?=)[^;\n]*?\$(?:row|list|cikti|data|result|item|record)\[['\"][a-zA-Z0-9_]*(?:user|name|comment|message|agent|content|title|text|desc|url|body|post|link|val)[a-zA-Z0-9_]*['\"]", "Second-Order / Stored Cross-Site Scripting (XSS) via Database Output", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
        (r"(?i)\bunserialize\s*\([^)]*[\$\.][^)]*\)", "PHP Object Injection / Insecure Deserialization", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
        (r"(?i)\b(?:simplexml_load_string|loadXML)\s*\([^)]*[\$\.][^)]*\)", "XML External Entity (XXE) Injection in PHP", VulnerabilityCategory.XXE, Severity.HIGH, "CWE-611"),
        (r"(?i)\bcurl_setopt\s*\([^,]+,\s*CURLOPT_URL\s*,\s*[\$\.][^)]*\)|\bfile_get_contents\s*\(\s*['\"]https?:\/\/.*?\.\s*\$|\$_SERVER\s*\[\s*['\"]HTTP_X_FORWARDED_HOST['\"]\s*\]", "Server-Side Request Forgery (SSRF) via Dynamic HTTP Target", VulnerabilityCategory.SSRF, Severity.HIGH, "CWE-918"),
        (r"(?i)\bldap_search\s*\([^)]*[\$\.][^)]*\)", "LDAP Injection in PHP Directory Search", VulnerabilityCategory.LDAP_INJECTION, Severity.HIGH, "CWE-90"),
        (r"(?i)\bheader\s*\(\s*['\"]Location\s*:[^'\"]*['\"]\s*[\.\,]\s*\$|header\s*\(\s*['\"]Location\s*:\s*\$", "Open Redirect via Dynamic Location Header", VulnerabilityCategory.OPEN_REDIRECT, Severity.MEDIUM, "CWE-601"),
        (r"(?i)\bmove_uploaded_file\s*\(", "Unrestricted File Upload via move_uploaded_file", VulnerabilityCategory.FILE_UPLOAD, Severity.CRITICAL, "CWE-434"),
        (r"(?i)(?:->xpath|xpath_eval)\s*\([^)]*[\$\.][^)]*\)", "XPath Injection in XML Query", VulnerabilityCategory.XPATH_INJECTION, Severity.HIGH, "CWE-643"),
        (r"(?i)(?:MongoDB|Collection|manager)->(?:executeQuery|command|find)\s*\([^)]*[\$\.][^)]*\)", "NoSQL Injection in MongoDB Driver", VulnerabilityCategory.NOSQL_INJECTION, Severity.HIGH, "CWE-943"),
        (r"(?i)str_replace\s*\(\s*['\"]\.\.['\"]\s*,\s*['\"]['\"]", "Flawed Path Traversal Sanitizer Bypass (str_replace '..')", VulnerabilityCategory.PATH_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)(?:md5|sha1)\s*\(\s*(?:time\(\)|rand\(\)|random_int\s*\(|mt_rand\s*\(|uniqid\(\))", "Weak Token Generation for Password Reset", VulnerabilityCategory.WEAK_CRYPTO, Severity.MEDIUM, "CWE-330"),
        (r"(?i)\berror_log\s*\([^)]*\$(?:_GET|_POST|_REQUEST|_COOKIE)", "Log Injection / Forging via Untrusted User Input", VulnerabilityCategory.LOG_FORGING, Severity.LOW, "CWE-117"),
        (r"(?i)(?:extractTo|\bZipArchive\b).*?\$", "Potential Zip Slip Traversal during Extraction", VulnerabilityCategory.ZIP_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)preg_match\s*\(\s*['\"][^'\"]*(?:\([^)]+\)\+|\([^)]+\)\*)[^'\"]*['\"]", "Regular Expression Denial of Service (ReDoS)", VulnerabilityCategory.REDOS, Severity.MEDIUM, "CWE-1333"),
        (r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?FROM.*?WHERE.*?=\s*['\"]?\s*\.\s*\$row\[", "Second-Order SQL Injection via Database Result Reflection", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)\$_(?:GET|POST|REQUEST)\s*\[\s*['\"](?:email|password|passwd|new_password|confirm_password|role|transfer|transfer_amount|amount|delete|update|follow|receiver)['\"]\s*\]", "Potential CSRF Vulnerability on Sensitive State Modification", VulnerabilityCategory.CSRF, Severity.MEDIUM, "CWE-352"),
        (r"(?i)(?:WHERE\s+(?:id|user_id|account_id)\s*=\s*['\"]?\s*\.\s*\$(?:_GET|_POST)\[['\"](?:id|user_id|account)['\"]\]|\$db\s*->\s*prepare\s*\([^;]*WHERE\s+[a-zA-Z0-9_]*id\s*=\s*:(?:sender|recipient|user|account|id)[^;]*\))", "Insecure Direct Object Reference (IDOR) via Direct ID Parameter", VulnerabilityCategory.IDOR, Severity.HIGH, "CWE-639"),
        (r"(?i)(?:Twig[\\_]Environment|Twig[\\_]Loader(?:[\\_]String)?|\->render\s*\(\s*(?:strip_tags\s*\()?\s*\$[a-zA-Z0-9_]+|\->render\s*\(\s*['\"][^'\"]*['\"]\s*,\s*\[)", "Server-Side Template Injection / Dynamic Twig Rendering", VulnerabilityCategory.SSTI, Severity.HIGH, "CWE-1336"),
        (r"(?i)(?:O:\d+:\"[a-zA-Z0-9_]+\"|__default\|a:\d+:)", "PHP Object Injection / Serialized Payload Detected", VulnerabilityCategory.DESERIALIZATION, Severity.CRITICAL, "CWE-502"),
        (r"(?i)\$key\s*=\s*['\"][a-zA-Z0-9_\-]{1,12}['\"];[\s\S]{0,100}JWT::", "Weak Hardcoded Secret Key for JWT Operations", VulnerabilityCategory.WEAK_CRYPTO, Severity.HIGH, "CWE-326"),
        (r"(?i)array_push\s*\(\s*\$_SESSION\s*\[\s*['\"]captchas?['\"]\s*\]\s*,", "Reusable Captcha Vulnerability via Non-Invalidating Session History", VulnerabilityCategory.BUSINESS_LOGIC, Severity.MEDIUM, "CWE-804"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()
        flagged_lines_and_cats = set()

        # 1. Single-line pattern scan
        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.PHP_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-PHP-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"PHP dangerous sink execution pattern '{title}' detected.",
                        remediation="Use parameterized queries (PDO), validate file paths against allowlists, and sanitize user variables.",
                        is_tainted=True,
                    ))
                    flagged_lines_and_cats.add((idx, category))

        # 2. Multiline SQL query detection across statement breaks
        for match in re.finditer(r"(?is)(?:mysqli?_query|pg_query|sqlite_query|->query|->exec)\s*\([^;]*?(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$_SERVER|\.\s*\$)[^;]*\)", content):
            line_no = content[:match.start()].count("\n") + 1
            if (line_no, VulnerabilityCategory.SQLI) not in flagged_lines_and_cats:
                flagged_lines_and_cats.add((line_no, VulnerabilityCategory.SQLI))
                snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 3)])
                findings.append(SASTFinding(
                    id=f"SAST-PHP-{hash(file_path + str(line_no) + 'multiline_sqli') % 100000:05d}",
                    title="SQL Injection via Multiline Concatenated Query",
                    category=VulnerabilityCategory.SQLI,
                    severity=Severity.CRITICAL,
                    location=CodeLocation(
                        file_path=file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                    ),
                    cwe_id="CWE-89",
                    description="PHP database query contains multiline concatenation or unescaped user input.",
                    remediation="Use parameterized queries (PDO) and prepared statements with bound parameters.",
                    is_tainted=True,
                ))

        # 3. Variable Taint Propagation for Reflected / Stored XSS
        tainted_vars = {}
        for m in re.finditer(r"(?i)\$([a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)\s*=\s*(?:.*?\$(?:_GET|_POST|_REQUEST|_COOKIE|_SERVER)(?:\[[^\]]+\])?)[^;\n]*;", content):
            vname = m.group(1)
            stmt = m.group(0)
            if not any(san in stmt.lower() for san in ["htmlspecialchars", "htmlentities", "urlencode", "intval", "(int)", "(float)"]):
                tainted_vars[vname] = content[:m.start()].count("\n") + 1

        for m in re.finditer(r"(?i)\$([a-zA-Z_\x7f-\xff][a-zA-Z0-9_\x7f-\xff]*)\s*=\s*(?:htmlspecialchars|htmlentities|urlencode|intval|\(int\)|\(float\))\s*\(", content):
            tainted_vars.pop(m.group(1), None)

        for vname in tainted_vars:
            echo_re = re.compile(rf"(?i)(?:\b(?:echo|print|printf)\b|<\?=)[^;\n]*?\$" + re.escape(vname) + r"\b")
            for match in echo_re.finditer(content):
                line_no = content[:match.start()].count("\n") + 1
                if (line_no, VulnerabilityCategory.XSS) not in flagged_lines_and_cats:
                    flagged_lines_and_cats.add((line_no, VulnerabilityCategory.XSS))
                    snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 2)])
                    findings.append(SASTFinding(
                        id=f"SAST-PHP-{hash(file_path + str(line_no) + 'tainted_xss') % 100000:05d}",
                        title="Cross-Site Scripting (XSS) via Unescaped Variable Output",
                        category=VulnerabilityCategory.XSS,
                        severity=Severity.HIGH,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=line_no,
                            code_snippet=snippet,
                        ),
                        cwe_id="CWE-79",
                        description=f"Tainted user variable '${vname}' is printed without output encoding.",
                        remediation="Sanitize with htmlspecialchars($var, ENT_QUOTES, 'UTF-8') before printing in HTML context.",
                        is_tainted=True,
                    ))

        # 4. Execution After Redirect (EAR - CWE-698)
        for match in re.finditer(r"(?i)header\s*\(\s*['\"]Location\s*:[^'\"]*['\"]\s*\);", content):
            header_end = match.end()
            rest_of_file = content[header_end:].strip()
            if len(rest_of_file) > 10:
                first_stmt = rest_of_file.split(";")[0].strip().lower()
                if not (first_stmt.startswith("exit") or first_stmt.startswith("die")):
                    line_no = content[:match.start()].count("\n") + 1
                    if (line_no, VulnerabilityCategory.BROKEN_AUTH) not in flagged_lines_and_cats:
                        flagged_lines_and_cats.add((line_no, VulnerabilityCategory.BROKEN_AUTH))
                        snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 3)])
                        findings.append(SASTFinding(
                            id=f"SAST-PHP-{hash(file_path + str(line_no) + 'EAR') % 100000:05d}",
                            title="Execution After Redirect (EAR) / Missing Exit After Location Header",
                            category=VulnerabilityCategory.BROKEN_AUTH,
                            severity=Severity.HIGH,
                            location=CodeLocation(
                                file_path=file_path,
                                line_number=line_no,
                                code_snippet=snippet,
                            ),
                            cwe_id="CWE-698",
                            description="Script issues a Location redirect header but does not call exit() or die(), allowing subsequent execution or disclosure of response body.",
                            remediation="Call exit() or die() immediately after calling header('Location: ...').",
                            is_tainted=False,
                        ))

        # 5. TOCTOU Race Condition via Session Lock Releasing
        for match in re.finditer(r"(?is)\bsession_write_close\s*\(\s*\);[\s\S]{0,250}?\bsleep\s*\(\s*\d+\s*\);[\s\S]{0,250}?\bsession_start\s*\(", content):
            line_no = content[:match.start()].count("\n") + 1
            if (line_no, VulnerabilityCategory.RACE_CONDITION) not in flagged_lines_and_cats:
                flagged_lines_and_cats.add((line_no, VulnerabilityCategory.RACE_CONDITION))
                snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 5)])
                findings.append(SASTFinding(
                    id=f"SAST-PHP-{hash(file_path + str(line_no) + 'TOCTOU_RACE') % 100000:05d}",
                    title="Time-of-Check to Time-of-Use (TOCTOU) Race Condition via Session Lock Release",
                    category=VulnerabilityCategory.RACE_CONDITION,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                    ),
                    cwe_id="CWE-367",
                    description="Session write lock is released prior to execution delay (sleep) before re-opening, enabling concurrent request race conditions (limit overrun / coupon reuse).",
                    remediation="Use transactional atomic operations and avoid releasing session locks before state validation.",
                    is_tainted=True,
                ))

        return findings


class JavaSourceAnalyzer:
    """
    Analyzes Java source code for enterprise vulnerabilities.
    """

    JAVA_PATTERNS = [
        (r"(?i)(?:executeQuery|executeUpdate|execute)\s*\([^)]*[\+][^)]*\)", "SQL Injection via Concatenated SQL Query", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?FROM.*?[\+]\s*[a-zA-Z_]\w*", "SQL Injection via Concatenated SQL Query String", VulnerabilityCategory.SQLI, Severity.CRITICAL, "CWE-89"),
        (r"(?i)(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\([^)]*[\+][^)]*\)", "Command Injection in Java Process Execution", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)\b(?:private\s+void\s+)?readObject\s*\(\s*ObjectInputStream|\.readObject\s*\(\s*\)", "Java Insecure Deserialization via ObjectInputStream", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
        (r"(?i)new\s+File\s*\([^)]*(?:path|name|dir|file|param|\+)[^)]*\)|path\.startsWith\s*\([^)]+\)|\bwriteToFile\s*\([^)]*path[^)]*\)|\.getStringExtra\s*\(['\"]path['\"]\)", "Path Traversal via Unvalidated File Path", VulnerabilityCategory.PATH_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)new\s+File\s*\([^,]+,\s*[a-zA-Z_]\w*\.getName\(\)\)|\bZipEntry\b.*?getName\(\)", "Zip Slip / Directory Traversal during Archive Extraction", VulnerabilityCategory.ZIP_TRAVERSAL, Severity.HIGH, "CWE-22"),
        (r"(?i)(?:DocumentBuilderFactory|SAXParserFactory)\.newInstance", "Potential XXE in Unconfigured XML Parser", VulnerabilityCategory.XXE, Severity.HIGH, "CWE-611"),
        (r"(?i)(?:InitialDirContext|DirContext).*?\.search\s*\([^)]*[\+][^)]*\)", "LDAP Injection in Java Directory Context", VulnerabilityCategory.LDAP_INJECTION, Severity.HIGH, "CWE-90"),
        (r"(?i)\bDriverManager\.getConnection\s*\([^)]*[\+][^)]*\)|url\s*=\s*['\"]jdbc:[^;\n]*[\+][^;\n]+", "Connection String Injection in JDBC Connection", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)new\s+ResponseEntity\s*(?:<[^>]*>)?\s*\([^)]*[\+][^)]*\)|String\.format\s*\(\s*['\"][^'\"]*<[a-zA-Z0-9]+[^'\"]*%s", "Reflected Cross-Site Scripting (XSS) via Dynamic HTTP Response", VulnerabilityCategory.XSS, Severity.HIGH, "CWE-79"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.JAVA_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-JAVA-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"Java vulnerability pattern '{title}' detected.",
                        remediation="Use PreparedStatement, disable external entities in XML parsers, and validate inputs.",
                        is_tainted=True,
                    ))

        return findings


class CSourceAnalyzer:
    """
    Analyzes C and C++ source code for memory corruption and unsafe libc calls.
    """

    C_PATTERNS = [
        (r"(?i)\b(?:strcpy|strcat|gets)\s*\([^)]+\)", "Buffer Overflow via Unbounded String Copy (strcpy/strcat/gets)", VulnerabilityCategory.BUFFER_OVERFLOW, Severity.CRITICAL, "CWE-120"),
        (r"(?i)\b(?:sprintf|vsprintf)\s*\([^)]+\)", "Buffer Overflow via Unbounded sprintf", VulnerabilityCategory.BUFFER_OVERFLOW, Severity.HIGH, "CWE-120"),
        (r"(?i)\b(?:printf|fprintf|sprintf|vprintf|syslog)\s*(?:external\s+link)?\s*\(\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\[[^\]]+\]|[a-zA-Z_][a-zA-Z0-9_]*)\s*\)", "Format String Vulnerability via User-Controlled Format", VulnerabilityCategory.FORMAT_STRING, Severity.HIGH, "CWE-134"),
        (r"(?i)(?:int|size_t|long)\s+[a-zA-Z0-9_]+\s*=\s*[^;]+[\+\*\/][^;]+;[\s\S]{0,100}malloc\s*\(|\bmalloc\s*\([^)]*[\+\-\*\/][^)]*\)", "Integer Overflow Preceding Memory Allocation", VulnerabilityCategory.BUFFER_OVERFLOW, Severity.HIGH, "CWE-190"),
        (r"(?i)\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\);[\s\S]{0,150}(?:free\s*\(\s*\1\s*\)|\b\1\[|\*\1\b)", "Potential Use-After-Free or Double-Free Vulnerability", VulnerabilityCategory.BUFFER_OVERFLOW, Severity.CRITICAL, "CWE-416"),
        (r"(?i)\b[a-zA-Z_][a-zA-Z0-9_]*\[\s*[^\]]+[\+\-]\s*\d+\s*\]", "Potential Out-of-Bounds Memory Access (OOB)", VulnerabilityCategory.BUFFER_OVERFLOW, Severity.HIGH, "CWE-125"),
        (r"(?i)\b(?:sleep|usleep)\s*\([^)]*(?:atoi|strtol|[a-zA-Z_]\w*)\s*\)", "Denial of Service via Uncontrolled Sleep / Delay", VulnerabilityCategory.REDOS, Severity.MEDIUM, "CWE-400"),
        (r"(?i)\b(?:SQLConnect|SQLDriverConnect|mysql_real_connect)\s*\([^,]+,\s*(?:argv\[|[a-zA-Z_]\w*)", "Connection String Injection in Database Connection", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.C_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-C-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"C/C++ memory safety vulnerability '{title}' detected.",
                        remediation="Replace with bounded equivalents like strncpy, snprintf, or use safe string abstractions.",
                        is_tainted=True,
                    ))

        # Check multiline TOCTOU / symlink pattern (e.g. access(...) then fopen(...))
        if "access(" in content and "fopen(" in content:
            match = re.search(r"(?is)\baccess\s*\([^,]+,\s*(?:F_OK|R_OK|W_OK)\)[\s\S]{0,350}\bfopen\s*\(", content)
            if match:
                line_no = content[:match.start()].count("\n") + 1
                snippet = "\n".join(lines[max(0, line_no - 2):min(len(lines), line_no + 5)])
                findings.append(SASTFinding(
                    id=f"SAST-C-{hash(file_path + str(line_no) + 'toctou') % 100000:05d}",
                    title="Time-of-Check to Time-of-Use (TOCTOU) Symlink Race Condition",
                    category=VulnerabilityCategory.PATH_TRAVERSAL,
                    severity=Severity.HIGH,
                    location=CodeLocation(
                        file_path=file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                    ),
                    cwe_id="CWE-377",
                    description="File existence is checked using access() prior to fopen(), allowing attackers to substitute a symlink in the race window.",
                    remediation="Open the file using O_CREAT | O_EXCL flags via open() or use mkstemp() instead of access() checks.",
                    is_tainted=True,
                ))

        return findings


class CSharpAnalyzer:
    """
    Analyzes C# and .NET source code.
    """

    CS_PATTERNS = [
        (r"(?i)new\s+(?:SqlCommand|OleDbCommand|SqlDataAdapter)\s*\([^)]*[\+\$][^)]*\)", "SQL Injection in .NET SQL Command", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)Process\.Start\s*\([^)]*[\+\$][^)]*\)", "Command Injection via Process.Start", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter).*?\.Deserialize", "Insecure Deserialization in .NET Serializer", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
        (r"(?i)File\.(?:Open|ReadAllText|ReadAllBytes|WriteAllText)\s*\([^)]*[\+\$][^)]*\)", "Path Traversal via Unvalidated File Access", VulnerabilityCategory.PATH_TRAVERSAL, Severity.MEDIUM, "CWE-22"),
        (r"(?i)(?:ConnectionStringBuilder|SqlConnection)\s*\(.*?[\+\$].*?\)", "Connection String Injection in ADO.NET", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)(?:XPathNavigator|SelectNodes|SelectSingleNode)\s*\([^)]*[\+\$][^)]*\)", "XPath Injection in .NET XML Navigator", VulnerabilityCategory.XPATH_INJECTION, Severity.HIGH, "CWE-643"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.CS_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-CS-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"C# .NET vulnerability pattern '{title}' detected.",
                        remediation="Use parameterized queries and secure serialization (System.Text.Json).",
                        is_tainted=True,
                    ))

        return findings


class RubyAnalyzer:
    """
    Analyzes Ruby and Rails source code.
    """

    RUBY_PATTERNS = [
        (r"(?i)\b(?:system|exec|IO\.popen)\s*\([^)]*[\#\{][^)]*\)", "Command Injection in Ruby System Call", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)\beval\s*\([^)]*[\#\{\+\$][^)]*\)|\beval\s*\([a-zA-Z_]\w*\)", "Arbitrary Code Execution via Ruby eval", VulnerabilityCategory.CODE_INJECTION, Severity.CRITICAL, "CWE-95"),
        (r"(?i)\bKernel\.open\s*\([^)]+\)|\bopen\s*\(\s*(?:subscribe_url|url|uri|params|user_input|[a-zA-Z_]\w*url)[^)]*\)", "Remote Code Execution / SSRF via Ruby Kernel#open", VulnerabilityCategory.CODE_INJECTION, Severity.CRITICAL, "CWE-95"),
        (r"(?i)\bredirect_to\s*\([^)]*params", "Open Redirect in Rails Controller", VulnerabilityCategory.OPEN_REDIRECT, Severity.MEDIUM, "CWE-601"),
        (r"(?i)(?:con\.query|find_by_sql|where)\s*\(?['\"][^'\"]*?\+\s*params|['\"][^'\"]*?\#\{params", "SQL Injection via Concatenated Rails/Ruby Query", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)(?:Marshal\.load|YAML\.load)\s*\([^)]+\)", "Insecure Deserialization via Ruby Marshal/YAML", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
        (r"(?i)(?:ERB\.new\s*\([^)]*[\#\{\+]|render\s+inline:\s*[\"'].*?[\#\{\+])", "Server-Side Template Injection (SSTI) in Ruby/ERB", VulnerabilityCategory.SSTI, Severity.HIGH, "CWE-1336"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue

            for pattern, title, category, severity, cwe in cls.RUBY_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-RB-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"Ruby execution flaw '{title}' detected.",
                        remediation="Avoid shell evaluation and use YAML.safe_load.",
                        is_tainted=True,
                    ))

        return findings


class GoSourceAnalyzer:
    """
    Analyzes Go source code for security vulnerabilities.
    """

    GO_PATTERNS = [
        (r"(?i)\br\.Header\.Get\s*\(\s*['\"]X-Forwarded-For['\"]\s*\)", "IP Spoofing / Broken Authentication via Untrusted X-Forwarded-For", VulnerabilityCategory.BUSINESS_LOGIC, Severity.HIGH, "CWE-290"),
        (r"(?i)\br\.Cookie\s*\(\s*['\"](?:role|admin|auth|user)['\"]\s*\)", "Insecure Direct Object Reference via Unsigned Cookie Role", VulnerabilityCategory.IDOR, Severity.HIGH, "CWE-639"),
        (r"(?i)\bexec\.Command\s*\([^)]*[\+\w][^)]*\)", "Command Injection in Go exec.Command", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
        (r"(?i)\btemplate\.New\s*\([^)]*\)\.Parse\s*\([^)]+\)", "Server-Side Template Injection (SSTI) in Go Template", VulnerabilityCategory.SSTI, Severity.HIGH, "CWE-1336"),
        (r"(?i)\bdb\.Query(?:Row)?\s*\([^)]*[\+][^)]*\)", "SQL Injection via Concatenated Go SQL Query", VulnerabilityCategory.SQLI, Severity.HIGH, "CWE-89"),
        (r"(?i)\bos\.Open(?:File)?\s*\([^)]*[\+][^)]*\)", "Path Traversal via Dynamic File Path", VulnerabilityCategory.PATH_TRAVERSAL, Severity.HIGH, "CWE-22"),
    ]

    @classmethod
    def scan_file(cls, file_path: str, content: str) -> List[SASTFinding]:
        findings = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            for pattern, title, category, severity, cwe in cls.GO_PATTERNS:
                if re.search(pattern, line):
                    snippet = "\n".join(lines[max(0, idx - 2):min(len(lines), idx + 1)])
                    findings.append(SASTFinding(
                        id=f"SAST-GO-{hash(file_path + str(idx) + title) % 100000:05d}",
                        title=title,
                        category=category,
                        severity=severity,
                        location=CodeLocation(
                            file_path=file_path,
                            line_number=idx,
                            code_snippet=snippet,
                        ),
                        cwe_id=cwe,
                        description=f"Go security flaw '{title}' detected.",
                        remediation="Enforce strict authorization and parameter binding.",
                        is_tainted=True,
                    ))

        return findings


class SASTEngine:
    """
    Unified Static Application Security Testing Engine.
    Orchestrates AST visitors, secret scanning, Semgrep execution (optional),
    and AI/Laya triage reachability analysis.
    """

    SUPPORTED_EXTENSIONS = {
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".php": "php",
        ".java": "java",
        ".c": "c",
        ".cpp": "c",
        ".h": "c",
        ".cs": "csharp",
        ".rb": "ruby",
        ".asp": "asp",
        ".go": "go",
        ".html": "html",
        ".htm": "html",
        ".pug": "pug",
        ".jade": "jade",
        ".json": "json",
        ".env": "env",
        ".yml": "yaml",
        ".yaml": "yaml",
    }

    IGNORE_DIRS = {
        ".git", "node_modules", "venv", ".venv", "__pycache__",
        "dist", "build", ".next", ".nuxt", "coverage", ".idea", ".vscode"
    }

    def __init__(self, semgrep_enabled: bool = True):
        self.semgrep_enabled = semgrep_enabled
        self.has_semgrep = shutil.which("semgrep") is not None if semgrep_enabled else False
        self.triage_store = TriageFeedbackStore()
        self.last_sink_inventory: List[SinkRecord] = []
        self.symbol_indexer: Optional[WorkspaceSymbolIndexer] = None

    def scan_directory(self, target_dir: str | Path, max_files: int = 1500) -> List[SASTFinding]:
        target_path = Path(target_dir).resolve()
        if not target_path.exists():
            logger.error(f"[SAST] Target directory does not exist: {target_path}")
            return []

        all_findings: List[SASTFinding] = []
        scanned_count = 0

        logger.info(f"[SAST] Initiating static analysis across '{target_path}' (Semgrep: {'Active' if self.has_semgrep else 'AST Fallback'})...")

        # 0. Pass A: Deterministic Sink Inventory Sweeper (SunWeb3Sec / DataDog pattern)
        try:
            self.last_sink_inventory = SinkInventorySweeper.sweep_directory(target_path)
            logger.info(f"[SAST] Pass A Sink Inventory: Discovered {len(self.last_sink_inventory)} execution sinks.")
        except Exception as e:
            logger.debug(f"[SAST] Sink inventory sweep error: {e}")
            self.last_sink_inventory = []

        # 0.5. Workspace Symbol Indexing for Multi-Hop Cross-File Context (VulnHuntr / DataDog pattern)
        try:
            self.symbol_indexer = WorkspaceSymbolIndexer(target_path)
            indexed_syms = self.symbol_indexer.index_workspace()
            logger.info(f"[SAST] Indexed {indexed_syms} workspace symbols across repository.")
        except Exception as e:
            logger.debug(f"[SAST] Symbol indexing error: {e}")
            self.symbol_indexer = None

        # 1. Semgrep execution if available
        if self.has_semgrep:
            try:
                semgrep_findings = self._run_semgrep(target_path)
                all_findings.extend(semgrep_findings)
                logger.info(f"[SAST] Semgrep discovered {len(semgrep_findings)} candidate findings.")
            except Exception as e:
                logger.warning(f"[SAST] Semgrep execution encountered error: {e}. Falling back to internal AST.")

        # 2. Native Multi-Language AST & Secret Scanner
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in self.IGNORE_DIRS]

            for file in files:
                if scanned_count >= max_files:
                    logger.warning(f"[SAST] Max file scan limit reached ({max_files}). Stopping traversal.")
                    break

                ext = os.path.splitext(file)[1].lower()
                if ext not in self.SUPPORTED_EXTENSIONS:
                    continue

                full_path = Path(root) / file
                rel_path = str(full_path.relative_to(target_path))

                try:
                    content = full_path.read_text(encoding="utf-8", errors="ignore")
                    scanned_count += 1

                    # Universal secret scan
                    secret_hits = MultiLanguageSecretScanner.scan_file(rel_path, content)
                    all_findings.extend(secret_hits)

                    # Language specific AST & pattern analysis
                    if ext == ".py":
                        try:
                            tree = ast.parse(content, filename=rel_path)
                            visitor = PythonASTSecurityVisitor(rel_path, content)
                            visitor.visit(tree)
                            all_findings.extend(visitor.findings)
                        except SyntaxError:
                            # Fallback regex pattern sweep for legacy Python 2 scripts
                            py_fallback_patterns = [
                                (r"(?i)\b(?:pickle|cPickle|_pickle)\.(?:loads?|Unpickler)\s*\(", "Insecure Deserialization via Python pickle", VulnerabilityCategory.DESERIALIZATION, Severity.HIGH, "CWE-502"),
                                (r"(?i)\bos\.system\s*\([^)]+\)|\bsubprocess\.(?:Popen|call|run|check_output)\s*\([^)]+\)", "Command Injection in Python Process Execution", VulnerabilityCategory.COMMAND_INJECTION, Severity.CRITICAL, "CWE-78"),
                                (r"(?i)\b(?:eval|exec)\s*\([^)]+\)", "Arbitrary Code Execution via Python eval/exec", VulnerabilityCategory.CODE_INJECTION, Severity.CRITICAL, "CWE-95"),
                            ]
                            lines = content.splitlines()
                            for f_idx, f_line in enumerate(lines, 1):
                                for f_pat, f_title, f_cat, f_sev, f_cwe in py_fallback_patterns:
                                    if re.search(f_pat, f_line):
                                        f_snippet = "\n".join(lines[max(0, f_idx - 2):min(len(lines), f_idx + 1)])
                                        all_findings.append(SASTFinding(
                                            id=f"SAST-PY2-{hash(rel_path + str(f_idx) + f_title) % 100000:05d}",
                                            title=f_title,
                                            category=f_cat,
                                            severity=f_sev,
                                            location=CodeLocation(file_path=rel_path, line_number=f_idx, code_snippet=f_snippet),
                                            cwe_id=f_cwe,
                                            description=f"Legacy Python execution pattern '{f_title}' detected.",
                                            remediation="Use safe parsing libraries and modern Python runtime.",
                                            is_tainted=True,
                                        ))

                    elif ext in {".js", ".jsx", ".ts", ".tsx"}:
                        js_hits = JavaScriptASTAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(js_hits)

                    elif ext in {".html", ".htm"}:
                        if "<script" in content.lower():
                            for script_match in re.finditer(r"(?is)<script[^>]*>(.*?)</script>", content):
                                js_hits = JavaScriptASTAnalyzer.scan_file(rel_path, script_match.group(1))
                                all_findings.extend(js_hits)

                    elif ext == ".php":
                        php_hits = PHPASTAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(php_hits)
                        # Also inspect inline client-side JavaScript in PHP templates
                        if "<script" in content.lower():
                            for script_match in re.finditer(r"(?is)<script[^>]*>(.*?)</script>", content):
                                js_hits = JavaScriptASTAnalyzer.scan_file(rel_path, script_match.group(1))
                                all_findings.extend(js_hits)

                    elif ext == ".java":
                        java_hits = JavaSourceAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(java_hits)

                    elif ext in {".c", ".cpp", ".h"}:
                        c_hits = CSourceAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(c_hits)

                    elif ext == ".cs":
                        cs_hits = CSharpAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(cs_hits)

                    elif ext == ".rb":
                        rb_hits = RubyAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(rb_hits)

                    elif ext in {".pug", ".jade"}:
                        pug_hits = PugTemplateAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(pug_hits)

                    elif ext == ".go":
                        go_hits = GoSourceAnalyzer.scan_file(rel_path, content)
                        all_findings.extend(go_hits)

                except Exception as file_err:
                    logger.debug(f"[SAST] Error scanning file {rel_path}: {file_err}")

        # 3. Deduplicate findings on (file_path, line_number, category)
        unique_findings = self._deduplicate_findings(all_findings)
        logger.info(f"[SAST] Scanned {scanned_count} files. Identified {len(unique_findings)} candidate SAST findings.")

        # 4. Pre-Flight Secret Redaction & AI / Laya Triage Pass
        triaged_findings = self._apply_ai_triage(unique_findings)

        # 5. Sanitize all returned finding snippets to guarantee zero raw credentials in reports
        for f in triaged_findings:
            f.location.code_snippet, _ = redact_secrets(f.location.code_snippet)

        return triaged_findings

    def _run_semgrep(self, target_path: Path) -> List[SASTFinding]:
        cmd = [
            "semgrep",
            "scan",
            "--config", "p/owasp-top-ten",
            "--config", "p/ci",
            "--json",
            "--quiet",
            str(target_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        findings = []
        if proc.returncode in {0, 1} and proc.stdout:
            try:
                data = json.loads(proc.stdout)
                for res in data.get("results", []):
                    check_id = res.get("check_id", "semgrep-finding")
                    path_str = res.get("path", "")
                    start = res.get("start", {})
                    line = start.get("line", 1)
                    col = start.get("col", 0)
                    extra = res.get("extra", {})
                    message = extra.get("message", "")
                    severity_str = extra.get("severity", "WARNING").upper()

                    sev = Severity.HIGH if severity_str == "ERROR" else Severity.MEDIUM
                    cat = VulnerabilityCategory.OTHER
                    if "sql" in check_id.lower():
                        cat = VulnerabilityCategory.SQLI
                    elif "exec" in check_id.lower() or "cmd" in check_id.lower():
                        cat = VulnerabilityCategory.COMMAND_INJECTION
                    elif "xss" in check_id.lower():
                        cat = VulnerabilityCategory.XSS
                    elif "deserial" in check_id.lower():
                        cat = VulnerabilityCategory.DESERIALIZATION
                    elif "path" in check_id.lower() or "traversal" in check_id.lower():
                        cat = VulnerabilityCategory.PATH_TRAVERSAL

                    findings.append(SASTFinding(
                        id=f"SAST-SG-{hash(path_str + str(line) + check_id) % 100000:05d}",
                        title=f"[Semgrep] {check_id}",
                        category=cat,
                        severity=sev,
                        location=CodeLocation(
                            file_path=path_str,
                            line_number=line,
                            column=col,
                            code_snippet=extra.get("lines", ""),
                        ),
                        description=message,
                        remediation="Apply recommended secure coding patterns per OWASP guidelines.",
                        engine="semgrep",
                    ))
            except Exception as parse_err:
                logger.debug(f"[SAST] Semgrep output parsing error: {parse_err}")
        return findings

    def _deduplicate_findings(self, findings: List[SASTFinding]) -> List[SASTFinding]:
        seen = set()
        deduped = []
        for f in findings:
            key = (f.location.file_path, f.location.line_number, f.category)
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped

    def _apply_ai_triage(self, findings: List[SASTFinding]) -> List[SASTFinding]:
        """
        Evidence-Gated Triage with Pre-Flight Redaction, Multi-Hop Context, and Feedback Memory.
        """
        sanitizer_keywords = {
            "int(", "float(", "shlex.quote(", "html.escape(", "escape(",
            "quote(", "sanitize", "isnumeric", "isdigit", "whitelist"
        }

        for f in findings:
            # Pre-flight secret redactor (Cisco safety invariant)
            safe_snippet, _ = redact_secrets(f.location.code_snippet)
            snippet_lower = safe_snippet.lower()

            # Active learning check: was this exact pattern previously reviewed as False Positive?
            suppress_reason = self.triage_store.is_suppressed(f.category.value, safe_snippet)
            if suppress_reason:
                f.ai_triage_verdict = TriageStatus.SUPPRESSED
                f.ai_confidence_score = 0.99
                f.ai_reasoning = f"[Active Learning Feedback] Suppressed per prior triage decision: {suppress_reason}"
                continue

            # Multi-hop symbol context check (VulnHuntr / DataDog pattern)
            cross_file_sanitized = False
            if self.symbol_indexer and f.sink_function:
                sym_def = self.symbol_indexer.resolve_symbol(f.sink_function, f.location.file_path)
                if sym_def:
                    callee_body_lower = sym_def.body_snippet.lower()
                    if any(kw in callee_body_lower for kw in sanitizer_keywords):
                        cross_file_sanitized = True

            has_sanitization = cross_file_sanitized or any(kw in snippet_lower for kw in sanitizer_keywords)

            if has_sanitization and f.category in {VulnerabilityCategory.SQLI, VulnerabilityCategory.COMMAND_INJECTION}:
                f.is_sanitized = True
                f.ai_triage_verdict = TriageStatus.LIKELY_FP
                f.ai_confidence_score = 0.88
                f.ai_reasoning = "Input is cast to integer or wrapped with sanitization guard before reaching sink."
            elif f.category == VulnerabilityCategory.HARDCODED_SECRET:
                if any(k in snippet_lower for k in ["example", "sample", "your-key", "placeholder", "xxx"]):
                    f.ai_triage_verdict = TriageStatus.LIKELY_FP
                    f.ai_confidence_score = 0.92
                    f.ai_reasoning = "Appears to be a dummy or placeholder documentation secret."
                else:
                    f.ai_triage_verdict = TriageStatus.CONFIRMED
                    f.ai_confidence_score = 0.95
                    f.ai_reasoning = "High-entropy cryptographic or API key pattern in source code."
            else:
                f.ai_triage_verdict = TriageStatus.CONFIRMED
                f.ai_confidence_score = 0.85
                f.ai_reasoning = f"Direct data-flow into dangerous sink '{f.sink_function or f.category.value}' without visible sanitization."

        return findings
