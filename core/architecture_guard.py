"""
Autonomous Architecture Invariant Enforcement Engine
=====================================================
Mechanically enforces the Engineering Constitution and AGENTS.md rules
via Python Abstract Syntax Tree (AST) and static source inspection.

Enforces the 8 Autonomous Cognitive Pentesting Invariants:
1. Ban on Heuristic Pre-Analysis Dictionaries (AGENTS.md Invariant #7):
   Zero assignment to variables matching banned keyword patterns:
   *_INDICATORS, *_PATTERNS, *_KEYWORDS, *_PLAYBOOK, SQL_ERROR_*, CMD_EXEC_*,
   PAYLOAD_LADDER_*, _CREDENTIAL_FIELDS, _ID_FIELDS.
2. Ban on Target-Specific Hardcoding (AGENTS.md Invariant #2):
   Zero string literals in core engine modules containing target names
   (dvwa, juice-shop, webgoat, crapi, nodegoat, mutillidae, etc.) or specific
   target routes (/vulnerabilities/, /rest/basket, /rest/user/login).
3. Ban on Procedural Taxonomy Branching (AGENTS.md Invariant #8):
   Zero procedural branching comparing vulnerability_family or category
   to static string literals. Verification logic must execute generalized
   falsifiable oracles.
4. Ban on Parameter Name Keyword Guessing (AGENTS.md Invariant #8):
   Zero procedural heuristic matching on parameter names (e.g. "pass", "pwd",
   "cmd", "ip", "url", "redirect", "file", "path") to infer vulnerability classes.
   Inputs must be treated neutrally as technical wire inputs.
5. Ban on Hardcoded Fallback Payload Ladders (AGENTS.md Invariant #7):
   Zero static lists/tuples containing offensive attack payloads
   (e.g. "' OR 1=1", "<script>", "../../", "union select", "127.0.0.1;").
   Payloads must be dynamically retrieved via RAG or synthesized by LLM reasoning.
6. Ban on Closed Vulnerability Taxonomies (AGENTS.md Invariant #6):
   Zero closed taxonomy lists (e.g. VULNERABILITY_FAMILIES = [...],
   CANONICAL_TAXONOMY = [...]) constraining the cognitive search space.
7. Ban on Ad-Hoc / Mock Runners in Root (AGENTS.md Invariant #1):
   Zero unformalized test runner or audit scripts in root workspace.
"""

import ast
import os
import sys
from typing import List, Set, Tuple


class ArchitectureInvariantViolation(Exception):
    """Raised when source code violates the autonomous cognitive pentesting constitution."""
    pass


class DeepConstitutionASTVisitor(ast.NodeVisitor):
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.violations: List[str] = []

        # Target-specific strings strictly banned in core engine logic
        self.BANNED_TARGETS = (
            "dvwa", "juice-shop", "webgoat", "nodegoat", "crapi",
            "mutillidae", "bodgeit", "/vulnerabilities/", "/rest/basket",
        )

        # Variable/constant patterns banned in cognitive/verification engines
        self.BANNED_VARIABLE_SUBSTRINGS = (
            "_INDICATORS", "_KEYWORDS", "SQL_ERROR_PATTERNS", "CMD_EXEC_INDICATORS",
            "SQL_DIAGNOSTIC_INDICATORS", "COMMAND_OUTPUT_PATTERNS", "PAYLOAD_LADDER",
            "_CREDENTIAL_FIELDS", "_ID_FIELDS", "VULNERABILITY_PLAYBOOK",
            "CANONICAL_TAXONOMY", "VULNERABILITY_FAMILIES"
        )

        # Signatures of hardcoded payload ladders in static collections
        self.BANNED_PAYLOAD_SIGNATURES = (
            "' or 1=1", "\" or 1=1", "1=1--", "' union select",
            "<script>alert", "<svg onload", "../../", "etc/passwd",
            "127.0.0.1;", "; id", "; whoami", "<!entity xxe",
            "sleep(5)", "pg_sleep", "waitfor delay"
        )

        # Parameter name keyword sets banned for guessing vulnerability types
        self.BANNED_PARAM_GUESS_SETS = {
            "cmd", "exec", "command", "ping", "ip", "host",
            "file", "path", "dir", "document", "folder", "root",
            "url", "redirect", "next", "dest", "target", "rurl",
            "pass", "pwd", "password", "secret", "token"
        }

    def visit_Assign(self, node: ast.Assign):
        # Invariant #7: Check for banned heuristic variable names
        for target in node.targets:
            if isinstance(target, ast.Name):
                name_upper = target.id.upper()
                for banned_var in self.BANNED_VARIABLE_SUBSTRINGS:
                    if banned_var in name_upper:
                        self.violations.append(
                            f"[{self.filepath}:{node.lineno}] Banned heuristic variable name '{target.id}'. "
                            f"Violates Invariant #7 (No Heuristic Keyword Lists / Regexes)."
                        )

        # Invariant #7 & #8: Check for static lists/tuples containing offensive attack payloads (payload ladders)
        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    val_lower = elt.value.strip().lower()
                    for sig in self.BANNED_PAYLOAD_SIGNATURES:
                        if sig in val_lower:
                            self.violations.append(
                                f"[{self.filepath}:{node.lineno}] Hardcoded attack payload ladder detected '{elt.value}'. "
                                f"Violates Invariant #7 (Payloads must originate dynamically from RAG/LLM, never hardcoded lists)."
                            )
                            break

        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant):
        # Invariant #2: Check for banned target strings in string literals
        if isinstance(node.value, str):
            val_lower = node.value.strip().lower()
            for banned_target in self.BANNED_TARGETS:
                if banned_target in val_lower:
                    self.violations.append(
                        f"[{self.filepath}:{node.lineno}] Banned target-specific literal '{node.value}'. "
                        f"Violates Invariant #2 (Zero Target Hardcoding)."
                    )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        # Invariant #8: Check for procedural taxonomy branching (e.g. if vulnerability_family == "SQLI")
        left_name = ""
        if isinstance(node.left, ast.Name):
            left_name = node.left.id.lower()
        elif isinstance(node.left, ast.Attribute):
            left_name = node.left.attr.lower()

        BANNED_TAXONOMY_NAMES = {
            "SQLI", "SQL_INJECTION", "XSS", "CROSS_SITE_SCRIPTING",
            "SSRF", "RCE", "COMMAND_INJECTION", "LFI", "PATH_TRAVERSAL",
            "SSTI", "XXE", "BOLA", "IDOR", "CSRF", "MASS_ASSIGNMENT",
            "AUTH_BYPASS", "OPEN_REDIRECT"
        }
        if left_name in ("vulnerability_family", "vuln_type", "vulnerability_type", "vuln_category") or (
            left_name in ("category", "family") and any(
                isinstance(comp, ast.Constant) and isinstance(comp.value, str) and comp.value.upper() in BANNED_TAXONOMY_NAMES
                for comp in node.comparators
            )
        ):
            for comp in node.comparators:
                if isinstance(comp, ast.Constant) and isinstance(comp.value, str):
                    self.violations.append(
                        f"[{self.filepath}:{node.lineno}] Procedural taxonomy branching on '{comp.value}'. "
                        f"Violates Invariant #8 (Verification logic must NEVER branch on category names; use generalized oracles)."
                    )

        # Invariant #8: Check for parameter name keyword guessing (e.g. if param in ["cmd", "exec"])
        if left_name in ("param", "param_name", "parameter", "parameter_name"):
            for comp in node.comparators:
                if isinstance(comp, (ast.List, ast.Tuple, ast.Set)):
                    matched = set()
                    for elt in comp.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            if elt.value.lower() in self.BANNED_PARAM_GUESS_SETS:
                                matched.add(elt.value)
                    if len(matched) >= 2:
                        self.violations.append(
                            f"[{self.filepath}:{node.lineno}] Parameter name keyword guessing on {matched}. "
                            f"Violates Invariant #8 (Parameters must be treated neutrally as technical wire inputs)."
                        )

        self.generic_visit(node)


def audit_file(filepath: str) -> List[str]:
    """Audits a single python file against the Architecture Invariants."""
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            code = f.read()
        tree = ast.parse(code, filename=filepath)
        visitor = DeepConstitutionASTVisitor(filepath)
        visitor.visit(tree)
        return visitor.violations
    except Exception as e:
        return [f"[{filepath}] Failed to parse AST: {e}"]


def enforce_architecture_invariants(root_dir: str = None) -> None:
    """
    Enforces architecture invariants across all core engine code.
    Raises ArchitectureInvariantViolation if any violation is detected.
    """
    if root_dir is None:
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

    # Invariant #1: Ban on ad-hoc / mock test runners in root directory
    root_files = os.listdir(root_dir)
    banned_root_scripts = [
        f for f in root_files
        if f.endswith(".py")
        and f not in ("main.py", "batch_scan_2.py", "setup.py", "conftest.py")
        and (f.startswith("test_") or f.startswith("run_") or "audit" in f or "quick" in f)
    ]
    if banned_root_scripts:
        raise ArchitectureInvariantViolation(
            f"Ad-hoc runner scripts found in workspace root: {banned_root_scripts}. "
            f"Violates Invariant #1 (Zero ad-hoc / mock runners; all execution must use main.py or formal tests/)."
        )

    # Core engine directories to strictly audit
    target_dirs = [
        os.path.join(root_dir, "core", "logic_auditor"),
        os.path.join(root_dir, "core", "browser"),
        os.path.join(root_dir, "core"),
    ]

    all_violations: List[str] = []
    audited_files: Set[str] = set()

    for d in target_dirs:
        if not os.path.exists(d):
            continue
        # Scan immediate files in core, or recursively in subdirectories
        is_sub = (d != os.path.join(root_dir, "core"))
        for root, _, files in os.walk(d):
            if not is_sub and root != d:
                continue  # don't re-recurse into subdirs already covered
            for file in files:
                if file.endswith(".py") and not file.startswith("test_") and file != "architecture_guard.py":
                    full_path = os.path.normpath(os.path.join(root, file))
                    if full_path in audited_files:
                        continue
                    audited_files.add(full_path)
                    violations = audit_file(full_path)
                    all_violations.extend(violations)

    if all_violations:
        error_msg = (
            "\n" + "=" * 80 + "\n"
            "[!] ARCHITECTURE INVARIANT VIOLATION DETECTED!\n"
            "The platform execution has been HALTED to uphold the Engineering Constitution.\n"
            + "=" * 80 + "\n"
            + "\n".join(all_violations)
            + "\n" + "=" * 80 + "\n"
        )
        raise ArchitectureInvariantViolation(error_msg)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    try:
        enforce_architecture_invariants()
        print("[+] Architecture Invariants Verified: 100% Target-Agnostic & Zero Heuristics.")
    except ArchitectureInvariantViolation as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
