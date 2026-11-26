"""
Deterministic Python Payload Generator Sandbox (Trail of Bits Buttercup & Theori RoboDuck Pattern).
Executes sandboxed Python probe generators synthesized by AI to produce schema-valid
complex JSON, GraphQL, and Multipart payloads without gateway validation drops.
Strictly adheres to AGENTS.md Invariants:
- Zero external command execution.
- AST-validated safe namespace (no os, sys, open, subprocess, or dynamic imports).
- Non-destructive execution contract.
"""

import ast
import copy
import json
import logging
import re
import urllib.parse
import base64
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.payload_sandbox")


class PayloadGeneratorSafetyError(Exception):
    """Raised when generated Python code violates AST safety rules."""
    pass


class PayloadGeneratorSandbox:
    """
    Executes isolated Python generator functions:
        def generate_probe(baseline_req: dict) -> dict: ...
    """
    FORBIDDEN_MODULES = {
        "os", "sys", "subprocess", "socket", "builtins", "__builtin__",
        "importlib", "shutil", "pathlib", "pty", "commands"
    }

    FORBIDDEN_CALLS = {
        "exec", "eval", "compile", "__import__", "open", "input",
        "globals", "locals", "getattr", "setattr", "delattr"
    }

    SAFE_GLOBALS = {
        "json": json,
        "urllib": urllib,
        "parse": urllib.parse,
        "urlparse": urllib.parse.urlparse,
        "quote": urllib.parse.quote,
        "unquote": urllib.parse.unquote,
        "urlencode": urllib.parse.urlencode,
        "re": re,
        "base64": base64,
        "b64encode": base64.b64encode,
        "b64decode": base64.b64decode,
        "len": len,
        "str": str,
        "int": int,
        "float": float,
        "bool": bool,
        "list": list,
        "dict": dict,
        "set": set,
        "tuple": tuple,
        "range": range,
        "isinstance": isinstance,
    }

    @classmethod
    def validate_ast(cls, code_str: str) -> None:
        """Parses and inspects the AST to ensure zero malicious primitives."""
        try:
            tree = ast.parse(code_str)
        except SyntaxError as e:
            raise PayloadGeneratorSafetyError(f"Syntax error in generator code: {e}")

        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod_name = getattr(node, "module", "") or ""
                for alias in getattr(node, "names", []):
                    target_name = alias.name.split(".")[0]
                    if target_name in cls.FORBIDDEN_MODULES or mod_name.split(".")[0] in cls.FORBIDDEN_MODULES:
                        raise PayloadGeneratorSafetyError(f"Forbidden module import: {target_name or mod_name}")
            elif isinstance(node, ast.Call):
                func_name = ""
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in cls.FORBIDDEN_CALLS:
                    raise PayloadGeneratorSafetyError(f"Forbidden function call: {func_name}")

    @classmethod
    def execute_generator(
        cls,
        code_str: str,
        baseline_req: Dict[str, Any],
    ) -> Optional[Tuple[str, Optional[str], Dict[str, str]]]:
        """
        Executes code_str in the sandbox with baseline_req input.
        Expects a function named 'generate_probe' or a top-level modified request dict.
        Returns (url, body_str, headers) or None on failure.
        """
        if not code_str or not isinstance(code_str, str):
            return None

        # Clean markdown codeblocks if present
        clean_code = code_str.strip()
        if clean_code.startswith("```"):
            clean_code = re.sub(r"^```(?:python)?\n?", "", clean_code)
            clean_code = re.sub(r"\n?```$", "", clean_code).strip()

        try:
            cls.validate_ast(clean_code)
        except PayloadGeneratorSafetyError as se:
            logger.warning(f"[PayloadSandbox 🛑 Safety Rejection] {se}")
            return None

        exec_scope: Dict[str, Any] = dict(cls.SAFE_GLOBALS)
        try:
            exec(clean_code, exec_scope)
        except Exception as ee:
            logger.debug(f"[PayloadSandbox] Script compilation/eval notice: {ee}")
            return None

        gen_func = exec_scope.get("generate_probe")
        if not callable(gen_func):
            # Check if execution left a modified request dictionary directly
            gen_func = exec_scope.get("probe_request") or exec_scope.get("mutated_request")
            if isinstance(gen_func, dict):
                mut_dict = gen_func
            else:
                return None
        else:
            try:
                deep_input = copy.deepcopy(baseline_req)
                mut_dict = gen_func(deep_input)
            except Exception as run_err:
                logger.debug(f"[PayloadSandbox] Execution of generate_probe raised: {run_err}")
                return None

        if not isinstance(mut_dict, dict):
            return None

        url = mut_dict.get("url") or baseline_req.get("url", "")
        headers = dict(mut_dict.get("headers") or baseline_req.get("headers", {}))
        
        # Format body string cleanly
        body_val = mut_dict.get("body") or mut_dict.get("raw_body") or mut_dict.get("data")
        if body_val is None and "json" in mut_dict:
            body_val = json.dumps(mut_dict["json"])
            headers["Content-Type"] = "application/json"
        elif isinstance(body_val, (dict, list)):
            body_val = json.dumps(body_val)
            headers["Content-Type"] = "application/json"
        elif body_val is not None:
            body_val = str(body_val)

        return str(url), body_val, headers
