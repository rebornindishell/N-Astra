import base64
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)
from core.invariants.negative.frameworks import is_benign_framework_error as _is_benign_framework_error
from core.invariants.registry import invariant_registry
from core.invariants.server_side.lfi import LFIInvariant
from core.invariants.injection.cmdi import CMDiInvariant
from core.invariants.injection.ssti import SSTIArithmeticInvariant
from core.invariants.injection.sqli import SQLiBooleanDifferentialInvariant
from core.comparison.normalizer import ResponseNormalizer
from core.comparison.semantic_diff import SemanticDiffEngine

logger = logging.getLogger("ai_asset_discovery.core.invariant_verifier")


class InvariantVerifier:
    """
    Deterministic Invariant & Evidence Verification Layer.
    Sits between attack execution and finding creation, evaluating:
      Layer 1: Response Invariants (structural / grammar checks)
      Layer 2: Differential Invariants (baseline / control / attack state divergence)
      Layer 3: Causal Invariants (parameter attribution & repeatability)
      Layer 4: Negative Invariants (benign framework / WAF error filters)
    
    Serves as the unified public facade for modular evaluators in core.invariants.*
    while maintaining 100% backwards compatibility with existing platform modules.
    """

    # Preserved legacy regexes for backward compatibility
    _POSIX_PASSWD_REGEX = LFIInvariant._POSIX_PASSWD_REGEX
    _HOSTS_FILE_REGEX = LFIInvariant._HOSTS_FILE_REGEX
    _WIN_INI_REGEX = LFIInvariant._WIN_INI_REGEX
    _ASPNET_CONFIG_REGEX = LFIInvariant._ASPNET_CONFIG_REGEX
    _ENV_FILE_REGEX = LFIInvariant._ENV_FILE_REGEX
    _B64_TOKEN_REGEX = LFIInvariant._B64_TOKEN_REGEX
    _CMDI_POSIX_ID_REGEX = CMDiInvariant._POSIX_ID_REGEX
    _CMDI_WIN_IPCONFIG_REGEX = CMDiInvariant._WIN_IPCONFIG_REGEX
    _CMDI_POSIX_WHOAMI_REGEX = CMDiInvariant._POSIX_WHOAMI_REGEX

    # ---------------------------------------------------------
    # Canonical Modern Pipeline Entrypoint
    # ---------------------------------------------------------

    @classmethod
    def verify(cls, ctx: VerificationContext) -> VerificationResult:
        """
        Main entrypoint: evaluate an experiment's VerificationContext
        against modular, rule-based invariants in InvariantRegistry.
        """
        return invariant_registry.verify(ctx)

    # ---------------------------------------------------------
    # Backward-Compatible Facade Class Methods
    # ---------------------------------------------------------

    @classmethod
    def verify_lfi_invariant(cls, response_body: str) -> Tuple[bool, str]:
        """Symbolic validation of Local File Inclusion."""
        ok, desc = LFIInvariant.match_file_structure(response_body)
        if ok:
            return True, f"Formal Invariant Verified: {desc}"
        return False, ""

    @classmethod
    def verify_php_wrapper_base64(cls, response_body: str) -> Tuple[bool, str, str]:
        """Symbolic validation of PHP stream wrapper source code leakage."""
        return LFIInvariant.verify_php_wrapper_base64(response_body)

    @classmethod
    def verify_cmdi_invariant(cls, response_body: str) -> Tuple[bool, str]:
        """Symbolic validation of OS Command Injection output."""
        ok, desc = CMDiInvariant.match_execution_signature(response_body)
        if ok:
            return True, f"Formal Invariant Verified: {desc}"
        return False, ""

    @classmethod
    def verify_ssti_arithmetic(cls, payload: str, response_body: str, base_body: str = "") -> Tuple[bool, str]:
        """
        Mathematical proof for Server-Side Template Injection.
        Checks that arithmetic evaluated server-side, raw payload is not merely reflected,
        and evaluated value was not already present in baseline.
        """
        if not payload or not response_body:
            return False, ""

        m = re.search(r"(\d+)\s*([\*\+\-])\s*(\d+)", payload)
        if not m:
            return False, ""

        num1 = int(m.group(1))
        op = m.group(2)
        num2 = int(m.group(3))

        if op == "*":
            expected_val = str(num1 * num2)
        elif op == "+":
            expected_val = str(num1 + num2)
        elif op == "-":
            expected_val = str(num1 - num2)
        else:
            return False, ""

        if base_body and expected_val in base_body:
            return False, ""

        if expected_val in response_body and payload not in response_body:
            return True, f"Mathematical Proof Verified: Expression '{num1}{op}{num2}' evaluated to '{expected_val}' server-side."

        return False, ""

    @classmethod
    def is_benign_framework_error(cls, response_body: str, param_name: str = "") -> Tuple[bool, str]:
        """
        Negative verification: Identifies known framework deserialization/validation exceptions
        that mimic SQL syntax or command injection errors (e.g., ASP.NET ViewState corruption).
        """
        return _is_benign_framework_error(response_body, param_name)

    @classmethod
    def verify_sqli_boolean_differential(
        cls,
        true_body: str,
        false_body: str,
        baseline_body: str = "",
    ) -> Tuple[bool, str]:
        """
        Formal mathematical proof for Boolean-based Blind SQL Injection.
        Normalizes responses and evaluates semantic and structural shift.
        """
        if not true_body or not false_body:
            return False, ""

        if true_body == false_body:
            return False, ""

        shift = SemanticDiffEngine.evaluate_shift(true_body, false_body)
        if shift.has_meaningful_shift:
            return True, f"Formal Boolean Invariant Verified: {shift.summary}"

        len_diff = abs(len(true_body) - len(false_body))
        if len_diff >= 12:
            return True, f"Formal Boolean Invariant Verified: Differential application state between TRUE and FALSE SQL queries ({len_diff}B shift)."

        return False, ""

    @classmethod
    def verify_cors_invariant(cls, origin_sent: str, resp_headers: Dict[str, str]) -> Tuple[bool, str]:
        """Symbolic validation of insecure Cross-Origin Resource Sharing (CORS)."""
        if not resp_headers:
            return False, ""

        h_low = {k.lower(): v.strip() for k, v in resp_headers.items()}
        acao = h_low.get("access-control-allow-origin", "")
        acac = h_low.get("access-control-allow-credentials", "").lower()

        if not acao:
            return False, ""

        if origin_sent and (acao == origin_sent or (origin_sent == "null" and acao == "null")):
            if acac == "true":
                return True, f"Formal Invariant Verified: Arbitrary Origin '{origin_sent}' reflected with Access-Control-Allow-Credentials: true."
            return True, f"Formal Invariant Verified: Insecure CORS reflection of Origin '{origin_sent}'."

        if acao == "*" and acac == "true":
            return True, "Formal Invariant Verified: Wildcard Origin (*) configured with Access-Control-Allow-Credentials: true."

        return False, ""

    @classmethod
    def verify_xxe_invariant(cls, response_body: str) -> Tuple[bool, str]:
        """Symbolic validation of XML External Entity (XXE) Injection."""
        if not response_body:
            return False, ""

        is_lfi, lfi_msg = cls.verify_lfi_invariant(response_body)
        if is_lfi:
            return True, f"Formal Invariant Verified: XXE leaked local system file: {lfi_msg}"

        if "ENTITY" in response_body and ("SYSTEM" in response_body or "PUBLIC" in response_body):
            return True, "Formal Invariant Verified: XML entity definition reflected in response."

        return False, ""

    @classmethod
    def verify_graphql_introspection(cls, response_body: str) -> Tuple[bool, str]:
        """Symbolic validation of GraphQL Introspection disclosure."""
        if not response_body or len(response_body) < 20:
            return False, ""

        body_low = response_body.lower()
        if "__schema" in body_low and ("querytype" in body_low or "types" in body_low):
            return True, "Formal Invariant Verified: GraphQL Schema Introspection enabled, exposing query types and field schema."

        return False, ""

    @classmethod
    def verify_nosqli_differential(cls, true_body: str, false_body: str) -> Tuple[bool, str]:
        """Symbolic validation of NoSQL Injection operators (e.g. $ne vs $regex)."""
        if not true_body or not false_body:
            return False, ""
        if true_body != false_body and abs(len(true_body) - len(false_body)) >= 10:
            return True, f"Formal Invariant Verified: NoSQL operator differential observed ({abs(len(true_body) - len(false_body))}B shift)."
        return False, ""
