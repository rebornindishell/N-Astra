"""
core/invariants/injection/nosqli.py
Formal Invariant for NoSQL (Document Store / MongoDB) Injection.

Evaluates:
  1. Error-Based NoSQLi: Syntax / runtime error leaks from MongoDB, Mongoose, BSON.
  2. Contrastive / Boolean-Based Differential:
     - Authentication Bypass: Injection of {"$ne": "__nonexistent__"} or {"$gt": ""} or [$ne]=
       bypasses credential validation, producing an authenticated session (200 + token/cookie)
       where negative control strictly returned 401/403/failure.
     - Document Collection Expansion: True condition {"$ne": "__nonexistent__"} expands response
       payload with documents, whereas False condition {"$regex": "^canary_nonexistent_[0-9]+$"}
       suppresses or returns empty array ([]).
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional
from core.comparison.structural_diff import StructuralDiffEngine
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)
from core.invariants.negative.frameworks import is_benign_framework_error

logger = logging.getLogger("ai_asset_discovery.core.invariants.injection.nosqli")

LEGITIMATE_NOSQL_ERRORS = [
    re.compile(r"Can't canonicalize query: BadValue", re.I),
    re.compile(r"unknown operator: \$", re.I),
    re.compile(r"error processing query: ns=", re.I),
    re.compile(r"Cast to ObjectId failed", re.I),
    re.compile(r"Mongo(?:Error|ServerError|DB\\Exception|CommandException)", re.I),
    re.compile(r"BSONObject too large", re.I),
    re.compile(r"unknown top level operator: \$", re.I),
    re.compile(r"unknown query operator", re.I),
]


def _is_valid_json(text: str) -> bool:
    try:
        json.loads(text)
        return True
    except Exception:
        return False


class NoSQLiDifferentialInvariant(BaseInvariant):
    """
    Formal invariant verification for NoSQL injection (Error-based and Boolean/Differential).
    """

    vuln_type = "nosqli"
    required_invariants = [
        "negative_filter",
        "differential_or_auth_bypass",
        "causal_attribution",
    ]

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="nosqli",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        # 0. Immediate Error-Based NoSQLi Verification
        for probe in ctx.probes:
            request_ids.append(probe.id)
            p_body = getattr(probe.exchange, "body", "") or ""
            for pat in LEGITIMATE_NOSQL_ERRORS:
                m_err = pat.search(p_body)
                if m_err:
                    checks.append(InvariantCheck("error_based_syntax", 1, True, f"NoSQL/MongoDB syntax error leaked: '{m_err.group(0)}'", f"Probe {probe.id}"))
                    checks.append(InvariantCheck("negative_filter", 4, True, "Legitimate NoSQL error verified"))
                    checks.append(InvariantCheck("differential_or_auth_bypass", 2, True, "Document store error confirms query boundary breach"))
                    checks.append(InvariantCheck("causal_attribution", 3, True, f"Error triggered by mutation: {probe.mutation}"))
                    result.evidence.append(f"Confirmed NoSQL Error: '{m_err.group(0)}' on probe '{probe.id}' (mutation: {probe.mutation})")
                    result.confidence = 0.98
                    result.decision = VerificationDecision.CONFIRMED
                    result.invariants = checks
                    result.request_ids = list(dict.fromkeys(request_ids))
                    result.causal_evidence = CausalEvidence(
                        injection_point=ctx.parameter,
                        baseline_ids=[],
                        control_ids=[],
                        attack_ids=[probe.id],
                        causal_relationship=f"NoSQL database error '{m_err.group(0)}' causally triggered by mutation on parameter '{ctx.parameter}'",
                        attribution_checks=[f"Matched error pattern: {pat.pattern}"],
                        repeatable=True,
                    )
                    return result

        # 1. Negative Framework Filter
        for probe in ctx.probes:
            request_ids.append(probe.id)
            is_benign, reason = is_benign_framework_error(probe.exchange.body, ctx.parameter)
            if is_benign:
                checks.append(InvariantCheck("negative_filter", 4, False, "Benign framework error detected", reason))
                result.failed_invariants.append(f"Negative filter failed: {reason}")
                result.invariants = checks
                result.request_ids = request_ids
                result.decision = VerificationDecision.REJECTED
                return result

        checks.append(InvariantCheck("negative_filter", 4, True, "No benign framework errors detected"))

        # 2. Control vs True Condition Differential Check
        control_probe = ctx.control or ctx.get_first_probe(ProbePurpose.CONTROL)
        true_probe = getattr(ctx, "true_condition", None) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        false_probe = getattr(ctx, "false_condition", None) or ctx.get_first_probe(ProbePurpose.FALSE_CONDITION)

        if not true_probe:
            result.failed_invariants.append("Missing true condition probe for NoSQL evaluation")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        t_body = true_probe.exchange.body or ""
        t_status = true_probe.exchange.status_code
        t_hdrs = true_probe.exchange.headers or {}

        # 2a. Authentication Bypass Check (True Condition Grants Authenticated Context)
        if control_probe:
            c_status = control_probe.exchange.status_code
            c_body = control_probe.exchange.body or ""
            c_failed = c_status in (401, 403, 400) or any(w in c_body.lower() for w in ("invalid", "unauthorized", "failed", "incorrect", "error"))

            # Check if true probe succeeded where control was rejected
            has_token = False
            if t_body.strip().startswith("{") and _is_valid_json(t_body):
                parsed_json = json.loads(t_body)
                if isinstance(parsed_json, dict):
                    has_token = any(k.lower() in ("token", "jwt", "access_token", "id_token", "authtoken") for k in parsed_json.keys())
            has_cookie = any("session" in v.lower() or "token" in v.lower() or "auth" in v.lower() for k, v in t_hdrs.items() if k.lower() == "set-cookie")
            auth_success = (t_status in (200, 302, 303) and c_failed and (has_token or has_cookie or t_status != c_status))

            if auth_success:
                checks.append(InvariantCheck("differential_or_auth_bypass", 2, True, f"NoSQL mutation yielded authenticated context (status {t_status} vs control {c_status})"))
                checks.append(InvariantCheck("causal_attribution", 3, True, f"Auth bypass causally attributable to NoSQL operator: {true_probe.mutation}"))
                result.confidence = 0.95
                result.decision = VerificationDecision.CONFIRMED
                result.invariants = checks
                result.evidence.append(f"NoSQL Authentication Bypass confirmed on parameter '{ctx.parameter}': control returned {c_status}, True operator probe '{true_probe.mutation}' yielded {t_status}")
                result.request_ids = list(dict.fromkeys(request_ids + [true_probe.id]))
                result.causal_evidence = CausalEvidence(
                    injection_point=ctx.parameter,
                    baseline_ids=[control_probe.id] if control_probe else [],
                    control_ids=[control_probe.id] if control_probe else [],
                    attack_ids=[true_probe.id],
                    causal_relationship=f"NoSQL operator injection on '{ctx.parameter}' bypassed authentication barrier",
                    attribution_checks=["Control rejected (401/403/invalid)", "True probe authenticated (200/token/cookie)"],
                    repeatable=True,
                )
                return result

        # 2b. Structural / Document Expansion Check (True vs False)
        if false_probe:
            f_body = false_probe.exchange.body or ""
            f_status = false_probe.exchange.status_code
            diff = StructuralDiffEngine.compare(t_body, f_body)
            if diff.semantic_change or diff.length_ratio < 0.65 or (t_status == 200 and f_status in (404, 200) and len(t_body) > len(f_body) + 40):
                checks.append(InvariantCheck("differential_or_auth_bypass", 2, True, f"Significant True/False document divergence (ratio={diff.length_ratio:.2f})"))
                checks.append(InvariantCheck("causal_attribution", 3, True, f"Divergence causally tied to NoSQL operator: {true_probe.mutation} vs {false_probe.mutation}"))
                result.confidence = 0.90
                result.decision = VerificationDecision.CONFIRMED
                result.invariants = checks
                result.evidence.append(f"NoSQL Collection Expansion confirmed on parameter '{ctx.parameter}': True condition returned expanded document set ({len(t_body)}B vs False {len(f_body)}B)")
                result.request_ids = list(dict.fromkeys(request_ids + [true_probe.id, false_probe.id]))
                result.causal_evidence = CausalEvidence(
                    injection_point=ctx.parameter,
                    baseline_ids=[control_probe.id] if control_probe else [],
                    control_ids=[false_probe.id],
                    attack_ids=[true_probe.id],
                    causal_relationship=f"NoSQL operator injection on '{ctx.parameter}' altered database query results",
                    attribution_checks=["True condition returned document set", "False condition suppressed results"],
                    repeatable=True,
                )
                return result

        result.failed_invariants.append("NoSQL differential between True and False/Control conditions was inconclusive")
        result.invariants = checks
        return result
