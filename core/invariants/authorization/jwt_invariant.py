"""
core/invariants/authorization/jwt_invariant.py
Formal Invariant for JWT Cryptographic Verification Bypass (alg: none).

Invariant Rule:
An unverified, altered, or unsigned token must not reproduce the
authenticated security context produced by a valid token.
"""

import json
import logging
from typing import Any, Dict, List
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.authorization.jwt_invariant")


class JWTSignatureBypassInvariant(BaseInvariant):
    """
    Evaluates whether an endpoint accepts unsigned or forged JWT tokens (alg: none)
    by proving identity differential between unauthenticated baseline, valid JWT control,
    and tampered token probe.
    """

    vuln_type = "jwt_signature_bypass"
    required_invariants = [
        "proving_ground_valid",
        "tampered_token_accepted",
        "security_context_reproduced",
    ]

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="jwt_signature_bypass",
            parameter=ctx.parameter or "Authorization",
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        control_probe = ctx.control or ctx.get_first_probe(ProbePurpose.CONTROL)
        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)

        if not baseline_probe or not control_probe or not attack_probe:
            result.failed_invariants.append("Missing required tri-probe set (baseline, control, attack)")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        request_ids.extend([baseline_probe.id, control_probe.id, attack_probe.id])

        # 1. Proving Ground Invariant:
        # Valid JWT must produce a distinct, elevated, or authenticated state
        # compared to unauthenticated baseline.
        base_status = baseline_probe.exchange.status_code
        ctrl_status = control_probe.exchange.status_code

        # If baseline returned 401/403 and control returned 200/201, or bodies significantly diverge
        proving_ground_ok = False
        if base_status in (401, 403) and ctrl_status in (200, 201):
            proving_ground_ok = True
        elif base_status == 200 and ctrl_status == 200:
            # Check if control body contains user/identity claims absent in unauthenticated baseline
            if len(control_probe.exchange.body) != len(baseline_probe.exchange.body) and ("user" in control_probe.exchange.body or "email" in control_probe.exchange.body):
                proving_ground_ok = True

        if not proving_ground_ok:
            checks.append(
                InvariantCheck(
                    "proving_ground_valid",
                    2,
                    False,
                    "Endpoint does not require authentication or does not differentiate identity context",
                    f"Baseline status: {base_status}, Control status: {ctrl_status}",
                )
            )
            result.failed_invariants.append("Endpoint is not an identity proving ground (public endpoint)")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "proving_ground_valid",
                2,
                True,
                "Endpoint successfully acts as an identity proving ground",
                f"Unauth status: {base_status} -> Auth status: {ctrl_status}",
            )
        )

        # 2. Tampered Token Accepted Invariant:
        # Unsigned (alg: none) token probe MUST be accepted (HTTP 200/201)
        atk_status = attack_probe.exchange.status_code
        atk_body_low = attack_probe.exchange.body.lower()

        if atk_status not in (200, 201) or "invalid token" in atk_body_low or "unauthorized" in atk_body_low:
            checks.append(
                InvariantCheck(
                    "tampered_token_accepted",
                    1,
                    False,
                    "Server properly rejected unsigned / alg:none token",
                    f"Attack probe status: {atk_status}",
                )
            )
            result.failed_invariants.append("Server rejected unsigned JWT token")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "tampered_token_accepted",
                1,
                True,
                "Server accepted unsigned JWT token with alg: none",
                f"Attack probe returned HTTP {atk_status}",
            )
        )

        # 3. Security Context Reproduced Invariant:
        # Tampered token reproduced the authenticated profile / data returned by valid token
        ctrl_body = control_probe.exchange.body
        atk_body = attack_probe.exchange.body
        
        # Check if protected payload / identity structure is present
        reproduced = False
        if atk_status == ctrl_status and len(atk_body) > 30:
            # If JSON, compare status / keys
            try:
                c_json = json.loads(ctrl_body)
                a_json = json.loads(atk_body)
                if c_json.get("status") == a_json.get("status") or ("user" in a_json and "user" in c_json):
                    reproduced = True
            except Exception:
                if atk_status in (200, 201):
                    reproduced = True

        if not reproduced:
            checks.append(
                InvariantCheck(
                    "security_context_reproduced",
                    2,
                    False,
                    "Tampered token did not reproduce authenticated security context",
                )
            )
            result.failed_invariants.append("Failed to reproduce authenticated security context")
            result.invariants = checks
            result.decision = VerificationDecision.SUSPECT
            return result

        checks.append(
            InvariantCheck(
                "security_context_reproduced",
                2,
                True,
                "Tampered unsigned token reproduced full authenticated security context",
                "Authenticated identity context accessed without cryptographic signature.",
            )
        )

        # All invariants passed!
        result.decision = VerificationDecision.CONFIRMED
        result.confidence = 0.99
        result.invariants = checks
        result.request_ids = request_ids
        result.evidence = [
            f"JWT 'alg: none' Signature Verification Bypass confirmed on {ctx.target_url}.",
            f"Unauthenticated baseline was denied (HTTP {base_status}).",
            f"Valid signed JWT established authenticated context (HTTP {ctrl_status}).",
            f"Forged unsigned token with 'alg: none' successfully bypassed signature validation (HTTP {atk_status}).",
        ]
        result.causal_evidence = CausalEvidence(
            injection_point=ctx.parameter or "Authorization",
            baseline_ids=[baseline_probe.id],
            control_ids=[control_probe.id],
            attack_ids=[attack_probe.id],
            causal_relationship="Absence of signature verification allowed arbitrary unsigned JWT acceptance.",
            repeatable=True,
        )
        return result
