"""
core/invariants/authorization/auth_bypass.py
Formal Invariant for Authentication Bypass via Credential Mutation.

Invariant Rule:
An unauthenticated or malformed credential input must not produce
a valid authenticated session context.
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

logger = logging.getLogger("ai_asset_discovery.core.invariants.authorization.auth_bypass")


class AuthenticationBypassInvariant(BaseInvariant):
    """
    Evaluates whether credential mutations (e.g., SQL tautologies in login fields)
    improperly yielded a valid authenticated security context.
    """

    vuln_type = "auth_bypass"
    required_invariants = [
        "negative_control_fails",
        "mutation_authenticates",
        "repeatability",
    ]

    @staticmethod
    def _extract_session_token(body: str, headers: Dict[str, str]) -> str:
        """Helper to extract token / jwt / cookie from response."""
        # 1. Check response body JSON for token / jwt
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                for k in ("token", "jwt", "access_token", "id_token", "authToken"):
                    if k in data and data[k]:
                        return str(data[k])
                auth_obj = data.get("authentication") or data.get("data")
                if isinstance(auth_obj, dict) and "token" in auth_obj:
                    return str(auth_obj["token"])
        except Exception:
            pass

        # 2. Check Set-Cookie
        for k, v in headers.items():
            if k.lower() == "set-cookie" and any(s in v.lower() for s in ("session", "token", "jwt", "auth")):
                return v

        return ""

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="auth_bypass",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        # 1. Negative Control Check: Invalid credentials MUST fail
        control_probe = ctx.control or ctx.get_first_probe(ProbePurpose.CONTROL)
        if not control_probe:
            result.failed_invariants.append("Missing negative control probe")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        request_ids.append(control_probe.id)
        control_status = control_probe.exchange.status_code
        control_body = control_probe.exchange.body.lower()
        control_token = self._extract_session_token(control_probe.exchange.body, control_probe.exchange.headers)

        # Negative control fails if it returns 200 with a valid token
        if control_status in (200, 201) and control_token:
            checks.append(
                InvariantCheck(
                    "negative_control_fails",
                    4,
                    False,
                    "Target unconditionally authenticates invalid credentials (false positive)",
                    f"Status {control_status}",
                )
            )
            result.failed_invariants.append("Negative control failed: application accepts all credentials")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "negative_control_fails",
                4,
                True,
                "Negative control correctly rejected invalid credentials",
                f"Status: {control_status}",
            )
        )

        # 2. Mutation Authenticates Check: Tautology probe MUST produce valid authenticated session
        true_probes = ctx.get_probes_by_purpose(ProbePurpose.TRUE_CONDITION)
        if not true_probes:
            true_probes = ctx.get_probes_by_purpose(ProbePurpose.DETECTION)

        if not true_probes:
            result.failed_invariants.append("Missing attack / tautology probe")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        primary_probe = true_probes[0]
        request_ids.append(primary_probe.id)
        primary_status = primary_probe.exchange.status_code
        primary_token = self._extract_session_token(primary_probe.exchange.body, primary_probe.exchange.headers)

        has_auth_success = False
        evidence_summary = ""

        if primary_status in (200, 201):
            if primary_token:
                has_auth_success = True
                evidence_summary = f"Obtained valid session token: {primary_token[:25]}..."
            elif "success" in primary_probe.exchange.body.lower() and "invalid" not in primary_probe.exchange.body.lower():
                has_auth_success = True
                evidence_summary = "Response returned HTTP 200 with success status indicator."

        if not has_auth_success:
            checks.append(
                InvariantCheck(
                    "mutation_authenticates",
                    2,
                    False,
                    "Mutation probe did not result in authenticated access",
                    f"Status: {primary_status}",
                )
            )
            result.failed_invariants.append("Credential mutation failed to authenticate")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "mutation_authenticates",
                2,
                True,
                "Credential mutation bypassed authentication and established session",
                evidence_summary,
            )
        )

        # 3. Repeatability Check: Confirmation probe
        confirm_probes = ctx.get_probes_by_purpose(ProbePurpose.CONFIRMATION)
        repeatable = True
        if confirm_probes:
            conf_probe = confirm_probes[0]
            request_ids.append(conf_probe.id)
            conf_token = self._extract_session_token(conf_probe.exchange.body, conf_probe.exchange.headers)
            if conf_probe.exchange.status_code not in (200, 201) or (primary_token and not conf_token):
                repeatable = False

        checks.append(
            InvariantCheck(
                "repeatability",
                3,
                repeatable,
                "Bypass behavior is reliably repeatable across consecutive probes",
            )
        )
        if not repeatable:
            result.failed_invariants.append("Bypass failed confirmation repeatability")
            result.invariants = checks
            result.decision = VerificationDecision.SUSPECT
            return result

        # All required invariants passed!
        result.decision = VerificationDecision.CONFIRMED
        result.confidence = 0.98
        result.invariants = checks
        result.request_ids = request_ids
        result.evidence = [
            f"Authentication Bypass Confirmed on parameter '{ctx.parameter}'.",
            f"Control probe with invalid credentials was rejected (Status {control_status}).",
            f"Credential mutation probe succeeded (Status {primary_status}) and issued authenticated session context.",
            evidence_summary,
        ]
        result.causal_evidence = CausalEvidence(
            injection_point=ctx.parameter,
            control_ids=[control_probe.id],
            attack_ids=[primary_probe.id],
            confirmation_ids=[p.id for p in confirm_probes],
            causal_relationship="Credential tautology mutation directly bypassed password verification.",
            repeatable=repeatable,
        )
        return result
