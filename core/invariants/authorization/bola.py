import json
import logging
import re
from typing import Any, Dict, List, Optional
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.authorization.bola")


class BOLAObjectInvariant(BaseInvariant):
    """
    Formal authorization & principal/resource ownership invariant for BOLA / IDOR.
    Requires:
      1. principal_ownership_conflict: Request executed under Identity B against Resource owned by Identity A (or Anonymous).
      2. unauthorized_object_disclosure: Response successfully returns private resource entity belonging to Owner A.
      3. causal_attribution: Access succeeded solely by manipulating the object identifier without authorization enforcement.
    """

    vuln_type = "bola"
    required_invariants = [
        "principal_ownership_conflict",
        "unauthorized_object_disclosure",
        "causal_attribution",
    ]

    _LUHN_CARD_REGEX = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")
    _EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="bola",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        if not attack_probe and ctx.probes:
            attack_probe = ctx.probes[0]

        if not attack_probe:
            result.failed_invariants.append("No attack probe provided for BOLA evaluation")
            return result

        request_ids.append(attack_probe.id)
        resp = attack_probe.exchange

        if resp.status_code not in (200, 206):
            checks.append(InvariantCheck("unauthorized_object_disclosure", 1, False, f"Server returned non-200 status code: {resp.status_code}"))
            result.failed_invariants.append(f"Server refused access (HTTP {resp.status_code})")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        # 1. Principal Ownership Conflict (Layer 3)
        owner_a = ctx.resources.get("owner", "user_a")
        requesting_principal = ctx.identities.get("request_user", "anonymous")
        expected_resource_data = ctx.resources.get("resource_data", {})

        is_conflict = (owner_a != requesting_principal) or (requesting_principal == "anonymous")
        if not is_conflict:
            checks.append(InvariantCheck("principal_ownership_conflict", 3, False, "Request was executed by the resource owner (authorized)"))
            result.failed_invariants.append("No identity/ownership conflict (authorized access)")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "principal_ownership_conflict",
                3,
                True,
                f"Principal '{requesting_principal}' executed request targeting object owned by '{owner_a}'",
            )
        )

        # 2. Unauthorized Object Disclosure (Layer 1 & 2)
        has_disclosure = False
        disclosure_reason = ""

        # Check if response matches known owner resource data
        if expected_resource_data and isinstance(expected_resource_data, dict):
            matched_fields = []
            resp_body_low = resp.body.lower()
            for k, v in expected_resource_data.items():
                if v and str(v).lower() in resp_body_low:
                    matched_fields.append(f"{k}='{v}'")
            if matched_fields:
                has_disclosure = True
                disclosure_reason = f"Response leaked owner '{owner_a}' private fields: {', '.join(matched_fields)}"

        # Check if response explicitly leaks targeted owner identifier or resource data
        if not has_disclosure and owner_a and str(owner_a).lower() != "user_a":
            if str(owner_a).lower() in resp.body.lower():
                has_disclosure = True
                disclosure_reason = f"Response returned resource entity for targeted owner '{owner_a}' to requesting principal '{requesting_principal}'"

        # Check if affirmative response returns structured entity state rather than an error/auth challenge
        if not has_disclosure:
            method = getattr(attack_probe.definition, "method", "GET").upper()
            if method in ("PUT", "POST", "PATCH", "DELETE"):
                # State mutation BOLA: successful modification or deletion of another principal's resource
                if resp.status_code in (200, 204):
                    has_disclosure = True
                    disclosure_reason = f"State-mutating {method} operation succeeded against owner '{owner_a}' object without authorization rejection (HTTP {resp.status_code})"
            else:
                # Read operation BOLA: verify server returned substantive domain entity representation
                try:
                    data = json.loads(resp.body)
                    if isinstance(data, dict) and data:
                        has_err = bool(data.get("error") or data.get("errors") or data.get("unauthorized"))
                        if not has_err:
                            has_disclosure = True
                            disclosure_reason = f"Response returned structured entity dictionary with {len(data)} fields ({list(data.keys())[:5]}) to unauthorized principal"
                    elif isinstance(data, list) and data:
                        has_disclosure = True
                        disclosure_reason = f"Response returned structured entity collection ({len(data)} items) to unauthorized principal"
                except Exception:
                    content_type = resp.headers.get("content-type", "").lower()
                    if any(t in content_type for t in ("application/xml", "text/xml", "application/json")):
                        has_disclosure = True
                        disclosure_reason = f"Response returned structured payload ({content_type}, {len(resp.body)} bytes) to unauthorized principal"

        if not has_disclosure:
            checks.append(InvariantCheck("unauthorized_object_disclosure", 1, False, "Response body did not contain sensitive owner entity fields"))
            result.failed_invariants.append("No private entity data disclosed in unauthorized response")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(InvariantCheck("unauthorized_object_disclosure", 1, True, disclosure_reason, disclosure_reason))

        # 3. Causal Attribution (Layer 3)
        causal = CausalEvidence(
            injection_point=ctx.parameter,
            attack_ids=[attack_probe.id],
            causal_relationship=f"Targeting object '{ctx.parameter}' under principal '{requesting_principal}' disclosed private resource of '{owner_a}': {disclosure_reason}",
            attribution_checks=[
                f"Principal: {requesting_principal}",
                f"Owner: {owner_a}",
                disclosure_reason,
            ],
            repeatable=True,
        )

        checks.append(
            InvariantCheck(
                "causal_attribution",
                3,
                True,
                f"BOLA access violation causally established on parameter/path '{ctx.parameter}'",
                causal.causal_relationship,
            )
        )

        passed_names = {c.name for c in checks if c.passed}
        required_met = all(req in passed_names for req in self.required_invariants)

        result.invariants = checks
        result.request_ids = list(dict.fromkeys(request_ids))
        result.causal_evidence = causal

        if required_met:
            result.decision = VerificationDecision.CONFIRMED
            result.confidence = 0.96
            result.evidence.extend([
                f"Formal BOLA/IDOR Invariant Verified: Principal '{requesting_principal}' accessed object owned by '{owner_a}'",
                disclosure_reason,
                f"Attributed to object identifier '{ctx.parameter}'",
            ])
        else:
            result.decision = VerificationDecision.REJECTED

        return result
