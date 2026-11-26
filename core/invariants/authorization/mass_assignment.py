"""
core/invariants/authorization/mass_assignment.py
Formal Two-Stage Invariant for Mass Assignment Privilege Escalation (OWASP API6).

Invariant Rule:
Client-supplied security attributes must not independently grant
server-side privileges or elevate identity authorization state.
"""

import json
import logging
from typing import Any, Dict, List, Optional
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.authorization.mass_assignment")


class MassAssignmentInvariant(BaseInvariant):
    """
    Evaluates two-stage mass assignment privilege escalation:
      Stage 1: Attribute Acceptance (server accepts privileged attribute on registration/mutation).
      Stage 2: Authorization Consequence (persisted identity possesses elevated role/claims).
    """

    vuln_type = "mass_assignment"
    required_invariants = [
        "baseline_standard_privilege",
        "attribute_accepted",
        "privilege_consequence",
    ]

    @classmethod
    def _extract_attributes(cls, body: str, target_param: Optional[str] = None) -> Dict[str, Any]:
        """Extracts model attributes and privilege claims from JSON responses."""
        found = {}
        try:
            data = json.loads(body)
            target_low = target_param.lower() if target_param else None

            def _scan(d):
                if isinstance(d, dict):
                    for k, v in d.items():
                        k_low = k.lower()
                        # Match injected target parameter or domain attribute keys
                        if (target_low and k_low == target_low) or any(s in k_low for s in ("role", "admin", "privilege", "group", "tier", "level", "verified")):
                            found[k_low] = v
                        _scan(v)
                elif isinstance(d, list):
                    for item in d:
                        _scan(item)
            _scan(data)
        except Exception:
            pass
        return found

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="mass_assignment",
            parameter=ctx.parameter or "role",
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)

        if not baseline_probe or not attack_probe:
            result.failed_invariants.append("Missing required baseline and escalation probes")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        request_ids.extend([baseline_probe.id, attack_probe.id])

        injected_param = (ctx.parameter or "role").lower()

        # 1. Baseline Standard Privilege Check: Normal registration has default privileges
        base_privs = self._extract_attributes(baseline_probe.exchange.body, target_param=injected_param)
        base_has_priv = (injected_param in base_privs and str(base_privs[injected_param]).lower() in ("true", "1", "admin")) or any(str(v).lower() in ("admin", "root") for v in base_privs.values())

        if base_has_priv:
            checks.append(
                InvariantCheck(
                    "baseline_standard_privilege",
                    4,
                    False,
                    "Baseline user registration already receives elevated privileges unconditionally",
                )
            )
            result.failed_invariants.append("Baseline user registration unconditionally administrative")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "baseline_standard_privilege",
                4,
                True,
                "Baseline standard registration creates standard unprivileged account",
                f"Observed baseline privileges: {base_privs}",
            )
        )

        # 2. Stage 1: Attribute Acceptance Check
        atk_status = attack_probe.exchange.status_code
        atk_privs = self._extract_attributes(attack_probe.exchange.body, target_param=injected_param)
        
        if atk_status not in (200, 201) or ("error" in attack_probe.exchange.body.lower() and "success" not in attack_probe.exchange.body.lower()):
            checks.append(
                InvariantCheck(
                    "attribute_accepted",
                    1,
                    False,
                    "Server rejected the injected privileged attribute",
                    f"Attack probe status: {atk_status}",
                )
            )
            result.failed_invariants.append("Server rejected privileged attribute")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "attribute_accepted",
                1,
                True,
                "Server accepted registration containing client-supplied privilege attribute",
                f"Status: {atk_status}",
            )
        )

        # 3. Stage 2: Authorization Consequence Check
        # Check if the escalated probe or confirmation probe demonstrates attribute persistence
        has_elevated_claim = False
        if injected_param in atk_privs:
            has_elevated_claim = True
        elif any(str(v).lower() in ("admin", "root", "true", "1") for v in atk_privs.values()):
            has_elevated_claim = True

        # Also check confirmation probe (proving ground entity query)
        confirm_probe = ctx.get_first_probe(ProbePurpose.CONFIRMATION)
        if confirm_probe:
            request_ids.append(confirm_probe.id)
            conf_privs = self._extract_attributes(confirm_probe.exchange.body, target_param=injected_param)
            if injected_param in conf_privs:
                has_elevated_claim = True
                atk_privs.update(conf_privs)
            elif any(str(v).lower() in ("admin", "root", "true", "1") for v in conf_privs.values()):
                has_elevated_claim = True
                atk_privs.update(conf_privs)

        if not has_elevated_claim:
            checks.append(
                InvariantCheck(
                    "privilege_consequence",
                    2,
                    False,
                    "Attribute accepted syntactically but did not result in elevated authorization state",
                )
            )
            result.failed_invariants.append("No authorization privilege escalation observed")
            result.invariants = checks
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        checks.append(
            InvariantCheck(
                "privilege_consequence",
                2,
                True,
                "Injected attribute successfully established elevated administrative privileges",
                f"Elevated role confirmed: {atk_privs}",
            )
        )

        # All invariants confirmed!
        result.decision = VerificationDecision.CONFIRMED
        result.confidence = 0.97
        result.invariants = checks
        result.request_ids = request_ids
        result.evidence = [
            f"Mass Assignment Privilege Escalation confirmed on parameter '{ctx.parameter}'.",
            f"Baseline user creation yielded standard privileges ({base_privs}).",
            f"Escalated user probe with parameter '{ctx.parameter}' granted elevated permissions ({atk_privs}).",
        ]
        result.causal_evidence = CausalEvidence(
            injection_point=ctx.parameter or "role",
            baseline_ids=[baseline_probe.id],
            attack_ids=[attack_probe.id],
            confirmation_ids=[confirm_probe.id] if confirm_probe else [],
            causal_relationship="Client-supplied security attribute directly modified persisted authorization role.",
            repeatable=True,
        )
        return result
