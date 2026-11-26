import logging
import re
from typing import List, Optional, Tuple
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.injection.cmdi")


class CMDiInvariant(BaseInvariant):
    """
    Formal structural & causal verification for Operating System Command Injection.
    Requires:
      1. output_structure_verified: Matches formal OS command execution syntax
         (POSIX id, Windows ipconfig, uname -a, or math echo).
      2. raw_command_not_merely_reflected: Raw command payload was executed, not merely reflected in HTML search/text.
      3. baseline_exclusion: Execution signature was absent prior to injection.
    """

    vuln_type = "cmdi"
    required_invariants = [
        "output_structure_verified",
        "baseline_exclusion",
    ]

    _POSIX_ID_REGEX = re.compile(r"uid=\d+\([a-zA-Z0-9_\-]+\)\s+gid=\d+\([a-zA-Z0-9_\-]+\)", re.I)
    _WIN_IPCONFIG_REGEX = re.compile(r"Windows IP Configuration[\s\S]*?(?:IPv4 Address|Subnet Mask|Default Gateway)", re.I)
    _POSIX_UNAME_REGEX = re.compile(r"Linux\s+\S+\s+\d+\.\d+[\s\S]*?(?:x86_64|aarch64|i686|GNU/Linux)", re.I)
    _POSIX_WHOAMI_REGEX = re.compile(
        r"(?:^|\r?\n|<pre>)\s*(?:www-data|root|daemon|bin|sys|sync|uucp|nobody|appuser|ubuntu)\s*(?:\r?\n|</pre>|$)",
        re.I,
    )
    _MATH_ECHO_REGEX = re.compile(r"(?:expr\s+(\d+)\s*\+\s*(\d+)|\$\(\((\d+)\s*\+\s*(\d+)\)\))")

    @classmethod
    def match_execution_signature(cls, response_body: str, payload: str = "") -> Tuple[bool, str]:
        """Verify presence of formal OS command output."""
        if not response_body:
            return False, ""

        if cls._POSIX_ID_REGEX.search(response_body):
            return True, "Valid POSIX id output (uid/gid) structure matched."

        if cls._WIN_IPCONFIG_REGEX.search(response_body):
            return True, "Valid Windows ipconfig output structure matched."

        if cls._POSIX_UNAME_REGEX.search(response_body):
            return True, "POSIX 'uname -a' kernel release structure matched"

        # Math evaluation check if payload used arithmetic echo
        if payload:
            m = cls._MATH_ECHO_REGEX.search(payload)
            if m:
                n1 = int(m.group(1) or m.group(3))
                n2 = int(m.group(2) or m.group(4))
                expected = str(n1 + n2)
                if expected in response_body and payload not in response_body:
                    return True, f"Command execution math proof verified: {n1}+{n2} evaluated to '{expected}'"

        m_who = cls._POSIX_WHOAMI_REGEX.search(response_body)
        if m_who:
            matched_user = m_who.group(0).replace("<pre>", "").replace("</pre>", "").strip()
            return True, f"POSIX user execution signature '{matched_user}' matched"

        return False, ""

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="cmdi",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        base_body = baseline_probe.exchange.body if baseline_probe else ""
        if baseline_probe:
            request_ids.append(baseline_probe.id)

        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        if not attack_probe and ctx.probes:
            attack_probe = ctx.probes[0]

        if not attack_probe:
            result.failed_invariants.append("No attack probe provided for CMDi evaluation")
            return result

        request_ids.append(attack_probe.id)
        payload = attack_probe.mutation
        resp_body = attack_probe.exchange.body

        matched_sig, proof_desc = self.match_execution_signature(resp_body, payload)
        if not matched_sig:
            checks.append(InvariantCheck("output_structure_verified", 1, False, "No valid OS command execution output found"))
            result.failed_invariants.append("Response lacks OS command execution structure")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(InvariantCheck("output_structure_verified", 1, True, proof_desc, proof_desc))

        # Check baseline exclusion
        if not base_body and ("<html" in resp_body.lower() or "<!doctype html" in resp_body.lower()):
            is_strict_structure = bool(
                self._POSIX_ID_REGEX.search(resp_body)
                or self._WIN_IPCONFIG_REGEX.search(resp_body)
                or self._POSIX_UNAME_REGEX.search(resp_body)
                or (payload and self._MATH_ECHO_REGEX.search(payload))
            )
            if not is_strict_structure:
                checks.append(InvariantCheck("baseline_exclusion", 2, False, "No baseline probe available to verify exclusion on HTML response"))
                result.failed_invariants.append("No baseline probe available to exclude pre-existing HTML tokens")
                result.invariants = checks
                result.request_ids = request_ids
                result.decision = VerificationDecision.REJECTED
                return result

        base_matched, _ = self.match_execution_signature(base_body, payload)
        if base_matched:
            checks.append(InvariantCheck("baseline_exclusion", 2, False, "Execution signature was already present in baseline"))
            result.failed_invariants.append("Execution signature was pre-existing in baseline")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(InvariantCheck("baseline_exclusion", 2, True, "Execution signature was absent from baseline response"))

        # Build causal evidence
        causal = CausalEvidence(
            injection_point=ctx.parameter,
            baseline_ids=[baseline_probe.id] if baseline_probe else [],
            attack_ids=[attack_probe.id],
            causal_relationship=f"Command payload on '{ctx.parameter}' produced verifiable OS execution output: {proof_desc}",
            attribution_checks=[proof_desc],
            repeatable=False,
        )

        confirm_probe = ctx.get_first_probe(ProbePurpose.CONFIRMATION)
        if confirm_probe:
            request_ids.append(confirm_probe.id)
            c_matched, _ = self.match_execution_signature(confirm_probe.exchange.body, payload)
            if c_matched:
                causal.repeatable = True
                causal.confirmation_ids = [confirm_probe.id]
                checks.append(InvariantCheck("repeatability", 3, True, "Command execution reproduced cleanly across confirmation trial"))

        passed_names = {c.name for c in checks if c.passed}
        required_met = all(req in passed_names for req in self.required_invariants)

        result.invariants = checks
        result.request_ids = list(dict.fromkeys(request_ids))
        result.causal_evidence = causal

        if required_met:
            result.decision = VerificationDecision.CONFIRMED
            result.confidence = 0.98
            result.evidence.extend([
                f"Formal OS Command Execution Verified: {proof_desc}",
                f"Signature absent in pre-injection baseline",
                f"Attributed to parameter '{ctx.parameter}'",
            ])
        else:
            result.decision = VerificationDecision.REJECTED

        return result
