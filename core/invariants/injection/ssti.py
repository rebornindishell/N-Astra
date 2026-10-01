import logging
import re
from typing import List, Optional
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.injection.ssti")


class SSTIArithmeticInvariant(BaseInvariant):
    """
    Formal mathematical & causal proof for Server-Side Template Injection.
    Requires:
      1. arithmetic_evaluated: Evaluated product/sum (e.g. 131072) is present in response.
      2. raw_expression_absent: Literal injected payload (e.g. '${65536*2}') is NOT merely reflected.
      3. baseline_exclusion: Evaluated result was NOT already present in baseline response.
      4. causal_attribution: Result appears strictly in response to arithmetic payload mutation.
    """

    vuln_type = "ssti"
    required_invariants = [
        "arithmetic_evaluated",
        "raw_expression_absent",
        "baseline_exclusion",
        "causal_attribution",
    ]

    _EXPR_REGEX = re.compile(r"(\d+)\s*([\*\+\-])\s*(\d+)")

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="ssti",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        base_body = baseline_probe.exchange.body if baseline_probe else ""
        if baseline_probe:
            request_ids.append(baseline_probe.id)

        # Look for detection or true probe
        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        if not attack_probe:
            # Fallback to any probe in ctx
            attack_probe = ctx.probes[0] if ctx.probes else None

        if not attack_probe:
            result.failed_invariants.append("No attack probe available for SSTI evaluation")
            return result

        request_ids.append(attack_probe.id)
        payload = attack_probe.mutation
        resp_body = attack_probe.exchange.body

        m = self._EXPR_REGEX.search(payload)
        if not m:
            result.failed_invariants.append("Could not extract arithmetic expression from payload")
            result.invariants = checks
            return result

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
            result.failed_invariants.append(f"Unsupported arithmetic operator: {op}")
            return result

        # 1. Baseline Exclusion Invariant (Layer 2)
        if base_body and expected_val in base_body:
            checks.append(
                InvariantCheck(
                    "baseline_exclusion",
                    2,
                    False,
                    f"Result '{expected_val}' already existed in baseline response prior to injection",
                    "Pre-existing token match",
                )
            )
            result.failed_invariants.append("Evaluated number was already present in baseline")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "baseline_exclusion",
                2,
                True,
                f"Result '{expected_val}' was absent from baseline response",
            )
        )

        # 2. Arithmetic Evaluated (Layer 1)
        if expected_val not in resp_body:
            checks.append(
                InvariantCheck(
                    "arithmetic_evaluated",
                    1,
                    False,
                    f"Evaluated number '{expected_val}' was not found in response body",
                )
            )
            result.failed_invariants.append("Expected arithmetic result absent from response")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "arithmetic_evaluated",
                1,
                True,
                f"Server rendered mathematical evaluation: {num1}{op}{num2} -> '{expected_val}'",
                f"Matched string '{expected_val}'",
            )
        )

        # 3. Raw Expression Absent (Layer 1)
        if payload in resp_body:
            checks.append(
                InvariantCheck(
                    "raw_expression_absent",
                    1,
                    False,
                    f"Raw payload '{payload}' was reflected verbatim in response",
                    "Echo/reflection without server evaluation",
                )
            )
            result.failed_invariants.append("Payload was merely echoed back verbatim")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "raw_expression_absent",
                1,
                True,
                "Raw template expression was not reflected verbatim",
            )
        )

        # 4. Causal Attribution (Layer 3)
        causal = CausalEvidence(
            injection_point=ctx.parameter,
            baseline_ids=[baseline_probe.id] if baseline_probe else [],
            attack_ids=[attack_probe.id],
            causal_relationship=f"Injected template arithmetic '{payload}' evaluated to '{expected_val}' server-side.",
            attribution_checks=[
                f"Expression: {num1}{op}{num2} = {expected_val}",
                f"Absent in baseline: True",
            ],
            repeatable=False,
        )

        confirm_probe = ctx.get_first_probe(ProbePurpose.CONFIRMATION)
        if confirm_probe:
            request_ids.append(confirm_probe.id)
            if expected_val in confirm_probe.exchange.body and payload not in confirm_probe.exchange.body:
                causal.repeatable = True
                causal.confirmation_ids = [confirm_probe.id]
                checks.append(InvariantCheck("repeatability", 3, True, "Arithmetic evaluation repeated across confirmation trial"))

        checks.append(
            InvariantCheck(
                "causal_attribution",
                3,
                True,
                f"Server-side evaluation causally proven for parameter '{ctx.parameter}'",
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
            result.confidence = 0.99
            result.evidence.extend([
                f"Mathematical Evaluation Verified: Injected '{payload}' rendered '{expected_val}'",
                f"Excluded from baseline response",
                f"Raw syntax evaluated, not reflected",
            ])
        else:
            result.decision = VerificationDecision.REJECTED

        return result
