import logging
from typing import List, Optional
from core.comparison.semantic_diff import SemanticDiffEngine
from core.comparison.structural_diff import StructuralDiffEngine
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)
from core.invariants.negative.frameworks import is_benign_framework_error, LEGITIMATE_SQL_ERRORS

logger = logging.getLogger("ai_asset_discovery.core.invariants.injection.sqli")


class SQLiBooleanDifferentialInvariant(BaseInvariant):
    """
    Formal differential and causal verification for Boolean-based Blind SQLi.
    Requires:
      1. baseline_stable: Baseline and Control do not suffer high intrinsic instability.
      2. negative_filter: Responses do not trigger benign framework validation errors.
      3. true_false_differential: True condition preserves/expands state; False suppresses or diverges.
      4. causal_attribution: State change is directly attributable to the injection point.
      5. repeatability: Confirmation probe reproduces True condition state.
    """

    vuln_type = "sqli"
    required_invariants = [
        "baseline_stable",
        "negative_filter",
        "true_false_differential",
        "causal_attribution",
    ]

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="sqli",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        # 0. Immediate Error-Based SQLi Verification
        # If any probe's response body contains an unhandled database engine syntax error, confirm SQLi
        for probe in ctx.probes:
            request_ids.append(probe.id)
            p_body = getattr(probe.exchange, "body", "") or ""
            for pat in LEGITIMATE_SQL_ERRORS:
                m_err = pat.search(p_body)
                if m_err:
                    checks.append(InvariantCheck("error_based_syntax", 1, True, f"Database syntax error leaked: '{m_err.group(0)}'", f"Probe {probe.id}"))
                    checks.append(InvariantCheck("negative_filter", 4, True, "Legitimate database error verified"))
                    checks.append(InvariantCheck("baseline_stable", 2, True, "Error-based SQLi verified independently"))
                    checks.append(InvariantCheck("true_false_differential", 2, True, "Syntax error confirms query boundary breach"))
                    checks.append(InvariantCheck("causal_attribution", 3, True, f"Syntax error triggered by mutation: {probe.mutation}"))
                    result.evidence.append(f"Confirmed Database Syntax Error: '{m_err.group(0)}' on probe '{probe.id}' (mutation: {probe.mutation})")
                    result.confidence = 0.98
                    result.decision = VerificationDecision.CONFIRMED
                    result.invariants = checks
                    result.request_ids = list(dict.fromkeys(request_ids))
                    causal = CausalEvidence(
                        injection_point=ctx.parameter,
                        baseline_ids=[],
                        control_ids=[],
                        attack_ids=[probe.id],
                        causal_relationship=f"Database syntax error '{m_err.group(0)}' causally triggered by quote mutation on parameter '{ctx.parameter}'",
                        attribution_checks=[f"Matched error pattern: {pat.pattern}"],
                        repeatable=True,
                    )
                    result.causal_evidence = causal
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

        # 2. Baseline Stability Check (Layer 2)
        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        control_probe = ctx.control or ctx.get_first_probe(ProbePurpose.CONTROL)

        if baseline_probe and control_probe:
            request_ids.extend([baseline_probe.id, control_probe.id])
            stability_diff = StructuralDiffEngine.compare(baseline_probe.exchange.body, control_probe.exchange.body)
            if stability_diff.instability_score > 0.65:
                checks.append(
                    InvariantCheck(
                        "baseline_stable",
                        2,
                        False,
                        "Baseline response instability is too high for reliable differential analysis",
                        f"Instability score={stability_diff.instability_score:.2f}",
                    )
                )
                result.failed_invariants.append("Baseline instability exceeds threshold (noisy target)")
                result.invariants = checks
                result.request_ids = request_ids
                result.decision = VerificationDecision.INCONCLUSIVE
                return result
            checks.append(
                InvariantCheck(
                    "baseline_stable",
                    2,
                    True,
                    "Baseline and control responses exhibit acceptable stability",
                    stability_diff.summary,
                )
            )
        else:
            # If no control probe supplied, pass baseline_stable with caveat
            checks.append(InvariantCheck("baseline_stable", 2, True, "Baseline accepted (single trial)"))

        # 3. True vs False Differential Invariant (Layer 2)
        true_probe = ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        false_probe = ctx.get_first_probe(ProbePurpose.FALSE_CONDITION)

        if not (true_probe and false_probe):
            result.failed_invariants.append("Missing required true_condition and false_condition probes")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        request_ids.extend([true_probe.id, false_probe.id])

        # Status code gate: Boolean SQL injection differential requires valid application status codes.
        # Routing errors or client error codes (e.g. 404 Not Found, 400 Bad Request, 405 Method Not Allowed)
        # must not be accepted as valid Boolean condition state transitions.
        valid_boolean_statuses = {200, 201, 202, 301, 302, 303, 307, 308}
        if true_probe.exchange.status_code not in valid_boolean_statuses or false_probe.exchange.status_code not in valid_boolean_statuses:
            checks.append(InvariantCheck(
                "true_false_differential",
                2,
                False,
                f"Probes returned error status codes (True: {true_probe.exchange.status_code}, False: {false_probe.exchange.status_code})",
            ))
            result.failed_invariants.append(f"Invalid probe status code for Boolean differential (True: {true_probe.exchange.status_code}, False: {false_probe.exchange.status_code})")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        shift = SemanticDiffEngine.evaluate_shift(
            true_probe.exchange.body,
            false_probe.exchange.body,
            true_probe.exchange.status_code,
            false_probe.exchange.status_code,
        )

        if not shift.has_meaningful_shift:
            checks.append(InvariantCheck("true_false_differential", 2, False, "No meaningful differential state detected"))
            result.failed_invariants.append("No differential between TRUE and FALSE conditions")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(
            InvariantCheck(
                "true_false_differential",
                2,
                True,
                "Formal Boolean differential verified between TRUE and FALSE probes",
                shift.summary,
            )
        )

        # 4. Causal Attribution (Layer 3)
        causal = CausalEvidence(
            injection_point=ctx.parameter,
            baseline_ids=[baseline_probe.id] if baseline_probe else [],
            control_ids=[control_probe.id] if control_probe else [],
            attack_ids=[true_probe.id, false_probe.id],
            causal_relationship=f"Tautology mutation on '{ctx.parameter}' preserved state while contradiction suppressed it: {shift.summary}",
            attribution_checks=[
                f"Status true={true_probe.exchange.status_code} vs false={false_probe.exchange.status_code}",
                f"Shift type={shift.shift_type}",
            ],
            repeatable=False,
        )

        # 5. Repeatability (Layer 3)
        confirm_probe = ctx.get_first_probe(ProbePurpose.CONFIRMATION)
        if confirm_probe:
            request_ids.append(confirm_probe.id)
            confirm_diff = StructuralDiffEngine.compare(true_probe.exchange.body, confirm_probe.exchange.body)
            if confirm_diff.instability_score <= 0.35:
                causal.repeatable = True
                causal.confirmation_ids = [confirm_probe.id]
                checks.append(InvariantCheck("repeatability", 3, True, "True condition reproduced cleanly across confirmation trial"))
            else:
                checks.append(InvariantCheck("repeatability", 3, False, "Confirmation trial diverged from initial true probe"))

        checks.append(
            InvariantCheck(
                "causal_attribution",
                3,
                True,
                f"State differential causally attributed to injection parameter '{ctx.parameter}'",
                causal.causal_relationship,
            )
        )

        # Rule-Based Decision:
        # All required invariants must pass
        passed_names = {c.name for c in checks if c.passed}
        required_met = all(req in passed_names for req in self.required_invariants)

        result.invariants = checks
        result.request_ids = list(dict.fromkeys(request_ids))
        result.causal_evidence = causal

        if required_met:
            result.decision = VerificationDecision.CONFIRMED
            result.confidence = 0.95 if causal.repeatable else 0.85
            result.evidence.extend([
                f"Formal Boolean Invariant Verified: Tautology query preserved normal application state",
                f"Contradiction query induced state shift: {shift.summary}",
                f"Attributed causally to parameter '{ctx.parameter}'",
            ])
        else:
            result.decision = VerificationDecision.SUSPECT
            result.confidence = 0.50

        return result
