"""
core/invariants/authorization/bfla.py

Broken Function Level Authorization (BFLA) Invariant Evaluator.

Invariant: A state-mutating operation (PUT, DELETE, PATCH, POST on a
non-registration endpoint) sent without any authentication credential
MUST be rejected by the server (HTTP 401 or 403).

If the server returns a 2xx response, the authorization boundary has failed
and the function is broken (BFLA).
"""

import logging
from typing import List, Optional

from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.authorization.bfla")

# HTTP status codes that represent a successful authorization bypass
_SUCCESS_CODES = set(range(200, 300))


class BFLAFunctionInvariant(BaseInvariant):
    """
    Evaluates whether a state-mutating endpoint enforces function-level authorization.

    Expected invariant chain:
    1. unauthenticated_principal  -- probe carries NO auth credential (layer 1)
    2. state_mutation_succeeded   -- server returns 2xx (authorization bypassed) (layer 2)
    3. causal_attribution         -- repeated probe yields same 2xx result (layer 3)

    If the server responds with 401/403, invariant is NOT violated (correctly protected).
    """

    vuln_type: str = "bfla"
    required_invariants: List[str] = ["unauthenticated_principal", "state_mutation_succeeded"]

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        checks: List[InvariantCheck] = []
        evidence_lines: List[str] = []
        causal: Optional[CausalEvidence] = None

        # Collect attack and confirmation probes (unauthenticated state mutations)
        attack_probes = [
            p for p in ctx.probes
            if p.purpose in (ProbePurpose.DETECTION, ProbePurpose.TRUE_CONDITION)
        ]
        confirm_probes = [
            p for p in ctx.probes
            if p.purpose == ProbePurpose.CONFIRMATION
        ]

        if not attack_probes:
            return VerificationResult(
                decision=VerificationDecision.INCONCLUSIVE,
                confidence=0.0,
                vuln_type=self.vuln_type,
                parameter=ctx.parameter,
                failed_invariants=["No attack probes found in verification context"],
            )

        # ------------------------------------------------------------------
        # CHECK 1: unauthenticated_principal (Layer 1 -- Response classification)
        # Verify that the attack probe was sent without auth headers
        # ------------------------------------------------------------------
        primary = attack_probes[0]
        probe_headers = primary.exchange.headers or {}
        has_no_auth = not any(
            k.lower() in ("authorization", "cookie", "x-auth-token", "x-api-key")
            for k in probe_headers
        )
        checks.append(InvariantCheck(
            name="unauthenticated_principal",
            layer=1,
            passed=has_no_auth,
            description="Attack probe contained no authentication credential" if has_no_auth
                        else f"Attack probe carried auth header(s): {list(probe_headers.keys())}",
            evidence=f"Probe headers: {list(probe_headers.keys())}",
        ))
        if has_no_auth:
            evidence_lines.append(f"Unauthenticated {primary.exchange.method} to {primary.exchange.url}")

        # ------------------------------------------------------------------
        # CHECK 2: state_mutation_succeeded (Layer 2 -- Differential)
        # Server returned 2xx for the unauthenticated state-mutating request
        # Must NOT be a static file or informational HTML page ignoring the method
        # ------------------------------------------------------------------
        primary_status = primary.exchange.status_code
        primary_url = (primary.exchange.url or "").lower()
        primary_body = (primary.exchange.body or "").strip()

        # Check if the target is an obvious static document, library file, or informational view
        is_static_doc = any(
            primary_url.endswith(ext) or f"{ext}?" in primary_url
            for ext in (".ini", ".xml", ".txt", ".md", ".json", ".css", ".js", "license", "build.xml")
        ) or any(
            seg in primary_url for seg in ("/external/", "/vendor/", "/node_modules/", "/docs/", "/about.", "/instructions.")
        )
        is_html_doc = "<!doctype html" in primary_body.lower() or "<html" in primary_body.lower()

        # Disqualify public self-service functions and unauthenticated informational routes
        is_public_self_service = any(
            seg in primary_url for seg in (
                "/login", "/signin", "/register", "/signup", "/reset-password", "/forgot-password",
                "/health", "/ping", "/status", "/metrics", "/captcha", "/terms", "/privacy", "/contact"
            )
        )

        if is_static_doc or is_public_self_service or (is_html_doc and primary_status == 200 and not any(k in primary_body.lower() for k in ("success", "created", "updated", "deleted", "modified"))):
            mutation_succeeded = False
        else:
            mutation_succeeded = primary_status in _SUCCESS_CODES

        checks.append(InvariantCheck(
            name="state_mutation_succeeded",
            layer=2,
            passed=mutation_succeeded,
            description=f"Server returned HTTP {primary_status} for unauthenticated state mutation"
                        if mutation_succeeded
                        else f"Server returned HTTP {primary_status} but target is static/read-only HTML with no state mutation effect",
            evidence=f"HTTP {primary_status}: {primary.exchange.body[:150] if primary.exchange.body else ''}",
        ))
        if mutation_succeeded:
            causal = CausalEvidence(
                injection_point=ctx.parameter,
                attack_ids=[primary.id],
                causal_relationship=f"Unauthenticated {primary.exchange.method} accepted by server (HTTP {primary_status})",
                repeatable=bool(confirm_probes),
                evidence_details={
                    "status_code": primary_status,
                    "body_snippet": primary.exchange.body[:300] if primary.exchange.body else "",
                },
            )
            evidence_lines.append(
                f"HTTP {primary_status}: Server accepted unauthenticated "
                f"{primary.exchange.method} on {primary.exchange.url}"
            )

        # ------------------------------------------------------------------
        # CHECK 3: causal_attribution (Layer 3 -- Causal/repeatability)
        # At least one confirmation probe also returned 2xx
        # ------------------------------------------------------------------
        if confirm_probes:
            confirm_status = confirm_probes[0].exchange.status_code
            causal_ok = confirm_status in _SUCCESS_CODES
            checks.append(InvariantCheck(
                name="causal_attribution",
                layer=3,
                passed=causal_ok,
                description=f"Confirmation probe returned HTTP {confirm_status}",
                evidence=f"HTTP {confirm_status}",
            ))
            if causal_ok:
                evidence_lines.append(
                    f"Repeatability confirmed: HTTP {confirm_status} on second unauthenticated probe"
                )
        else:
            # No confirmation probe -- partial confidence
            checks.append(InvariantCheck(
                name="causal_attribution",
                layer=3,
                passed=mutation_succeeded,
                description="No confirmation probe supplied; primary probe result used for attribution",
                evidence="single_probe_only",
            ))

        # ------------------------------------------------------------------
        # Decision
        # ------------------------------------------------------------------
        required = set(self.required_invariants)
        passed_names = {c.name for c in checks if c.passed}
        all_required_passed = required.issubset(passed_names)
        all_passed = all(c.passed for c in checks)

        if all_required_passed and all_passed:
            decision = VerificationDecision.CONFIRMED
            confidence = 0.97
        elif all_required_passed:
            decision = VerificationDecision.CONFIRMED
            confidence = 0.88
        else:
            decision = VerificationDecision.REJECTED
            confidence = 0.0

        failed = [c.name for c in checks if not c.passed]
        if decision == VerificationDecision.REJECTED:
            evidence_lines.append(
                f"Server correctly rejected unauthenticated state mutation "
                f"(HTTP {primary_status}) -- BFLA not present"
            )

        logger.debug(
            "[BFLA Invariant] %s on %s | Decision: %s | Confidence: %.2f",
            ctx.parameter, ctx.target_url, decision.value, confidence,
        )

        return VerificationResult(
            decision=decision,
            confidence=confidence,
            vuln_type=self.vuln_type,
            parameter=ctx.parameter,
            invariants=checks,
            causal_evidence=causal,
            evidence=evidence_lines,
            failed_invariants=failed,
        )
