"""
core/invariants/exposure/entity_leak.py
Formal Invariant for Unauthenticated Sensitive Entity Collection Exposure.

Invariant Rule:
An unauthenticated principal must not be able to enumerate or dump
protected user identity collections or private business records.
"""

import json
import logging
from typing import Any, Dict, List
from core.entity_profiler import EntityProfiler
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.exposure.entity_leak")


class EntityExposureInvariant(BaseInvariant):
    """
    Evaluates whether an endpoint exposes collections of user identity
    or account records without authentication boundaries.
    """

    vuln_type = "entity_exposure"
    required_invariants = [
        "unauthenticated_access",
        "structured_entity_collection",
        "sensitive_attribute_presence",
        "public_catalog_exclusion",
    ]

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="entity_exposure",
            parameter="unauthenticated_endpoint",
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        # Get primary probe (should be unauthenticated request)
        primary_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.DETECTION) or (ctx.probes[0] if ctx.probes else None)
        if not primary_probe:
            result.failed_invariants.append("Missing evaluation probe")
            result.decision = VerificationDecision.INCONCLUSIVE
            return result

        request_ids.append(primary_probe.id)
        exchange = primary_probe.exchange
        profile = EntityProfiler.profile_response(
            url=exchange.url,
            status_code=exchange.status_code,
            headers=exchange.headers,
            body=exchange.body,
        )

        # 1. Unauthenticated Access Check
        has_auth_hdr = any(k.lower() in ("authorization", "cookie") for k in exchange.headers.keys())
        is_unauth = (not has_auth_hdr) and exchange.status_code in (200, 201)

        checks.append(
            InvariantCheck(
                "unauthenticated_access",
                1,
                is_unauth,
                "Request was dispatched without authentication credentials and returned HTTP 200/201",
                f"Status: {exchange.status_code}, Auth header present: {has_auth_hdr}",
            )
        )
        if not is_unauth:
            result.failed_invariants.append("Request required authentication credentials")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        # 2. Structured Entity Collection Check
        is_col = profile.get("is_collection", False)
        rec_count = profile.get("record_count", 0)
        checks.append(
            InvariantCheck(
                "structured_entity_collection",
                1,
                is_col,
                "Response contains a structured array of entity records",
                f"Collection count: {rec_count}",
            )
        )
        if not is_col:
            result.failed_invariants.append("Response is not a multi-entity collection")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        # 3. Sensitive Attribute Presence Check (identity / account attrs)
        has_sensitive = profile.get("has_identity_attrs", False) or profile.get("has_account_attrs", False)
        attrs = profile.get("attributes_found", [])
        checks.append(
            InvariantCheck(
                "sensitive_attribute_presence",
                1,
                has_sensitive,
                "Collection contains sensitive identity or account attributes",
                f"Discovered attributes: {attrs}",
            )
        )
        if not has_sensitive:
            result.failed_invariants.append("Collection contains only generic non-sensitive attributes")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        # 4. Public Catalog Exclusion (Negative Filter)
        is_catalog = profile.get("is_public_catalog", False)
        not_catalog = not is_catalog
        checks.append(
            InvariantCheck(
                "public_catalog_exclusion",
                4,
                not_catalog,
                "Collection is not a public commercial catalog (e.g. products, blog posts)",
            )
        )
        if is_catalog:
            result.failed_invariants.append("Collection identified as public catalog")
            result.invariants = checks
            result.decision = VerificationDecision.REJECTED
            return result

        # All invariants passed!
        result.decision = VerificationDecision.CONFIRMED
        result.confidence = 0.96
        result.invariants = checks
        result.request_ids = request_ids
        sample_snippet = json.dumps(profile.get("sample_records", []), indent=2)[:300]
        result.evidence = [
            f"Unauthenticated User Identity Collection Exposure on {exchange.url}.",
            f"Endpoint returned HTTP {exchange.status_code} with {rec_count} identity records.",
            f"Attributes exposed: {', '.join(attrs)}.",
            f"Sample entity data:\n{sample_snippet}",
        ]
        result.causal_evidence = CausalEvidence(
            injection_point="unauthenticated_get",
            attack_ids=[primary_probe.id],
            causal_relationship="Unauthenticated GET request directly dumped protected identity records.",
            repeatable=True,
        )
        return result
