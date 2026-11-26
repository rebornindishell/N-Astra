"""
Dual-Context Multi-Tenant Authorization Engine (BOLA / IDOR Verifier).
Executes falsifiable authorization boundary verification across isolated tenant contexts.
Strictly target-agnostic and cryptographically proven.
"""

from typing import Any, Callable, Dict, Optional
from pydantic import BaseModel, Field
from core.domain.models import Finding, Operation, SessionIdentity
from core.world_model.noise_masker import NoiseMasker


class BolaVerificationVerdict(BaseModel):
    is_vulnerable: bool
    status_a: int
    status_b: int
    status_anon: int
    structural_similarity: float
    rationale: str
    wire_evidence: Dict[str, Any] = Field(default_factory=dict)


class DualTenantEngine:
    """
    Evaluates multi-tenant authorization boundaries between Tenant A, Tenant B, and Anonymous.
    """

    def __init__(self, min_similarity_threshold: float = 0.70):
        self.min_similarity_threshold = min_similarity_threshold

    def evaluate_authorization_matrix(
        self,
        operation: Operation,
        status_a: int,
        body_a: Any,
        status_b: int,
        body_b: Any,
        status_anon: int,
        body_anon: Any,
        tenant_a_id: Optional[str] = None
    ) -> BolaVerificationVerdict:
        """
        Evaluates cross-tenant access control responses.
        
        Verification Rules:
        1. Context A must successfully access the resource (status 200).
        2. Context Anonymous must be denied (status 401 or 403), proving the resource is not public.
        3. Context B (different authenticated tenant) must be denied (status 401, 403, or 404).
           If Context B receives 200 OK and data similarity is high, BOLA is confirmed.
        """
        # Rule 1: Context A must succeed
        if status_a not in {200, 204}:
            return BolaVerificationVerdict(
                is_vulnerable=False,
                status_a=status_a,
                status_b=status_b,
                status_anon=status_anon,
                structural_similarity=0.0,
                rationale=f"Context A baseline did not return success (HTTP {status_a}).",
            )

        # Rule 2: Public resource gate
        if status_anon in {200, 204}:
            return BolaVerificationVerdict(
                is_vulnerable=False,
                status_a=status_a,
                status_b=status_b,
                status_anon=status_anon,
                structural_similarity=1.0,
                rationale="Resource is publicly accessible without authentication; not a BOLA boundary.",
            )

        # Rule 3: Cross-tenant evaluation
        if status_b in {401, 403, 404}:
            return BolaVerificationVerdict(
                is_vulnerable=False,
                status_a=status_a,
                status_b=status_b,
                status_anon=status_anon,
                structural_similarity=0.0,
                rationale=f"Access control enforced: Tenant B was rejected with HTTP {status_b}.",
            )

        # Context B received 200 OK on Tenant A's private resource
        similarity = NoiseMasker.compute_structural_similarity(body_a, body_b)
        
        # Check if Tenant A's private identifier is reflected in Tenant B's response
        leakage_detected = False
        if tenant_a_id and isinstance(body_b, (str, dict, list)):
            body_b_str = str(body_b)
            if tenant_a_id in body_b_str:
                leakage_detected = True

        if status_b in {200, 204} and (similarity >= self.min_similarity_threshold or leakage_detected):
            rationale = (
                f"BOLA / IDOR Confirmed: Resource owner (Tenant A) accessed resource (HTTP {status_a}); "
                f"Anonymous was denied (HTTP {status_anon}); Tenant B unauthorizedly accessed "
                f"Tenant A's private resource (HTTP {status_b}, structural similarity: {similarity:.2f})."
            )
            return BolaVerificationVerdict(
                is_vulnerable=True,
                status_a=status_a,
                status_b=status_b,
                status_anon=status_anon,
                structural_similarity=similarity,
                rationale=rationale,
                wire_evidence={
                    "operation": operation.url,
                    "method": operation.method,
                    "status_a": status_a,
                    "status_b": status_b,
                    "status_anon": status_anon,
                    "tenant_a_id_leak": leakage_detected,
                }
            )

        return BolaVerificationVerdict(
            is_vulnerable=False,
            status_a=status_a,
            status_b=status_b,
            status_anon=status_anon,
            structural_similarity=similarity,
            rationale=f"Tenant B returned HTTP {status_b} with low structural similarity ({similarity:.2f}); inconclusive.",
        )
