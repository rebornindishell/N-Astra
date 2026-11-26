import logging
from typing import Dict, List, Optional
from core.invariants.authorization.auth_bypass import AuthenticationBypassInvariant
from core.invariants.authorization.bfla import BFLAFunctionInvariant
from core.invariants.authorization.bola import BOLAObjectInvariant
from core.invariants.authorization.jwt_invariant import JWTSignatureBypassInvariant
from core.invariants.authorization.mass_assignment import MassAssignmentInvariant
from core.invariants.base import BaseInvariant, VerificationContext, VerificationDecision, VerificationResult
from core.invariants.exposure.entity_leak import EntityExposureInvariant
from core.invariants.injection.cmdi import CMDiInvariant
from core.invariants.injection.nosqli import NoSQLiDifferentialInvariant
from core.invariants.injection.sqli import SQLiBooleanDifferentialInvariant
from core.invariants.injection.ssti import SSTIArithmeticInvariant
from core.invariants.server_side.lfi import LFIInvariant

logger = logging.getLogger("ai_asset_discovery.core.invariants.registry")


class InvariantRegistry:
    """Central registry dispatching verification contexts to specialized invariant evaluators."""

    def __init__(self):
        self._invariants: Dict[str, BaseInvariant] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        self.register("sqli", SQLiBooleanDifferentialInvariant())
        self.register("ssti", SSTIArithmeticInvariant())
        self.register("cmdi", CMDiInvariant())
        self.register("lfi", LFIInvariant())
        self.register("bola", BOLAObjectInvariant())
        self.register("auth_bypass", AuthenticationBypassInvariant())
        self.register("jwt_signature_bypass", JWTSignatureBypassInvariant())
        self.register("jwt", JWTSignatureBypassInvariant())
        self.register("mass_assignment", MassAssignmentInvariant())
        self.register("entity_exposure", EntityExposureInvariant())
        self.register("bfla", BFLAFunctionInvariant())
        self.register("nosqli", NoSQLiDifferentialInvariant())
        self.register("nosql", NoSQLiDifferentialInvariant())


    def register(self, vuln_type: str, invariant: BaseInvariant) -> None:
        self._invariants[vuln_type.lower().strip()] = invariant

    def get(self, vuln_type: str) -> Optional[BaseInvariant]:
        return self._invariants.get(vuln_type.lower().strip())

    def verify(self, ctx: VerificationContext) -> VerificationResult:
        inv = self.get(ctx.vuln_type)
        if not inv:
            logger.warning("No invariant evaluator registered for vulnerability type: %s", ctx.vuln_type)
            return VerificationResult(
                decision=VerificationDecision.INCONCLUSIVE,
                confidence=0.0,
                vuln_type=ctx.vuln_type,
                parameter=ctx.parameter,
                failed_invariants=[f"No registered invariant evaluator for '{ctx.vuln_type}'"],
            )
        return inv.evaluate(ctx)


# Global singleton instance
invariant_registry = InvariantRegistry()
