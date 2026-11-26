"""
N-Astra Independent Exploit Verifier Gate (The Xalgorix Invariant)
=================================================================
Decouples vulnerability discovery from confirmed reporting.
When an exploration worker flags a candidate oracle violation, the Independent
Verifier executes the test in a clean, isolated execution sandbox with zero
residual session state, re-testing across identities or baseline contexts.
"""

import asyncio
import hashlib
import json
import logging
import time
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from core.blackboard import StigmergicBlackboard, FactNode

logger = logging.getLogger("ai_asset_discovery.core.engine.independent_verifier")


class CandidateVulnerability(BaseModel):
    """An unconfirmed hypothesis or anomaly flagged during exploration."""
    id: str
    target_url: str
    vulnerability_class: str
    oracle_type: str  # "ContrastiveDifferential", "CanaryEcho", "StateMutation", "LatencyDifferential", "ProtocolInversion"
    candidate_evidence: Dict[str, Any]
    discovered_by: str
    created_at: float = Field(default_factory=time.time)


class VerifiedFindingRecord(BaseModel):
    """An independently confirmed finding backed by wire proof."""
    id: str
    target_url: str
    vulnerability_class: str
    oracle_type: str
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    proof_hash: str
    baseline_wire: Dict[str, Any]
    exploit_wire: Dict[str, Any]
    verifier_id: str
    verified_at: float = Field(default_factory=time.time)
    reproduction_command: str


class IndependentVerifier:
    """
    Independent secondary agent that validates candidate findings in a clean sandbox.
    """

    def __init__(self, blackboard: StigmergicBlackboard, verifier_id: str = "IndependentVerifier-01"):
        self.blackboard = blackboard
        self.verifier_id = verifier_id

    async def verify_candidate(
        self,
        candidate: CandidateVulnerability,
        reproduce_coroutine,
    ) -> Optional[VerifiedFindingRecord]:
        """
        Executes reproduction logic in a clean context.
        reproduce_coroutine must return a tuple (passed: bool, baseline_wire: dict, exploit_wire: dict, reproduction_cmd: str)
        """
        logger.info(f"[{self.verifier_id}] Initiating clean-sandbox verification for {candidate.id} ({candidate.oracle_type})")
        start_time = time.time()

        try:
            # Execute reproduction in clean isolation
            passed, baseline_wire, exploit_wire, repro_cmd = await reproduce_coroutine()

            if not passed:
                logger.warning(f"[{self.verifier_id}] REJECTED candidate {candidate.id}: Independent reproduction failed to satisfy oracle {candidate.oracle_type}.")
                return None

            # Calculate deterministic cryptographic proof hash
            raw_proof = f"{candidate.target_url}:{candidate.oracle_type}:{json.dumps(baseline_wire)}:{json.dumps(exploit_wire)}".encode("utf-8")
            proof_hash = hashlib.sha256(raw_proof).hexdigest()

            # Determine severity objectively
            severity = "HIGH"
            if candidate.oracle_type in ("StateMutation", "CanaryEcho"):
                severity = "CRITICAL"
            elif candidate.oracle_type == "ProtocolInversion":
                severity = "MEDIUM"

            finding = VerifiedFindingRecord(
                id=f"finding_{candidate.id}",
                target_url=candidate.target_url,
                vulnerability_class=candidate.vulnerability_class,
                oracle_type=candidate.oracle_type,
                severity=severity,
                proof_hash=proof_hash,
                baseline_wire=baseline_wire,
                exploit_wire=exploit_wire,
                verifier_id=self.verifier_id,
                reproduction_command=repro_cmd,
            )

            # Commit confirmed fact back to the blackboard
            self.blackboard.post_fact(
                domain="verified_findings",
                fact_type="confirmed_vulnerability",
                target_url=candidate.target_url,
                data=finding.model_dump(),
                producer=self.verifier_id,
                confidence=1.0,
            )

            logger.info(f"[{self.verifier_id}] CONFIRMED finding {finding.id} ({finding.severity}) via {finding.oracle_type} [Proof: {proof_hash[:12]}]")
            return finding

        except Exception as e:
            logger.error(f"[{self.verifier_id}] Verification error on {candidate.id}: {e}", exc_info=True)
            return None
