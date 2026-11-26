"""
Stage 2 Cognitive Hypothesis Engine.
====================================
Strictly compliant with AGENTS.md Invariants 2, 6, 7, and 8:
- Consumes calibrated BaselineProfile (benign status, content length, latency jitter, natural reflections, structural hash).
- Grounds reasoning dynamically in Embedded Qdrant RAG (26,221 dense vector points).
- Generates ranked, multi-class hypotheses without static vulnerability taxonomies.
- Synthesizes pre-execution falsifiable VerificationOracleSchema for each hypothesis
  (differential content delta, timing jitter thresholds, OAST callbacks, syntax diagnostics).
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from core.domain.models import BaselineProfile, InputLocation, InputVector, Operation, SessionIdentity
from core.logic_auditor.models import (
    CandidateHypothesisSchema,
    SecurityHypothesis,
    SynthesisResponseSchema,
    VerificationOracleSchema,
    NON_DATA_PARAMETERS,
)
from core.logic_auditor.prompt_synthesizer import DynamicPromptSynthesizer
from core.qdrant_manager import EmbeddedQdrantManager

logger = logging.getLogger("ai_asset_discovery.world_model.cognitive_hypothesis_engine")


class CognitiveHypothesisEngine:
    """
    AI-Native Cognitive Pentesting Hypothesis Engine.
    Converts calibrated Operation realities into ranked, verified security attack hypotheses.
    """

    def __init__(
        self,
        llm_client: Any = None,
        qdrant_manager: Optional[EmbeddedQdrantManager] = None,
        hybrid_rag: Any = None,
        hacktricks_rag: Any = None,
        payload_rag: Any = None,
        nuclei_rag: Any = None,
    ):
        self.llm_client = llm_client
        self.qdrant_manager = qdrant_manager or EmbeddedQdrantManager()
        self.hybrid_rag = hybrid_rag
        self.hacktricks_rag = hacktricks_rag
        self.payload_rag = payload_rag
        self.nuclei_rag = nuclei_rag
        self.prompt_synthesizer = DynamicPromptSynthesizer(
            llm_client=self.llm_client,
            hybrid_rag=self.hybrid_rag,
            hacktricks_rag=self.hacktricks_rag,
        )

    def synthesize_verification_oracle(
        self,
        hypothesis: CandidateHypothesisSchema,
        baseline: Optional[BaselineProfile] = None,
        oast_url: Optional[str] = None,
    ) -> VerificationOracleSchema:
        """
        Synthesizes a concrete, falsifiable VerificationOracleSchema for an unexecuted hypothesis.
        Grounds mathematical thresholds in the empirical baseline (jitter, content length, reflections).
        """
        o_type = hypothesis.oracle_type
        exp_val = hypothesis.expected_value or ""

        # 1. Time-Delay Latency Oracle (Blind SQLi / Blind RCE)
        if o_type == "time_delay":
            delay_sec = 5.0
            # Parse requested delay from payload if present (e.g. sleep 5, pg_sleep(5), delay 0:0:5)
            delay_match = re.search(r"\b(?:sleep|waitfor\s+delay|pg_sleep)\s*\(?['\"]?(\d+)['\"]?\)?", hypothesis.probe_payload, re.I)
            if delay_match:
                try:
                    delay_sec = float(delay_match.group(1))
                except ValueError:
                    delay_sec = 5.0
            elif exp_val and exp_val.strip().isdigit():
                delay_sec = float(exp_val.strip())

            if baseline and baseline.mean_latency_ms > 0:
                mean_sec = baseline.mean_latency_ms / 1000.0
                jitter_sec = baseline.latency_jitter_ms / 1000.0
                # Falsifiable threshold: mean + 3*jitter + 80% of injected delay
                threshold = max(3.5, mean_sec + (3.0 * jitter_sec) + (delay_sec * 0.8))
            else:
                threshold = max(4.0, delay_sec * 0.8)

            return VerificationOracleSchema(
                oracle_type="time_delay",
                latency_threshold_sec=round(threshold, 2),
                quantitative_delta=0,
                oast_token_required=False,
                expected_verbatim_token=str(int(delay_sec)),
                baseline_absence=True,
            )

        # 2. Boolean & Differential Content Oracle (SQL Tautology / Query Manipulation)
        if o_type == "boolean_differential":
            if baseline and baseline.content_length > 0:
                # Minimum 50 bytes or 15% length variance
                delta = max(50, int(baseline.content_length * 0.15))
            else:
                delta = 75

            return VerificationOracleSchema(
                oracle_type="boolean_differential",
                quantitative_delta=delta,
                latency_threshold_sec=0.0,
                oast_token_required=False,
                expected_verbatim_token="",
                baseline_absence=True,
            )

        # 3. Out-of-Band Callback Interaction Oracle (SSRF / Blind XXE / OOB RCE)
        if o_type == "oast_callback":
            return VerificationOracleSchema(
                oracle_type="oast_callback",
                quantitative_delta=0,
                latency_threshold_sec=0.0,
                oast_token_required=True,
                expected_verbatim_token=oast_url or "<OAST_TOKEN>",
                baseline_absence=True,
            )

        # 4. Syntax & Unhandled Backend Diagnostic Oracle
        if o_type == "syntax_diagnostic":
            token = exp_val.strip() if exp_val else "error"
            return VerificationOracleSchema(
                oracle_type="syntax_diagnostic",
                quantitative_delta=0,
                latency_threshold_sec=0.0,
                oast_token_required=False,
                expected_verbatim_token=token,
                baseline_absence=True,
            )

        # 5. Dual-Role State Mutation Oracle (BOLA / IDOR / Privilege Boundary)
        if o_type == "state_mutation":
            return VerificationOracleSchema(
                oracle_type="state_mutation",
                quantitative_delta=0,
                latency_threshold_sec=0.0,
                oast_token_required=False,
                expected_verbatim_token=exp_val,
                baseline_absence=False,
            )

        # 6. Location Redirect Oracle
        if o_type == "location_redirect":
            return VerificationOracleSchema(
                oracle_type="location_redirect",
                quantitative_delta=0,
                latency_threshold_sec=0.0,
                oast_token_required=False,
                expected_verbatim_token=exp_val,
                baseline_absence=True,
            )

        # 7. Exact Verbatim Execution Token Oracle (contains / arithmetic_eval)
        return VerificationOracleSchema(
            oracle_type="contains",
            quantitative_delta=0,
            latency_threshold_sec=0.0,
            oast_token_required=False,
            expected_verbatim_token=exp_val,
            baseline_absence=hypothesis.baseline_absence,
        )

    def rank_hypotheses(
        self,
        hypotheses: List[CandidateHypothesisSchema],
        baseline: Optional[BaselineProfile] = None,
        controllable_vectors: Optional[List[InputVector]] = None,
    ) -> List[CandidateHypothesisSchema]:
        """
        Ranks hypotheses by severity, vector prominence, and multi-class diversity.
        Binds pre-execution falsifiable verification oracles to every hypothesis.
        Filters out spurious reflection hypotheses where parameter is already reflected naturally.
        """
        SEVERITY_WEIGHTS = {
            "CRITICAL": 100.0,
            "HIGH": 75.0,
            "MEDIUM": 50.0,
            "LOW": 25.0,
            "INFO": 10.0,
        }

        # Index naturally reflected parameters from baseline
        reflected_params = set(p.lower() for p in (baseline.reflected_parameters if baseline else []))

        # Vector location bonus
        vector_loc_map = {}
        if controllable_vectors:
            for vec in controllable_vectors:
                vector_loc_map[vec.name.lower()] = vec.location

        ranked_list: List[Tuple[float, CandidateHypothesisSchema]] = []
        seen_families_per_param: Dict[str, set] = {}

        for hyp in hypotheses:
            param_low = hyp.parameter.lower()

            # Rule 1: Eliminate false-positive reflection traps
            if param_low in reflected_params and hyp.oracle_type == "contains" and hyp.expected_value == hyp.probe_payload:
                logger.info(f"[HypothesisEngine] Suppressed naive reflection hypothesis on naturally reflected parameter '{hyp.parameter}'")
                continue

            # Compute priority score
            score = SEVERITY_WEIGHTS.get(hyp.severity.upper(), 50.0)

            # Bonus for path segment resource IDs (high likelihood of BOLA / IDOR)
            loc = vector_loc_map.get(param_low)
            if loc == InputLocation.PATH_SEGMENT:
                score += 15.0
            elif loc == InputLocation.JSON_BODY:
                score += 10.0

            # Multi-Class Diversity: Prioritize first hypothesis of a given family on a parameter
            fam_key = hyp.vulnerability_family.lower()
            if param_low not in seen_families_per_param:
                seen_families_per_param[param_low] = set()
            if fam_key in seen_families_per_param[param_low]:
                score -= 20.0  # Penalize duplicate class clustering on the same parameter
            else:
                seen_families_per_param[param_low].add(fam_key)

            # Bind falsifiable verification oracle
            if not hyp.verification_oracle:
                hyp.verification_oracle = self.synthesize_verification_oracle(hyp, baseline=baseline)

            ranked_list.append((score, hyp))

        ranked_list.sort(key=lambda x: x[0], reverse=True)
        return [h for _, h in ranked_list]

    async def generate_hypotheses(
        self,
        operation: Operation,
        baseline_profile: Optional[BaselineProfile] = None,
        world_model: Optional[Any] = None,
        primary_session: Optional[SessionIdentity] = None,
        secondary_session: Optional[SessionIdentity] = None,
        oast_url: Optional[str] = None,
    ) -> List[CandidateHypothesisSchema]:
        """
        End-to-End Cognitive Hypothesis Generation.
        1. Formulates baseline-grounded prompt from real wire operation.
        2. Retrieves dense offensive methodologies via Embedded Qdrant.
        3. Dispatches logit-constrained reasoning via Ollama (CDM).
        4. Compiles typed, falsifiable verification oracles.
        5. Ranks hypotheses ensuring multi-class diversity.
        """
        # Build wire request and response representations
        req_headers = dict(operation.headers or {})
        if primary_session and primary_session.headers:
            req_headers.update(primary_session.headers)

        request_dict = {
            "method": operation.method,
            "url": operation.url,
            "path": operation.path_template or urllib.parse.urlparse(operation.url).path,
            "query_params": dict(operation.query_params or {}),
            "body_params": operation.body if isinstance(operation.body, dict) else {},
            "raw_body": operation.body if isinstance(operation.body, str) else "",
            "headers": req_headers,
        }

        # Response features from calibrated baseline
        if baseline_profile:
            response_dict = {
                "status_code": baseline_profile.status_code,
                "headers": dict(baseline_profile.headers or {}),
                "body_sample": baseline_profile.body_text_sample[:2000],
                "content_length": baseline_profile.content_length,
                "mean_latency_ms": baseline_profile.mean_latency_ms,
                "latency_jitter_ms": baseline_profile.latency_jitter_ms,
                "reflected_params": [(p, "") for p in baseline_profile.reflected_parameters],
                "structural_hash": baseline_profile.structural_hash,
            }
        else:
            response_dict = {
                "status_code": 200,
                "headers": {},
                "body_sample": "",
            }

        # Multi-Tenant Session Context
        ui_context = None
        if secondary_session and primary_session:
            ui_context = (
                f"Multi-Identity Authenticated State: Primary user is '{primary_session.context_id}'. "
                f"Secondary tenant identity '{secondary_session.context_id}' is active for BOLA/IDOR cross-role boundaries."
            )

        # Synthesize hypotheses via logit-constrained decoding
        raw_candidates = await self.prompt_synthesizer.synthesize_hypotheses(
            request=request_dict,
            response=response_dict,
            ui_context=ui_context,
        )

        hypotheses: List[CandidateHypothesisSchema] = []
        for rc in raw_candidates:
            try:
                cand = CandidateHypothesisSchema.model_validate(rc)
                hypotheses.append(cand)
            except Exception as e:
                logger.debug(f"[HypothesisEngine] Schema validation skipped malformed candidate: {e}")

        # Rank and compile pre-execution verification oracles
        return self.rank_hypotheses(
            hypotheses,
            baseline=baseline_profile,
            controllable_vectors=operation.input_vectors,
        )
