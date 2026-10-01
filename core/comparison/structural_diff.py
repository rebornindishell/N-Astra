import difflib
import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional, Set
from core.comparison.normalizer import ResponseNormalizer

logger = logging.getLogger("ai_asset_discovery.core.comparison.structural_diff")


@dataclass
class StructuralDiffResult:
    is_identical: bool
    instability_score: float  # 0.0 (identical) to 1.0 (completely divergent)
    length_delta: int
    normalized_delta: int
    summary: str
    details: Optional[Dict[str, Any]] = None


class StructuralDiffEngine:
    """
    Computes structural divergence and baseline stability between HTTP responses.
    Uses normalized representation to discard dynamic noise.
    """

    @classmethod
    def compare(cls, body_a: str, body_b: str) -> StructuralDiffResult:
        """Compare two response bodies after canonical normalization."""
        if body_a == body_b:
            return StructuralDiffResult(
                is_identical=True,
                instability_score=0.0,
                length_delta=0,
                normalized_delta=0,
                summary="Responses are bit-for-bit identical",
            )

        norm_a = ResponseNormalizer.normalize_body(body_a)
        norm_b = ResponseNormalizer.normalize_body(body_b)

        raw_len_delta = abs(len(body_a) - len(body_b))
        norm_len_delta = abs(len(norm_a) - len(norm_b))

        if norm_a == norm_b:
            return StructuralDiffResult(
                is_identical=True,
                instability_score=0.0,
                length_delta=raw_len_delta,
                normalized_delta=0,
                summary="Identical after dynamic token/timestamp normalization",
            )

        # Check JSON structural equivalence if applicable
        json_diff = cls._compare_json_structures(norm_a, norm_b)
        if json_diff:
            return json_diff

        # SequenceMatcher for normalized text/HTML
        matcher = difflib.SequenceMatcher(None, norm_a, norm_b)
        similarity = matcher.quick_ratio()
        instability = max(0.0, min(1.0, 1.0 - similarity))

        summary = f"Structural divergence: similarity={similarity:.2f}, norm_delta={norm_len_delta}B"
        return StructuralDiffResult(
            is_identical=False,
            instability_score=instability,
            length_delta=raw_len_delta,
            normalized_delta=norm_len_delta,
            summary=summary,
        )

    @classmethod
    def _compare_json_structures(cls, norm_a: str, norm_b: str) -> Optional[StructuralDiffResult]:
        """Deep comparison for JSON bodies."""
        try:
            val_a = json.loads(norm_a)
            val_b = json.loads(norm_b)
        except Exception:
            return None

        # Compare keys if both are dicts
        if isinstance(val_a, dict) and isinstance(val_b, dict):
            keys_a = set(val_a.keys())
            keys_b = set(val_b.keys())
            symmetric_keys = keys_a ^ keys_b
            
            if not symmetric_keys:
                # Key structures match, check value variance
                matcher = difflib.SequenceMatcher(None, norm_a, norm_b)
                instability = max(0.0, min(1.0, 1.0 - matcher.ratio()))
                return StructuralDiffResult(
                    is_identical=(norm_a == norm_b),
                    instability_score=instability,
                    length_delta=abs(len(norm_a) - len(norm_b)),
                    normalized_delta=abs(len(norm_a) - len(norm_b)),
                    summary=f"JSON keys match perfectly; value divergence={instability:.2f}",
                    details={"shared_keys": list(keys_a)},
                )
            else:
                return StructuralDiffResult(
                    is_identical=False,
                    instability_score=0.7,
                    length_delta=abs(len(norm_a) - len(norm_b)),
                    normalized_delta=abs(len(norm_a) - len(norm_b)),
                    summary=f"JSON schema divergence: {len(symmetric_keys)} discordant keys",
                    details={"discordant_keys": list(symmetric_keys)},
                )

        # Compare array lengths if both are lists
        if isinstance(val_a, list) and isinstance(val_b, list):
            len_diff = abs(len(val_a) - len(val_b))
            return StructuralDiffResult(
                is_identical=(val_a == val_b),
                instability_score=0.0 if val_a == val_b else (0.5 if len_diff > 0 else 0.2),
                length_delta=abs(len(norm_a) - len(norm_b)),
                normalized_delta=abs(len(norm_a) - len(norm_b)),
                summary=f"JSON array count shift: len(A)={len(val_a)} vs len(B)={len(val_b)} (Δ={len_diff})",
                details={"len_a": len(val_a), "len_b": len(val_b), "delta": len_diff},
            )

        return None
