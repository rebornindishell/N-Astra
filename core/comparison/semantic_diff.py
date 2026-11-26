import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional
from core.comparison.normalizer import ResponseNormalizer

logger = logging.getLogger("ai_asset_discovery.core.comparison.semantic_diff")


@dataclass
class SemanticDiffResult:
    has_meaningful_shift: bool
    shift_type: str  # "record_suppression", "status_code_shift", "structural_divergence", "auth_state_transition", "none"
    summary: str
    details: Dict[str, Any]


class SemanticDiffEngine:
    """
    Evaluates application-level semantic shifts (record counts, state transitions,
    auth revelations) between experiment probes.
    """

    @classmethod
    def evaluate_shift(
        cls,
        resp_true_body: str,
        resp_false_body: str,
        status_true: int = 200,
        status_false: int = 200,
    ) -> SemanticDiffResult:
        """
        Evaluates the semantic shift between a True-condition probe and False-condition probe.
        """
        details: Dict[str, Any] = {
            "status_true": status_true,
            "status_false": status_false,
        }

        # 1. Status Code Shift
        if status_true != status_false:
            return SemanticDiffResult(
                has_meaningful_shift=True,
                shift_type="status_code_shift",
                summary=f"HTTP status code divergent: True yielded {status_true}, False yielded {status_false}",
                details=details,
            )

        norm_true = ResponseNormalizer.normalize_body(resp_true_body)
        norm_false = ResponseNormalizer.normalize_body(resp_false_body)

        if norm_true == norm_false:
            return SemanticDiffResult(
                has_meaningful_shift=False,
                shift_type="none",
                summary="No observable semantic shift between conditions",
                details=details,
            )

        # 2. JSON Record Count / Array Suppression Check
        try:
            json_true = json.loads(norm_true)
            json_false = json.loads(norm_false)

            # Check top-level lists
            if isinstance(json_true, list) and isinstance(json_false, list):
                len_t = len(json_true)
                len_f = len(json_false)
                details["len_true"] = len_t
                details["len_false"] = len_f

                if len_t > 0 and len_f == 0:
                    return SemanticDiffResult(
                        has_meaningful_shift=True,
                        shift_type="record_suppression",
                        summary=f"Record array suppression: True yielded {len_t} items, False yielded 0 items",
                        details=details,
                    )
                if len_t != len_f:
                    return SemanticDiffResult(
                        has_meaningful_shift=True,
                        shift_type="json_array_shift",
                        summary=f"Record array differential: True yielded {len_t} items, False yielded {len_f} items",
                        details=details,
                    )

            # Check nested data/records structures
            if isinstance(json_true, dict) and isinstance(json_false, dict):
                for list_key in ("data", "results", "items", "records", "products", "users"):
                    t_val = json_true.get(list_key)
                    f_val = json_false.get(list_key)
                    if isinstance(t_val, list) and isinstance(f_val, list):
                        len_t = len(t_val)
                        len_f = len(f_val)
                        if len_t > 0 and len_f == 0:
                            return SemanticDiffResult(
                                has_meaningful_shift=True,
                                shift_type="record_suppression",
                                summary=f"Nested '{list_key}' suppression: True yielded {len_t} items, False yielded 0 items",
                                details=details,
                            )
                        if len_t != len_f:
                            return SemanticDiffResult(
                                has_meaningful_shift=True,
                                shift_type="json_array_shift",
                                summary=f"Nested '{list_key}' differential: True yielded {len_t} items, False yielded {len_f} items",
                                details=details,
                            )
        except Exception:
            pass

        # 3. HTML / Plain Text Divergence
        len_diff = abs(len(norm_true) - len(norm_false))
        details["norm_length_diff"] = len_diff

        import difflib
        matcher = difflib.SequenceMatcher(None, norm_true, norm_false)
        sim_ratio = matcher.quick_ratio()
        details["similarity_ratio"] = round(sim_ratio, 4)

        # Meaningful shift requires substantive divergence rather than minor reflection variance:
        # Substantial length differential (> 40 bytes) with structural shift or similarity drop below 0.85
        if (len_diff >= 40 and sim_ratio < 0.95) or (sim_ratio < 0.85 and len_diff >= 15):
            return SemanticDiffResult(
                has_meaningful_shift=True,
                shift_type="structural_divergence",
                summary=f"Content divergence: Normalized response shifted (diff={len_diff}B, similarity={sim_ratio:.2f}) between conditions",
                details=details,
            )

        return SemanticDiffResult(
            has_meaningful_shift=False,
            shift_type="none",
            summary=f"Marginal difference between conditions (diff={len_diff}B, similarity={sim_ratio:.2f})",
            details=details,
        )
