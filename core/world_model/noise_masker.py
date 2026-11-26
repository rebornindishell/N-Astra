"""
Noise-Masked Structural Differential Engine.
Normalizes dynamic response fields (timestamps, UUIDs, nonces, hashes) to eliminate false positives.
Computes deterministic structural tree similarity.
Zero target hardcoding.
"""

import json
import re
from typing import Any, Dict, List, Set, Union


class NoiseMasker:
    """
    Masks volatile dynamic fields in API response payloads.
    """

    # Technical serialization format regexes for dynamic tokens
    _ISO_DATE_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$")
    _UUID_REGEX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    _HEX_HASH_REGEX = re.compile(r"^[0-9a-fA-F]{24,64}$")
    _JWT_REGEX = re.compile(r"^ey[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+$")

    @classmethod
    def mask_volatile_leaf_values(cls, node: Any) -> Any:
        """
        Recursively replaces dynamic IDs, nonces, and timestamps with normalized placeholders.
        """
        if isinstance(node, dict):
            return {k: cls.mask_volatile_leaf_values(v) for k, v in node.items()}
        elif isinstance(node, list):
            return [cls.mask_volatile_leaf_values(elem) for elem in node]
        elif isinstance(node, str):
            clean_str = node.strip()
            if cls._ISO_DATE_REGEX.match(clean_str):
                return "<VOLATILE_DATE>"
            if cls._UUID_REGEX.match(clean_str):
                return "<VOLATILE_UUID>"
            if cls._HEX_HASH_REGEX.match(clean_str):
                return "<VOLATILE_HEX>"
            if cls._JWT_REGEX.match(clean_str):
                return "<VOLATILE_JWT>"
            return node
        elif isinstance(node, (int, float)):
            # Check epoch timestamps: 1,000,000,000 to 2,500,000,000 (seconds)
            # or 1,000,000,000,000 to 2,500,000,000,000 (milliseconds)
            val = int(node)
            if 1_000_000_000 <= val <= 2_500_000_000 or 1_000_000_000_000 <= val <= 2_500_000_000_000:
                return "<VOLATILE_EPOCH>"
            return node
        return node

    @classmethod
    def compute_structural_similarity(cls, baseline: Any, probe: Any) -> float:
        """
        Computes structural similarity score [0.0 - 1.0] between two objects.
        1.0 means structurally identical after masking dynamic noise.
        """
        masked_baseline = cls.mask_volatile_leaf_values(baseline)
        masked_probe = cls.mask_volatile_leaf_values(probe)

        if masked_baseline == masked_probe:
            return 1.0

        if isinstance(masked_baseline, dict) and isinstance(masked_probe, dict):
            keys_base = set(masked_baseline.keys())
            keys_probe = set(masked_probe.keys())
            union_keys = keys_base.union(keys_probe)
            if not union_keys:
                return 1.0
            intersection_keys = keys_base.intersection(keys_probe)
            key_jaccard = len(intersection_keys) / len(union_keys)

            # Deep compare matching keys
            sub_scores = []
            for k in intersection_keys:
                sub_scores.append(cls.compute_structural_similarity(masked_baseline[k], masked_probe[k]))

            avg_sub_score = sum(sub_scores) / len(sub_scores) if sub_scores else 0.0
            return (0.4 * key_jaccard) + (0.6 * avg_sub_score)

        elif isinstance(masked_baseline, list) and isinstance(masked_probe, list):
            len_base = len(masked_baseline)
            len_probe = len(masked_probe)
            if len_base == 0 and len_probe == 0:
                return 1.0
            len_ratio = min(len_base, len_probe) / max(len_base, len_probe) if max(len_base, len_probe) > 0 else 1.0
            return len_ratio * 0.8

        return 0.0

    @classmethod
    def compute_structural_distance(cls, baseline: Any, probe: Any) -> float:
        """
        Computes structural divergence distance [0.0 - 1.0].
        Distance = 1.0 - Similarity.
        """
        return 1.0 - cls.compute_structural_similarity(baseline, probe)
