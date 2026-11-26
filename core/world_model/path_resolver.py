"""
Target-Agnostic Structural Path Entity Resolver.
Identifies dynamic path parameters strictly from OpenAPI route templates or technical serialization syntax.
Strictly zero English wordlists, zero static namespace dictionaries.
Compliant with AGENTS.md invariant requirements.
"""

import re
from typing import List, Optional, Tuple, Union
from core.domain.models import InputLocation, InputVector, StructuralType


class PathResolver:
    """
    Resolves path parameters from URLs and route templates.
    """

    # Strict technical serialization syntax patterns (NOT English heuristics)
    _INTEGER_REGEX = re.compile(r"^\d+$")
    _UUID_REGEX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    _HEX_ID_REGEX = re.compile(r"^[0-9a-fA-F]{24,32}$")
    _STATIC_EXTENSION_REGEX = re.compile(r"\.(?:js|css|png|jpg|jpeg|svg|ico|woff2?|map|html?|txt|json)$", re.IGNORECASE)

    @classmethod
    def resolve_path_vectors(
        cls,
        path: str,
        template: Optional[str] = None
    ) -> List[InputVector]:
        """
        Resolves dynamic path parameters using schema contracts or technical serialization syntax.
        
        Args:
            path: Clean URL path string e.g. "/api/v1/users/123/orders/550e8400-e29b-41d4-a716-446655440000"
            template: Optional OpenAPI route template e.g. "/api/v1/users/{userId}/orders/{orderId}"
        """
        clean_path = path.split("?")[0].strip("/")
        if not clean_path:
            return []

        path_segments = clean_path.split("/")
        vectors: List[InputVector] = []

        # Strategy 1: Template-guided resolution (OpenAPI 3.x / Swagger / Express)
        if template:
            clean_template = template.split("?")[0].strip("/")
            template_segments = clean_template.split("/")

            if len(path_segments) == len(template_segments):
                for idx, (p_seg, t_seg) in enumerate(zip(path_segments, template_segments)):
                    param_name = None
                    if t_seg.startswith("{") and t_seg.endswith("}"):
                        param_name = t_seg[1:-1]
                    elif t_seg.startswith(":"):
                        param_name = t_seg[1:]

                    if param_name:
                        struct_type = cls._infer_syntax_type(p_seg)
                        vectors.append(
                            InputVector(
                                name=param_name,
                                location=InputLocation.PATH_SEGMENT,
                                key_path=[idx],
                                structural_type=struct_type,
                                baseline_value=p_seg,
                                is_required=True
                            )
                        )
                return vectors

        # Strategy 2: Pure technical syntax detection (Zero-wordlist fallback)
        for idx, seg in enumerate(path_segments):
            # Skip segments with static file extensions
            if cls._STATIC_EXTENSION_REGEX.search(seg):
                continue

            struct_type = cls._infer_syntax_type(seg)
            # If the segment matches a technical serialization format (Integer, UUID, Hex ObjectID),
            # it is structurally guaranteed to be an entity identifier.
            if struct_type in {StructuralType.INTEGER, StructuralType.UUID, StructuralType.HEX_ID}:
                vectors.append(
                    InputVector(
                        name=f"param_seg_{idx}",
                        location=InputLocation.PATH_SEGMENT,
                        key_path=[idx],
                        structural_type=struct_type,
                        baseline_value=seg,
                        is_required=True
                    )
                )

        return vectors

    @classmethod
    def _infer_syntax_type(cls, segment: str) -> StructuralType:
        """Determines if a segment satisfies strict technical serialization syntax."""
        if cls._INTEGER_REGEX.match(segment):
            return StructuralType.INTEGER
        if cls._UUID_REGEX.match(segment):
            return StructuralType.UUID
        if cls._HEX_ID_REGEX.match(segment):
            return StructuralType.HEX_ID
        return StructuralType.STRING_TEXT

    @classmethod
    def reconstruct_path_with_mutation(
        cls,
        path: str,
        segment_index: int,
        mutated_value: str
    ) -> str:
        """
        Replaces the segment at segment_index with the mutated value, maintaining path structure.
        """
        is_absolute = path.startswith("/")
        clean_path = path.split("?")[0].strip("/")
        segments = clean_path.split("/")

        if 0 <= segment_index < len(segments):
            segments[segment_index] = str(mutated_value)

        new_path = "/".join(segments)
        return f"/{new_path}" if is_absolute else new_path
