"""
Recursive Schema-Preserving KeyPath Mutator.
Addresses nested JSON, arrays, and complex API structures via discrete key paths.
Ensures mutated payloads preserve 100% of the surrounding schema to avoid gateway validation drops.
Target-agnostic and schema-driven.
"""

from typing import Any, List, Tuple, Union
from core.domain.models import InputLocation, InputVector, StructuralType


class KeyPathMutator:
    """
    Handles leaf-level extraction and mutation across nested objects.
    """

    @classmethod
    def infer_structural_type(cls, value: Any) -> StructuralType:
        """Determines technical structural type of a Python value."""
        if isinstance(value, bool):
            return StructuralType.BOOLEAN
        elif isinstance(value, int):
            return StructuralType.INTEGER
        elif isinstance(value, list):
            return StructuralType.ARRAY
        elif isinstance(value, dict):
            return StructuralType.OBJECT
        elif isinstance(value, str):
            # Check UUID
            import re
            if re.match(r"^[0-9a-fA-F-]{36}$", value):
                return StructuralType.UUID
            if re.match(r"^[0-9a-fA-F]{24,32}$", value):
                return StructuralType.HEX_ID
            return StructuralType.STRING_TEXT
        return StructuralType.STRING_TEXT

    @classmethod
    def extract_leaf_vectors(
        cls,
        data: Any,
        location: InputLocation = InputLocation.JSON_BODY,
        prefix_path: List[Union[str, int]] = None
    ) -> List[InputVector]:
        """
        Recursively extracts all controllable leaf nodes from nested data structures.
        """
        if prefix_path is None:
            prefix_path = []

        vectors: List[InputVector] = []

        if isinstance(data, dict):
            for k, v in data.items():
                current_path = prefix_path + [k]
                if isinstance(v, (dict, list)) and v:
                    vectors.extend(cls.extract_leaf_vectors(v, location, current_path))
                else:
                    vectors.append(
                        InputVector(
                            name=str(k),
                            location=location,
                            key_path=current_path,
                            structural_type=cls.infer_structural_type(v),
                            baseline_value=v,
                            is_required=True
                        )
                    )
        elif isinstance(data, list):
            for idx, item in enumerate(data):
                current_path = prefix_path + [idx]
                if isinstance(item, (dict, list)) and item:
                    vectors.extend(cls.extract_leaf_vectors(item, location, current_path))
                else:
                    vectors.append(
                        InputVector(
                            name=f"[{idx}]",
                            location=location,
                            key_path=current_path,
                            structural_type=cls.infer_structural_type(item),
                            baseline_value=item,
                            is_required=False
                        )
                    )

        return vectors

    @classmethod
    def mutate_leaf_value(
        cls,
        data: Any,
        key_path: List[Union[str, int]],
        payload: Any
    ) -> Any:
        """
        Recursively modifies a single leaf node identified by key_path,
        returning a fresh copy of the data structure with all surrounding nodes intact.
        """
        if not key_path:
            return payload

        head = key_path[0]
        tail = key_path[1:]

        if isinstance(data, dict):
            new_dict = dict(data)
            if head in new_dict:
                new_dict[head] = cls.mutate_leaf_value(new_dict[head], tail, payload)
            else:
                # Leaf does not exist yet; insert it if tail is empty
                if not tail:
                    new_dict[head] = payload
                else:
                    new_dict[head] = cls.mutate_leaf_value({}, tail, payload)
            return new_dict

        elif isinstance(data, list) and isinstance(head, int):
            new_list = list(data)
            if 0 <= head < len(new_list):
                new_list[head] = cls.mutate_leaf_value(new_list[head], tail, payload)
            elif head == len(new_list):
                # Append case
                if not tail:
                    new_list.append(payload)
                else:
                    new_list.append(cls.mutate_leaf_value({}, tail, payload))
            return new_list

        return data

    @classmethod
    def split_key_path(cls, path_str: str) -> List[Union[str, int]]:
        """
        Parses complex path expressions into key_path tokens.
        Examples:
            'data.user.roles[0]' -> ['data', 'user', 'roles', 0]
            'users.profile.name' -> ['users', 'profile', 'name']
            '[0].id'             -> [0, 'id']
        """
        import re
        if not path_str or not isinstance(path_str, str):
            return []
        # Replace [N] with .N
        normalized = re.sub(r'\[(\d+)\]', r'.\1', path_str.strip())
        parts = [p for p in normalized.split('.') if p]
        key_path: List[Union[str, int]] = []
        for p in parts:
            if p.isdigit():
                key_path.append(int(p))
            else:
                key_path.append(p)
        return key_path

    @classmethod
    def mutate_by_path_str(cls, data: Any, path_str: str, payload: Any) -> Any:
        """Convenience method to mutate a leaf node using a dotted/bracket path string."""
        kp = cls.split_key_path(path_str)
        if not kp:
            return data
        return cls.mutate_leaf_value(data, kp, payload)

    @classmethod
    def mutate_xml_leaf(cls, xml_text: str, target_tag_or_path: str, payload: str) -> str:
        """
        Parses XML / SOAP document and surgically replaces the matching tag's text content
        with payload, preserving surrounding XML hierarchy, namespaces, and envelope structures.
        Falls back to raw payload if XML is invalid or target is root.
        """
        import re
        import xml.etree.ElementTree as ET
        if not xml_text or not isinstance(xml_text, str) or not xml_text.strip().startswith("<"):
            return payload

        clean_target = target_tag_or_path.strip().lower()
        if clean_target in ("raw", "body", "data", "xml"):
            return payload

        # First attempt: Exact in-place text replacement for matching tag to preserve 100% of formatting, DTDs & prefixes
        tag_name = target_tag_or_path.split(":")[-1]
        pattern = re.compile(rf"(<(?:[a-zA-Z0-9_\-]+:)?{re.escape(tag_name)}\b[^>]*>)(.*?)(</(?:[a-zA-Z0-9_\-]+:)?{re.escape(tag_name)}>)", re.IGNORECASE | re.DOTALL)
        if pattern.search(xml_text):
            return pattern.sub(rf"\g<1>{payload}\g<3>", xml_text)

        # Second attempt: ElementTree with dynamic namespace registration
        try:
            for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9_\-]+)=["\']([^"\']+)["\']', xml_text):
                ET.register_namespace(prefix, uri)
            root = ET.fromstring(xml_text)
            matched = False
            for elem in root.iter():
                elem_tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                if elem_tag.lower() == clean_target or elem_tag.lower() == tag_name.lower():
                    elem.text = str(payload)
                    matched = True
                    break
            if matched:
                return ET.tostring(root, encoding="unicode")
        except Exception:
            pass

        return payload

