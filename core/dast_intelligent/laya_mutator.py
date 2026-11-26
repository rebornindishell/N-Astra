"""
core/dast_intelligent/laya_mutator.py

LAYA (Layered API Analysis) Schema-Preserving Mutator.
Features:
- Parameter data type inference (Integer, Float, Boolean, String, UUID, Array, Object)
- JSON AST dot-path mutation (e.g. data.items[0].id)
- Query string mutation with proper URL encoding
- Form-urlencoded body mutation
- Preserves Layer 1/Layer 2 syntax validity so payloads reach Layer 3 application logic
"""

import copy
import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple
from core.dast_intelligent.models import ParameterDataType, ParameterLocation, ParameterNode

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.laya_mutator")


class LAYAMutator:
    """
    Grammar and schema-preserving mutator for DAST requests.
    """

    @staticmethod
    def infer_data_type(val: Any) -> ParameterDataType:
        """Infers the semantic data type of a baseline value."""
        if val is None:
            return ParameterDataType.UNKNOWN
        if isinstance(val, bool):
            return ParameterDataType.BOOLEAN
        if isinstance(val, int):
            return ParameterDataType.INTEGER
        if isinstance(val, float):
            return ParameterDataType.FLOAT
        if isinstance(val, list):
            return ParameterDataType.ARRAY
        if isinstance(val, dict):
            return ParameterDataType.OBJECT

        val_str = str(val).strip()
        if val_str.lower() in ("true", "false"):
            return ParameterDataType.BOOLEAN
        if val_str.isdigit() or (val_str.startswith("-") and val_str[1:].isdigit()):
            return ParameterDataType.INTEGER
        try:
            float(val_str)
            if "." in val_str:
                return ParameterDataType.FLOAT
        except ValueError:
            pass

        # UUID detection
        if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", val_str):
            return ParameterDataType.UUID

        return ParameterDataType.STRING

    @staticmethod
    def extract_parameters_from_url(url: str) -> List[ParameterNode]:
        """Extracts query parameters from a URL and converts them to ParameterNodes."""
        parsed = urllib.parse.urlparse(url)
        if not parsed.query:
            return []

        qs_dict = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        nodes: List[ParameterNode] = []
        for k, v_list in qs_dict.items():
            raw_v = v_list[0] if v_list else ""
            dtype = LAYAMutator.infer_data_type(raw_v)
            nodes.append(
                ParameterNode(
                    name=k,
                    location=ParameterLocation.QUERY,
                    data_type=dtype,
                    baseline_value=raw_v,
                    visits=0,
                    ucb1_score=1000.0,
                )
            )
        return nodes

    @staticmethod
    def extract_parameters_from_json(body: Any, prefix: str = "") -> List[ParameterNode]:
        """Recursively traverses a JSON body and extracts typed ParameterNodes with dot-paths."""
        nodes: List[ParameterNode] = []
        if isinstance(body, dict):
            for k, v in body.items():
                cur_path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, (dict, list)):
                    nodes.extend(LAYAMutator.extract_parameters_from_json(v, prefix=cur_path))
                else:
                    nodes.append(
                        ParameterNode(
                            name=k,
                            location=ParameterLocation.JSON_BODY,
                            dot_path=cur_path,
                            data_type=LAYAMutator.infer_data_type(v),
                            baseline_value=v,
                            visits=0,
                            ucb1_score=1000.0,
                        )
                    )
        elif isinstance(body, list):
            for idx, item in enumerate(body):
                cur_path = f"{prefix}[{idx}]"
                if isinstance(item, (dict, list)):
                    nodes.extend(LAYAMutator.extract_parameters_from_json(item, prefix=cur_path))
                else:
                    nodes.append(
                        ParameterNode(
                            name=str(idx),
                            location=ParameterLocation.JSON_BODY,
                            dot_path=cur_path,
                            data_type=LAYAMutator.infer_data_type(item),
                            baseline_value=item,
                            visits=0,
                            ucb1_score=1000.0,
                        )
                    )
        return nodes

    @staticmethod
    def mutate_query_param(url: str, param_name: str, payload_value: Any) -> str:
        """Mutates a specific query parameter in a URL while preserving other parameters."""
        parsed = urllib.parse.urlparse(url)
        qs_dict = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        # Preserve original keys, update target parameter
        qs_dict[param_name] = [str(payload_value)]
        new_query = urllib.parse.urlencode(qs_dict, doseq=True)
        return urllib.parse.urlunparse(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment)
        )

    @staticmethod
    def mutate_json_dotpath(body: Any, dot_path: str, payload_value: Any) -> Any:
        """Mutates a nested JSON structure at the given dot-path, preserving valid JSON schema."""
        if not dot_path:
            return body

        body_copy = copy.deepcopy(body)
        parts = dot_path.replace("[", ".").replace("]", "").split(".")
        cur = body_copy

        for i, part in enumerate(parts[:-1]):
            key = int(part) if part.isdigit() and isinstance(cur, list) else part
            if isinstance(cur, dict) and key not in cur:
                return body_copy
            if isinstance(cur, list) and (not isinstance(key, int) or key >= len(cur)):
                return body_copy
            cur = cur[key]

        last_part = parts[-1]
        last_key = int(last_part) if last_part.isdigit() and isinstance(cur, list) else last_part
        if isinstance(cur, dict):
            cur[last_key] = payload_value
        elif isinstance(cur, list) and isinstance(last_key, int) and last_key < len(cur):
            cur[last_key] = payload_value

        return body_copy

    @staticmethod
    def mutate_form_body(form_data: Dict[str, Any], param_name: str, payload_value: Any) -> Dict[str, Any]:
        """Mutates a form parameter in a form-urlencoded dictionary."""
        new_form = dict(form_data)
        new_form[param_name] = str(payload_value)
        return new_form

    @staticmethod
    def get_business_logic_mutations(node: ParameterNode) -> List[Any]:
        """Generates domain-agnostic numerical boundary and business logic state mutations."""
        mutations: List[Any] = []
        if node.data_type in (ParameterDataType.INTEGER, ParameterDataType.FLOAT):
            mutations.extend([-1, -999999, 0, 0.0001, 2147483648])
        elif node.data_type == ParameterDataType.ARRAY:
            mutations.extend([[], [-1], [None]])
        elif node.data_type == ParameterDataType.BOOLEAN:
            baseline_str = str(node.baseline_value).lower()
            mutations.append(False if baseline_str in ("true", "1") else True)
        return mutations


