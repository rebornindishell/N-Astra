"""
Target-Agnostic Enterprise Unified Request Ingestor.
Ingests wire requests from Burp Suite (MCP) and Browser Engine (WireInterceptor),
normalizes them into pure Operation domain entities, and discovers all controllable
input vectors across:
  - Query parameters
  - URL path segments
  - Nested JSON bodies (objects, arrays, scalars)
  - Form-URL-Encoded bodies
  - Multipart / File upload form fields
  - XML / SOAP request bodies
  - Controllable custom headers (excluding transport noise)
"""

import hashlib
import json
import logging
import re
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple, Union

from core.domain.models import InputLocation, InputVector, Operation, StructuralType
from core.world_model.keypath_mutator import KeyPathMutator
from core.world_model.path_resolver import PathResolver

logger = logging.getLogger("ai_asset_discovery.world_model.request_ingestor")


class RequestIngestor:
    """
    Ingests, normalizes, and extracts mutable input topologies from arbitrary HTTP traffic.
    """

    # Headers that represent low-level TCP/browser transport mechanics rather than business logic
    _TRANSPORT_NOISE_HEADERS = {
        "host", "connection", "content-length", "content-type", "accept",
        "accept-encoding", "accept-language", "user-agent", "sec-ch-ua",
        "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-site",
        "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
        "upgrade-insecure-requests", "priority", "keep-alive"
    }

    @classmethod
    def generate_operation_id(cls, method: str, url: str, path_template: Optional[str] = None) -> str:
        """
        Generates a deterministic operation hash based on HTTP method and normalized route template/path.
        """
        parsed = urllib.parse.urlparse(url)
        norm_path = path_template or parsed.path.rstrip("/") or "/"
        clean_key = f"{method.upper()}:{parsed.netloc.lower()}:{norm_path}"
        return hashlib.sha256(clean_key.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def parse_multipart_body(cls, body_bytes: bytes, boundary: str) -> List[InputVector]:
        """
        Parses multipart/form-data bodies into discrete InputVectors for form fields and files.
        """
        vectors: List[InputVector] = []
        try:
            boundary_bytes = boundary.encode("utf-8")
            delimiter = b"--" + boundary_bytes
            parts = body_bytes.split(delimiter)

            for part in parts:
                if not part or part == b"--\r\n" or part == b"--" or part == b"\r\n":
                    continue

                part_str = part.decode("latin1", errors="replace")
                headers_and_content = part_str.split("\r\n\r\n", 1)
                if len(headers_and_content) < 2:
                    continue

                raw_part_headers, content = headers_and_content
                content = content.rstrip("\r\n")

                # Parse Content-Disposition
                disposition_match = re.search(r'Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]+)")?', raw_part_headers, re.IGNORECASE)
                if disposition_match:
                    field_name = disposition_match.group(1)
                    filename = disposition_match.group(2)

                    if filename:
                        # File upload field
                        vectors.append(
                            InputVector(
                                name=f"{field_name}_filename",
                                location=InputLocation.MULTIPART_FIELD,
                                key_path=[field_name, "filename"],
                                structural_type=StructuralType.STRING_TEXT,
                                baseline_value=filename,
                                is_required=False
                            )
                        )
                        vectors.append(
                            InputVector(
                                name=field_name,
                                location=InputLocation.MULTIPART_FIELD,
                                key_path=[field_name, "content"],
                                structural_type=StructuralType.STRING_TEXT,
                                baseline_value=content[:100],
                                is_required=False
                            )
                        )
                    else:
                        # Standard multipart text field
                        vectors.append(
                            InputVector(
                                name=field_name,
                                location=InputLocation.MULTIPART_FIELD,
                                key_path=[field_name],
                                structural_type=KeyPathMutator.infer_structural_type(content),
                                baseline_value=content,
                                is_required=False
                            )
                        )
        except Exception as e:
            logger.debug(f"Multipart parser encounter: {e}")

        return vectors

    @classmethod
    def parse_xml_body(cls, xml_text: str) -> Tuple[Optional[Any], List[InputVector]]:
        """
        Recursively extracts XML tags, leaf elements, and attributes into InputVectors.
        """
        vectors: List[InputVector] = []
        try:
            root = ET.fromstring(xml_text)

            def walk_element(elem: ET.Element, current_path: List[str]):
                # Attributes
                for attr_k, attr_v in elem.attrib.items():
                    vectors.append(
                        InputVector(
                            name=f"{elem.tag}@{attr_k}",
                            location=InputLocation.JSON_BODY,
                            key_path=current_path + [f"@{attr_k}"],
                            structural_type=KeyPathMutator.infer_structural_type(attr_v),
                            baseline_value=attr_v,
                            is_required=False
                        )
                    )

                # Text content
                children = list(elem)
                if not children and elem.text and elem.text.strip():
                    val = elem.text.strip()
                    vectors.append(
                        InputVector(
                            name=elem.tag,
                            location=InputLocation.JSON_BODY,
                            key_path=current_path,
                            structural_type=KeyPathMutator.infer_structural_type(val),
                            baseline_value=val,
                            is_required=False
                        )
                    )
                else:
                    for child in children:
                        walk_element(child, current_path + [child.tag])

            walk_element(root, [root.tag])
            return root, vectors
        except Exception as e:
            logger.debug(f"XML parser encounter: {e}")
            return None, []

    @classmethod
    def parse_graphql_request(
        cls,
        path: str,
        body_obj: Any,
        query_params: Optional[Dict[str, Any]] = None
    ) -> Optional[Tuple[str, str, List[InputVector], bool]]:
        """
        Detects and parses GraphQL queries and mutations from JSON body or query parameters.
        Returns (operation_type, operation_name, extra_vectors, is_state_mutating) or None.
        """
        query_str = None
        variables = None
        op_name_explicit = None

        if isinstance(body_obj, dict):
            if "query" in body_obj and isinstance(body_obj["query"], str):
                query_str = body_obj["query"]
                variables = body_obj.get("variables")
                op_name_explicit = body_obj.get("operationName")
        elif query_params and "query" in query_params and isinstance(query_params["query"], str):
            query_str = query_params["query"]
            variables = query_params.get("variables")
            if isinstance(variables, str):
                try:
                    variables = json.loads(variables)
                except Exception:
                    pass

        clean_path = path.lower().rstrip("/")
        is_gql_route = clean_path.endswith(("/graphql", "/gql", "/api/graphql", "/v1/graphql"))

        if not query_str and not is_gql_route:
            return None

        if not query_str:
            return ("query", "unspecified", [], False)

        clean_q = query_str.strip()

        # Determine operation type: query, mutation, subscription
        op_type = "query"
        if clean_q.startswith("mutation") or re.search(r"\bmutation\b", clean_q[:50], re.IGNORECASE):
            op_type = "mutation"
        elif clean_q.startswith("subscription") or re.search(r"\bsubscription\b", clean_q[:50], re.IGNORECASE):
            op_type = "subscription"

        # Determine operation name
        op_name = op_name_explicit
        if not op_name:
            name_match = re.search(r"(?:query|mutation|subscription)\s+([A-Za-z0-9_]+)", clean_q)
            if name_match:
                op_name = name_match.group(1)
            else:
                field_match = re.search(r"\{\s*([A-Za-z0-9_]+)", clean_q)
                if field_match:
                    op_name = field_match.group(1)
                else:
                    op_name = "anonymous"

        extra_vectors: List[InputVector] = []

        # Extract variables as typed InputVectors
        if isinstance(variables, dict):
            var_vectors = KeyPathMutator.extract_leaf_vectors(variables, location=InputLocation.GRAPHQL_VARIABLE, prefix_path=["variables"])
            extra_vectors.extend(var_vectors)

        # Extract inline argument literals from GraphQL query string (e.g. user(id: 1234, status: "ACTIVE"))
        arg_pattern = re.compile(r'([A-Za-z0-9_]+)\s*:\s*("(?:\\.|[^"\\])*"|\d+(?:\.\d+)?|true|false|null)')
        for match in arg_pattern.finditer(clean_q):
            arg_name, raw_val = match.group(1), match.group(2)
            parsed_val = raw_val[1:-1] if raw_val.startswith('"') and raw_val.endswith('"') else raw_val
            extra_vectors.append(
                InputVector(
                    name=f"gql_{arg_name}",
                    location=InputLocation.JSON_BODY,
                    key_path=["query", arg_name],
                    structural_type=KeyPathMutator.infer_structural_type(parsed_val),
                    baseline_value=parsed_val,
                    is_required=False
                )
            )

        is_mutating = (op_type == "mutation")
        return (op_type, op_name, extra_vectors, is_mutating)

    @classmethod
    def from_wire_intercept(
        cls,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        post_data: Optional[Union[str, bytes, Dict[str, Any]]] = None,
        path_template: Optional[str] = None
    ) -> Operation:
        """
        Normalizes any network event into an Operation entity and discovers all controllable input vectors.
        """
        headers = headers or {}
        parsed = urllib.parse.urlparse(url)

        # 1. Extract Query Parameters
        query_params: Dict[str, Any] = {}
        if parsed.query:
            raw_qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            for qk, qv in raw_qs.items():
                query_params[qk] = qv[0] if len(qv) == 1 else qv

        # 2. Extract and Parse Body & Content-Type
        body_obj: Optional[Any] = None
        content_type = headers.get("content-type", headers.get("Content-Type", "")).lower()

        input_vectors: List[InputVector] = []

        # A. Path parameters
        path_vectors = PathResolver.resolve_path_vectors(parsed.path, template=path_template)
        input_vectors.extend(path_vectors)

        # B. Query parameters
        for qk, qv in query_params.items():
            input_vectors.append(
                InputVector(
                    name=qk,
                    location=InputLocation.QUERY,
                    key_path=[qk],
                    structural_type=KeyPathMutator.infer_structural_type(qv),
                    baseline_value=qv,
                    is_required=False
                )
            )

        # C. Controllable Headers (Exclude transport noise)
        for hk, hv in headers.items():
            if hk.lower() not in cls._TRANSPORT_NOISE_HEADERS and not hk.lower().startswith("sec-"):
                input_vectors.append(
                    InputVector(
                        name=hk,
                        location=InputLocation.HEADER,
                        key_path=[hk],
                        structural_type=StructuralType.STRING_TEXT,
                        baseline_value=hv,
                        is_required=False
                    )
                )

        # D. Body inputs across all serialization formats
        if post_data is not None:
            if isinstance(post_data, (dict, list)):
                body_obj = post_data
                body_vectors = KeyPathMutator.extract_leaf_vectors(body_obj, location=InputLocation.JSON_BODY)
                input_vectors.extend(body_vectors)
            elif isinstance(post_data, (str, bytes)):
                raw_bytes = post_data.encode("utf-8") if isinstance(post_data, str) else post_data
                text_data = post_data if isinstance(post_data, str) else post_data.decode("utf-8", errors="replace")
                text_data_clean = text_data.strip()

                if "multipart/form-data" in content_type:
                    boundary_match = re.search(r"boundary=([^\s;]+)", content_type, re.IGNORECASE)
                    boundary = boundary_match.group(1).strip('"') if boundary_match else None
                    if boundary:
                        multipart_vectors = cls.parse_multipart_body(raw_bytes, boundary)
                        input_vectors.extend(multipart_vectors)
                    body_obj = text_data

                elif "application/json" in content_type or (text_data_clean.startswith("{") and text_data_clean.endswith("}")) or (text_data_clean.startswith("[") and text_data_clean.endswith("]")):
                    try:
                        body_obj = json.loads(text_data_clean)
                        body_vectors = KeyPathMutator.extract_leaf_vectors(body_obj, location=InputLocation.JSON_BODY)
                        input_vectors.extend(body_vectors)
                    except Exception:
                        body_obj = text_data

                elif "application/x-www-form-urlencoded" in content_type:
                    try:
                        form_qs = urllib.parse.parse_qs(text_data_clean, keep_blank_values=True)
                        body_obj = {k: v[0] if len(v) == 1 else v for k, v in form_qs.items()}
                        body_vectors = KeyPathMutator.extract_leaf_vectors(body_obj, location=InputLocation.FORM_BODY)
                        input_vectors.extend(body_vectors)
                    except Exception:
                        body_obj = text_data

                elif "xml" in content_type or (text_data_clean.startswith("<") and text_data_clean.endswith(">")):
                    xml_root, xml_vectors = cls.parse_xml_body(text_data_clean)
                    if xml_vectors:
                        input_vectors.extend(xml_vectors)
                    body_obj = text_data
                else:
                    body_obj = text_data
                    if body_obj:
                        input_vectors.append(
                            InputVector(
                                name="raw_body",
                                location=InputLocation.FORM_BODY,
                                key_path=["raw_body"],
                                structural_type=StructuralType.STRING_TEXT,
                                baseline_value=body_obj[:100],
                                is_required=False
                            )
                        )

        # E. GraphQL Operation Disaggregation & Dedicated Variable Topology
        is_mutating = method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
        gql_info = cls.parse_graphql_request(parsed.path, body_obj, query_params)
        if gql_info:
            op_type, op_name, gql_vectors, gql_mutating = gql_info
            path_template = path_template or f"{parsed.path}#{op_type}:{op_name}"
            # Reclassify any JSON body input vector under variables to GRAPHQL_VARIABLE
            for vec in input_vectors:
                if vec.key_path and vec.key_path[0] == "variables":
                    vec.location = InputLocation.GRAPHQL_VARIABLE
            existing_names = {v.name for v in input_vectors}
            for gv in gql_vectors:
                if gv.name not in existing_names:
                    input_vectors.append(gv)
                    existing_names.add(gv.name)
            if gql_mutating:
                is_mutating = True

        op_id = cls.generate_operation_id(method, url, path_template)
        return Operation(
            id=op_id,
            method=method.upper(),
            url=url,
            path_template=path_template,
            headers=headers,
            query_params=query_params,
            body=body_obj,
            input_vectors=input_vectors,
            is_state_mutating=is_mutating
        )

    @classmethod
    def from_raw_http(
        cls,
        raw_http: str,
        target_scheme: str = "http",
        default_host: Optional[str] = None
    ) -> Operation:
        """
        Parses an RFC 7230 raw HTTP request string from Burp Suite Repeater or Proxy.
        """
        lines = raw_http.replace("\r\n", "\n").split("\n")
        if not lines or not lines[0].strip():
            raise ValueError("Empty HTTP request received")

        req_line = lines[0].strip()
        parts = req_line.split(" ")
        if len(parts) < 2:
            raise ValueError(f"Malformed request line: '{req_line}'")

        method = parts[0].upper()
        raw_uri = parts[1]

        headers: Dict[str, str] = {}
        body_start_idx = len(lines)
        for idx in range(1, len(lines)):
            line = lines[idx]
            if line == "":
                body_start_idx = idx + 1
                break
            if ":" in line:
                hk, hv = line.split(":", 1)
                headers[hk.strip()] = hv.strip()

        body_text = "\n".join(lines[body_start_idx:]).rstrip("\r\n")

        host = headers.get("Host", headers.get("host", default_host or "localhost"))
        if raw_uri.startswith("http://") or raw_uri.startswith("https://"):
            full_url = raw_uri
        else:
            full_url = f"{target_scheme}://{host}{raw_uri if raw_uri.startswith('/') else '/' + raw_uri}"

        return cls.from_wire_intercept(
            method=method,
            url=full_url,
            headers=headers,
            post_data=body_text if body_text else None
        )
