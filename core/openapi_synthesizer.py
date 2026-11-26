"""
N-Astra Platform — Synthetic OpenAPI 3.0 Specification Builder
Ported and adapted from API-Hunter export modules (openapi.go).
Generates compliant OpenAPI 3.0.3 specifications from discovered and normalized REST endpoints,
enabling Nuclei DAST and API security fuzzers to test targets that lack published Swagger/OpenAPI docs.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from core.api_normalizer import RESTParameterNormalizer

logger = logging.getLogger("ai_asset_discovery.core.openapi_synthesizer")


class OpenAPISynthesizer:
    """
    Synthesizes valid OpenAPI 3.0.3 specification files from discovered endpoints.
    """

    def __init__(self, normalizer: Optional[RESTParameterNormalizer] = None):
        self.normalizer = normalizer or RESTParameterNormalizer()

    def build_spec(
        self,
        urls_or_normalized: List[Union[str, Dict[str, Any]]],
        target_title: str = "Discovered Target API",
        base_url: str = "",
    ) -> Dict[str, Any]:
        """
        Constructs an in-memory OpenAPI 3.0.3 dictionary structure.
        """
        if not base_url and urls_or_normalized:
            first = urls_or_normalized[0]
            first_url = first if isinstance(first, str) else first.get("original_url", "")
            if first_url:
                parsed = urlparse(first_url)
                if parsed.scheme and parsed.netloc:
                    base_url = f"{parsed.scheme}://{parsed.netloc}"

        spec: Dict[str, Any] = {
            "openapi": "3.0.3",
            "info": {
                "title": f"{target_title} — Reconstructed API Contract",
                "description": "Synthesized by N-Astra Autonomous Engine (via API-Hunter inference) for automated DAST and fuzzing.",
                "version": f"1.0.0-discovered-{datetime.now().strftime('%Y%m%d')}",
            },
            "servers": [{"url": base_url or "/"}],
            "paths": {},
            "components": {
                "schemas": {
                    "GenericPayload": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "name": {"type": "string"},
                            "data": {"type": "string"},
                        },
                    }
                }
            },
        }

        # Normalize and group endpoints
        paths_dict: Dict[str, Dict[str, Any]] = {}

        for item in urls_or_normalized:
            if isinstance(item, str):
                normalized = self.normalizer.normalize_url(item)
            elif isinstance(item, dict):
                normalized = item
            else:
                continue

            path = normalized.get("normalized_path") or normalized.get("path") or "/"
            methods = normalized.get("inferred_methods") or ["GET"]
            tag = normalized.get("tag") or "General"
            path_params = normalized.get("path_parameters") or []
            query_params = normalized.get("query_parameters") or []

            if path not in paths_dict:
                paths_dict[path] = {}

            # Prepare parameters
            spec_parameters = []
            for p in path_params:
                spec_parameters.append({
                    "name": p.get("name", "id"),
                    "in": "path",
                    "required": True,
                    "schema": {"type": p.get("type", "string")},
                    "description": f"Dynamic path parameter ({p.get('name')})",
                })

            for qp in query_params:
                spec_parameters.append({
                    "name": qp.get("name", "q"),
                    "in": "query",
                    "required": False,
                    "schema": {"type": qp.get("type", "string")},
                    "description": f"Query parameter ({qp.get('name')})",
                })

            for method in methods:
                method_lower = method.lower()
                if method_lower not in ("get", "post", "put", "patch", "delete", "options", "head"):
                    continue

                operation: Dict[str, Any] = {
                    "tags": [tag],
                    "summary": f"{method.upper()} {path} (Inferred)",
                    "parameters": spec_parameters,
                    "responses": {
                        "200": {"description": "Successful response or data payload"},
                        "400": {"description": "Client input validation failure"},
                        "401": {"description": "Unauthorized access attempt"},
                        "403": {"description": "Forbidden resource"},
                        "500": {"description": "Internal server error"},
                    },
                }

                # Attach requestBody for mutating methods
                if method_lower in ("post", "put", "patch"):
                    operation["requestBody"] = {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/GenericPayload"}
                            },
                            "application/x-www-form-urlencoded": {
                                "schema": {"$ref": "#/components/schemas/GenericPayload"}
                            },
                        },
                    }

                paths_dict[path][method_lower] = operation

        spec["paths"] = paths_dict
        return spec

    def export_json(
        self,
        urls_or_normalized: List[Union[str, Dict[str, Any]]],
        output_file: Union[str, Path],
        target_title: str = "Discovered Target API",
        base_url: str = "",
    ) -> Path:
        """
        Builds the OpenAPI 3.0 specification and writes it to a JSON file.
        """
        out_path = Path(output_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        spec = self.build_spec(urls_or_normalized, target_title=target_title, base_url=base_url)
        out_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
        logger.info(f"OpenAPI 3.0 spec successfully written to {out_path} ({len(spec['paths'])} routes)")
        return out_path

    def export_yaml(
        self,
        urls_or_normalized: List[Union[str, Dict[str, Any]]],
        output_file: Union[str, Path],
        target_title: str = "Discovered Target API",
        base_url: str = "",
    ) -> Path:
        """
        Builds the OpenAPI 3.0 specification and writes it to a YAML file (if pyyaml available).
        """
        out_path = Path(output_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        spec = self.build_spec(urls_or_normalized, target_title=target_title, base_url=base_url)
        try:
            import yaml
            out_path.write_text(yaml.dump(spec, sort_keys=False), encoding="utf-8")
        except ImportError:
            # Fallback to JSON if yaml is not installed
            out_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")

        return out_path
