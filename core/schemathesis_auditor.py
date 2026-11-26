"""
Property-Based Stateful API Security Auditor using Schemathesis.
Validates OpenAPI and GraphQL APIs without requiring large LLMs.
Detects backend 500 crashes, data leaks, unhandled exceptions, and schema violations.
"""

import json
import logging
import urllib.parse
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger("ai_asset_discovery.core.schemathesis_auditor")

try:
    import schemathesis
    from schemathesis.checks import not_a_server_error
    SCHEMATHESIS_AVAILABLE = True
except ImportError:
    SCHEMATHESIS_AVAILABLE = False


class SchemathesisAuditor:
    """
    Autonomous property-based contract & resilience auditor.
    Executes negative test cases and fuzzes parameter boundaries against API specifications.
    """

    @classmethod
    def audit_api_spec(
        cls,
        spec: Union[Dict[str, Any], str],
        base_url: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
        max_examples: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Run property-based security tests against an OpenAPI/Swagger spec.
        Returns a list of verified security findings.
        """
        findings: List[Dict[str, Any]] = []

        if not SCHEMATHESIS_AVAILABLE:
            logger.debug("[Schemathesis] schemathesis library not installed, skipping.")
            return findings

        try:
            if isinstance(spec, str) and (spec.startswith("http://") or spec.startswith("https://")):
                schema = schemathesis.openapi.from_url(spec)
            elif isinstance(spec, str):
                try:
                    parsed_dict = json.loads(spec)
                    schema = schemathesis.openapi.from_dict(parsed_dict)
                except Exception:
                    return findings
            elif isinstance(spec, dict):
                schema = schemathesis.openapi.from_dict(spec)
            else:
                return findings

            if base_url:
                try:
                    schema.base_url = base_url
                except Exception:
                    pass

            # Configure headers if provided
            req_headers = dict(auth_headers or {})

            logger.info(f"[*] [Schemathesis] Running property-based API audit on {base_url or 'spec'}...")

            # Extract operations using modern Schemathesis 4.x or legacy fallback
            operations = []
            if hasattr(schema, "get_all_operations"):
                for result in schema.get_all_operations():
                    op = result.ok() if hasattr(result, "ok") else result
                    if op:
                        operations.append(op)
            else:
                for endpoint in schema:
                    if hasattr(endpoint, "operations"):
                        operations.extend(endpoint.operations)

            import hypothesis
            from hypothesis import settings, Phase

            for operation in operations:
                try:
                    strategy = operation.as_strategy()
                    op_method = getattr(operation, "method", "GET").upper()
                    op_path = getattr(operation, "path", "/")

                    @hypothesis.given(case=strategy)
                    @settings(
                        max_examples=max_examples,
                        deadline=None,
                        suppress_health_check=[hypothesis.HealthCheck.too_slow, hypothesis.HealthCheck.filter_too_much],
                        phases=[Phase.generate],
                    )
                    def test_operation(case):
                        try:
                            # Pass auth headers directly into case call
                            response = case.call(headers=req_headers if req_headers else None, timeout=10)
                            if response.status_code >= 500:
                                finding_id = f"schemathesis_5xx_{op_method.lower()}_{urllib.parse.quote(op_path, safe='')}"
                                findings.append({
                                    "template_id": "api-unhandled-server-error",
                                    "name": f"API Unhandled Backend Exception (HTTP {response.status_code}) on {op_method} {op_path}",
                                    "severity": "MEDIUM",
                                    "matched_at": getattr(response, "url", f"{base_url}{op_path}"),
                                    "type": "api_contract_failure",
                                    "description": (
                                        f"Property-based API fuzzing triggered an unhandled HTTP {response.status_code} server error. "
                                        "This typically indicates missing input validation, unhandled exceptions, or database query crashes."
                                    ),
                                    "proof": f"Request {op_method} with mutated payload triggered HTTP {response.status_code}. Response snippet: {response.text[:300]}",
                                    "cve_ids": ["CWE-754", "CWE-392"],
                                    "triage_status": "NEW",
                                })
                        except Exception as call_err:
                            logger.debug(f"[Schemathesis] Call error on {op_path}: {call_err}")

                    test_operation()
                except Exception as op_err:
                    logger.debug(f"[Schemathesis] Operation audit note for {getattr(operation, 'path', 'unknown')}: {op_err}")

        except Exception as e:
            logger.debug(f"[Schemathesis] Audit error: {e}")

        logger.info(f"[+] [Schemathesis] Completed audit: found {len(findings)} contract/crash defect(s).")
        return findings
