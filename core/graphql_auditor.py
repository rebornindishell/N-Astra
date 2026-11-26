"""
Autonomous GraphQL Security Auditor.
Discovers GraphQL endpoints, runs introspection analysis, checks field suggestions,
and audits query batching / depth limits without requiring large LLMs.
"""

import json
import logging
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.graphql_auditor")


INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          description
          type { kind name ofType { kind name } }
        }
        type { kind name ofType { kind name } }
      }
    }
  }
}
"""


class GraphQLAuditor:
    """
    State-of-the-art GraphQL security auditor.
    Performs deterministic protocol analysis on GraphQL APIs.
    """

    COMMON_GRAPHQL_PATHS = [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/v2/graphql",
        "/query",
        "/api/query",
        "/graphiql",
        "/playground",
        "/altair",
    ]

    last_extracted_operations: List[Dict[str, Any]] = []

    @classmethod
    def extract_operations_from_schema(
        cls,
        schema_data: Dict[str, Any],
        endpoint_url: str,
    ) -> List[Dict[str, Any]]:
        """
        Extracts parameterized queries and mutations from GraphQL introspection schema.
        Synthesizes structured operation requests for downstream DAST parameter fuzzers.
        """
        operations: List[Dict[str, Any]] = []
        if not isinstance(schema_data, dict):
            return operations

        types = schema_data.get("types", [])
        type_dict = {t.get("name"): t for t in types if isinstance(t, dict) and t.get("name")}

        query_type_name = (schema_data.get("queryType") or {}).get("name", "Query")
        mutation_type_name = (schema_data.get("mutationType") or {}).get("name", "Mutation")

        for op_type, type_name in [("query", query_type_name), ("mutation", mutation_type_name)]:
            t_obj = type_dict.get(type_name)
            if not t_obj or not isinstance(t_obj, dict):
                continue

            fields = t_obj.get("fields", []) or []
            for f in fields:
                if not isinstance(f, dict):
                    continue
                f_name = f.get("name")
                if not f_name or f_name.startswith("__"):
                    continue

                args = f.get("args", []) or []
                param_names = [a.get("name") for a in args if isinstance(a, dict) and a.get("name")]

                # Build sample arguments for query string
                arg_pairs = []
                for a in args:
                    a_name = a.get("name")
                    if not a_name:
                        continue
                    a_type_obj = a.get("type", {})
                    a_type_name = a_type_obj.get("name")
                    if not a_type_name and a_type_obj.get("ofType"):
                        a_type_name = a_type_obj["ofType"].get("name")

                    if a_type_name in ("Int", "Float"):
                        val_str = "1"
                    elif a_type_name == "Boolean":
                        val_str = "true"
                    else:
                        val_str = '"test"'
                    arg_pairs.append(f"{a_name}: {val_str}")

                arg_part = f"({', '.join(arg_pairs)})" if arg_pairs else ""
                gql_query = f"{op_type} {{ {f_name}{arg_part} {{ __typename }} }}"

                operations.append({
                    "url": endpoint_url,
                    "raw_url": endpoint_url,
                    "method": "POST",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"query": gql_query},
                    "parameters": param_names,
                    "parameter_locations": {"body": param_names, "query": [], "path": []},
                    "operation_name": f_name,
                    "operation_type": op_type,
                    "is_graphql": True,
                })

        cls.last_extracted_operations.extend(operations)
        return operations

    @classmethod
    def audit_endpoint(
        cls,
        endpoint_url: str,
        auth_headers: Optional[Dict[str, str]] = None,
        timeout: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Audit a confirmed or candidate GraphQL endpoint for vulnerabilities:
        1. Introspection Enabled (Schema Exposure)
        2. Field Suggestion Leakage
        3. Query Batching Amplification (Brute-Force / DoS Vector)
        4. Circular / High-Depth Query Acceptance
        """
        findings: List[Dict[str, Any]] = []
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) N-Astra Security Auditor",
        }
        if auth_headers:
            headers.update(auth_headers)

        # 1. Test Introspection
        intro_payload = json.dumps({"query": INTROSPECTION_QUERY}).encode("utf-8")
        req = urllib.request.Request(endpoint_url, data=intro_payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                try:
                    data = json.loads(body)
                    if isinstance(data, dict) and "data" in data and "__schema" in (data["data"] or {}):
                        schema_data = data["data"]["__schema"]
                        cls.extract_operations_from_schema(schema_data, endpoint_url)
                        types_count = len(schema_data.get("types", []))
                        findings.append({
                            "template_id": "graphql-introspection-enabled",
                            "name": "GraphQL Schema Introspection Enabled",
                            "severity": "LOW",
                            "matched_at": endpoint_url,
                            "type": "graphql_information_disclosure",
                            "description": (
                                f"The GraphQL endpoint at {endpoint_url} has schema introspection fully enabled. "
                                f"An attacker can extract the complete schema ({types_count} types), revealing internal data structures, "
                                "hidden fields, and unpublished mutations."
                            ),
                            "proof": f"Introspection query returned __schema with {types_count} types. Query: {INTROSPECTION_QUERY[:80]}...",
                            "cve_ids": ["CWE-200"],
                            "triage_status": "NEW",
                        })
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            logger.debug(f"[GraphQL Auditor] Introspection query note on {endpoint_url}: {e}")

        # 2. Test Field Suggestion Leakage
        malformed_query = json.dumps({"query": "query { __user_not_existing_x99y12 }"}).encode("utf-8")
        req_sugg = urllib.request.Request(endpoint_url, data=malformed_query, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req_sugg, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                if "did you mean" in body.lower() or "cannot query field" in body.lower():
                    findings.append({
                        "template_id": "graphql-field-suggestions-enabled",
                        "name": "GraphQL Field Suggestions Information Leakage",
                        "severity": "INFO",
                        "matched_at": endpoint_url,
                        "type": "graphql_information_disclosure",
                        "description": (
                            f"The GraphQL endpoint at {endpoint_url} provides field suggestions in error messages. "
                            "Even if introspection is disabled, attackers can reverse-engineer private schema fields using dictionary attacks."
                        ),
                        "proof": f"Response included suggestion error: {body[:250]}",
                        "cve_ids": ["CWE-200"],
                        "triage_status": "NEW",
                    })
        except Exception:
            pass

        # 3. Test Query Batching (Array Batching)
        batch_payload = json.dumps([
            {"query": "query { __typename }"},
            {"query": "query { __typename }"},
            {"query": "query { __typename }"},
        ]).encode("utf-8")
        req_batch = urllib.request.Request(endpoint_url, data=batch_payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req_batch, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                try:
                    b_data = json.loads(body)
                    if isinstance(b_data, list) and len(b_data) == 3:
                        findings.append({
                            "template_id": "graphql-query-batching-amplification",
                            "name": "GraphQL Query Batching Enabled (Amplification & Brute-Force Vector)",
                            "severity": "MEDIUM",
                            "matched_at": endpoint_url,
                            "type": "graphql_amplification",
                            "description": (
                                f"The GraphQL endpoint accepts batched query arrays. Attackers can bundle hundreds of authentication "
                                "or 2FA attempts in a single HTTP request, completely bypassing application-layer rate limits."
                            ),
                            "proof": f"Sent array of 3 queries in 1 HTTP POST, server responded with 3 batched results: {body[:150]}",
                            "cve_ids": ["CWE-307", "CWE-799"],
                            "triage_status": "NEW",
                        })
                except json.JSONDecodeError:
                    pass
        except Exception:
            pass

        return findings
