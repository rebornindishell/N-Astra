"""Validate explicit GraphQL read documents and classify their HTTP responses."""

import json


def prepare_graphql_query(query, variables=None):
    from graphql import GraphQLError, OperationType, parse
    from graphql.language import FragmentDefinitionNode, NonNullTypeNode, OperationDefinitionNode

    if not isinstance(query, str) or not query.strip() or len(query) > 65536:
        raise ValueError("Supply one bounded GraphQL query document.")
    if variables is not None and not isinstance(variables, dict):
        raise ValueError("GraphQL variables must be a JSON object.")
    try:
        document = parse(query, max_tokens=4096)
    except (GraphQLError, RecursionError):
        raise ValueError("The supplied GraphQL document could not be parsed.") from None
    operations = [node for node in document.definitions if isinstance(node, OperationDefinitionNode)]
    if (len(operations) != 1 or operations[0].operation != OperationType.QUERY
            or any(not isinstance(node, (OperationDefinitionNode, FragmentDefinitionNode))
                   for node in document.definitions)):
        raise ValueError("The browser GraphQL workflow requires exactly one query operation.")
    operation = operations[0]
    declared = {node.variable.name.value: node for node in operation.variable_definitions}
    if len(declared) != len(operation.variable_definitions):
        raise ValueError("The supplied query declares a variable more than once.")
    supplied = variables or {}
    if supplied.keys() - declared.keys():
        raise ValueError("Supplied GraphQL variables must appear in the query document.")
    if any(isinstance(node.type, NonNullTypeNode)
           and (name in supplied and supplied[name] is None or
                name not in supplied and node.default_value is None) for name, node in declared.items()):
        raise ValueError("A required GraphQL variable is missing or null.")
    body = {"query": query, "variables": supplied}
    if operation.name:
        body["operationName"] = operation.name.value
    try:
        return json.loads(json.dumps(body, allow_nan=False))
    except (ValueError, TypeError, RecursionError):
        raise ValueError("GraphQL variables must be valid JSON values.") from None


def classify_graphql_response(observation):
    """Keep transport, GraphQL errors, and usable data distinct."""
    status = observation.status_code
    if not 200 <= status < 300:
        return "http_error", f"GraphQL query returned HTTP {status}."
    media = observation.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media not in {"application/json", "application/graphql-response+json"}:
        return "invalid_response", "GraphQL response does not have a supported JSON media type."
    body = observation.body_json
    if not isinstance(body, dict) or ("data" in body and body["data"] is not None
                                     and not isinstance(body["data"], dict)):
        return "invalid_response", "GraphQL response is missing a valid data or errors object."
    data = body.get("data")
    if "errors" in body:
        errors = body["errors"]
        if (not isinstance(errors, list) or not errors
                or any(not isinstance(item, dict) or not isinstance(item.get("message"), str) for item in errors)):
            return "invalid_response", "GraphQL response contains a malformed errors list."
        if data is not None:
            return "partial_data", "GraphQL returned partial data with errors."
        return "graphql_error", "GraphQL returned errors without usable data."
    if data is None:
        return "invalid_response", "GraphQL response contains neither usable data nor errors."
    return "data_returned", "GraphQL data was observed. Application-level completion remains unverified."
