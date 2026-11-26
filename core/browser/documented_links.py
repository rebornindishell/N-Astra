"""Discover advertised contracts and bind authorized OpenAPI response links."""

import re
from urllib.parse import unquote, urljoin


def advertised_service_descriptions(header, response_url):
    """Resolve RFC 8631 service-description links against the response URL."""
    if not header or len(header) > 8192:
        return []
    # Link targets and quoted parameters can contain commas.
    segments = []
    start = 0
    quoted = enclosed = escaped = False
    for index, character in enumerate(header):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"' and not enclosed:
            quoted = not quoted
        elif not quoted and character == "<":
            enclosed = True
        elif not quoted and character == ">":
            enclosed = False
        elif not quoted and not enclosed and character == ",":
            segments.append(header[start:index])
            start = index + 1
    if quoted or enclosed:
        return []
    segments.append(header[start:])

    targets = []
    parameter = re.compile(r'\s*;\s*([\w!#$%&\'*+.^`|~-]+)(?:\s*=\s*("(?:[^"\\]|\\.)*"|[^\s;,"]+))?')
    for segment in segments:
        match = re.match(r"\s*<([^<>\s]+)>", segment)
        if not match:
            continue
        cursor = match.end()
        values = {}
        while token := parameter.match(segment, cursor):
            name, value = token.groups()
            values.setdefault(name.lower(), (value or "").strip('"'))
            cursor = token.end()
        if segment[cursor:].strip() or "anchor" in values:
            continue
        media = values.get("type", "").split(";", 1)[0].strip().lower()
        if "service-desc" in values.get("rel", "").lower().split() and (
            not media or media in {
                "application/json", "application/yaml", "text/yaml", "application/x-yaml",
                "application/vnd.oai.openapi", "application/vnd.oai.openapi+json", "application/vnd.oai.openapi+yaml",
            }
        ):
            try:
                targets.append(urljoin(response_url, match.group(1)))
            except ValueError:
                continue
    return list(dict.fromkeys(targets))


def _body_value(body, expression):
    prefix = "$response.body#"
    if not isinstance(expression, str) or not expression.startswith(prefix):
        raise ValueError("Link requires a response-body JSON Pointer.")
    pointer = expression[len(prefix):]
    if pointer and not pointer.startswith("/"):
        raise ValueError("Link contains an invalid JSON Pointer.")
    value = body
    if pointer:
        for token in pointer[1:].split("/"):
            if re.search(r"~(?![01])", token):
                raise ValueError("Link contains an invalid JSON Pointer.")
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(value, dict) and token in value:
                value = value[token]
            elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
                if len(token) > len(str(len(value))) or int(token) >= len(value):
                    raise ValueError("Response lacks a linked parameter value.")
                value = value[int(token)]
            else:
                raise ValueError("Response lacks a linked parameter value.")
    if value is None:
        raise ValueError("Response lacks a linked parameter value.")
    return value


def _local_object(spec, value):
    from core.api_spec_ingestor import APISpecIngestor
    from referencing.exceptions import Unresolvable

    try:
        resolved = APISpecIngestor.local_reference(spec, value)
    except (ValueError, Unresolvable):
        raise ValueError("OpenAPI response link contains an unresolved or unsupported reference.") from None
    if not isinstance(resolved, dict):
        raise ValueError("OpenAPI response link definition is malformed.")
    return resolved


def _declared_api_key(spec, location, name):
    for raw_scheme in spec.get("components", {}).get("securitySchemes", {}).values():
        scheme = _local_object(spec, raw_scheme)
        if scheme.get("type") == "apiKey" and scheme.get("in") == location:
            declared = scheme.get("name")
            if (declared.lower() if location == "header" and isinstance(declared, str) else declared) == name:
                return True
    return False


def _response_value(spec, observation, expression):
    prefix = "$response.header."
    if not isinstance(expression, str) or not expression.startswith(prefix):
        return _body_value(observation.body_json, expression)

    name = expression[len(prefix):].lower()
    if not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name):
        raise ValueError("Link contains an invalid response header name.")
    if name in {"authorization", "proxy-authorization", "cookie", "set-cookie", "set-cookie2",
                "www-authenticate", "proxy-authenticate", "authentication-info", "proxy-authentication-info",
                "x-csrf-token", "x-xsrf-token"} or _declared_api_key(spec, "header", name):
        raise ValueError("Link cannot use a credential or authentication header as a URL parameter.")
    repeated = getattr(observation, "repeated_response_headers", None)
    if repeated is None or name in repeated:
        raise ValueError("Linked response header requires one independently captured field value.")
    value = observation.headers.get(name)
    if not isinstance(value, str) or not value.strip() or re.search(r"[\x00-\x1f\x7f]", value):
        raise ValueError("Response lacks a usable linked header value.")
    return value


def _operation_definition(spec, operation):
    _, path, method = operation.request_contract["operation_path"]
    return _local_object(spec, spec["paths"][path])[method]


def documented_response_links(spec, source, status):
    responses = _operation_definition(spec, source).get("responses", {})
    raw_response = responses.get(str(status), responses.get(f"{status // 100}XX", responses.get("default", {})))
    links = _local_object(spec, raw_response).get("links", {})
    if not isinstance(links, dict):
        raise ValueError("OpenAPI response links must be an object.")
    return links


def _request_value(spec, source, source_parameters, expression):
    _, location, name = expression.split(".", 2)
    if not any(parameter["in"] == location and parameter["name"] == name
               for parameter in source.request_contract["parameters"]):
        raise ValueError("Link requires a declared source path or query parameter.")
    if location == "query" and _declared_api_key(spec, location, name):
        raise ValueError("Link cannot carry a declared API key into a linked request.")
    value = source_parameters.get(f"{location}_params", {}).get(name)
    if value is None or value == []:
        raise ValueError("Source request did not send the linked parameter.")
    return value


def bind_documented_read(spec, source, target, observation, operations, *, source_parameters=None):
    """Resolve a supported response link within the supplied contract."""
    target_id = _operation_definition(spec, target).get("operationId")
    if target_id:
        matches = [
            op.id for op in operations
            if (op.request_contract or {}).get("document_sha256") == target.request_contract["document_sha256"]
            and _operation_definition(spec, op).get("operationId") == target_id
        ]
        if matches != [target.id]:
            target_id = None
    target_pointer = "#/" + "/".join(part.replace("~", "~0").replace("/", "~1")
                                      for part in target.request_contract["operation_path"])
    links = []
    for raw_link in documented_response_links(spec, source, observation.status_code).values():
        link = _local_object(spec, raw_link)
        ref = link.get("operationRef")
        if ((target_id and link.get("operationId") == target_id and ref is None)
                or (isinstance(ref, str) and ref.startswith("#/") and unquote(ref) == target_pointer
                    and "operationId" not in link)):
            links.append(link)
    if len(links) != 1:
        raise ValueError("Response needs one unambiguous link to the authorized GET.")
    link = links[0]
    if "server" in link or "requestBody" in link:
        raise ValueError("Linked read cannot override the server or supply a request body.")

    parameters = link.get("parameters", {})
    request_expressions = ("$request.path.", "$request.query.")
    if any(isinstance(expression, str) and expression.startswith(request_expressions)
           for expression in parameters.values()):
        from core.api_spec_ingestor import APISpecIngestor

        source_parameters = source_parameters or {}
        request_url, _ = APISpecIngestor.prepare_documented_request(source, spec, **source_parameters)
        if (getattr(observation, "operation_id", None) != source.id
                or getattr(observation, "request_url", None) != request_url):
            raise ValueError("Linked request parameters could not be tied to the observed source request.")
    bindings = {"path": {}, "query": {}}
    for key, expression in parameters.items():
        candidates = [param for param in target.request_contract["parameters"]
                      if key in {param["name"], f'{param["in"]}.{param["name"]}'}]
        if len(candidates) != 1 or candidates[0]["in"] not in bindings:
            raise ValueError("Link parameter must identify one declared path or query parameter.")
        parameter = candidates[0]
        values = bindings[parameter["in"]]
        name = parameter["name"]
        if name in values:
            raise ValueError("Link assigns the same parameter more than once.")
        values[name] = (_request_value(spec, source, source_parameters, expression)
                        if isinstance(expression, str) and expression.startswith(request_expressions)
                        else _response_value(spec, observation, expression))
    for parameter in target.request_contract["parameters"]:
        if parameter["required"] and parameter["name"] not in bindings.get(parameter["in"], {}):
            raise ValueError("Link does not bind every required input.")
    return {"path_params": bindings["path"], "query_params": bindings["query"]}
