"""Interpret explicitly supplied document/literal SOAP contracts with local XML only."""

from dataclasses import dataclass

from lxml import etree

WSDL = "{http://schemas.xmlsoap.org/wsdl/}"
HTTP = "http://schemas.xmlsoap.org/soap/http"
SOAP11_BINDING = "{http://schemas.xmlsoap.org/wsdl/soap/}"
SOAP_BINDINGS = {
    SOAP11_BINDING: "{http://schemas.xmlsoap.org/soap/envelope/}",
    "{http://schemas.xmlsoap.org/wsdl/soap12/}": "{http://www.w3.org/2003/05/soap-envelope}",
}


@dataclass(frozen=True)
class SoapCall:
    body: str
    envelope_ns: str
    response_element: str
    headers: dict[str, str]


def _parse_xml(text):
    if not isinstance(text, str) or not text.strip() or len(text) > 1024 * 1024:
        raise ValueError("SOAP XML must be a nonempty document of at most one MiB in text.")
    parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True, remove_comments=True)
    try:
        root = etree.fromstring(text.encode("utf-8"), parser=parser)
    except (ValueError, etree.XMLSyntaxError):
        raise ValueError("SOAP XML could not be parsed.") from None
    metadata = root.getroottree().docinfo
    if metadata.doctype:
        raise ValueError("SOAP XML cannot contain a document type declaration.")
    if metadata.encoding.upper() not in {"UTF-8", "UTF8", "US-ASCII"}:
        raise ValueError("SOAP XML requires UTF-8 or ASCII text.")
    return root


def _single(nodes, reason):
    if len(nodes) != 1:
        raise ValueError(reason)
    return nodes[0]


def _qualified(element, attribute):
    lexical = element.get(attribute, "")
    prefix, separator, local = lexical.partition(":")
    namespace = element.nsmap.get(prefix if separator else None)
    if not namespace or not lexical:
        raise ValueError("WSDL reference requires a defined namespace.")
    return f"{{{namespace}}}{local if separator else prefix}"


def _payload(root, envelope_ns, *, allow_header):
    if root.tag != envelope_ns + "Envelope":
        raise ValueError("SOAP envelope version does not match the binding.")
    blocks = list(root)
    if allow_header and blocks and blocks[0].tag == envelope_ns + "Header":
        blocks = blocks[1:]
    if len(blocks) != 1 or blocks[0].tag != envelope_ns + "Body":
        raise ValueError("Expected one SOAP Body in the envelope.")
    return _single(list(blocks[0]), "SOAP Body must contain one document element.")


def prepare_soap_call(wsdl, envelope, endpoint, operation_name):
    root = _parse_xml(wsdl)
    namespace = root.get("targetNamespace")
    if root.tag != WSDL + "definitions" or not namespace or root.find(WSDL + "import") is not None:
        raise ValueError("SOAP requires a local WSDL 1.1 document with no WSDL imports.")

    def declaration(kind, source, reference):
        qualified = _qualified(source, reference)
        return _single(
            [node for node in root.findall(WSDL + kind)
             if f"{{{namespace}}}{node.get('name')}" == qualified],
            "WSDL reference does not identify one local declaration.",
        )

    matches = []
    for port in root.findall(f"{WSDL}service/{WSDL}port"):
        for binding_ns, envelope_ns in SOAP_BINDINGS.items():
            addresses = port.findall(binding_ns + "address")
            if not any(address.get("location") == endpoint for address in addresses):
                continue
            if len(addresses) != 1:
                raise ValueError("Expected one address on the matching SOAP port.")
            binding = declaration("binding", port, "binding")
            for action in binding.findall(WSDL + "operation"):
                if action.get("name") == operation_name:
                    matches.append((binding_ns, envelope_ns, binding, action))
    binding_ns, envelope_ns, binding, action = _single(matches, "WSDL must identify one matching SOAP port and operation.")
    binding_details = _single(binding.findall(binding_ns + "binding"), "Expected one SOAP binding.")
    operation_details = _single(action.findall(binding_ns + "operation"), "Expected one SOAP operation binding.")
    if binding_details.get("transport") != HTTP or operation_details.get("style", binding_details.get("style", "document")) != "document":
        raise ValueError("SOAP requires a document-style HTTP binding.")
    interface = declaration("portType", binding, "type")
    operation = _single([node for node in interface.findall(WSDL + "operation") if node.get("name") == operation_name],
                        "WSDL must identify one matching interface operation.")

    def body_element(direction):
        contract = _single(action.findall(WSDL + direction), "Expected a request-response SOAP binding.")
        metadata = _single(contract.findall(binding_ns + "body"), "Expected one SOAP body binding.")
        if metadata.get("use") != "literal" or contract.find(binding_ns + "header") is not None:
            raise ValueError("SOAP requires a literal body binding without bound headers.")
        descriptor = _single(operation.findall(WSDL + direction), "Expected a request-response SOAP operation.")
        message = declaration("message", descriptor, "message")
        parts = message.findall(WSDL + "part")
        if metadata.get("parts") is not None:
            names = metadata.get("parts").split()
            if len(names) != 1:
                raise ValueError("Expected one declared SOAP message part.")
            parts = [part for part in parts if part.get("name") in names]
        part = _single(parts, "Expected one SOAP message part.")
        return _qualified(part, "element")

    request_root = _parse_xml(envelope)
    if _payload(request_root, envelope_ns, allow_header=False).tag != body_element("input"):
        raise ValueError("SOAP request element does not match the WSDL input message.")
    required = operation_details.get("soapActionRequired", "true")
    if binding_ns != SOAP11_BINDING and required not in {"true", "false", "1", "0"}:
        raise ValueError("SOAP action requirement must be a boolean.")
    action_name = operation_details.get("soapAction")
    if (binding_ns == SOAP11_BINDING or required in {"true", "1"}) and action_name is None:
        raise ValueError("WSDL is missing the required SOAP action.")
    action_name = action_name or ""
    if any(not "!" <= char <= "~" or char in {'"', '\\'} for char in action_name):
        raise ValueError("SOAP action is not a supported URI value.")
    if binding_ns == SOAP11_BINDING:
        headers = {"content-type": "text/xml; charset=utf-8", "soapaction": f'"{action_name}"'}
    else:
        media = "application/soap+xml; charset=utf-8"
        headers = {"content-type": f'{media}; action="{action_name}"' if action_name else media}
    return SoapCall(etree.tostring(request_root, encoding="unicode"), envelope_ns, body_element("output"), headers)


def classify_soap_response(observation, call):
    try:
        media = observation.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media != call.headers["content-type"].split(";", 1)[0]:
            raise ValueError("SOAP response media type differs from the binding.")
        payload = _payload(_parse_xml(observation.body_text), call.envelope_ns, allow_header=True)
    except ValueError:
        payload = None
    if payload is not None and payload.tag == call.envelope_ns + "Fault":
        if call.envelope_ns == SOAP_BINDINGS[SOAP11_BINDING]:
            code, reason = payload.findtext("faultcode"), payload.findtext("faultstring")
        else:
            code = payload.findtext(f"{call.envelope_ns}Code/{call.envelope_ns}Value")
            reason = payload.findtext(f"{call.envelope_ns}Reason/{call.envelope_ns}Text")
        if code and code.strip() and reason and reason.strip():
            return "soap_fault", f"SOAP returned a fault with HTTP {observation.status_code}."
        return "invalid_response", "SOAP Fault did not include its required code and reason."
    if not 200 <= observation.status_code < 300:
        return "http_error", f"SOAP operation returned HTTP {observation.status_code}."
    if payload is None or payload.tag != call.response_element:
        return "invalid_response", "SOAP response did not match the WSDL output message."
    return "response_returned", "The declared SOAP response was observed. Application-level completion remains unverified."


def introspect_wsdl_operations(wsdl: str, base_url: str = "") -> list:
    """
    Introspects a WSDL 1.1 document and extracts all declared SOAP 1.1 and 1.2
    operations into canonical Operation domain models.
    """
    from core.domain.models import Operation

    root = _parse_xml(wsdl)
    namespace = root.get("targetNamespace") or ""
    if root.tag != WSDL + "definitions" or root.find(WSDL + "import") is not None:
        raise ValueError("SOAP requires a local WSDL 1.1 document with no WSDL imports.")

    def declaration(kind, source, reference):
        qualified = _qualified(source, reference)
        matches = [node for node in root.findall(WSDL + kind)
                   if f"{{{namespace}}}{node.get('name')}" == qualified or node.get('name') == qualified.split("}")[-1]]
        return _single(matches, f"WSDL reference {reference} does not identify one local {kind} declaration.")

    operations = []
    
    messages = {}
    for msg in root.findall(WSDL + "message"):
        msg_name = msg.get("name")
        part = msg.find(WSDL + "part")
        if part is not None:
            elem = part.get("element") or part.get("type") or ""
            messages[msg_name] = elem

    for service in root.findall(WSDL + "service"):
        service_name = service.get("name", "Service")
        for port in service.findall(WSDL + "port"):
            binding_node = None
            try:
                binding_node = declaration("binding", port, "binding")
            except Exception:
                continue
            
            binding_ns = None
            envelope_ns = None
            for b_ns, env_ns in SOAP_BINDINGS.items():
                if binding_node.find(b_ns + "binding") is not None or port.find(b_ns + "address") is not None:
                    binding_ns = b_ns
                    envelope_ns = env_ns
                    break
            if not binding_ns:
                continue

            address_node = port.find(binding_ns + "address")
            endpoint = address_node.get("location", "") if address_node is not None else ""
            if not endpoint and base_url:
                endpoint = base_url

            is_soap11 = (binding_ns == SOAP11_BINDING)
            soap_ver = "1.1" if is_soap11 else "1.2"

            port_type = None
            try:
                port_type = declaration("portType", binding_node, "type")
            except Exception:
                pass

            for b_op in binding_node.findall(WSDL + "operation"):
                op_name = b_op.get("name")
                soap_op = b_op.find(binding_ns + "operation")
                soap_action = soap_op.get("soapAction", "") if soap_op is not None else ""

                headers = {}
                if is_soap11:
                    headers["content-type"] = "text/xml; charset=utf-8"
                    if soap_action:
                        headers["soapaction"] = f'"{soap_action}"'
                else:
                    media = "application/soap+xml; charset=utf-8"
                    headers["content-type"] = f'{media}; action="{soap_action}"' if soap_action else media

                input_elem = ""
                output_elem = ""
                if port_type is not None:
                    for pt_op in port_type.findall(WSDL + "operation"):
                        if pt_op.get("name") == op_name:
                            inp = pt_op.find(WSDL + "input")
                            if inp is not None:
                                in_msg = inp.get("message", "").split(":")[-1]
                                input_elem = messages.get(in_msg, "")
                            outp = pt_op.find(WSDL + "output")
                            if outp is not None:
                                out_msg = outp.get("message", "").split(":")[-1]
                                output_elem = messages.get(out_msg, "")
                            break

                op_id = f"soap:{service_name}:{op_name}"
                contract = {
                    "kind": "soap",
                    "soap_version": soap_ver,
                    "service_name": service_name,
                    "operation_name": op_name,
                    "soap_action": soap_action,
                    "input_element": input_elem,
                    "output_element": output_elem,
                    "envelope_ns": envelope_ns,
                    "target_namespace": namespace,
                }

                op = Operation(
                    id=op_id,
                    method="POST",
                    url=endpoint,
                    headers=headers,
                    request_contract=contract,
                )
                operations.append(op)

    return operations


def build_soap_envelope(wsdl: str, operation_name: str, parameters: dict) -> tuple[str, dict[str, str]]:
    """
    Transforms a clean JSON parameter dictionary into a schema-compliant SOAP XML envelope.
    Returns (envelope_xml, request_headers).
    """
    root = _parse_xml(wsdl)
    namespace = root.get("targetNamespace") or "urn:service"
    
    ops = introspect_wsdl_operations(wsdl)
    target_op = next((o for o in ops if o.request_contract.get("operation_name") == operation_name), None)
    if not target_op:
        raise ValueError(f"Operation '{operation_name}' not found in WSDL.")
    
    contract = target_op.request_contract
    envelope_ns = contract.get("envelope_ns", SOAP_BINDINGS[SOAP11_BINDING])
    soap_ver = contract.get("soap_version", "1.1")
    soap_action = contract.get("soap_action", "")
    
    input_elem = contract.get("input_element", "")
    elem_tag = input_elem.split(":")[-1] if ":" in input_elem else (input_elem or f"{operation_name}Request")

    nsmap = {
        "soap": envelope_ns.strip("{}"),
        "tns": namespace,
    }
    env = etree.Element(f"{envelope_ns}Envelope", nsmap=nsmap)
    body = etree.SubElement(env, f"{envelope_ns}Body")
    
    req_node = etree.SubElement(body, f"{{{namespace}}}{elem_tag}")
    for k, v in parameters.items():
        child = etree.SubElement(req_node, k)
        child.text = str(v)

    xml_text = etree.tostring(env, encoding="utf-8", xml_declaration=True, pretty_print=True).decode("utf-8")
    
    headers = dict(target_op.headers)
    return xml_text, headers

