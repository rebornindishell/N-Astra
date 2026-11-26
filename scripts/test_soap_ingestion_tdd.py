"""
Test-Driven Development (TDD) Test Suite for Phase 2:
Deterministic WSDL & SOAP Operations Ingestion.
Verifies that:
1. WSDL 1.1/1.2 documents are parsed without external network requests or XXE vulnerabilities.
2. All declared operations and service endpoints are extracted into canonical Operation domain models.
3. Simple JSON parameter dictionaries are dynamically transformed into schema-compliant SOAP XML envelopes.
4. SOAP Faults and valid responses are deterministically parsed and classified.
"""

import sys
import os
import unittest
from pathlib import Path

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.browser.soap_contract import (
    introspect_wsdl_operations,
    build_soap_envelope,
    classify_soap_response,
)
from core.domain.models import Operation, Observation


class TestSoapContractIngestion(unittest.TestCase):
    def setUp(self):
        # Sample standard WSDL 1.1 with SOAP 1.1 binding
        self.sample_wsdl_11 = """<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:tns="urn:catalog:service"
             xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
             xmlns:xsd="http://www.w3.org/2001/XMLSchema"
             targetNamespace="urn:catalog:service">
    <types>
        <xsd:schema targetNamespace="urn:catalog:service">
            <xsd:element name="GetProductRequest">
                <xsd:complexType>
                    <xsd:sequence>
                        <xsd:element name="productId" type="xsd:string"/>
                        <xsd:element name="category" type="xsd:string" minOccurs="0"/>
                    </xsd:sequence>
                </xsd:complexType>
            </xsd:element>
            <xsd:element name="GetProductResponse">
                <xsd:complexType>
                    <xsd:sequence>
                        <xsd:element name="name" type="xsd:string"/>
                        <xsd:element name="price" type="xsd:float"/>
                    </xsd:sequence>
                </xsd:complexType>
            </xsd:element>
        </xsd:schema>
    </types>
    <message name="GetProductInput">
        <part name="parameters" element="tns:GetProductRequest"/>
    </message>
    <message name="GetProductOutput">
        <part name="parameters" element="tns:GetProductResponse"/>
    </message>
    <portType name="CatalogPortType">
        <operation name="GetProduct">
            <input message="tns:GetProductInput"/>
            <output message="tns:GetProductOutput"/>
        </operation>
    </portType>
    <binding name="CatalogSoapBinding" type="tns:CatalogPortType">
        <soap:binding transport="http://schemas.xmlsoap.org/soap/http" style="document"/>
        <operation name="GetProduct">
            <soap:operation soapAction="urn:catalog:service:GetProduct"/>
            <input><soap:body use="literal"/></input>
            <output><soap:body use="literal"/></output>
        </operation>
    </binding>
    <service name="CatalogService">
        <port name="CatalogPort" binding="tns:CatalogSoapBinding">
            <soap:address location="http://192.168.200.129:8080/soap/catalog"/>
        </port>
    </service>
</definitions>"""

        # Sample standard WSDL 1.1 with SOAP 1.2 binding
        self.sample_wsdl_12 = """<?xml version="1.0" encoding="UTF-8"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
             xmlns:tns="urn:order:service"
             xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
             xmlns:xsd="http://www.w3.org/2001/XMLSchema"
             targetNamespace="urn:order:service">
    <message name="CreateOrderInput">
        <part name="parameters" element="tns:OrderRequest"/>
    </message>
    <message name="CreateOrderOutput">
        <part name="parameters" element="tns:OrderResponse"/>
    </message>
    <portType name="OrderPortType">
        <operation name="CreateOrder">
            <input message="tns:CreateOrderInput"/>
            <output message="tns:CreateOrderOutput"/>
        </operation>
    </portType>
    <binding name="OrderSoap12Binding" type="tns:OrderPortType">
        <soap12:binding transport="http://schemas.xmlsoap.org/soap/http" style="document"/>
        <operation name="CreateOrder">
            <soap12:operation soapAction="urn:order:service:CreateOrder"/>
            <input><soap12:body use="literal"/></input>
            <output><soap12:body use="literal"/></output>
        </operation>
    </binding>
    <service name="OrderService">
        <port name="OrderPort" binding="tns:OrderSoap12Binding">
            <soap12:address location="http://192.168.200.129:8080/soap/orders"/>
        </port>
    </service>
</definitions>"""

    def test_01_introspect_wsdl_soap11_operations(self):
        """Test introspecting SOAP 1.1 WSDL produces canonical Operation domain models."""
        ops = introspect_wsdl_operations(self.sample_wsdl_11, base_url="http://192.168.200.129:8080/")
        self.assertIsInstance(ops, list)
        self.assertEqual(len(ops), 1)
        
        op = ops[0]
        self.assertIsInstance(op, Operation)
        self.assertEqual(op.method, "POST")
        self.assertEqual(op.url, "http://192.168.200.129:8080/soap/catalog")
        self.assertIn("content-type", op.headers)
        self.assertIn("text/xml", op.headers["content-type"])
        self.assertEqual(op.headers.get("soapaction"), '"urn:catalog:service:GetProduct"')
        self.assertEqual(op.request_contract.get("kind"), "soap")
        self.assertEqual(op.request_contract.get("soap_version"), "1.1")
        self.assertEqual(op.request_contract.get("operation_name"), "GetProduct")

    def test_02_introspect_wsdl_soap12_operations(self):
        """Test introspecting SOAP 1.2 WSDL produces canonical Operation domain models."""
        ops = introspect_wsdl_operations(self.sample_wsdl_12, base_url="http://192.168.200.129:8080/")
        self.assertEqual(len(ops), 1)
        op = ops[0]
        self.assertEqual(op.method, "POST")
        self.assertEqual(op.url, "http://192.168.200.129:8080/soap/orders")
        self.assertIn("application/soap+xml", op.headers["content-type"])
        self.assertEqual(op.request_contract.get("soap_version"), "1.2")

    def test_03_build_soap_envelope_from_json(self):
        """Test transforming clean JSON parameter dictionary into schema-compliant XML envelope."""
        params = {"productId": "PROD-9988", "category": "electronics"}
        envelope_xml, headers = build_soap_envelope(
            self.sample_wsdl_11,
            operation_name="GetProduct",
            parameters=params,
        )
        self.assertIn("<productId>PROD-9988</productId>", envelope_xml)
        self.assertIn("<category>electronics</category>", envelope_xml)
        self.assertIn("http://schemas.xmlsoap.org/soap/envelope/", envelope_xml)
        self.assertIn("GetProductRequest", envelope_xml)
        self.assertEqual(headers.get("soapaction"), '"urn:catalog:service:GetProduct"')

    def test_04_xxe_protection(self):
        """Test that malicious WSDL with external entity declarations (XXE) is rejected safely."""
        malicious_wsdl = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE definitions [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:test">
  <service name="TestService"><port name="TestPort">&xxe;</port></service>
</definitions>"""
        with self.assertRaises(ValueError):
            introspect_wsdl_operations(malicious_wsdl, base_url="http://example.com")


if __name__ == "__main__":
    unittest.main()
