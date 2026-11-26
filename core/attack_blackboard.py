import logging
import time
from typing import Dict, List, Any, Optional, Set
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.attack_blackboard")


class DiscoveredService(BaseModel):
    host: str
    port: int
    protocol: str = "tcp"
    service_name: str = "unknown"
    banner: str = ""
    tls: bool = False
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TargetEndpoint(BaseModel):
    url: str
    method: str = "GET"
    parameters: List[str] = Field(default_factory=list)
    param_types: Dict[str, str] = Field(default_factory=dict)  # param_name -> "id", "text", "file", "cmd"
    source_tool: str = "katana"  # "katana", "ffuf", "arjun", "vespasian", "browser"
    headers: Dict[str, str] = Field(default_factory=dict)
    body: Optional[str] = None
    form_action: Optional[str] = None


class VerifiedFinding(BaseModel):
    title: str
    severity: str  # "critical", "high", "medium", "low", "info"
    tool: str
    target: str
    parameter: Optional[str] = None
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    description: str = ""
    remediation: str = ""
    request_evidence: str = ""
    response_evidence: str = ""
    raw: Dict[str, Any] = Field(default_factory=dict)
    timestamp: float = Field(default_factory=time.time)


class AttackBlackboard:
    """
    High-performance Central Attack Blackboard for the Two-Stage Security Assembly Line.
    Coordinates State between:
      - Stage 1: Perimeter Recon (Subfinder, Naabu, Httpx, Tlsx)
      - Stage 2 Track A: Infrastructure Vulnerability Assessment (Targeted Nuclei on non-web ports)
      - Stage 2 Track B: Web & API DAST (Playwright, Katana, ffuf, Arjun, Vespasian, SQLMap, Dalfox, Direct DAST, Nuclei DAST, Burp)
      - Stage 3: Attack Path Chaining & Reporting
    """

    def __init__(self, target_host: str, target_url: Optional[str] = None):
        self.target_host = target_host
        self.target_url = target_url or f"http://{target_host}"
        self.target_ip: Optional[str] = None
        self.start_time: float = time.time()

        # Stage 1 Outputs
        self.subdomains: Set[str] = set()
        self.services: Dict[int, DiscoveredService] = {}  # port -> DiscoveredService
        self.technologies: List[Dict[str, Any]] = []
        self.tls_findings: List[Dict[str, Any]] = []
        self.live_urls: List[str] = []

        # Stage 2 Track B (Application Recon) Outputs
        self.endpoints: Dict[str, TargetEndpoint] = {}  # url -> TargetEndpoint
        self.mined_parameters: Dict[str, List[str]] = {}  # url -> list of param names
        self.forms: List[Dict[str, Any]] = []
        self.openapi_spec: Optional[Dict[str, Any]] = None
        self.active_cookies: Dict[str, str] = {}
        self.active_headers: Dict[str, str] = {}

        # Aggregated Verified Findings
        self.findings: List[VerifiedFinding] = []

    def record_service(self, port: int, service_name: str = "unknown", banner: str = "", tls: bool = False, metadata: Optional[Dict[str, Any]] = None):
        self.services[port] = DiscoveredService(
            host=self.target_host,
            port=port,
            service_name=service_name,
            banner=banner,
            tls=tls,
            metadata=metadata or {},
        )
        logger.info(f"[BLACKBOARD] Service on port {port} registered: {service_name} (banner={banner[:40] if banner else ''})")

    def record_endpoint(self, url: str, method: str = "GET", params: Optional[List[str]] = None, source: str = "crawler", body: Optional[str] = None):
        if url not in self.endpoints:
            self.endpoints[url] = TargetEndpoint(
                url=url,
                method=method.upper(),
                parameters=params or [],
                source_tool=source,
                body=body,
            )
        else:
            # Merge parameters
            existing = set(self.endpoints[url].parameters)
            if params:
                for p in params:
                    if p not in existing:
                        self.endpoints[url].parameters.append(p)
                        existing.add(p)

    def record_finding(
        self,
        title: str,
        severity: str,
        tool: str,
        target: str,
        parameter: Optional[str] = None,
        cve_id: Optional[str] = None,
        cwe_id: Optional[str] = None,
        description: str = "",
        remediation: str = "",
        request_evidence: str = "",
        response_evidence: str = "",
        raw: Optional[Dict[str, Any]] = None,
    ) -> VerifiedFinding:
        finding = VerifiedFinding(
            title=title,
            severity=severity.lower(),
            tool=tool,
            target=target,
            parameter=parameter,
            cve_id=cve_id,
            cwe_id=cwe_id,
            description=description,
            remediation=remediation,
            request_evidence=request_evidence,
            response_evidence=response_evidence,
            raw=raw or {},
        )
        self.findings.append(finding)
        logger.info(f"[BLACKBOARD] Verified finding [{severity.upper()}] {title} on {target} via {tool}")
        return finding

    def get_infrastructure_targets(self) -> List[Dict[str, Any]]:
        """
        Returns non-web services discovered during Stage 1 for Track A vulnerability assessment.
        Identifies web services dynamically via protocol banners rather than static port lists.
        """
        targets = []
        for port, svc in self.services.items():
            s_name = (svc.service_name or "").lower()
            b_low = (svc.banner or "").lower()
            is_web = s_name in ("http", "https") or any(k in b_low for k in ("http", "html", "apache", "nginx", "iis", "caddy", "lighttpd"))
            if not is_web:
                targets.append({
                    "host": svc.host,
                    "port": port,
                    "service": svc.service_name,
                    "banner": svc.banner,
                    "target_str": f"{svc.host}:{port}",
                })
        return targets

    def get_parameter_targets_by_type(self) -> Dict[str, List[Dict[str, Any]]]:
        """
        Classifies discovered wire parameters neutrally by wire location and data shape.
        Handles query scalars, path parameters (/id/1, /user/1), request body fields (JSON/Form),
        and headers across all HTTP methods (GET, POST, PUT, PATCH, DELETE).
        """
        queues: Dict[str, List[Dict[str, Any]]] = {
            "query_scalars": [],
            "path_parameters": [],
            "body_fields": [],
            "headers": [],
            "general": [],
        }

        for url, ep in self.endpoints.items():
            parsed = urllib.parse.urlparse(ep.url)
            query_dict = dict(urllib.parse.parse_qsl(parsed.query))
            path_segments = [s for s in parsed.path.strip("/").split("/") if s]

            # Detect RESTful path parameters (/id/1, /user/1, /orders/102)
            for idx, seg in enumerate(path_segments):
                if seg.isdigit() or re.match(r'^[0-9a-fA-F-]{8,}$', seg):
                    param_name = path_segments[idx - 1] if idx > 0 else f"path_param_{idx}"
                    queues["path_parameters"].append({
                        "url": ep.url,
                        "method": ep.method,
                        "param": param_name,
                        "param_value": seg,
                        "param_location": "path",
                        "body": ep.body,
                        "headers": ep.headers,
                    })

            for param in ep.parameters:
                target_entry = {
                    "url": ep.url,
                    "method": ep.method,
                    "param": param,
                    "body": ep.body,
                    "headers": ep.headers,
                }
                if param in query_dict:
                    queues["query_scalars"].append(target_entry)
                elif ep.body and (param in str(ep.body) or ep.method in ("POST", "PUT", "PATCH")):
                    queues["body_fields"].append(target_entry)
                elif ep.headers and param in ep.headers:
                    queues["headers"].append(target_entry)
                elif any(param == seg or (idx > 0 and path_segments[idx - 1] == param) for idx, seg in enumerate(path_segments)):
                    queues["path_parameters"].append(target_entry)
                else:
                    queues["general"].append(target_entry)

        return queues

    def export_summary(self) -> Dict[str, Any]:
        return {
            "target_host": self.target_host,
            "target_url": self.target_url,
            "duration_seconds": round(time.time() - self.start_time, 2),
            "services_count": len(self.services),
            "endpoints_count": len(self.endpoints),
            "findings_count": len(self.findings),
            "findings_by_severity": {
                "critical": len([f for f in self.findings if f.severity == "critical"]),
                "high": len([f for f in self.findings if f.severity == "high"]),
                "medium": len([f for f in self.findings if f.severity == "medium"]),
                "low": len([f for f in self.findings if f.severity == "low"]),
                "info": len([f for f in self.findings if f.severity == "info"]),
            }
        }
