import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


def current_iso_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


class BaseObservation(BaseModel):
    run_id: str = Field(default_factory=lambda: f"run_{int(time.time())}")
    source_tool: str
    timestamp: str = Field(default_factory=current_iso_timestamp)
    target: str


class SubdomainObservation(BaseObservation):
    hostname: str
    root_domain: str


class HTTPObservation(BaseObservation):
    url: str
    host: str
    scheme: str = "https"
    port: Optional[int] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    webserver: Optional[str] = None
    content_type: Optional[str] = None
    response_time: Optional[str] = None
    ip_addresses: List[str] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)
    redirect_url: Optional[str] = None
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)


class DNSObservation(BaseObservation):
    hostname: str
    record_type: str  # A, AAAA, CNAME, MX, TXT, NS
    value: str


class PortObservation(BaseObservation):
    ip: str
    port: int
    protocol: str = "tcp"
    host: Optional[str] = None


class EndpointObservation(BaseObservation):
    url: str
    source_url: str
    method: str = "GET"
    status_code: Optional[int] = None


class TechnologyObservation(BaseObservation):
    name: str
    target_url: str
    template_id: Optional[str] = None
    matcher_name: Optional[str] = None
