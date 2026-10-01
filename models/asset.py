from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


def current_iso_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


class Asset(BaseModel):
    asset_id: str
    root_domain: str
    hostname: str
    dns: List[Dict[str, str]] = Field(default_factory=list)  # e.g. [{"type": "A", "value": "1.2.3.4"}]
    ips: List[str] = Field(default_factory=list)
    ports: List[int] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)
    certificates: List[Dict[str, Any]] = Field(default_factory=list)
    asn: Optional[str] = None
    cdn: Optional[str] = None
    waf: Optional[str] = None
    cloud: Optional[str] = None
    endpoints: List[str] = Field(default_factory=list)
    vulnerabilities: List[Dict[str, Any]] = Field(default_factory=list)
    sources: List[str] = Field(default_factory=list)
    first_seen: str = Field(default_factory=current_iso_timestamp)
    last_seen: str = Field(default_factory=current_iso_timestamp)
    status: str = "active"

    # HTTP specific optional attributes
    scheme: str = "https"
    port: Optional[int] = None
    status_code: Optional[int] = None
    title: Optional[str] = None
    webserver: Optional[str] = None
    content_type: Optional[str] = None
    response_time: Optional[str] = None
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)

    # Convenience properties
    @property
    def scan_id(self) -> str:
        return self.asset_id

    @property
    def ip_addresses(self) -> List[str]:
        return self.ips

    @property
    def open_ports(self) -> List[int]:
        return self.ports

    @property
    def discovered_endpoints(self) -> List[str]:
        return self.endpoints

    @property
    def source_tools(self) -> List[str]:
        return self.sources

    @property
    def url(self) -> str:
        return self.urls[0] if self.urls else f"https://{self.hostname}"


class LiveURLResult(BaseModel):
    root_domain: str
    total_subdomains_scanned: int = 0
    total_live_assets: int = 0
    assets: List[Asset] = Field(default_factory=list)
    duration_seconds: float = 0.0
    error: Optional[str] = None
