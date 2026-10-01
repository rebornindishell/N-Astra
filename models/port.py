from typing import List, Optional
from pydantic import BaseModel, Field


class PortItem(BaseModel):
    ip: str
    port: int
    protocol: str = "tcp"
    host: Optional[str] = None


class PortScanResult(BaseModel):
    root_domain: str
    total_hosts_scanned: int = 0
    open_ports: List[PortItem] = Field(default_factory=list)
    duration_seconds: float = 0.0
    error: Optional[str] = None
