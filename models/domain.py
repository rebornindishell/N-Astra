import re
from typing import List, Optional
from pydantic import BaseModel, Field


def validate_domain(domain: str) -> str:
    """
    Validate and normalize a target root domain, hostname, or IP address.
    Supports FQDNs, localhost, internal hostnames, and IPv4 addresses.
    """
    if not domain or not isinstance(domain, str):
        raise ValueError("Domain must be a non-empty string.")

    cleaned = domain.strip().lower()

    # Strip scheme if passed
    if cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("https://"):
        cleaned = cleaned[8:]

    # Remove trailing paths or slashes, and strip port
    cleaned = cleaned.split("/")[0].split(":")[0]

    if cleaned in ("localhost", "127.0.0.1"):
        return cleaned

    # Check IPv4 address
    ip_regex = r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    if re.match(ip_regex, cleaned):
        return cleaned

    # Standard FQDN domain validation
    domain_regex = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9-]{2,}$"
    if re.match(domain_regex, cleaned):
        return cleaned

    # Single-word local hostname fallback (e.g. intranet, devhost)
    if re.match(r"^[a-zA-Z0-9_\-]+$", cleaned):
        return cleaned

    raise ValueError(f"Invalid target domain or IP format: '{domain}'")


class SubdomainItem(BaseModel):
    hostname: str
    source: str = "subfinder"


class SubdomainDiscoveryResult(BaseModel):
    root_domain: str
    subdomains: List[SubdomainItem] = Field(default_factory=list)
    count: int = 0
    tool: str = "subfinder"
    duration_seconds: float = 0.0
    exit_code: int = 0
    error: Optional[str] = None

    def get_hostnames(self) -> List[str]:
        return [item.hostname for item in self.subdomains]
