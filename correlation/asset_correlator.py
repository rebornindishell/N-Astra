import logging
from typing import Dict, List, Optional, Any
from models.asset import Asset
from models.observation import (
    SubdomainObservation,
    HTTPObservation,
    DNSObservation,
    PortObservation,
    EndpointObservation,
    TechnologyObservation,
)

logger = logging.getLogger("ai_asset_discovery.correlation.asset_correlator")


class AssetCorrelator:
    """
    Deterministic asset correlator.
    Merges tool observations into canonical Asset instances.
    Primary matching by hostname and root_domain.
    """

    def __init__(self, root_domain: str):
        self.root_domain = root_domain
        self._assets_by_hostname: Dict[str, Asset] = {}

    def get_or_create_asset(self, hostname: str) -> Asset:
        clean_host = hostname.strip().lower()
        if clean_host not in self._assets_by_hostname:
            asset_id = f"asset_{self.root_domain}_{clean_host}"
            self._assets_by_hostname[clean_host] = Asset(
                asset_id=asset_id,
                root_domain=self.root_domain,
                hostname=clean_host,
            )
        return self._assets_by_hostname[clean_host]

    def add_subdomain_observations(self, obs_list: List[SubdomainObservation]):
        for obs in obs_list:
            asset = self.get_or_create_asset(obs.hostname)
            if obs.source_tool not in asset.sources:
                asset.sources.append(obs.source_tool)

    def add_http_observations(self, obs_list: List[HTTPObservation]):
        for obs in obs_list:
            asset = self.get_or_create_asset(obs.host)
            if obs.url and obs.url not in asset.urls:
                asset.urls.append(obs.url)
            if obs.scheme:
                asset.scheme = obs.scheme
            if obs.status_code:
                asset.status_code = obs.status_code
            if obs.title:
                asset.title = obs.title
            if obs.webserver:
                asset.webserver = obs.webserver
            if obs.content_type:
                asset.content_type = obs.content_type
            if obs.response_time:
                asset.response_time = obs.response_time
            for ip in obs.ip_addresses:
                if ip and ip not in asset.ips:
                    asset.ips.append(ip)
            for tech in obs.technologies:
                if tech and tech not in asset.technologies:
                    asset.technologies.append(tech)
            if obs.port and obs.port not in asset.ports:
                asset.ports.append(obs.port)
            if obs.webserver and obs.webserver not in asset.technologies:
                asset.technologies.append(obs.webserver)
            if obs.source_tool not in asset.sources:
                asset.sources.append(obs.source_tool)
            asset.status = "active"

    def add_dns_observations(self, obs_list: List[DNSObservation]):
        for obs in obs_list:
            asset = self.get_or_create_asset(obs.hostname)
            dns_entry = {"type": obs.record_type, "value": obs.value}
            if dns_entry not in asset.dns:
                asset.dns.append(dns_entry)
            if obs.record_type in ("A", "AAAA") and obs.value not in asset.ips:
                asset.ips.append(obs.value)
            if obs.source_tool not in asset.sources:
                asset.sources.append(obs.source_tool)

    def add_port_observations(self, obs_list: Any):
        if hasattr(obs_list, "open_ports"):
            obs_list = obs_list.open_ports
        if not obs_list:
            return
        for obs in obs_list:
            if isinstance(obs, tuple):
                host_key = obs[0] if len(obs) > 0 else self.root_domain
                port = obs[1] if len(obs) > 1 else 80
                asset = self.get_or_create_asset(str(host_key))
                if port not in asset.ports:
                    asset.ports.append(port)
                continue
            elif isinstance(obs, dict):
                host_key = obs.get("host") or obs.get("ip") or self.root_domain
                port = obs.get("port", 80)
                asset = self.get_or_create_asset(str(host_key))
                if port not in asset.ports:
                    asset.ports.append(port)
                continue
            host_key = getattr(obs, "host", None) or getattr(obs, "ip", None) or self.root_domain
            port = getattr(obs, "port", 80)
            asset = self.get_or_create_asset(str(host_key))
            if port not in asset.ports:
                asset.ports.append(port)
            ip_val = getattr(obs, "ip", None)
            if ip_val and ip_val not in asset.ips:
                asset.ips.append(ip_val)
            source_tool = getattr(obs, "source_tool", "naabu")
            if source_tool not in asset.sources:
                asset.sources.append(source_tool)

    def add_technology_observations(self, obs_list: List[TechnologyObservation]):
        for obs in obs_list:
            # Match target URL to host
            matched_host = self.root_domain
            if "://" in obs.target_url:
                host_part = obs.target_url.split("://")[1].split("/")[0].split(":")[0]
                matched_host = host_part
            
            asset = self.get_or_create_asset(matched_host)
            if obs.name and obs.name not in asset.technologies:
                asset.technologies.append(obs.name)
            if obs.source_tool not in asset.sources:
                asset.sources.append(obs.source_tool)

    def add_endpoint_observations(self, obs_list: List[EndpointObservation]):
        for obs in obs_list:
            matched_host = self.root_domain
            if "://" in obs.source_url:
                host_part = obs.source_url.split("://")[1].split("/")[0].split(":")[0]
                matched_host = host_part

            asset = self.get_or_create_asset(matched_host)
            if obs.url and obs.url not in asset.endpoints:
                asset.endpoints.append(obs.url)
            if obs.source_tool not in asset.sources:
                asset.sources.append(obs.source_tool)

    def get_canonical_assets(self) -> List[Asset]:
        return list(self._assets_by_hostname.values())

    def finalize(self) -> List[Asset]:
        return self.get_canonical_assets()
