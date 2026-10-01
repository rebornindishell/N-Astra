import json
import logging
import time
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional

from agent_framework import BaseChatClient
from agents.subdomain_agent import create_subdomain_agent
from agents.live_url_agent import create_live_url_agent

from tools.subdomain_tools import discover_subdomains_raw
from tools.http_tools import discover_live_urls_raw
from tools.dns_tools import discover_dns_raw
from tools.port_tools import discover_ports_raw
from tools.nuclei_tools import detect_technologies_raw
from tools.crawl_tools import crawl_endpoints_raw
from tools.tls_tools import discover_tls_raw
from tools.asn_tools import discover_asn_raw
from tools.uncover_tools import discover_uncover_raw
from tools.urlfinder_tools import discover_urls_passive_raw
from tools.wappalyzer_tools import detect_wappalyzer_raw
from tools.fuzz_tools import fuzz_paths_raw
from tools.vulnx_tools import search_vulnerabilities_raw

from models.domain import validate_domain, SubdomainDiscoveryResult
from models.asset import LiveURLResult, Asset
from models.observation import (
    SubdomainObservation,
    HTTPObservation,
    DNSObservation,
    PortObservation,
    TechnologyObservation,
    EndpointObservation,
)
from correlation.asset_correlator import AssetCorrelator
from services.inventory_store import InventoryStore
from config import config

logger = logging.getLogger("ai_asset_discovery.workflows.discovery_workflow")


class DiscoveryWorkflow:
    """
    Multi-Agent Asset Discovery Orchestrator (v2 Spec):
    Subdomain Agent -> Live URL Agent -> DNS/TLS/ASN/Port/Tech/Crawl -> AssetCorrelator -> Inventory Store
    
    Profiles:
    - passive: Subdomain + Passive DNS + TLS
    - standard: Subdomain + Live HTTP + DNS + TLS + Tech Detection
    - full: Standard + Naabu Ports + Katana Crawling + ASN Discovery
    - exposure: Full + Explicit Vulnerability Scan
    """

    def __init__(self, llm_client: BaseChatClient):
        self.client = llm_client
        self.subdomain_agent = create_subdomain_agent(llm_client)
        self.live_url_agent = create_live_url_agent(llm_client)
        self.store = InventoryStore()

    async def execute(
        self,
        root_domain: str,
        profile: str = "standard",
        proxy: Optional[str] = None,
    ) -> Tuple[SubdomainDiscoveryResult, LiveURLResult, Path]:
        clean_domain = validate_domain(root_domain)
        profile_clean = profile.lower().strip()
        run_id = f"run_{clean_domain}_{int(time.time())}"

        print(f"[+] Target: {clean_domain}")
        print(f"[+] LLM Provider: {config.llm_provider} / {config.ollama_model}")
        print(f"[+] Profile: {profile_clean}")

        correlator = AssetCorrelator(root_domain=clean_domain)

        # 1. Subdomain Discovery Stage
        print("[SUBDOMAIN] Running subfinder & uncover...")
        subdomain_res = discover_subdomains_raw(clean_domain)
        uncover_obs = discover_uncover_raw(clean_domain)
        print(f"[SUBDOMAIN] Found {subdomain_res.count} hosts via subfinder, {len(uncover_obs)} via uncover")

        subdomain_obs = [
            SubdomainObservation(
                run_id=run_id,
                source_tool="subfinder",
                target=clean_domain,
                hostname=item.hostname,
                root_domain=clean_domain,
            )
            for item in subdomain_res.subdomains
        ]
        correlator.add_subdomain_observations(subdomain_obs)
        correlator.add_subdomain_observations(uncover_obs)

        # Save raw outputs
        if subdomain_res.subdomains:
            self.store.save_raw_output(clean_domain, "subfinder", "txt", "\n".join(item.hostname for item in subdomain_res.subdomains))
        if uncover_obs:
            self.store.save_raw_output(clean_domain, "uncover", "txt", "\n".join(o.hostname for o in uncover_obs))

        hostnames = subdomain_res.get_hostnames()
        for u_obs in uncover_obs:
            if u_obs.hostname and u_obs.hostname not in hostnames:
                hostnames.append(u_obs.hostname)

        if clean_domain not in hostnames:
            hostnames.insert(0, clean_domain)

        # 2. Passive Archive Endpoints (urlfinder)
        urlfinder_obs = discover_urls_passive_raw(clean_domain)
        if urlfinder_obs:
            correlator.add_endpoint_observations(urlfinder_obs)
            self.store.save_raw_output(clean_domain, "urlfinder", "txt", "\n".join(o.url for o in urlfinder_obs))
            print(f"[ARCHIVE] Collected {len(urlfinder_obs)} passive URLs via urlfinder")

            from urllib.parse import urlparse
            for o in urlfinder_obs:
                try:
                    parsed_h = urlparse(o.url).netloc.split(":")[0]
                    if parsed_h and clean_domain in parsed_h and parsed_h not in hostnames:
                        hostnames.append(parsed_h)
                except Exception:
                    continue

        # 3. DNS Intelligence Stage (DNS-First Filtering)
        resolved_hostnames: List[str] = [clean_domain]
        if profile_clean in ("passive", "standard", "full", "exposure") and hostnames:
            print(f"[DNS] Resolving {len(hostnames)} hosts with dnsx...")
            dns_obs = discover_dns_raw(hostnames[:2000], root_domain=clean_domain, proxy=proxy)
            correlator.add_dns_observations(dns_obs)
            if dns_obs:
                self.store.save_raw_output(clean_domain, "dnsx", "jsonl", json.dumps([o.model_dump() for o in dns_obs], indent=2))
                resolved_hosts_from_dns = set(o.hostname for o in dns_obs if o.hostname)
                for rh in resolved_hosts_from_dns:
                    if rh and rh not in resolved_hostnames:
                        resolved_hostnames.append(rh)
            print(f"[DNS] Resolved {len(resolved_hostnames)} active DNS hosts")

        # 4. TLS Certificate Stage
        if profile_clean in ("passive", "standard", "full", "exposure") and resolved_hostnames:
            print("[TLS] Collecting certificate intelligence...")
            tls_obs = discover_tls_raw(resolved_hostnames[:20])
            for cert in tls_obs:
                asset = correlator.get_or_create_asset(cert.hostname)
                cert_dict = {"cn": cert.subject_cn, "sans": cert.san_domains, "issuer": cert.issuer}
                if cert_dict not in asset.certificates:
                    asset.certificates.append(cert_dict)
                if cert.source_tool not in asset.sources:
                    asset.sources.append(cert.source_tool)
            if tls_obs:
                self.store.save_raw_output(clean_domain, "tlsx", "jsonl", json.dumps([o.model_dump() for o in tls_obs], indent=2))

        # 5. Live HTTP Discovery Stage (standard, full, exposure)
        live_res = LiveURLResult(root_domain=clean_domain)
        if profile_clean in ("standard", "full", "exposure") and resolved_hostnames:
            print(f"[HTTP] Probing {len(resolved_hostnames)} DNS-resolved hosts...")
            live_res = discover_live_urls_raw(
                subdomains=resolved_hostnames,
                root_domain=clean_domain,
                scan_id=run_id,
            )
            print(f"[HTTP] Found {live_res.total_live_assets} live services")

            http_obs = [
                HTTPObservation(
                    run_id=run_id,
                    source_tool="httpx",
                    target=asset.hostname,
                    url=asset.url,
                    host=asset.hostname,
                    scheme=asset.scheme,
                    port=asset.port,
                    status_code=asset.status_code,
                    title=asset.title,
                    webserver=asset.webserver,
                    content_type=asset.content_type,
                    ip_addresses=asset.ips,
                    technologies=asset.technologies,
                )
                for asset in live_res.assets
            ]
            correlator.add_http_observations(http_obs)
            if live_res.assets:
                self.store.save_raw_output(clean_domain, "httpx", "jsonl", json.dumps([a.model_dump() for a in live_res.assets], indent=2))

        live_urls = [asset.url for asset in live_res.assets if asset.url]

        # 6. Technology Detection Stage (standard, full, exposure)
        if profile_clean in ("standard", "full", "exposure") and resolved_hostnames:
            print(f"[TECH] Discovering technology signatures with nuclei & wappalyzergo across {len(resolved_hostnames)} subdomains...")
            tech_res = detect_technologies_raw(target_urls=resolved_hostnames[:100], root_domain=clean_domain, proxy=proxy)
            wapp_obs = detect_wappalyzer_raw(live_urls[:15] if live_urls else [f"https://{h}" for h in resolved_hostnames[:15]])
            print(f"[TECH] Discovered {len(tech_res.technologies)} via nuclei, {len(wapp_obs)} via wappalyzergo")

            tech_obs = [
                TechnologyObservation(
                    run_id=run_id,
                    source_tool="nuclei",
                    target=item.target_url,
                    name=item.name,
                    target_url=item.target_url,
                    template_id=item.template_id,
                    matcher_name=item.matcher_name,
                )
                for item in tech_res.technologies
            ]
            correlator.add_technology_observations(tech_obs)
            correlator.add_technology_observations(wapp_obs)

            # Always save raw outputs to output/<domain>/raw/
            self.store.save_raw_output(
                clean_domain,
                "nuclei",
                "jsonl",
                json.dumps([t.model_dump() for t in tech_res.technologies], indent=2) if tech_res.technologies else "[]"
            )
            if wapp_obs:
                self.store.save_raw_output(clean_domain, "wappalyzergo", "txt", "\n".join(f"{o.target}: {o.name}" for o in wapp_obs))

        # 7. Port Discovery Stage (full, exposure)
        if profile_clean in ("full", "exposure") and hostnames:
            print("[PORT] Discovering exposed services with naabu...")
            port_res = discover_ports_raw(hosts=hostnames[:50], root_domain=clean_domain, proxy=proxy)
            print(f"[PORT] Discovered {len(port_res.open_ports)} open ports")

            port_obs = [
                PortObservation(
                    run_id=run_id,
                    source_tool="naabu",
                    target=p.host or p.ip,
                    ip=p.ip,
                    port=p.port,
                    protocol=p.protocol,
                    host=p.host,
                )
                for p in port_res.open_ports
            ]
            correlator.add_port_observations(port_obs)
            if port_res.open_ports:
                self.store.save_raw_output(clean_domain, "naabu", "jsonl", json.dumps([p.model_dump() for p in port_res.open_ports], indent=2))

        # 8. Web Crawling & Path Fuzzing Stage (full, exposure)
        if profile_clean in ("full", "exposure") and live_urls:
            print("[CRAWL] Discovering endpoints with katana & curated path prober...")
            crawl_res = crawl_endpoints_raw(urls=live_urls[:10], depth=2, root_domain=clean_domain, proxy=proxy)
            fuzz_obs = fuzz_paths_raw(target_urls=live_urls[:10], root_domain=clean_domain, proxy=proxy)
            print(f"[CRAWL] Discovered {len(crawl_res.endpoints)} via katana, {len(fuzz_obs)} via path prober")

            endpoint_obs = [
                EndpointObservation(
                    run_id=run_id,
                    source_tool="katana",
                    target=ep.source_url,
                    url=ep.url,
                    source_url=ep.source_url,
                    method=ep.method,
                    status_code=ep.status_code,
                )
                for ep in crawl_res.endpoints
            ]
            correlator.add_endpoint_observations(endpoint_obs)
            correlator.add_endpoint_observations(fuzz_obs)

            if crawl_res.endpoints:
                self.store.save_raw_output(clean_domain, "katana", "jsonl", json.dumps([e.model_dump() for e in crawl_res.endpoints], indent=2))
            if fuzz_obs:
                self.store.save_raw_output(clean_domain, "path_prober", "txt", "\n".join(o.url for o in fuzz_obs))

        # 9. ASN & IP Intelligence Stage (full, exposure)
        if profile_clean in ("full", "exposure"):
            all_ips = set()
            for asset in correlator.get_canonical_assets():
                all_ips.update(asset.ips)
            if all_ips:
                print("[ASN] Enriching IP ownership & ASN metadata...")
                asn_obs = discover_asn_raw(list(all_ips))
                for obs in asn_obs:
                    for asset in correlator.get_canonical_assets():
                        if obs.ip in asset.ips and obs.org:
                            asset.asn = obs.org

        # 10. Passive Vulnerability Search Stage (vulnx)
        if profile_clean in ("standard", "full", "exposure"):
            all_tech_queries = []
            for asset in correlator.get_canonical_assets():
                all_tech_queries.extend(asset.technologies)
                if asset.webserver:
                    all_tech_queries.append(asset.webserver)
            if all_tech_queries:
                print("[VULN] Searching passive CVE database via vulnx...")
                vulns = search_vulnerabilities_raw(list(set(all_tech_queries)), proxy=proxy)
                if vulns:
                    print(f"[VULN] Matched {len(vulns)} CVE records for identified tech stack")
                    self.store.save_raw_output(clean_domain, "vulnx", "jsonl", json.dumps(vulns, indent=2))
                    for v in vulns:
                        q_clean = v["query"].lower().split("/")[0].strip()
                        for asset in correlator.get_canonical_assets():
                            asset_techs = [t.lower() for t in asset.technologies]
                            asset_server = (asset.webserver or "").lower()
                            if any(q_clean in t for t in asset_techs) or (q_clean in asset_server) or (asset_server and q_clean in asset_server):
                                if v not in asset.vulnerabilities:
                                    asset.vulnerabilities.append(v)

        # 9. Deterministic Correlation & Asset Graph Finalization
        print("[CORRELATION] Building canonical asset relationships...")
        canonical_assets = correlator.get_canonical_assets()
        live_res.assets = canonical_assets
        live_res.total_live_assets = len(canonical_assets)

        # 10. Save Inventory
        output_file = self.store.save_inventory(
            root_domain=clean_domain,
            live_result=live_res,
            subdomains_count=subdomain_res.count,
        )
        print(f"[INVENTORY] {len(canonical_assets)} canonical assets stored at {output_file}")

        domain_dir = output_file.parent

        # 11. Compute Change Detection Diff
        try:
            from services.change_detector import ChangeDetector
            current_dict_assets = [a.model_dump() for a in canonical_assets]
            diff = ChangeDetector.compute_diff(domain_dir, current_dict_assets)
            if diff and (diff.new_hostnames or diff.removed_hostnames or diff.new_open_ports):
                print(f"[DIFF] Change detected! New hostnames: {len(diff.new_hostnames)}, Removed: {len(diff.removed_hostnames)}")
        except Exception as exc:
            logger.warning(f"Could not compute scan diff: {exc}")

        # 12. Generate HTML Report Dashboard
        try:
            from services.html_reporter import HTMLReporter
            report_path = HTMLReporter.generate_report(domain_dir, clean_domain)
            print(f"[REPORT] Interactive HTML report generated at {report_path}")
        except Exception as exc:
            logger.warning(f"Could not generate HTML report: {exc}")

        return subdomain_res, live_res, output_file
