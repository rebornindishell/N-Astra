import logging
from agent_framework import Agent, BaseChatClient
from tools.nuclei_tools import run_nuclei_vulnerability_scan_raw
from tools.search_tools import search_cve_advisories

logger = logging.getLogger("ai_asset_discovery.agents.vuln_agent")


def create_vuln_agent(llm_client: BaseChatClient) -> Agent:
    """
    Creates an Agent Framework Agent responsible for vulnerability scanning
    and CVE research intelligence.
    """
    return Agent(
        client=llm_client,
        name="VulnAgent",
        description="Assesses security vulnerabilities using Nuclei v3 and queries CVE threat intelligence.",
        tools=[
            run_nuclei_vulnerability_scan_raw,
            search_cve_advisories,
        ],
    )
