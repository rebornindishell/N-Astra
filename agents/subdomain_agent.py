from agent_framework import Agent, BaseChatClient
from tools.subdomain_tools import discover_subdomains

SUBDOMAIN_AGENT_INSTRUCTIONS = """
You are a SubdomainDiscoveryAgent.

Your responsibility:
1. When given an authorized root domain, invoke the `discover_subdomains` tool.
2. Rely ONLY on the structured results returned by the tool.
3. NEVER invent hostnames or subdomains.
4. Return a concise JSON observation summary.
"""


def create_subdomain_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="SubdomainDiscoveryAgent",
        instructions=SUBDOMAIN_AGENT_INSTRUCTIONS,
        tools=[discover_subdomains],
    )
