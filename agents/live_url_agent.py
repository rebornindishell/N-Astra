from agent_framework import Agent, BaseChatClient
from tools.http_tools import discover_live_urls

LIVE_URL_AGENT_INSTRUCTIONS = """
You are a LiveURLDiscoveryAgent.

Your responsibility:
1. Receive a list of subdomains.
2. Invoke the `discover_live_urls` tool to probe active HTTP/HTTPS services.
3. Rely ONLY on the structured results returned by ProjectDiscovery httpx.
4. NEVER invent URLs, status codes, or webservers.
5. Return a concise JSON observation summary.
"""


def create_live_url_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="LiveURLDiscoveryAgent",
        instructions=LIVE_URL_AGENT_INSTRUCTIONS,
        tools=[discover_live_urls],
    )
