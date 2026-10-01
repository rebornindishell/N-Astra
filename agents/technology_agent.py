from agent_framework import Agent, BaseChatClient
from tools.nuclei_tool import detect_technologies

TECH_AGENT_INSTRUCTIONS = """
You are a Technology Fingerprinting Agent.

Your responsibility:
1. Receive target HTTP/HTTPS URLs.
2. Invoke the `detect_technologies` tool to identify web technologies, frameworks, and CMS engines.
3. Return a clean summary of detected technologies. Do not invent fingerprints.
"""


def create_technology_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="TechnologyDiscoveryAgent",
        instructions=TECH_AGENT_INSTRUCTIONS,
        tools=[detect_technologies],
    )
