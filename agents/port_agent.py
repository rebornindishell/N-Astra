from agent_framework import Agent, BaseChatClient
from tools.naabu_tool import scan_ports

PORT_AGENT_INSTRUCTIONS = """
You are a Port Discovery Agent.

Your responsibility:
1. Receive target hostnames or IP addresses.
2. Invoke the `scan_ports` tool to scan open TCP ports.
3. Return a clean summary of open ports per host. Do not invent open ports.
"""


def create_port_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="PortDiscoveryAgent",
        instructions=PORT_AGENT_INSTRUCTIONS,
        tools=[scan_ports],
    )
