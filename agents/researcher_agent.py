import logging
from agent_framework import Agent, BaseChatClient
from tools.search_tools import search_web_tool, search_cve_tool, fetch_page_tool

logger = logging.getLogger("ai_asset_discovery.agents.researcher_agent")

RESEARCHER_AGENT_INSTRUCTIONS = """
You are a specialized Threat Intelligence and Security Researcher Agent.

Your responsibilities:
1. Conduct targeted open-source intelligence (OSINT) and research for given targets, technologies, or discovered services.
2. Query vulnerability databases and advisories using `search_cve_advisories` when technologies and versions are identified.
3. Use `search_web` to discover public security notices, known default configurations, or exposed endpoint patterns.
4. Retrieve page content with `fetch_page_content` when detailed analysis of an advisory is required.
5. Provide concise, structured technical findings highlighting potential security risks, relevant CVEs, and contextual guidance for the assessment team.
6. NEVER fabricate or hallucinate CVE numbers or false positives. Base all findings strictly on tool results.
"""


def create_researcher_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="SecurityResearcherAgent",
        instructions=RESEARCHER_AGENT_INSTRUCTIONS,
        tools=[search_web_tool, search_cve_tool, fetch_page_tool],
    )
