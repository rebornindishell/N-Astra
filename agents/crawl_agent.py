import logging
from agent_framework import Agent, BaseChatClient
from tools.crawl_tools import crawl_endpoints_raw
from tools.urlfinder_tools import discover_urls_passive_raw
from core.brainstorm_fuzzer import BrainstormAIFuzzer

logger = logging.getLogger("ai_asset_discovery.agents.crawl_agent")


def create_crawl_agent(llm_client: BaseChatClient) -> Agent:
    """
    Creates an Agent Framework Agent responsible for web crawling, JavaScript endpoint
    extraction, and Brainstorm AI-guided predictive path & backup file discovery.
    """
    return Agent(
        client=llm_client,
        name="CrawlAgent",
        description="Crawls web applications using Katana, discovers JavaScript routes, and executes Brainstorm AI-guided predictive fuzzing for hidden endpoints and sensitive files.",
        tools=[
            crawl_endpoints_raw,
            discover_urls_passive_raw,
        ],
    )
