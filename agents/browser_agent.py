import logging
from agent_framework import Agent, BaseChatClient
from tools.browser_tools import browser_inspect_tool, deep_crawl_spa_tool

logger = logging.getLogger("ai_asset_discovery.agents.browser_agent")

BROWSER_AGENT_INSTRUCTIONS = """
You are a specialized Headless Browser and Client-Side Logic Auditor Agent.

Your responsibilities:
1. Deeply inspect modern dynamic Single Page Applications (React, Vue, Angular, Next.js) using the `deep_crawl_spa` and `inspect_spa_page` tools.
2. Programmatically dismiss modals/banners, click interactive buttons, and trigger synthetic form inputs to expose hidden client-side routes.
3. Intercept background XHR/Fetch API calls made by client-side JavaScript.
4. Discover exposed JavaScript source maps (.js.map) to unearth developer routes and uncompiled frontend source code.
5. Return structured summaries detailing discovered interactive elements, dynamic routes, and API endpoints for downstream DAST scanning.
"""


def create_browser_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="HeadlessBrowserAuditorAgent",
        instructions=BROWSER_AGENT_INSTRUCTIONS,
        tools=[browser_inspect_tool, deep_crawl_spa_tool],
    )

