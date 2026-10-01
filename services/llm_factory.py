import asyncio
import logging
from typing import Any, Optional, Dict
from agent_framework import BaseChatClient, Agent

from llm.ollama_client import LocalOllamaChatClient
from config import config

logger = logging.getLogger("ai_asset_discovery.llm_factory")


from llm.universal_client import UniversalChatClientFactory

def get_llm_client(provider: Optional[str] = None, model: Optional[str] = None) -> BaseChatClient:
    """
    Factory function returning configured MAF ChatClient.
    Supports Ollama, OpenAI, Anthropic, Gemini.
    """
    return UniversalChatClientFactory.create_client(provider=provider, model=model)



async def validate_tool_calling(client: BaseChatClient) -> bool:
    """
    Smoke test to verify that the configured LLM model supports MAF tool calling.
    """
    def sample_dummy_tool(input_text: str) -> str:
        """Sample function to test tool calling compatibility."""
        return f"Echo: {input_text}"

    try:
        test_agent = Agent(
            client=client,
            name="ToolCallValidationAgent",
            instructions="You are a validation agent. Use sample_dummy_tool when asked to echo text.",
            tools=[sample_dummy_tool],
        )

        response = await test_agent.run("Please echo the word 'hello' using sample_dummy_tool.")
        if response and response.text:
            return True
        return False
    except Exception as exc:
        logger.error(f"Tool calling validation failed for model: {exc}")
        return False
