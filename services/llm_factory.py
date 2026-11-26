import asyncio
import logging
from typing import Any, Optional, Dict
try:
    from agent_framework import BaseChatClient, Agent
except ImportError:
    class BaseChatClient:
        pass
    class Agent:
        pass

from llm.ollama_client import LocalOllamaChatClient
from config import config

logger = logging.getLogger("ai_asset_discovery.llm_factory")


from llm.universal_client import UniversalChatClientFactory

def get_llm_client(provider: Optional[str] = None, model: Optional[str] = None) -> BaseChatClient:
    """
    Factory function returning configured MAF ChatClient.
    Supports Ollama, OpenAI, Qwen4-Max, Anthropic, Gemini.
    """
    return UniversalChatClientFactory.create_client(provider=provider, model=model)


def get_secondary_llm_client(provider: Optional[str] = None, model: Optional[str] = None) -> Optional[BaseChatClient]:
    """
    Returns configured secondary LLM client (e.g., Qwen4-Max alongside Horizon)
    when SECONDARY_LLM_PROVIDER or an explicit provider/QWEN_API_KEY is configured.
    """
    import os
    sec_provider = provider or getattr(config, "secondary_llm_provider", None) or os.getenv("SECONDARY_LLM_PROVIDER")
    if not sec_provider and (getattr(config, "qwen_api_key", None) or os.getenv("QWEN_API_KEY")):
        sec_provider = "qwen"
    if not sec_provider:
        return None
    if sec_provider.lower().strip() in ("qwen", "qwen4-max", "dashscope"):
        if not (getattr(config, "qwen_api_key", None) or os.getenv("QWEN_API_KEY")):
            return None
    return UniversalChatClientFactory.create_client(provider=sec_provider, model=model)


def get_nav_client(provider: Optional[str] = None) -> BaseChatClient:
    """
    Returns dedicated lightweight model client for browser navigation (System-1),
    falling back to standard LLM client if NAV_MODEL / OLLAMA_NAV_MODEL is not configured.
    """
    import os
    active_provider = (provider or config.llm_provider or "ollama").lower().strip()
    nav_model = os.getenv("NAV_MODEL")
    if active_provider == "ollama":
        nav_model = nav_model or getattr(config, "ollama_nav_model", None) or os.getenv("OLLAMA_NAV_MODEL")
    if nav_model and str(nav_model).strip():
        logger.info(f"[LLMFactory] Initializing dedicated System-1 navigation client with model: {nav_model}")
        return UniversalChatClientFactory.create_client(provider=provider, model=str(nav_model).strip())
    return get_llm_client(provider=provider)


def get_code_client(provider: Optional[str] = None) -> BaseChatClient:
    """
    Returns dedicated code-generation model client for generating test scripts,
    falling back to standard LLM client if CODE_MODEL / OLLAMA_CODE_MODEL is not configured.
    """
    import os
    active_provider = (provider or config.llm_provider or "ollama").lower().strip()
    code_model = os.getenv("CODE_MODEL")
    if active_provider == "ollama":
        code_model = code_model or getattr(config, "ollama_code_model", None) or os.getenv("OLLAMA_CODE_MODEL")
    if code_model and str(code_model).strip():
        logger.info(f"[LLMFactory] Initializing dedicated code-generation client with model: {code_model}")
        return UniversalChatClientFactory.create_client(provider=provider, model=str(code_model).strip())
    return get_llm_client(provider=provider)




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
