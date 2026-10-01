import os
import json
import logging
from typing import Any, Dict, Optional, Sequence

from agent_framework import BaseChatClient
from llm.ollama_client import LocalOllamaChatClient
from config import config

logger = logging.getLogger("ai_asset_discovery.llm.universal_client")


class UniversalChatClientFactory:
    """
    Factory for creating MAF-compatible chat clients across multiple LLM providers:
    - Ollama (local)
    - OpenAI / LM Studio / Local OpenAI-compatible (vLLM, LocalAI)
    - Anthropic Claude
    - Google Gemini
    """

    @staticmethod
    def create_client(
        provider: Optional[str] = None,
        model: Optional[str] = None,
        host: Optional[str] = None,
        api_key: Optional[str] = None,
    ) -> BaseChatClient:
        provider_name = (provider or config.llm_provider or "ollama").lower().strip()

        if provider_name == "ollama":
            ollama_host = host or config.ollama_host
            ollama_model = model or config.ollama_model
            logger.info(f"Initializing Local Ollama Client: {ollama_host} (Model: {ollama_model})")
            return LocalOllamaChatClient(host=ollama_host, model=ollama_model)

        elif provider_name in ("openai", "lmstudio", "vllm"):
            base_url = host or (config.lmstudio_base_url if provider_name == "lmstudio" else "https://api.openai.com/v1")
            openai_key = api_key or os.getenv("OPENAI_API_KEY", "lm-studio")
            openai_model = model or config.lmstudio_model or ("gpt-4o-mini" if provider_name == "openai" else "local-model")
            
            try:
                from agent_framework.openai import OpenAIChatClient
                logger.info(f"Initializing OpenAI-compatible Client: {base_url} (Model: {openai_model})")
                return OpenAIChatClient(
                    base_url=base_url,
                    model=openai_model,
                    api_key=openai_key,
                )
            except ImportError:
                logger.warning("agent_framework.openai not directly found, attempting standard integration")
                raise RuntimeError("OpenAI client package not installed in current environment.")

        elif provider_name == "anthropic":
            try:
                from agent_framework.anthropic import AnthropicChatClient
                anthropic_key = api_key or os.getenv("ANTHROPIC_API_KEY")
                anthropic_model = model or "claude-3-5-sonnet-20241022"
                logger.info(f"Initializing Anthropic Client: {anthropic_model}")
                return AnthropicChatClient(model=anthropic_model, api_key=anthropic_key)
            except ImportError:
                raise RuntimeError("Anthropic chat client package not installed.")

        elif provider_name == "gemini":
            try:
                from agent_framework_gemini import GeminiChatClient
                gemini_key = api_key or getattr(config, "gemini_api_key", None) or os.getenv("GEMINI_API_KEY")
                gemini_model = model or getattr(config, "gemini_model", "gemini-2.5-flash") or os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
                logger.info(f"Initializing Gemini Client: {gemini_model}")
                return GeminiChatClient(model=gemini_model, api_key=gemini_key)
            except ImportError as e:
                logger.error(f"Failed to import agent_framework_gemini: {e}")
                raise RuntimeError("Google Gemini chat client package (agent_framework_gemini) not installed or encountered an error.")

        else:
            raise ValueError(f"Unsupported LLM provider: {provider_name}. Choose from: ollama, openai, lmstudio, anthropic, gemini")
