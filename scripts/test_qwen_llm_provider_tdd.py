"""
TDD Test Suite for Dual-LLM Configuration (Horizon + Qwen4-Max).
Verifies that:
1. Primary LLM (Horizon) continues to initialize cleanly via get_llm_client().
2. Qwen4-Max initializes cleanly via get_llm_client(provider="qwen") pointing to
   https://ap-southeast-1.maas.qwencloudapi.com/compatible-mode/v1 with model qwen4-max.
3. get_secondary_llm_client() returns None when QWEN_API_KEY is unset and returns
   the Qwen4-Max client when QWEN_API_KEY is provided.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from services.llm_factory import get_llm_client, get_secondary_llm_client


class TestQwenDualLLMConfig(unittest.TestCase):
    def test_01_primary_horizon_remains_active(self):
        """Primary get_llm_client() still initializes Horizon unchanged."""
        client = get_llm_client()
        self.assertIsNotNone(client)

    def test_02_qwen4_max_client_initializes_with_key(self):
        """get_llm_client(provider='qwen') uses Qwen4-Max endpoint and model."""
        with patch.dict(os.environ, {
            "QWEN_API_KEY": "sk-test-qwen-placeholder",
            "QWEN_BASE_URL": "https://ap-southeast-1.maas.qwencloudapi.com/compatible-mode/v1",
            "QWEN_MODEL": "qwen4-max",
        }):
            client = get_llm_client(provider="qwen")
            self.assertIsNotNone(client)
            self.assertEqual(getattr(client, "model_id", None) or getattr(client, "model", None), "qwen4-max")

    def test_03_secondary_llm_client_gating(self):
        """get_secondary_llm_client() returns None without QWEN_API_KEY and returns client when set."""
        with patch.dict(os.environ, {"QWEN_API_KEY": "", "SECONDARY_LLM_PROVIDER": "qwen"}):
            from config import config
            orig_key = config.qwen_api_key
            config.qwen_api_key = None
            try:
                self.assertIsNone(get_secondary_llm_client())
                config.qwen_api_key = "sk-test-qwen-placeholder"
                sec = get_secondary_llm_client()
                self.assertIsNotNone(sec)
            finally:
                config.qwen_api_key = orig_key


if __name__ == "__main__":
    unittest.main()
