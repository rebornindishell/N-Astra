"""
BountyPrompt Dynamic Execution Engine
Integrates the 18 specialized prompt templates from BountyPrompt (Burp Suite AI Extension)
into the AI Asset Discovery platform for cognitive parameter evaluation, attack surface suggestions,
sensitive data leak triage, and SSRF endpoint discovery.
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from config import config

logger = logging.getLogger("ai_asset_discovery.core.bounty_prompt_engine")

_candidate_dirs = [
    Path(os.environ["BOUNTYPROMPT_DIR"]) if os.environ.get("BOUNTYPROMPT_DIR") else None,
    Path(__file__).resolve().parent.parent / "data" / "prompts",
    Path.home() / "Downloads" / "BountyPrompt-main" / "BountyPrompt-main" / "prompts",
]
DEFAULT_PROMPTS_DIR = next((p for p in _candidate_dirs if p and p.exists()), Path(__file__).resolve().parent.parent / "data" / "prompts")


class BountyPromptEngine:
    """
    Manages and executes specialized offensive security prompt templates
    derived from BountyPrompt for LLM-driven vulnerability reasoning.
    """

    def __init__(self, prompts_dir: Optional[Path] = None):
        self.prompts_dir = prompts_dir or DEFAULT_PROMPTS_DIR
        self.prompts: Dict[str, Dict[str, Any]] = {}
        self._load_prompts()

    def _load_prompts(self) -> None:
        """Loads all JSON prompt templates from disk."""
        if not self.prompts_dir.exists():
            logger.warning("BountyPrompt directory not found at: %s", self.prompts_dir)
            return

        for json_file in self.prompts_dir.glob("*.json"):
            try:
                with open(json_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                key = json_file.stem.lower()
                self.prompts[key] = data
            except Exception as e:
                logger.error("Failed loading BountyPrompt %s: %s", json_file.name, e)

        logger.info("Loaded %d BountyPrompt templates from %s", len(self.prompts), self.prompts_dir)

    def list_templates(self) -> List[Dict[str, Any]]:
        """Returns metadata for all available BountyPrompt templates."""
        return [
            {
                "key": k,
                "title": v.get("title", k),
                "severity": v.get("severity", "Information"),
                "confidence": v.get("confidence", "Certain"),
                "outputType": v.get("outputType", "Issue"),
            }
            for k, v in self.prompts.items()
        ]

    def render_prompt(
        self,
        template_key: str,
        requests_data: Optional[str] = None,
        responses_data: Optional[str] = None,
        parameters_data: Optional[str] = None,
    ) -> Optional[Dict[str, str]]:
        """
        Renders system and user prompts by substituting BountyPrompt tokens:
        - [HTTP_Requests]
        - [HTTP_Responses]
        - [HTTP_Requests_Parameters]
        """
        key = template_key.lower().replace(" ", "_")
        tpl = self.prompts.get(key)
        if not tpl:
            for k, v in self.prompts.items():
                if key in k:
                    tpl = v
                    break

        if not tpl:
            logger.warning("Template '%s' not found in BountyPrompts.", template_key)
            return None

        system_prompt = tpl.get("systemPrompt", "")
        user_prompt = tpl.get("userPrompt", "")

        if requests_data and "[HTTP_Requests]" in user_prompt:
            user_prompt = user_prompt.replace("[HTTP_Requests]", requests_data)
        if responses_data and "[HTTP_Responses]" in user_prompt:
            user_prompt = user_prompt.replace("[HTTP_Responses]", responses_data)
        if parameters_data and "[HTTP_Requests_Parameters]" in user_prompt:
            user_prompt = user_prompt.replace("[HTTP_Requests_Parameters]", parameters_data)

        return {
            "title": tpl.get("title", ""),
            "severity": tpl.get("severity", "Information"),
            "confidence": tpl.get("confidence", "Firm"),
            "system_prompt": system_prompt,
            "user_prompt": user_prompt,
        }

    def execute_with_llm(
        self,
        rendered: Dict[str, str],
        model: Optional[str] = None,
        ollama_url: Optional[str] = None,
        timeout: int = 45,
    ) -> Optional[str]:
        """Executes a rendered BountyPrompt against the local LLM reasoning engine."""
        prompt_text = f"{rendered['system_prompt']}\n\n{rendered['user_prompt']}"
        target_model = model or getattr(config, "ollama_model", "qwen3:8b")
        target_url = (ollama_url or getattr(config, "ollama_host", "http://192.168.0.109:11434")).rstrip("/")
        try:
            resp = requests.post(
                f"{target_url}/api/generate",
                json={
                    "model": target_model,
                    "prompt": prompt_text,
                    "stream": False,
                    "options": {"temperature": 0.2, "num_predict": 400},
                },
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                return data.get("response", "").strip()
        except Exception as e:
            logger.debug("Local LLM execution skipped: %s", e)
        return None

    def evaluate_vulnerable_parameters(
        self,
        parameters: List[Dict[str, Any]],
        model: Optional[str] = None,
    ) -> Optional[str]:
        """Evaluates detected request parameters using the Vulnerable_Parameters_Issue prompt."""
        param_lines = []
        for p in parameters:
            param_lines.append(
                f"URL: {p.get('url', '')} | Method: {p.get('method', 'GET')} | Param: {p.get('name', '')} | Sample Value: {p.get('value', '')}"
            )
        param_str = "\n".join(param_lines)

        rendered = self.render_prompt("vulnerable_parameters_issue", parameters_data=param_str)
        if not rendered:
            return None
        return self.execute_with_llm(rendered, model=model)

    def suggest_web_attacks(
        self,
        requests_summary: str,
        model: Optional[str] = None,
    ) -> Optional[str]:
        """Generates contextual web attack suggestions using the Web_Attack_Suggestions prompt."""
        rendered = self.render_prompt("web_attack_suggestions", requests_data=requests_summary)
        if not rendered:
            return None
        return self.execute_with_llm(rendered, model=model)

    def verify_suggestion_with_critic(
        self,
        base_req: Dict[str, Any],
        base_resp: Dict[str, Any],
        probe_req: Dict[str, Any],
        probe_resp: Dict[str, Any],
        target_param: str,
        injected_payload: str,
        vulnerability_family: str,
        expected_artifact: Optional[str] = None,
        llm_client: Any = None,
    ) -> Any:
        """
        Falsifies or confirms a BountyPrompt attack suggestion through the 7-Question Gate
        using CognitiveResponseCritic.
        """
        from core.logic_auditor.critic import CognitiveResponseCritic
        critic = CognitiveResponseCritic(llm_client=llm_client)
        return critic.evaluate_sync(
            base_req=base_req,
            base_resp=base_resp,
            probe_req=probe_req,
            probe_resp=probe_resp,
            target_param=target_param,
            injected_payload=injected_payload,
            vulnerability_family=vulnerability_family,
            expected_artifact=expected_artifact,
        )


# Singleton instance
bounty_prompt_engine = BountyPromptEngine()

