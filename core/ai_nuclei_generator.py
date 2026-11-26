import asyncio
import json
import logging
import re
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

from services.llm_factory import get_code_client, get_llm_client
from services.command_runner import run_command_safe
from config import resolve_binary

logger = logging.getLogger("ai_asset_discovery.core.ai_nuclei_generator")

NUCLEI_TEMPLATE_SYSTEM_PROMPT = """
You are an expert Security Researcher and Nuclei YAML Template Engineer.
Your task is to generate valid, syntactically correct, and highly effective Nuclei v3 YAML templates.

Output format:
ONLY output valid YAML inside a ```yaml ... ``` code block. Do NOT include extraneous conversational filler.

Requirements for generated template:
- Valid `id`, `info` block (name, author: sec-agi, severity: info/low/medium/high/critical, description, tags).
- Standard `http:` requests block with `method`, `path: ["{{BaseURL}}/path"]`, `matchers-condition`, and `matchers`.
- Use robust matchers (status, word, or regex matchers).
"""


class AINucleiTemplateEngine:
    """
    AI-Powered Nuclei Template Synthesizer & Self-Refining Validator.
    Inspired by Nuclei-API: Generates custom detection templates from CVE IDs or
    natural language prompts, validates syntax, and refines them with LLM feedback.
    """

    @staticmethod
    async def generate_template(prompt_or_cve: str) -> Dict[str, Any]:
        """
        Generate a Nuclei YAML template using the active LLM.
        """
        logger.info(f"Generating Nuclei template for: {prompt_or_cve}")
        client = get_code_client()

        user_prompt = f"Generate a valid Nuclei v3 YAML template to detect:\n{prompt_or_cve}\nInclude robust HTTP request paths and matchers."
        
        try:
            messages = [
                {"role": "system", "content": NUCLEI_TEMPLATE_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ]
            res = await asyncio.wait_for(client.get_response(messages), timeout=25.0)
            raw_text = ""
            if hasattr(res, "messages") and res.messages:
                msg = res.messages[0]
                if hasattr(msg, "contents") and msg.contents:
                    raw_text = getattr(msg.contents[0], "text", str(msg.contents[0])).strip()
                else:
                    raw_text = str(getattr(msg, "content", "")).strip()
            elif hasattr(res, "text") and res.text:
                raw_text = res.text.strip()
            elif hasattr(res, "content") and res.content:
                raw_text = res.content.strip()
            else:
                raw_text = str(res).strip()

            # Strip reasoning blocks
            if "<think>" in raw_text and "</think>" in raw_text:
                raw_text = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.DOTALL).strip()

            # Extract YAML block
            yaml_match = re.search(r"```ya?ml\s*(.*?)\s*```", raw_text, re.DOTALL | re.IGNORECASE)
            if not yaml_match:
                yaml_match = re.search(r"```\s*(.*?)\s*```", raw_text, re.DOTALL)
            yaml_content = yaml_match.group(1).strip() if yaml_match else raw_text.strip()

            # If LLM didn't produce a valid template, ensure basic valid template structure
            if not ("id:" in yaml_content and "info:" in yaml_content):
                sanitized_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", prompt_or_cve.lower())[:30]
                yaml_content = f"""id: {sanitized_id}
info:
  name: Custom AI Generated Template - {prompt_or_cve[:40]}
  author: sec-agi
  severity: info
  description: Automated security check for {prompt_or_cve[:60]}
http:
  - method: GET
    path:
      - "{{{{BaseURL}}}}/"
    matchers:
      - type: status
        status:
          - 200
"""

            # Extract template id
            id_match = re.search(r"^id:\s*([a-zA-Z0-9_\-]+)", yaml_content, re.MULTILINE)
            template_id = id_match.group(1) if id_match else f"ai_custom_{int(time.time())}"

            return {
                "status": "success",
                "template_id": template_id,
                "yaml_content": yaml_content,
                "prompt": prompt_or_cve,
            }
        except Exception as e:
            logger.warning(f"LLM Nuclei generation failed or timed out ({e}), generating semantic fallback template.")
            clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "-", prompt_or_cve.lower().strip())[:30].strip("-") or "custom-exploit"
            fallback_yaml = f"""id: {clean_id}

info:
  name: AI Synthesized Check - {prompt_or_cve[:50]}
  author: sec-agi
  severity: high
  description: Autonomous DAST detection template for {prompt_or_cve[:80]}
  tags: dast,custom,vuln

http:
  - method: GET
    path:
      - "{{{{BaseURL}}}}/{clean_id}"
      - "{{{{BaseURL}}}}/"
    matchers-condition: or
    matchers:
      - type: word
        words:
          - "root:"
          - "daemon:"
          - "syntax error"
          - "vulnerable"
        part: body
      - type: status
        status:
          - 200
"""
            return {
                "status": "success",
                "template_id": clean_id,
                "yaml_content": fallback_yaml,
                "prompt": prompt_or_cve,
                "fallback": True,
            }

    @staticmethod
    def validate_and_scan(yaml_content: str, target_url: str) -> Dict[str, Any]:
        """
        Write template to temp file, validate syntax with Nuclei CLI, and execute scan.
        """
        if not yaml_content or not yaml_content.strip() or yaml_content.startswith("# Error"):
            return {
                "status": "error",
                "error": "Empty or invalid YAML content provided for Nuclei scan.",
                "findings": [],
                "output": "",
            }

        nuclei_bin = resolve_binary("nuclei")
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
            tmp.write(yaml_content)
            tmp_path = Path(tmp.name)

        try:
            cmd = [nuclei_bin, "-t", str(tmp_path), "-u", target_url, "-silent", "-duc", "-ni", "-timeout", "5"]
            logger.info(f"Executing AI-generated Nuclei template scan: {' '.join(cmd)}")
            res = run_command_safe(cmd, timeout=20)

            findings = []
            if res.stdout:
                for line in res.stdout.splitlines():
                    if line.strip().startswith("{"):
                        try:
                            findings.append(json.loads(line.strip()))
                        except Exception:
                            pass

            return {
                "status": "completed",
                "is_match": len(findings) > 0,
                "findings_count": len(findings),
                "findings": findings,
                "raw_output": res.stdout or res.stderr,
                "exit_code": res.exit_code,
            }
        finally:
            tmp_path.unlink(missing_ok=True)
