import json
import logging
from typing import Dict, Any, List, Optional
from agent_framework import Agent, BaseChatClient

logger = logging.getLogger("ai_asset_discovery.agents.auto_patch_agent")

AUTO_PATCH_AGENT_INSTRUCTIONS = """
You are a specialized DevSecOps Auto-Remediation and Patch Generation Agent.

Your responsibilities:
1. When provided with confirmed security findings, generate actionable, copy-pasteable remediation snippets.
2. Provide exact configuration fixes across:
   - **Terraform / CloudFormation / AWS IAM** (for cloud misconfigurations)
   - **Kubernetes NetworkPolicy & RBAC YAML** (for cluster exposures)
   - **Nginx / Apache / Caddy configuration blocks** (for web header, CORS, and endpoint blocking)
   - **Code patches (Python / JS / Go / Java)** (for application-level input sanitization and authorization checks)
3. Include clear rollback and testing instructions for engineering teams.
"""


def create_auto_patch_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="AutoRemediationPatchAgent",
        instructions=AUTO_PATCH_AGENT_INSTRUCTIONS,
        tools=[],
    )
