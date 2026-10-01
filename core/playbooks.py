import json
import logging
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.playbooks")


class PlaybookConfig(BaseModel):
    id: str
    name: str
    description: str
    category: str = "general"
    intensity: str = Field(default="balanced", description="stealth, balanced, aggressive")
    max_concurrency: int = Field(default=25, description="Concurrent worker threads")
    timeout_seconds: int = Field(default=300, description="Per-tool timeout in seconds")
    rate_limit_rps: int = Field(default=50, description="Maximum requests per second")
    enabled_tools: Dict[str, bool] = Field(default_factory=dict)
    custom_flags: Dict[str, str] = Field(default_factory=dict)


# Tactical Playbooks Catalog featuring Brainstorm, Nuclei-API, HexStrike & Playwright
DEFAULT_PLAYBOOKS: List[PlaybookConfig] = [
    PlaybookConfig(
        id="brainstorm_ai_fuzzing",
        name="1. 🤖 Brainstorm AI-Guided Predictive Fuzzing",
        description="Uses local LLM to analyze target naming conventions, predicting hidden paths (.env, backups, internal APIs, debug panels) and verifying them concurrently.",
        category="ai_fuzzing",
        intensity="balanced",
        rate_limit_rps=40,
        enabled_tools={
            "brainstorm_fuzzer": True,
            "katana": True,
            "httpx": True,
            "arjun": True,
            "subfinder": True,
            "nuclei": False,
            "burp_dast": False,
        }
    ),
    PlaybookConfig(
        id="ai_nuclei_synthesis",
        name="2. ⚡ AI Nuclei Template Synthesizer & Zero-Day Hunting",
        description="Generates custom Nuclei v3 YAML templates on the fly from natural language vulnerability prompts and CVE advisories, validating syntax and executing targeted scans.",
        category="vulnerability_synthesis",
        intensity="stealth",
        rate_limit_rps=30,
        enabled_tools={
            "ai_nuclei_generator": True,
            "cve_search": True,
            "nuclei": True,
            "httpx": True,
            "subfinder": True,
        }
    ),
    PlaybookConfig(
        id="hexstrike_adaptive_redteam",
        name="3. 🧠 HexStrike Adaptive Red Team Swarm",
        description="HexStrike AI Decision Engine: Maps detected tech stacks (Spring, WordPress, K8s, GraphQL) to optimal toolchains, specialized payloads, and adaptive rate limits.",
        category="red_team",
        intensity="aggressive",
        rate_limit_rps=80,
        enabled_tools={
            "hexstrike_strategy": True,
            "subfinder": True,
            "httpx": True,
            "naabu": True,
            "katana": True,
            "nuclei": True,
            "brainstorm_fuzzer": True,
            "browser_spa": True,
            "burp_dast": True,
        }
    ),
    PlaybookConfig(
        id="full_web_api_pentest",
        name="4. 🌐 Full Web Application & API DAST Pentest",
        description="Comprehensive web & API audit: Playwright SPA DOM crawling, parameter discovery, Burp DAST, Collaborator OAST, and Nuclei checks.",
        category="web_api",
        intensity="balanced",
        rate_limit_rps=60,
        enabled_tools={
            "subfinder": True,
            "httpx": True,
            "katana": True,
            "browser_spa": True,
            "burp_dast": True,
            "collaborator_oast": True,
            "nuclei": True,
            "naabu": True,
        }
    ),
    PlaybookConfig(
        id="easm_recon",
        name="5. 🎯 EASM & Shadow IT Reconnaissance",
        description="Passive and active discovery of all subdomains, DNS topology, ASN/BGP boundaries, and exposed cloud buckets.",
        category="recon",
        intensity="stealth",
        rate_limit_rps=30,
        enabled_tools={
            "subfinder": True,
            "dnsx": True,
            "httpx": True,
            "naabu": False,
            "nuclei": False,
            "trufflehog": True,
        }
    ),
    PlaybookConfig(
        id="scanner_ai_verification",
        name="6. 📥 Scanner Ingestion & AI Verification",
        description="Ingests Nessus, Qualys, and Rapid7 scan reports, cross-correlates findings with live perimeter reachability, and eliminates false positives.",
        category="vulnerability_management",
        intensity="stealth",
        rate_limit_rps=20,
        enabled_tools={
            "ai_validator": True,
            "httpx": True,
            "naabu": True,
        }
    ),
]


class PlaybookManager:
    """Manages tactical playbooks, custom tuning, tool toggles, and intensity controls."""

    def __init__(self):
        self._playbooks: Dict[str, PlaybookConfig] = {p.id: p for p in DEFAULT_PLAYBOOKS}

    def list_playbooks(self) -> List[PlaybookConfig]:
        return list(self._playbooks.values())

    def get_playbook(self, playbook_id: str) -> PlaybookConfig:
        return self._playbooks.get(playbook_id) or self._playbooks["brainstorm_ai_fuzzing"]

    def update_playbook(self, playbook_id: str, updates: Dict[str, Any]) -> Optional[PlaybookConfig]:
        pb = self._playbooks.get(playbook_id)
        if not pb:
            return None
        for k, v in updates.items():
            if hasattr(pb, k):
                setattr(pb, k, v)
        return pb


# Global Playbook Manager Singleton
playbook_manager = PlaybookManager()
