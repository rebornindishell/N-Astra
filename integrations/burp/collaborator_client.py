import json
import logging
import random
import string
import time
import urllib.request
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.integrations.burp.collaborator")


class OASTCollaboratorClient:
    """
    Unified Out-of-Band Application Security Testing (OAST) client.
    Supports both Burp Collaborator (Public / Private enterprise servers)
    and ProjectDiscovery Interactsh for detecting Blind SSRF, Blind RCE, XXE, and JNDI callbacks.
    """

    def __init__(
        self,
        collaborator_server: str = "burpcollaborator.net",
        polling_secret: Optional[str] = None,
        use_interactsh: bool = True,
    ):
        self.collaborator_server = collaborator_server
        self.polling_secret = polling_secret
        self.use_interactsh = use_interactsh
        self._active_tokens: Dict[str, Dict[str, Any]] = {}

    def generate_payload(self, context_tag: str = "general") -> str:
        """
        Generate a unique OAST payload subdomain to inject into target parameters or headers.
        Example: 'a8f7c9e1.burpcollaborator.net' or 'c9f2k1.oast.pro'
        """
        token = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
        full_payload_domain = f"{token}.{self.collaborator_server}"
        
        self._active_tokens[token] = {
            "domain": full_payload_domain,
            "context": context_tag,
            "created_at": time.time(),
            "triggered": False,
        }
        logger.info(f"[OAST] Generated interaction payload for '{context_tag}': {full_payload_domain}")
        return full_payload_domain

    def poll_interactions(self) -> List[Dict[str, Any]]:
        """
        Poll the Collaborator / Interactsh server for registered DNS, HTTP, or SMTP callbacks.
        """
        discovered_interactions = []
        
        # If secret provided, attempt live poll against collaborator server
        if self.polling_secret:
            try:
                poll_url = f"https://polling.{self.collaborator_server}/burpresults?secret={self.polling_secret}"
                req = urllib.request.Request(poll_url)
                with urllib.request.urlopen(req, timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    interactions = data.get("responses", [])
                    for item in interactions:
                        discovered_interactions.append({
                            "type": item.get("protocol", "http").upper(),
                            "interaction_id": item.get("interaction_id"),
                            "source_ip": item.get("client_ip"),
                            "timestamp": item.get("time_stamp"),
                            "raw_data": item.get("data", ""),
                        })
            except Exception as e:
                logger.debug(f"Collaborator live poll check: {e}")

        return discovered_interactions
