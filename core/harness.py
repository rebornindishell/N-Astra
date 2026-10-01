import ipaddress
import logging
import re
import urllib.parse
from typing import List, Set, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.harness")


class ScopeViolationError(Exception):
    """Raised when an agent action or tool targets an out-of-scope host or IP."""
    pass


class SafetyGovernanceHarness:
    """
    Deterministic safety and scope enforcement harness.
    Intercepts and validates all outgoing URLs, hostnames, and IP addresses
    against explicit scope boundaries before execution.
    """

    def __init__(
        self,
        allowed_domains: Optional[List[str]] = None,
        allowed_cidrs: Optional[List[str]] = None,
        disallowed_patterns: Optional[List[str]] = None,
        rate_limit_req_per_sec: int = 50,
    ):
        self.allowed_domains: Set[str] = set([d.lower().strip() for d in (allowed_domains or [])])
        self.allowed_cidrs: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in (allowed_cidrs or []):
            try:
                self.allowed_cidrs.append(ipaddress.ip_network(cidr.strip(), strict=False))
            except Exception:
                pass

        # Blacklisted third-party domains (e.g. CDNs, OAuth providers, payment gateways)
        self.disallowed_patterns: List[re.Pattern] = [
            re.compile(p, re.IGNORECASE) for p in (disallowed_patterns or [
                r"(\.|\/)(google|facebook|apple|github|microsoft|stripe|paypal|cloudflare|amazonaws|akamai)\.com",
                r"(\.|\/)(doubleclick|google-analytics|sentry|hotjar)\.",
            ])
        ]
        self.rate_limit_req_per_sec = rate_limit_req_per_sec
        self.is_emergency_killed = False

    def add_scope(self, domain_or_ip: str):
        val = domain_or_ip.lower().strip()
        if not val:
            return
        try:
            net = ipaddress.ip_network(val, strict=False)
            self.allowed_cidrs.append(net)
        except Exception:
            self.allowed_domains.add(val.lstrip("*."))

    def is_in_scope(self, target: str) -> Tuple[bool, str]:
        """
        Validate whether a target URL, hostname, or IP is strictly within the allowed scope.
        Returns: (is_allowed, reason)
        """
        if self.is_emergency_killed:
            return False, "Emergency kill-switch is active. All active testing suspended."

        if not target:
            return False, "Empty target supplied"

        # Parse target if it's a URL
        clean_target = target.strip()
        if "://" in clean_target:
            parsed = urllib.parse.urlparse(clean_target)
            host = (parsed.hostname or "").lower()
        else:
            host = clean_target.split("/")[0].split(":")[0].lower()

        # 1. Check Third-Party Disallowed Patterns
        for pat in self.disallowed_patterns:
            if pat.search(host):
                return False, f"Target '{host}' matches protected third-party or out-of-scope pattern."

        # 2. Check IP CIDRs if target is an IP address
        try:
            ip_obj = ipaddress.ip_address(host)
            for net in self.allowed_cidrs:
                if ip_obj in net:
                    return True, "IP within allowed CIDR"
            if self.allowed_cidrs:
                return False, f"IP '{host}' is outside the authorized CIDR list."
        except ValueError:
            pass

        # 3. Check Domain & Subdomain Boundaries
        if not self.allowed_domains:
            # If no explicit domain configured, allow root target
            return True, "Default allow"

        for allowed in self.allowed_domains:
            if host == allowed or host.endswith("." + allowed):
                return True, f"Hostname in scope for {allowed}"

        return False, f"Hostname '{host}' is outside authorized scope boundaries ({', '.join(self.allowed_domains)})."

    def enforce_scope(self, target: str):
        """Raise ScopeViolationError if the target is out of bounds."""
        allowed, reason = self.is_in_scope(target)
        if not allowed:
            logger.error(f"[BLOCKED BY HARNESS] {reason} Target: {target}")
            raise ScopeViolationError(reason)

    def trigger_emergency_kill(self):
        """Immediately stop all agent testing."""
        self.is_emergency_killed = True
        logger.warning("[!] EMERGENCY KILL-SWITCH ACTIVATED. All testing paused.")

    def reset_emergency_kill(self):
        self.is_emergency_killed = False
