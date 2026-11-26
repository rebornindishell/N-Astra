import re
import time
import logging
from typing import Tuple, Dict, Any, List, Optional, Set

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.safety")


class SafetyFirewall:
    """
    Deterministic Safety Gatekeeper for Autonomous Browser Agents.
    Prevents destructive operations, accidental session destruction,
    infinite loops, and out-of-scope navigation.
    """

    # Elements matching these terms are strictly blocked from execution
    DESTRUCTIVE_TERMS = [
        "delete", "drop", "purge", "remove", "destroy", "wipe",
        "cancel subscription", "deactivate", "terminate", "format",
        "truncate", "kill", "uninstall", "factory reset",
    ]

    # Session termination terms (clicking these destroys active audit sessions)
    LOGOUT_TERMS = [
        "logout", "log out", "signout", "sign out", "exit", "disconnect",
        "leave organization", "abandon", "revoke all sessions",
    ]

    # Out-of-scope link patterns (third-party OAuth, external ads, social media)
    EXTERNAL_DISALLOWED_HOSTS = [
        "twitter.com", "x.com", "facebook.com", "linkedin.com", "google.com",
        "apple.com", "github.com", "youtube.com", "instagram.com"
    ]

    def __init__(
        self,
        allowed_domain: str,
        allow_destructive: bool = False,
        max_steps_per_workflow: int = 200,
        max_same_url_repetitions: int = 3,
    ):
        self.allowed_domain = allowed_domain.lower().split(":")[0]
        self.allow_destructive = allow_destructive
        self.max_steps_per_workflow = max_steps_per_workflow
        self.max_same_url_repetitions = max_same_url_repetitions
        self.url_history: List[str] = []
        self.executed_actions: List[Dict[str, Any]] = []

    def validate_action(
        self,
        action_type: str,
        target_description: str,
        target_url: str,
        current_step: int,
    ) -> Tuple[bool, str]:
        """
        Validates whether a proposed agent action is safe and permissible.
        Returns: (is_safe: bool, reason: str)
        """
        # 1. Emergency Runaway Action Ceiling (Last-resort safety guard, not normal completion criterion)
        if self.max_steps_per_workflow > 0 and current_step > self.max_steps_per_workflow:
            return False, f"Emergency runaway ceiling reached ({current_step} > {self.max_steps_per_workflow}). Step budget exceeded; safety block triggered."

        desc_lower = target_description.lower()

        # 2. Logout Protection Invariant
        if any(re.search(rf"\b{re.escape(term)}\b", desc_lower) for term in self.LOGOUT_TERMS):
            return False, f"Safety Block: Action '{target_description}' would destroy active session (Logout Protection)."

        # 3. Destructive Action Invariant
        if not self.allow_destructive:
            if any(re.search(rf"\b{re.escape(term)}\b", desc_lower) for term in self.DESTRUCTIVE_TERMS):
                return False, f"Safety Block: Destructive action '{target_description}' prohibited without --allow-destructive."

        # 4. Scope Domain Invariant
        if target_url:
            from urllib.parse import urlparse
            p = urlparse(target_url)
            host = (p.hostname or "").lower()
            if any(ext in host for ext in self.EXTERNAL_DISALLOWED_HOSTS):
                return False, f"Safety Block: Prohibited external navigation to '{host}'."
            if host and self.allowed_domain not in ("localhost", "127.0.0.1"):
                if host != self.allowed_domain and not host.endswith("." + self.allowed_domain):
                    return False, f"Safety Block: Target '{host}' is outside authorized scope domain '{self.allowed_domain}'."

        # 5. Loop & Deadlock Invariant (Repeated action detection)
        if self.executed_actions:
            recent_acts = [a.get("description", "") for a in self.executed_actions[-self.max_same_url_repetitions:]]
            if len(recent_acts) >= self.max_same_url_repetitions and all(a == target_description for a in recent_acts):
                return False, f"Safety Block: Agent stuck repeating '{target_description}' for {self.max_same_url_repetitions} consecutive steps. Breaking loop."

        return True, "Safe to execute"

    def record_step(self, url: str, action: Dict[str, Any]):
        """Records an approved step into history for loop detection."""
        self.url_history.append(url)
        self.executed_actions.append(action)

    def filter_safe_elements(self, elements: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Filters out dangerous or session-killing elements before feeding to the LLM/Planner."""
        safe = []
        for el in elements:
            desc = (el.get("text", "") + " " + el.get("aria_label", "") + " " + el.get("name", "")).lower()
            if any(re.search(rf"\b{re.escape(term)}\b", desc) for term in self.LOGOUT_TERMS):
                continue
            if not self.allow_destructive and any(re.search(rf"\b{re.escape(term)}\b", desc) for term in self.DESTRUCTIVE_TERMS):
                continue
            safe.append(el)
        return safe

    # -------------------------------------------------------------------------
    # Phase 3A: Deterministic Probe & Hypothesis Safety Validation
    # -------------------------------------------------------------------------

    DESTRUCTIVE_SQL_PATTERN = re.compile(
        r"\b(drop\s+table|drop\s+database|truncate|delete\s+from|update\s+\w+\s+set|alter\s+table|grant\s+all|shutdown)\b",
        re.IGNORECASE,
    )

    DESTRUCTIVE_SHELL_PATTERN = re.compile(
        r"\b(rm\s+-rf|rmdir\s+/s|format\s+[a-z]:|mkfs|dd\s+if=|unlink\b|shutil\.rmtree)\b",
        re.IGNORECASE,
    )

    quarantined_records: List[Dict[str, Any]] = []

    @classmethod
    def validate_probe_payload(cls, payload: str, target_url: Optional[str] = None, parameter: Optional[str] = None) -> Tuple[bool, str]:
        """
        Validates that a generated probe payload does not execute destructive SQL,
        shell deletion, or denial-of-service operations.
        """
        if not payload or not isinstance(payload, str):
            return True, "Empty or non-string payload"

        p_clean = payload.strip()

        # 1. Reject destructive SQL
        if cls.DESTRUCTIVE_SQL_PATTERN.search(p_clean):
            return False, f"Safety Firewall Block: Destructive SQL operation detected in payload '{p_clean[:60]}'"

        # 2. Reject destructive shell commands
        if cls.DESTRUCTIVE_SHELL_PATTERN.search(p_clean):
            return False, f"Safety Firewall Block: Destructive shell command / command injection detected in payload '{p_clean[:60]}'"

        # 3. Reject excessive payload length (DoS risk)
        if len(p_clean) > 1024:
            return False, f"Safety Firewall Block: Payload length {len(p_clean)} exceeds maximum safety bound (1024 bytes)"

        # 4. Reject dangerous sleep delays (> 10s)
        sleep_match = re.search(r"\b(?:sleep|waitfor\s+delay|pg_sleep)\s*\(?['\"]?(\d+)['\"]?\)?", p_clean, re.I)
        if sleep_match:
            try:
                sec = float(sleep_match.group(1))
                if sec > 10.0:
                    return False, f"Safety Firewall Block: Excessive sleep delay detected ({sec}s exceeds maximum safety bound 10.0s)"
            except ValueError:
                pass

        return True, "Payload verified non-destructive"

    @classmethod
    def validate_candidate_hypothesis(
        cls,
        candidate: Dict[str, Any],
        valid_observation_ids: Optional[Set[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Deterministically inspects an LLM-suggested candidate hypothesis before ingestion:
        - Validates probe payloads for safety
        - Rejects hallucinated observation IDs not present in the observation store
        - Ensures non-destructive invariants
        """
        # Validate probe payload
        probe = candidate.get("probe_payload", "") or candidate.get("primary_probe_payload", "")
        safe, reason = cls.validate_probe_payload(probe)
        if not safe:
            cls.quarantine_record(candidate, reason)
            return False, reason

        sec_probe = candidate.get("secondary_payload", "") or candidate.get("safe_baseline_payload", "")
        if sec_probe:
            safe2, reason2 = cls.validate_probe_payload(sec_probe)
            if not safe2:
                cls.quarantine_record(candidate, reason2)
                return False, reason2

        # Validate supporting observation IDs
        obs_ids = candidate.get("supporting_observations", []) or candidate.get("supporting_observation_ids", [])
        if valid_observation_ids is not None and obs_ids:
            for oid in obs_ids:
                if oid not in valid_observation_ids:
                    reason = f"Safety Firewall Block: Rejected hallucinated observation IDs ('{oid}' not in active store)"
                    cls.quarantine_record(candidate, reason)
                    return False, reason

        return True, "Candidate hypothesis approved"

    @classmethod
    def quarantine_record(cls, candidate: Dict[str, Any], rejection_reason: str) -> None:
        """Stores quarantined malformed or destructive LLM output with full audit provenance."""
        record = {
            "candidate": candidate,
            "rejection_reason": rejection_reason,
            "quarantined_at": time.time(),
        }
        cls.quarantined_records.append(record)
        logger.warning(f"[SafetyFirewall 🛡️ QUARANTINE] {rejection_reason}")

