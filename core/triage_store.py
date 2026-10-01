import json
import logging
import os
import re
import time
import uuid
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.triage_store")

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
TRIAGE_RULES_FILE = DATA_DIR / "triage_rules.json"


class TriageStore:
    """
    Persistent Knowledge Base for Human-in-the-Loop Triage and Active Learning.
    Stores exact, scoped fingerprints of verified False Positives to prevent
    scanner repetition while avoiding dangerous over-generalization (false negatives).
    """

    _instance = None

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(TriageStore, cls).__new__(cls)
            cls._instance._init_store()
        return cls._instance

    def _init_store(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if not TRIAGE_RULES_FILE.exists():
            self._save_rules([])

    def _load_rules(self) -> List[Dict[str, Any]]:
        try:
            if TRIAGE_RULES_FILE.exists():
                with open(TRIAGE_RULES_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
        except Exception as e:
            logger.error(f"Error loading triage rules: {e}")
        return []

    def _save_rules(self, rules: List[Dict[str, Any]]) -> bool:
        for attempt in range(5):
            try:
                with open(TRIAGE_RULES_FILE, "w", encoding="utf-8") as f:
                    json.dump(rules, f, indent=2)
                return True
            except PermissionError:
                time.sleep(0.05 * (attempt + 1))
            except Exception as e:
                logger.error(f"Error saving triage rules: {e}")
                return False
        logger.error(f"Error saving triage rules: Permission denied after retries")
        return False

    def record_decision(
        self,
        target_domain: str,
        finding: Dict[str, Any],
        status: str,  # "FALSE_POSITIVE", "CONFIRMED", "ACCEPTED_RISK"
        reason: str,
        scope: str = "target",  # "target" or "global"
        length_tolerance: int = 15,
    ) -> Optional[Dict[str, Any]]:
        """
        Record a human triage decision. If marked FALSE_POSITIVE, create a precision fingerprint rule.
        """
        if status.upper() != "FALSE_POSITIVE":
            return None

        rules = self._load_rules()

        details = finding.get("details") or {}
        status_code = details.get("status_code")
        content_length = details.get("content_length")
        path = details.get("path") or ""
        template_id = finding.get("template_id") or "generic"

        # Construct fingerprint rule
        rule_id = str(uuid.uuid4())[:8]
        rule = {
            "id": rule_id,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scope": scope.lower(),
            "target_domain": target_domain.lower() if scope.lower() == "target" else "*",
            "template_id": template_id,
            "finding_name": finding.get("name", "Vulnerability"),
            "status_code": status_code,
            "content_length": content_length,
            "length_tolerance": length_tolerance,
            "path_pattern": path,
            "reason": reason,
            "suppression_count": 0,
        }

        # Avoid duplicate rules
        for existing in rules:
            if (
                existing.get("target_domain") == rule["target_domain"]
                and existing.get("template_id") == rule["template_id"]
                and existing.get("status_code") == rule["status_code"]
                and existing.get("content_length") == rule["content_length"]
                and existing.get("path_pattern") == rule["path_pattern"]
            ):
                existing["reason"] = reason
                existing["updated_at"] = rule["created_at"]
                self._save_rules(rules)
                return existing

        rules.append(rule)
        self._save_rules(rules)
        logger.info(f"[TRIAGE STORE] Registered new FP suppression rule [{rule_id}] for {rule['target_domain']}:{path}")
        return rule

    def add_manual_rule(
        self,
        target_domain: str = "*",
        path_pattern: str = "*",
        status_code: Optional[int] = None,
        content_length: Optional[int] = None,
        length_tolerance: int = 25,
        reason: str = "Manual suppression rule",
        template_id: str = "*",
    ) -> Dict[str, Any]:
        rules = self._load_rules()
        rule_id = str(uuid.uuid4())[:8]
        clean_domain = target_domain.strip().lower() if target_domain else "*"
        if clean_domain in ("", "all", "global"):
            clean_domain = "*"
        rule = {
            "id": rule_id,
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scope": "global" if clean_domain == "*" else "target",
            "target_domain": clean_domain,
            "template_id": template_id or "*",
            "finding_name": "Manual Rule",
            "status_code": int(status_code) if status_code is not None and str(status_code).isdigit() else None,
            "content_length": int(content_length) if content_length is not None and str(content_length).isdigit() else None,
            "length_tolerance": int(length_tolerance) if length_tolerance else 25,
            "path_pattern": path_pattern.strip() if path_pattern else "*",
            "reason": reason.strip() or "Manual FP suppression rule",
            "suppression_count": 0,
        }
        rules.append(rule)
        self._save_rules(rules)
        logger.info(f"[TRIAGE STORE] Created manual suppression rule [{rule_id}] for {rule['target_domain']}:{rule['path_pattern']}")
        return rule

    def is_suppressed(
        self,
        finding: Dict[str, Any],
        target_domain: str,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Check if a finding matches an active false-positive fingerprint.
        Returns (True, matching_rule) if suppressed, otherwise (False, None).
        """
        rules = self._load_rules()
        if not rules:
            return False, None

        details = finding.get("details") or {}
        status_code = details.get("status_code")
        content_length = details.get("content_length")
        path = details.get("path") or ""
        template_id = finding.get("template_id") or ""
        finding_name = finding.get("name") or ""
        tgt = target_domain.lower()

        for rule in rules:
            # 1. Target scope match
            r_domain = rule.get("target_domain", "*")
            if r_domain != "*" and r_domain != tgt and not tgt.endswith(f".{r_domain}"):
                continue

            # 2. Template / Finding type match
            r_template = rule.get("template_id")
            if r_template and r_template != "*" and r_template != template_id:
                continue

            # 3. Path match (exact or wildcard)
            r_path = rule.get("path_pattern")
            if r_path and r_path != "*" and r_path != path:
                continue

            # 4. Status code match
            r_status = rule.get("status_code")
            if r_status is not None and status_code is not None:
                if int(r_status) != int(status_code):
                    continue

            # 5. Content length match with tolerance
            r_len = rule.get("content_length")
            tol = rule.get("length_tolerance", 15)
            if r_len is not None and content_length is not None:
                try:
                    diff = abs(int(content_length) - int(r_len))
                    if diff > tol:
                        continue
                except (ValueError, TypeError):
                    pass

            # Increment suppression count and save
            rule["suppression_count"] = rule.get("suppression_count", 0) + 1
            self._save_rules(rules)
            logger.info(f"[TRIAGE STORE] Auto-suppressed finding '{finding_name}' on {path} via rule [{rule.get('id')}] ({rule.get('reason')})")
            return True, rule

        return False, None

    def list_rules(self) -> List[Dict[str, Any]]:
        return self._load_rules()

    def delete_rule(self, rule_id: str) -> bool:
        rules = self._load_rules()
        init_len = len(rules)
        rules = [r for r in rules if r.get("id") != rule_id]
        if len(rules) < init_len:
            self._save_rules(rules)
            logger.info(f"[TRIAGE STORE] Deleted rule [{rule_id}]")
            return True
        return False

    def export_ai_guidelines(self, target_domain: str) -> str:
        """
        Generate contextual few-shot triage guidelines for LLM adjudication without prompt bloat.
        """
        rules = self._load_rules()
        tgt = target_domain.lower()
        matching = [r for r in rules if r.get("target_domain") in ("*", tgt)]
        if not matching:
            return ""

        lines = ["\n### Learned Human Triage Guidelines (Historical False Positives):"]
        for r in matching[:8]:  # Limit to 8 to avoid prompt bloat
            scope_str = "Global" if r.get("target_domain") == "*" else r.get("target_domain")
            lines.append(
                f"- [{scope_str}] Endpoint '{r.get('path_pattern', '*')}' returning HTTP {r.get('status_code', '*')} "
                f"(~{r.get('content_length', '*')}B) is a confirmed FALSE POSITIVE: {r.get('reason', 'Generic error/WAF')}"
            )
        return "\n".join(lines)


triage_store = TriageStore()
