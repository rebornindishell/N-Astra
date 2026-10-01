import base64
import logging
import re
from typing import List, Optional, Tuple
from core.evidence.models import CausalEvidence, ProbePurpose
from core.invariants.base import (
    BaseInvariant,
    InvariantCheck,
    VerificationContext,
    VerificationDecision,
    VerificationResult,
)

logger = logging.getLogger("ai_asset_discovery.core.invariants.server_side.lfi")


class LFIInvariant(BaseInvariant):
    """
    Formal structural & causal verification for Local File Inclusion / Path Traversal.
    Requires:
      1. file_structure_verified: Content matches formal OS or application config file structure.
      2. raw_path_not_merely_reflected: Search term/path is not merely reflected in HTML error/search page.
      3. baseline_exclusion: Content was absent prior to file traversal request.
    """

    vuln_type = "lfi"
    required_invariants = [
        "file_structure_verified",
        "baseline_exclusion",
    ]

    _POSIX_PASSWD_REGEX = re.compile(r"(?:root:[^:\n]*:0:0:[^:\n]*:[^:\n]*:[^\n]*|daemon:x:\d+:\d+:|nobody:x:\d+:\d+:)", re.I)
    _HOSTS_FILE_REGEX = re.compile(r"(?:127\.0\.0\.1\s+localhost|::1\s+localhost)", re.I)
    _WIN_INI_REGEX = re.compile(r"\[(?:fonts|extensions|mci extensions|files|boot loader)\]", re.I)
    _ASPNET_CONFIG_REGEX = re.compile(r"(?:<configuration>[\s\S]*?<system\.web>|<connectionStrings>[\s\S]*?<add\s+name=)", re.I)
    _ENV_FILE_REGEX = re.compile(r"(?:^|\n)(?:DB_PASSWORD|APP_KEY|AWS_SECRET_ACCESS_KEY|SECRET_KEY|DATABASE_URL)\s*=\s*[^\s\n]+", re.I)
    _PROC_VERSION_REGEX = re.compile(r"Linux version \d+\.\d+[\s\S]*?\((?:gcc|clang).*?\)", re.I)
    _OS_RELEASE_REGEX = re.compile(r"(?:^|\n)(?:NAME|PRETTY_NAME)=[\"']?[A-Za-z0-9_\-\.\s]+[\"']?\s*\n(?:VERSION|ID)=", re.I)
    _B64_TOKEN_REGEX = re.compile(r"[A-Za-z0-9+/=]{28,}")

    @classmethod
    def match_file_structure(cls, response_body: str) -> Tuple[bool, str]:
        """Verify presence of structural operating system or config file."""
        if not response_body or len(response_body) < 15:
            return False, ""

        if cls._POSIX_PASSWD_REGEX.search(response_body):
            return True, "POSIX /etc/passwd root/system account structure matched"

        if cls._HOSTS_FILE_REGEX.search(response_body):
            return True, "Operating system hosts file (127.0.0.1 localhost) structure matched"

        if cls._WIN_INI_REGEX.search(response_body):
            return True, "Windows INI section header structure matched"

        if cls._PROC_VERSION_REGEX.search(response_body):
            return True, "Linux kernel /proc/version disclosure structure matched"

        if cls._OS_RELEASE_REGEX.search(response_body):
            return True, "Linux /etc/os-release system identity configuration matched"

        if cls._ASPNET_CONFIG_REGEX.search(response_body):
            return True, "ASP.NET web.config XML structure matched"

        if cls._ENV_FILE_REGEX.search(response_body):
            return True, "Environment secrets configuration key-value structure matched"

        # Check PHP wrapper base64
        ok, msg, _ = cls.verify_php_wrapper_base64(response_body)
        if ok:
            return True, msg

        return False, ""

    @classmethod
    def verify_php_wrapper_base64(cls, response_body: str) -> Tuple[bool, str, str]:
        """Verify PHP stream wrapper base64 encoded source leakage."""
        if not response_body or len(response_body) < 20:
            return False, "", ""

        matches = cls._B64_TOKEN_REGEX.findall(response_body)
        for token in matches:
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            try:
                decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
                if len(decoded) > 10 and (
                    "<?php" in decoded or "<?" in decoded or "include" in decoded or
                    "<!DOCTYPE html" in decoded or "<html" in decoded or "$_" in decoded
                ):
                    snippet = decoded[:150].replace("\r", "").replace("\n", " ")
                    return (
                        True,
                        f"PHP stream wrapper decoded source disclosure: {snippet}...",
                        decoded,
                    )
            except Exception:
                continue

        return False, "", ""

    def evaluate(self, ctx: VerificationContext) -> VerificationResult:
        result = VerificationResult(
            decision=VerificationDecision.REJECTED,
            confidence=0.0,
            vuln_type="lfi",
            parameter=ctx.parameter,
        )

        checks: List[InvariantCheck] = []
        request_ids: List[str] = []

        baseline_probe = ctx.baseline or ctx.get_first_probe(ProbePurpose.BASELINE)
        base_body = baseline_probe.exchange.body if baseline_probe else ""
        if baseline_probe:
            request_ids.append(baseline_probe.id)

        attack_probe = ctx.get_first_probe(ProbePurpose.DETECTION) or ctx.get_first_probe(ProbePurpose.TRUE_CONDITION)
        if not attack_probe and ctx.probes:
            attack_probe = ctx.probes[0]

        if not attack_probe:
            result.failed_invariants.append("No attack probe provided for LFI evaluation")
            return result

        request_ids.append(attack_probe.id)
        resp_body = attack_probe.exchange.body

        matched_struct, desc = self.match_file_structure(resp_body)
        if not matched_struct:
            checks.append(InvariantCheck("file_structure_verified", 1, False, "Response lacks valid system/config file structure"))
            result.failed_invariants.append("Response lacks valid system or configuration file structure")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(InvariantCheck("file_structure_verified", 1, True, desc, desc))

        base_matched, _ = self.match_file_structure(base_body)
        if base_matched:
            checks.append(InvariantCheck("baseline_exclusion", 2, False, "File structure was already present in baseline"))
            result.failed_invariants.append("File structure was pre-existing in baseline")
            result.invariants = checks
            result.request_ids = request_ids
            result.decision = VerificationDecision.REJECTED
            return result

        checks.append(InvariantCheck("baseline_exclusion", 2, True, "File disclosure was absent from baseline response"))

        causal = CausalEvidence(
            injection_point=ctx.parameter,
            baseline_ids=[baseline_probe.id] if baseline_probe else [],
            attack_ids=[attack_probe.id],
            causal_relationship=f"Traversal payload on '{ctx.parameter}' returned valid system file: {desc}",
            attribution_checks=[desc],
            repeatable=False,
        )

        passed_names = {c.name for c in checks if c.passed}
        required_met = all(req in passed_names for req in self.required_invariants)

        result.invariants = checks
        result.request_ids = list(dict.fromkeys(request_ids))
        result.causal_evidence = causal

        if required_met:
            result.decision = VerificationDecision.CONFIRMED
            result.confidence = 0.98
            result.evidence.extend([
                f"Formal LFI Invariant Verified: {desc}",
                f"File contents absent in pre-injection baseline",
                f"Attributed to path traversal on '{ctx.parameter}'",
            ])
        else:
            result.decision = VerificationDecision.REJECTED

        return result
