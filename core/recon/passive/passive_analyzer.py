import logging
import re
import uuid
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse

from core.logic_auditor.models import LogicFinding
from core.secret_scanner import SecretScanner

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.passive_analyzer")


class PassiveExposureAnalyzer:
    """
    Passive Exposure & Sensitive Asset Analyzer.
    Evaluates responses of crawled static assets, diagnostic routes, and source files
    without intrusive parameter mutation, complying with target-agnostic invariants.
    """

    @classmethod
    def analyze_transaction(cls, tx: Dict[str, Any]) -> List[LogicFinding]:
        findings: List[LogicFinding] = []
        url = tx.get("url") or ""
        status = int(tx.get("status") or 0)
        body = tx.get("response_body") or ""

        if status != 200 or not body or len(body.strip()) < 10:
            return findings

        p_url = urlparse(url)
        path = p_url.path or "/"
        path_lower = path.lower()

        # 1. Git Repository Metadata Exposure
        if (".git/" in path_lower or path_lower.endswith(".git")) and (
            body.strip().startswith("ref: refs/")
            or ("[core]" in body and "repositoryformatversion" in body)
            or ("ref: refs/heads/" in body)
        ):
            findings.append(
                LogicFinding(
                    finding_id=f"finding_git_{uuid.uuid4().hex[:6]}",
                    title=f"Exposed Git Repository Metadata at '{path}'",
                    severity="HIGH",
                    vulnerability_type="sensitive_data_exposure",
                    workflow_id="static_asset_discovery",
                    endpoint=url,
                    parameter=None,
                    description=(
                        f"The application exposes internal Git version control metadata at '{path}'. "
                        "An attacker can reconstruct the entire application source code and commit history."
                    ),
                    proof_of_concept=(
                        f"GET {url}\nStatus: {status}\n"
                        f"Evidence: Git reference signature '{body.strip()[:60]}' confirmed in response."
                    ),
                    remediation="Block access to .git directories and version control metadata in web server configurations.",
                )
            )

        # 2. Unparsed Server-Side Source Code Disclosure
        if (
            path_lower.endswith("~")
            or path_lower.endswith(".bak")
            or path_lower.endswith(".old")
            or path_lower.endswith(".orig")
            or path_lower.endswith(".save")
            or "source" in path_lower
        ) and (
            body.strip().startswith("<?php")
            or ("<?php" in body and any(k in body for k in ("$db_", "$conn", "$password", "mysqli_", "PDO(", "eval(")))
        ):
            findings.append(
                LogicFinding(
                    finding_id=f"finding_src_{uuid.uuid4().hex[:6]}",
                    title=f"Source Code Disclosure via Backup File at '{path}'",
                    severity="HIGH",
                    vulnerability_type="source_code_disclosure",
                    workflow_id="static_asset_discovery",
                    endpoint=url,
                    parameter=None,
                    description=(
                        f"Unparsed PHP/backend source code was retrieved at '{path}'. "
                        "The server is delivering raw application scripts rather than executing them, "
                        "leaking backend architecture and database connection parameters."
                    ),
                    proof_of_concept=(
                        f"GET {url}\nStatus: {status}\n"
                        f"Evidence: Raw script opening tag and backend statements observed:\n{body[:200]}"
                    ),
                    remediation="Disable text/plain delivery of backup files and remove text editor swap/backup files from web roots.",
                )
            )

        # 3. Spring Boot Actuator Sensitive Exposure
        if "actuator" in path_lower:
            if "env" in path_lower and ("propertySources" in body or "systemProperties" in body):
                findings.append(
                    LogicFinding(
                        finding_id=f"finding_act_env_{uuid.uuid4().hex[:6]}",
                        title=f"Exposed Spring Boot Actuator Environment at '{path}'",
                        severity="CRITICAL",
                        vulnerability_type="sensitive_data_exposure",
                        workflow_id="static_asset_discovery",
                        endpoint=url,
                        parameter=None,
                        description=(
                            f"Spring Boot Actuator '/actuator/env' endpoint is publicly accessible at '{path}'. "
                            "It dumps runtime environment variables, system properties, and sensitive infrastructure configuration."
                        ),
                        proof_of_concept=(
                            f"GET {url}\nStatus: {status}\n"
                            f"Evidence: Actuator environment configuration keys observed in response JSON:\n{body[:250]}"
                        ),
                        remediation="Configure 'management.endpoints.web.exposure.exclude=env' or require administrative authentication.",
                    )
                )
            elif "health" in path_lower and ("status" in body and ("components" in body or "db" in body)):
                findings.append(
                    LogicFinding(
                        finding_id=f"finding_act_health_{uuid.uuid4().hex[:6]}",
                        title=f"Exposed Spring Boot Actuator Health Diagnostic at '{path}'",
                        severity="LOW",
                        vulnerability_type="information_disclosure",
                        workflow_id="static_asset_discovery",
                        endpoint=url,
                        parameter=None,
                        description=(
                            f"Spring Boot Actuator '/actuator/health' endpoint exposes backend subsystem details at '{path}'."
                        ),
                        proof_of_concept=f"GET {url}\nStatus: {status}\nEvidence: Subsystem health details:\n{body[:200]}",
                        remediation="Restrict actuator health details using 'management.endpoint.health.show-details=never'.",
                    )
                )

        # 4. Leaked Secrets & Hardcoded Credentials via SecretScanner
        secret_leaks = SecretScanner.scan_content(body, source_url=url)
        for s in secret_leaks:
            rule_title = s.get("name") or s.get("rule_name", "Secret Leak")
            findings.append(
                LogicFinding(
                    finding_id=f"finding_secret_{uuid.uuid4().hex[:6]}",
                    title=f"{rule_title} at '{path}'",
                    severity=s.get("severity", "HIGH"),
                    vulnerability_type="credential_exposure",
                    workflow_id="static_asset_discovery",
                    endpoint=url,
                    parameter=None,
                    description=s.get("description") or f"Passive analysis identified sensitive secrets exposed in response body: {rule_title}",
                    proof_of_concept=f"GET {url}\nStatus: {status}\nEvidence: {s.get('proof') or s.get('snippet', '')}",
                    remediation=s.get("remediation") or "Revoke exposed credentials immediately and remove secrets from web-accessible content.",
                )
            )

        # 5. Weak / Predictable Session Identifier Analysis
        resp_headers = tx.get("response_headers") or tx.get("headers") or {}
        set_cookie = ""
        for hk, hv in resp_headers.items():
            if str(hk).lower() == "set-cookie":
                set_cookie = str(hv)
                break
        if set_cookie:
            # Check for sequential integer session values (e.g. session=1, sid=42)
            cookie_match = re.search(r"\b([a-zA-Z0-9_\-\.]*(?:sess|token|auth|sid)[a-zA-Z0-9_\-\.]*)=([0-9]{1,6})(?:;|\s|$)", set_cookie, re.IGNORECASE)
            if cookie_match:
                cookie_val = cookie_match.group(1)
                findings.append(
                    LogicFinding(
                        finding_id=f"finding_weak_session_{uuid.uuid4().hex[:6]}",
                        title=f"Weak / Predictable Session Identifier at '{path}'",
                        severity="HIGH",
                        vulnerability_type="weak_session_management",
                        workflow_id="session_analysis",
                        endpoint=url,
                        parameter=None,
                        description=(
                            f"The server assigns a predictable, sequentially incrementing session identifier '{cookie_val}' "
                            f"via Set-Cookie header at '{path}'. Attackers can predict other active session IDs "
                            "and hijack legitimate user accounts without authentication."
                        ),
                        proof_of_concept=(
                            f"GET {url}\nStatus: {status}\n"
                            f"Evidence: Sequential session identifier observed in Set-Cookie: {set_cookie}"
                        ),
                        remediation="Generate session identifiers using cryptographically secure pseudorandom number generators (CSPRNG) with at least 128 bits of entropy.",
                    )
                )

        return findings
