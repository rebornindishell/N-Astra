"""
AngularJS Client-Side Template Injection (CSTI) Scanner
Inspired by akha-xss angular_scanner.py.

Detects AngularJS scopes (ng-app, ng-controller, angular.js) and injects
deterministic mathematical expressions {{1337*31337}} to mathematically prove
template expression evaluation when '41897569' is rendered in the response.
"""

import logging
import re
import urllib.parse
from typing import Dict, List, Optional, Any, NamedTuple, Tuple

logger = logging.getLogger("ai_asset_discovery.core.angular_csti")

NG_APP_RE = re.compile(r"ng-app|ng-controller|data-ng-app", re.IGNORECASE)
ANGULAR_SCRIPT_RE = re.compile(r"<script[^>]+src=[\"'][^\"']*angular(?:\.min)?\.js[\"']", re.IGNORECASE)
ANGULAR_VERSION_RE = re.compile(
    r"angular[.\s]*version[\"\s]*[:=][\"\s]*[{\"'\s]*full[\"\s]*:[\"\s]*\"(\d+\.\d+\.\d+)\"",
    re.IGNORECASE,
)


class CSTIFinding(NamedTuple):
    endpoint_url: str
    parameter: str
    injected_expression: str
    evaluated_result: str
    version_detected: str
    evidence: str
    severity: str


class AngularJSScanner:
    """
    Scans parameterized endpoints for Client-Side Template Injection (CSTI).
    """

    CANARY_PAYLOAD = "{{1337*31337}}"
    CANARY_RESULT = "41897569"

    SANDBOX_ESCAPE_PAYLOADS = [
        "{{constructor.constructor('alert(1)')()}}",
        "{{$on.constructor('alert(1)')()}}",
        "{{a=toString().constructor.prototype;a.charAt=a.trim;$eval('x=alert(1)')}}",
    ]

    @staticmethod
    def is_angular_application(html_content: str) -> Tuple[bool, str]:
        """Checks if the page contains AngularJS indicators and extracts version if present."""
        if not html_content:
            return False, ""

        has_ng = bool(NG_APP_RE.search(html_content) or ANGULAR_SCRIPT_RE.search(html_content))
        version_match = ANGULAR_VERSION_RE.search(html_content)
        ver_str = version_match.group(1) if version_match else ("1.x" if has_ng else "")
        return has_ng, ver_str

    @classmethod
    def evaluate_csti_response(
        cls,
        endpoint_url: str,
        parameter: str,
        response_body: str,
        version_hint: str = "",
    ) -> Optional[CSTIFinding]:
        """
        Inspects whether the mathematical canary {{1337*31337}} was evaluated by the client/template
        into '41897569' instead of being rendered literally.
        """
        if not response_body:
            return None

        # If the literal canary remains, expression was NOT evaluated
        if cls.CANARY_PAYLOAD in response_body:
            return None

        # If mathematical product is present where injection occurred
        if cls.CANARY_RESULT in response_body:
            idx = response_body.find(cls.CANARY_RESULT)
            start = max(0, idx - 50)
            end = min(len(response_body), idx + len(cls.CANARY_RESULT) + 50)
            snippet = response_body[start:end].replace("\n", " ").replace("\r", "")

            evidence = (
                f"Client-Side Template Injection (CSTI) mathematically verified! "
                f"Expression '{cls.CANARY_PAYLOAD}' on parameter '{parameter}' was evaluated by the "
                f"AngularJS DOM engine into product '{cls.CANARY_RESULT}': {snippet}"
            )
            logger.info(f"[+] [Angular CSTI] Confirmed CSTI on {endpoint_url} (param: {parameter})")
            return CSTIFinding(
                endpoint_url=endpoint_url,
                parameter=parameter,
                injected_expression=cls.CANARY_PAYLOAD,
                evaluated_result=cls.CANARY_RESULT,
                version_detected=version_hint or "AngularJS 1.x",
                evidence=evidence,
                severity="HIGH",
            )

        return None
