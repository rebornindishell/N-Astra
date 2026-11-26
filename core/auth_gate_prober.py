"""
N-Astra Platform — Read-Safe Unauthenticated Access-Control Prober
Ported and adapted from API-Hunter authprobe tool (tools/authprobe/main.go).
Inspects discovered REST and web endpoints WITHOUT any authentication header or cookie
to classify access-control gates and detect exposed/unprotected resources.

SAFETY INVARIANT:
This probe is strictly read-safe. It only transmits non-mutating GET and OPTIONS requests.
It never transmits POST, PUT, PATCH, or DELETE, guaranteeing zero data modification.
"""

import concurrent.futures
import logging
import ssl
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import urllib.request
import urllib.error

logger = logging.getLogger("ai_asset_discovery.core.auth_gate_prober")


class AuthProbeFinding:
    """Result of an unauthenticated probe on a single endpoint."""

    def __init__(
        self,
        url: str,
        probe_method: str = "GET",
        status_code: int = 0,
        classification: str = "UNKNOWN",
        location: str = "",
        body_length: int = 0,
        risk: str = "medium",
        error: str = "",
    ):
        self.url = url
        self.probe_method = probe_method
        self.status_code = status_code
        self.classification = classification
        self.location = location
        self.body_length = body_length
        self.risk = risk
        self.error = error

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "probe_method": self.probe_method,
            "status_code": self.status_code,
            "classification": self.classification,
            "location": self.location,
            "body_length": self.body_length,
            "risk": self.risk,
            "error": self.error,
        }


class AuthGateProber:
    """
    Read-safe, unauthenticated access-control classifier.
    Categorizes endpoints to prioritize broken access control (BAC/BOLA) testing.
    """

    RANK_ORDER = {
        "EXPOSED (2xx)": 0,
        "REACHED (4xx noauth)": 1,
        "METHOD-NOT-ALLOWED": 2,
        "SERVER-ERROR (5xx)": 3,
        "NOT-FOUND": 4,
        "RATE-LIMITED": 5,
        "PROTECTED": 6,
        "ERROR": 7,
    }

    RISK_ORDER = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
    }

    def __init__(self, timeout: float = 10.0, user_agent: str = "N-Astra-AuthProbe/1.0 (read-safe authorized audit)"):
        self.timeout = timeout
        self.user_agent = user_agent
        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

    def classify(self, status: int, location: str) -> str:
        """
        Classifies status code and redirect Location into an access-control gate.
        Matches API-Hunter classification logic.
        """
        loc_lower = (location or "").lower()
        login_redirect = bool(location) and any(kw in loc_lower for kw in ("sign-in", "signin", "login", "auth", "oauth", "sso"))

        from core.redirect_resolver import RedirectResolver
        if status in (301, 302, 303, 307, 308) and RedirectResolver.is_location_404_indicator(location):
            return "NOT-FOUND"

        if status in (401, 403):
            return "PROTECTED"
        if status in (301, 302, 303, 307, 308) and login_redirect:
            return "PROTECTED"
        if 200 <= status < 300:
            return "EXPOSED (2xx)"
        if status == 405:
            return "METHOD-NOT-ALLOWED"
        if status == 404:
            return "NOT-FOUND"
        if status == 429:
            return "RATE-LIMITED"
        if status in (400, 422, 415):
            # Endpoint exists and request reached handler/schema validation without an auth gate
            return "REACHED (4xx noauth)"
        if status >= 500:
            return "SERVER-ERROR (5xx)"

        return f"OTHER ({status})"

    def probe_one(self, url: str, probe_method: str = "GET", risk: str = "medium") -> AuthProbeFinding:
        """
        Executes a single unauthenticated HTTP request without following redirects.
        """
        # Custom redirect handler that does NOT follow redirects
        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_ctx),
            NoRedirectHandler
        )

        req = urllib.request.Request(
            url,
            method=probe_method,
            headers={
                "User-Agent": self.user_agent,
                "Accept": "application/json, */*",
            }
        )

        try:
            resp = opener.open(req, timeout=self.timeout)
            status = resp.status
            loc = resp.headers.get("Location", "")
            body = resp.read(2048)  # Sample first 2KB for length
            classification = self.classify(status, loc)
            return AuthProbeFinding(
                url=url,
                probe_method=probe_method,
                status_code=status,
                classification=classification,
                location=loc,
                body_length=len(body),
                risk=risk,
            )
        except urllib.error.HTTPError as e:
            # Captures 401, 403, 404, 405, 400, 500, or 3xx redirect
            status = e.code
            loc = e.headers.get("Location", "") if hasattr(e, "headers") else ""
            body = e.read(2048) if hasattr(e, "read") else b""
            classification = self.classify(status, loc)
            return AuthProbeFinding(
                url=url,
                probe_method=probe_method,
                status_code=status,
                classification=classification,
                location=loc,
                body_length=len(body),
                risk=risk,
            )
        except Exception as e:
            return AuthProbeFinding(
                url=url,
                probe_method=probe_method,
                status_code=0,
                classification="ERROR",
                risk=risk,
                error=str(e),
            )

    def probe_all(
        self,
        urls_or_items: List[Any],
        concurrency: int = 8,
        delay_between: float = 0.05,
    ) -> List[AuthProbeFinding]:
        """
        Probes a list of URLs or endpoint dictionaries concurrently.
        Returns findings sorted with most critical/exposed endpoints first.
        """
        endpoints_to_probe = []
        for item in urls_or_items:
            if isinstance(item, str):
                endpoints_to_probe.append({"url": item, "risk": "medium"})
            elif isinstance(item, dict):
                url = item.get("url") or item.get("original_url")
                if url:
                    endpoints_to_probe.append({"url": url, "risk": item.get("risk", "medium")})

        results: List[AuthProbeFinding] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            future_to_ep = {
                executor.submit(self.probe_one, ep["url"], "GET", ep["risk"]): ep
                for ep in endpoints_to_probe
            }

            for future in concurrent.futures.as_completed(future_to_ep):
                try:
                    f = future.result()
                    results.append(f)
                except Exception as ex:
                    logger.debug(f"Probe worker exception: {ex}")
                time.sleep(delay_between)

        # Sort: EXPOSED (2xx) and REACHED (4xx) first, then by risk
        def sort_key(finding: AuthProbeFinding):
            class_rank = self.RANK_ORDER.get(finding.classification, 99)
            risk_rank = self.RISK_ORDER.get(finding.risk.lower(), 99)
            return (class_rank, risk_rank)

        results.sort(key=sort_key)
        return results

    def generate_summary(self, findings: List[AuthProbeFinding]) -> Dict[str, Any]:
        """
        Generates aggregate statistics and security triage summaries.
        """
        counts: Dict[str, int] = {}
        for f in findings:
            counts[f.classification] = counts.get(f.classification, 0) + 1

        exposed = [f.to_dict() for f in findings if f.classification == "EXPOSED (2xx)"]
        reached_noauth = [f.to_dict() for f in findings if f.classification == "REACHED (4xx noauth)"]

        return {
            "total_probed": len(findings),
            "counts_by_class": counts,
            "exposed_endpoints_count": len(exposed),
            "reached_noauth_count": len(reached_noauth),
            "exposed_endpoints": exposed,
            "reached_noauth_endpoints": reached_noauth,
        }
