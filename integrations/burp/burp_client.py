import json
import logging
import urllib.request
import urllib.error
from typing import Dict, List, Any, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.integrations.burp.client")


class BurpSuiteClient:
    """
    Unified client for Burp Suite Pro (REST API / Proxy) and Burp Suite Enterprise (GraphQL API).
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:1337",
        api_key: Optional[str] = None,
        is_enterprise: bool = False,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.is_enterprise = is_enterprise

    def test_connection(self) -> Tuple[bool, str]:
        """
        Diagnostic connection test returning (is_connected, detailed_message).
        """
        # Try REST API version endpoint
        endpoints = [
            f"{self.base_url}/v0.1/version",
            f"{self.base_url}/",
        ]
        
        last_error = "Unable to connect"
        for ep in endpoints:
            try:
                req = urllib.request.Request(ep)
                if self.api_key:
                    req.add_header("Authorization", f"Bearer {self.api_key}")
                    req.add_header("X-API-Key", self.api_key)
                with urllib.request.urlopen(req, timeout=1.0) as resp:
                    if resp.status in (200, 204):
                        return True, f"Successfully connected to Burp API at {self.base_url} (HTTP {resp.status})"
            except urllib.error.HTTPError as he:
                if he.code in (401, 403):
                    return False, f"Connected to {self.base_url} but Authentication Failed (HTTP {he.code}). Please supply a valid API Key."
                elif he.code in (200, 204):
                    return True, f"Connected to {self.base_url}"
                last_error = f"HTTP {he.code}: {he.reason}"
            except Exception as e:
                last_error = str(e)

        return False, f"Burp API at {self.base_url} not reachable: {last_error}."

    def is_connected(self) -> bool:
        connected, _ = self.test_connection()
        return connected

    def trigger_active_scan(self, target_urls: List[str]) -> Dict[str, Any]:
        """Trigger Burp Active Scanner against specific target URLs."""
        logger.info(f"Triggering Burp DAST Scan on {len(target_urls)} targets: {target_urls[:3]}")
        payload = {
            "urls": target_urls,
        }
        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{self.base_url}/v0.1/scan",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")

            with urllib.request.urlopen(req, timeout=10) as resp:
                loc = resp.headers.get("Location")
                task_id = loc.split("/")[-1] if loc else "scan_active"
                return {"status": "started", "task_id": task_id, "targets": target_urls}
        except Exception as e:
            return {
                "status": "error",
                "message": f"Burp API call failed: {e}",
                "targets": target_urls,
            }

    def poll_active_scan_issues(
        self,
        task_id: str,
        poll_interval: int = 5,
        max_wait_seconds: int = 60,
    ) -> List[Dict[str, Any]]:
        """
        Polls Burp Suite active scan task until completion or timeout, returning discovered issues.
        """
        import time
        endpoint = f"{self.base_url}/v0.1/scan/{task_id}"
        elapsed = 0
        logger.info(f"[*] Polling Burp active scan task '{task_id}' for up to {max_wait_seconds}s...")

        while elapsed < max_wait_seconds:
            try:
                req = urllib.request.Request(endpoint)
                if self.api_key:
                    req.add_header("Authorization", f"Bearer {self.api_key}")
                with urllib.request.urlopen(req, timeout=8) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    status = data.get("scan_status", "unknown")
                    issues = data.get("issue_events", [])
                    logger.debug(f"Burp task {task_id} status: {status} ({len(issues)} issues found)")
                    if status in ("succeeded", "failed") or len(issues) > 0:
                        normalized = []
                        for issue in issues:
                            info = issue.get("issue", issue)
                            normalized.append({
                                "name": info.get("name") or "Burp Finding",
                                "severity": (info.get("severity") or "MEDIUM").upper(),
                                "confidence": info.get("confidence", "Certain"),
                                "matched_at": info.get("origin") or info.get("path") or "",
                                "description": info.get("description_html") or info.get("detail", ""),
                                "remediation": info.get("remediation_html") or info.get("remediation", ""),
                                "source": "burp_suite_dast",
                            })
                        if normalized or status in ("succeeded", "failed"):
                            return normalized
            except Exception as e:
                logger.debug(f"Burp poll error: {e}")

            time.sleep(poll_interval)
            elapsed += poll_interval

        return self.fetch_scan_issues(task_id)

    def fetch_scan_issues(self, task_id: Optional[str] = None) -> List[Dict[str, Any]]:
        endpoint = f"{self.base_url}/v0.1/scan/{task_id}" if task_id else f"{self.base_url}/v0.1/knowledge_base/issue_definitions"
        try:
            req = urllib.request.Request(endpoint)
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                issues = data.get("issue_events", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
                normalized = []
                for issue in issues:
                    info = issue.get("issue", issue)
                    normalized.append({
                        "name": info.get("name") or "Burp Finding",
                        "severity": (info.get("severity") or "MEDIUM").upper(),
                        "confidence": info.get("confidence", "Certain"),
                        "matched_at": info.get("origin") or info.get("path") or "",
                        "description": info.get("description_html") or info.get("detail", ""),
                        "remediation": info.get("remediation_html") or info.get("remediation", ""),
                        "source": "burp_suite_dast",
                    })
                return normalized
        except Exception as e:
            logger.debug(f"Could not fetch Burp issues from {endpoint}: {e}")
            return []
