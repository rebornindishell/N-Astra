import json
import logging
import os
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Any, Optional

from config import config

logger = logging.getLogger("ai_asset_discovery.core.nuclei_dast_server")


class NucleiDASTServerManager:
    """
    Manages the lifecycle of the persistent Nuclei DAST Server daemon (`nuclei -dts -dast`).
    Enables zero-overhead, live stream injection of authenticated HTTP requests
    harvested from headless crawlers, SPA forms, and API specs directly into
    Nuclei's dynamic in-memory fuzzing queue.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9055,
        token: Optional[str] = None,
        report_path: Optional[Path] = None,
    ):
        self.host = host
        self.port = port
        self.token = token
        self.report_path = report_path or (config.output_dir / "nuclei_dast_report.json")
        self._process: Optional[subprocess.Popen] = None
        self._server_url = f"http://{self.host}:{self.port}"

    def is_listening(self) -> bool:
        """Verifies whether the DAST server is actively responding on its HTTP port."""
        try:
            req = urllib.request.Request(f"{self._server_url}/stats")
            if self.token:
                req.add_header("X-DAST-Token", self.token)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=1) as resp:
                return resp.status in (200, 400, 404)
        except Exception:
            return False

    def is_running(self) -> bool:
        """Checks whether the Nuclei DAST server process is alive and responsive."""
        if self._process is not None:
            if self._process.poll() is not None:
                self._process = None
                return False
            return True
        return self.is_listening()

    def start(
        self,
        templates_path: Optional[Path] = None,
        report_path: Optional[Path] = None,
        concurrency: Optional[int] = None,
        rate_limit: Optional[int] = None,
        timeout_sec: int = 12,
    ) -> bool:
        """Starts the persistent Nuclei DAST Server daemon with targeted fuzzing templates."""
        if report_path:
            self.report_path = Path(report_path)

        if self.is_running():
            logger.info(f"[Nuclei DAST Server] Already running at {self._server_url}")
            return True

        # Resolve DAST templates directory
        t_path = Path(templates_path) if templates_path else config.nuclei_dast_templates_path
        if not t_path.exists():
            custom_dir = Path("custom_templates")
            if custom_dir.exists() and any(custom_dir.glob("*.yaml")):
                t_path = custom_dir

        cmd = [
            config.nuclei_path,
            "-dts",
            "-dast",
            "-dtsa", f"{self.host}:{self.port}",
            "-duc",
            "-ni",
        ]
        if t_path.exists():
            cmd.extend(["-t", str(t_path)])
        if concurrency:
            cmd.extend(["-c", str(concurrency)])
        if rate_limit:
            cmd.extend(["-rl", str(rate_limit)])
        if self.token:
            cmd.extend(["-dtst", self.token])
        cmd.append("-dtr")
        if self.report_path:
            self.report_path.parent.mkdir(parents=True, exist_ok=True)
            cmd.extend(["-jsonl", "-o", str(self.report_path)])

        log_path = config.output_dir / "nuclei_dast_server.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._log_file_handle = open(log_path, "a", encoding="utf-8")
            self._log_file_handle.write(f"\n--- [Nuclei DAST Server Daemon Started: {time.strftime('%Y-%m-%d %H:%M:%S')}] ---\n")
            self._log_file_handle.flush()
        except Exception:
            self._log_file_handle = None

        try:
            logger.info(f"[Nuclei DAST Server] Launching daemon: {' '.join(cmd)} (logging to {log_path})")
            self._process = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=self._log_file_handle or subprocess.DEVNULL,
                stderr=subprocess.STDOUT if self._log_file_handle else subprocess.DEVNULL,
                text=True,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            )

            # Wait for server to become responsive
            start_time = time.time()
            while time.time() - start_time < timeout_sec:
                time.sleep(1.0)
                if self.is_listening():
                    logger.info(f"[Nuclei DAST Server] Daemon successfully listening at {self._server_url}")
                    return True
                if self._process.poll() is not None:
                    logger.error(f"[Nuclei DAST Server] Daemon exited prematurely with code {self._process.returncode}")
                    return False
            return self.is_listening() or self.is_running()
        except Exception as err:
            logger.error(f"[Nuclei DAST Server] Failed to spawn daemon: {err}")
            if self._log_file_handle:
                try:
                    self._log_file_handle.close()
                except Exception:
                    pass
                self._log_file_handle = None
            return False

    def stop(self):
        """Cleanly terminates the DAST server daemon."""
        if self._process:
            try:
                self._process.terminate()
                self._process.wait(timeout=3)
            except Exception:
                try:
                    self._process.kill()
                except Exception:
                    pass
            finally:
                self._process = None
                if getattr(self, "_log_file_handle", None):
                    try:
                        self._log_file_handle.close()
                    except Exception:
                        pass
                    self._log_file_handle = None
                logger.info("[Nuclei DAST Server] Daemon stopped.")

    def get_stats(self) -> Optional[dict]:
        """Queries the /stats endpoint of the Nuclei DAST server."""
        try:
            req = urllib.request.Request(f"{self._server_url}/stats")
            if self.token:
                req.add_header("X-DAST-Token", self.token)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=3) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            logger.debug(f"[Nuclei DAST Server] Stats query notice: {e}")
        return None

    def wait_for_idle(self, timeout_sec: int = 45, poll_interval: float = 2.0) -> bool:
        """
        Polls the /stats endpoint or allows queued requests to finish fuzzing.
        """
        if not self.is_running():
            return True
        start_time = time.time()
        logger.info(f"[Nuclei DAST Server] Waiting for in-memory fuzzing queue to process (max {timeout_sec}s)...")
        time.sleep(min(timeout_sec, 4))
        while time.time() - start_time < timeout_sec:
            stats = self.get_stats()
            if stats:
                logger.debug(f"[Nuclei DAST Server] Current stats: {stats}")
            time.sleep(poll_interval)
        return True

    def forward_structured_request(
        self,
        req: Dict[str, Any],
        default_headers: Optional[Dict[str, str]] = None,
    ) -> bool:
        """
        Accepts a first-class HTTP request dictionary (from FormSynthesizer, APISpecIngestor, or Crawler)
        and forwards it to the Nuclei DAST server.
        """
        method = req.get("method", "GET")
        url = req.get("url") or req.get("base_url") or req.get("raw_url")
        if not url:
            return False

        merged_headers = dict(default_headers or {})
        if req.get("headers"):
            merged_headers.update(req["headers"])

        params = req.get("params") or req.get("query_params")
        body = req.get("body")
        if isinstance(body, dict):
            import json
            body = json.dumps(body)

        return self.forward_request(
            method=method,
            url=url,
            headers=merged_headers,
            params=params if isinstance(params, list) else None,
            body=str(body) if body else None,
        )

    def forward_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[List[tuple]] = None,
        body: Optional[str] = None,
    ) -> bool:
        """
        Forwards a captured HTTP transaction to the Nuclei DAST server for dynamic fuzzing.
        Formats request according to Nuclei DAST server API specification:
        POST /fuzz with JSON {"url": <target_url>, "raw_http": <raw_wire_http>}
        """
        target_url = url
        u_low = (url or "").lower()
        if any(term in u_low for term in ("/logout", "/logoff", "/signout", "logout.php", "logoff.php", "signout.php", "action=logout", "mode=logout", "do=logout", "/exit")):
            logger.debug(f"[Nuclei DAST Server] Skipping session termination endpoint: {url}")
            return False

        if params and method.upper() == "GET":
            qs = urllib.parse.urlencode(params)
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}{qs}"

        parsed = urllib.parse.urlparse(target_url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        host = parsed.netloc

        content_body = body or (urllib.parse.urlencode(params) if params and method.upper() == "POST" else "")

        # Format RFC raw HTTP request expected by Nuclei types.ParseRawRequestWithURL:
        # Line 1: METHOD PATH HTTP/1.1
        # Line 2: Host: <host>
        # Headers...
        # Blank line
        # Body (if any)
        raw_lines = [f"{method.upper()} {path} HTTP/1.1", f"Host: {host}"]

        req_headers = dict(headers or {})
        for k in list(req_headers.keys()):
            if k.lower() == "host":
                del req_headers[k]

        if content_body and method.upper() in ("POST", "PUT", "PATCH"):
            if not any(k.lower() == "content-type" for k in req_headers):
                body_stripped = content_body.strip()
                if body_stripped.startswith(("{", "[")):
                    req_headers["Content-Type"] = "application/json"
                elif body_stripped.startswith("<"):
                    req_headers["Content-Type"] = "application/xml"
                else:
                    req_headers["Content-Type"] = "application/x-www-form-urlencoded"
            if not any(k.lower() == "content-length" for k in req_headers):
                req_headers["Content-Length"] = str(len(content_body.encode("utf-8")))

        if not any(k.lower() == "user-agent" for k in req_headers):
            req_headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

        # Sanitize and deduplicate cookies if present
        for k in list(req_headers.keys()):
            if k.lower() == "cookie":
                raw_c = req_headers[k]
                c_pairs = {}
                for part in raw_c.split(";"):
                    if "=" in part:
                        c_k, c_v = part.split("=", 1)
                        c_pairs[c_k.strip()] = c_v.strip()
                if c_pairs:
                    req_headers[k] = "; ".join(f"{ck}={cv}" for ck, cv in c_pairs.items())

        for k, v in req_headers.items():
            clean_v = str(v).replace("\r", "").replace("\n", "").strip()
            raw_lines.append(f"{k}: {clean_v}")

        raw_lines.append("")
        if content_body:
            raw_lines.append(content_body)
        else:
            raw_lines.append("")

        raw_http = "\r\n".join(raw_lines)

        payload = {
            "url": target_url,
            "raw_http": raw_http,
        }

        try:
            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                f"{self._server_url}/fuzz",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            if self.token:
                req.add_header("X-DAST-Token", self.token)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=5) as resp:
                return resp.status in (200, 201, 202)
        except Exception as err:
            logger.debug(f"[Nuclei DAST Server] Notice forwarding request to {target_url}: {err}")
            return False

    def get_findings(self) -> List[dict]:
        """Ingests generated findings from the DAST report file."""
        if not self.report_path or not self.report_path.is_file():
            return []
        findings = []
        try:
            with open(self.report_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().strip()
                if not content:
                    return []
                if content.startswith("["):
                    raw_list = json.loads(content)
                else:
                    raw_list = []
                    for line in content.splitlines():
                        if line.strip():
                            try:
                                raw_list.append(json.loads(line))
                            except Exception:
                                pass
                EXCLUDED_DAST_TEMPLATES = {
                    "reflected-detection",
                    "http-request-smuggling-te-cl",
                }
                for item in raw_list:
                    tid = (item.get("template-id") or item.get("templateID") or "").lower()
                    if tid in EXCLUDED_DAST_TEMPLATES:
                        logger.debug(f"[Nuclei DAST Server] Suppressing noisy/false-positive template: {tid}")
                        continue

                    # Cookie injection verification gate:
                    # Generic cookie reflection without CRLF response splitting or session hijack is benign UI cookie reflection
                    if "cookie-injection" in tid:
                        req_text = item.get("request", "") or item.get("curl-command", "")
                        resp_text_low = (item.get("response") or "").lower()
                        has_crlf_input = any(c in req_text for c in ("%0d", "%0a", "%0D", "%0A", "\r", "\n"))
                        has_injected_header = any(h in resp_text_low for h in ("\r\nx-", "\nx-", "set-cookie: cve", "injected-header:"))
                        if not (has_crlf_input and has_injected_header):
                            logger.debug(f"[Nuclei DAST Server] Suppressing benign cookie reflection without CRLF splitting on {item.get('matched-at')}")
                            continue

                    resp_text = (item.get("response") or "")
                    status_code = item.get("status-code") or item.get("status_code")
                    if status_code in (400, 403, 404, 500) and "reflected" in tid:
                        continue

                    info = item.get("info", {})
                    finding = {
                        "template_id": item.get("template-id") or item.get("templateID") or "dast-vuln",
                        "template-id": item.get("template-id") or item.get("templateID") or "dast-vuln",
                        "name": info.get("name") or item.get("template-id") or "DAST Finding",
                        "severity": (info.get("severity") or "high").upper(),
                        "matched_at": item.get("matched-at") or item.get("matched") or item.get("host") or "",
                        "type": "dast_injection",
                        "description": info.get("description", ""),
                        "remediation": info.get("remediation", ""),
                        "cve_ids": (info.get("classification", {}) or {}).get("cve-id", []),
                        "cvss_score": (info.get("classification", {}) or {}).get("cvss-score", None),
                        "extracted_results": item.get("extracted-results", []),
                        "request": item.get("request", ""),
                        "response": item.get("response", ""),
                        "curl_command": item.get("curl-command", ""),
                        "timestamp": item.get("timestamp", ""),
                        "raw": item,
                    }
                    findings.append(finding)
        except Exception as err:
            logger.warning(f"[Nuclei DAST Server] Failed parsing DAST report: {err}")

        # Fallback: Parse daemon stdout log file for findings emitted to terminal
        log_path = config.output_dir / "nuclei_dast_server.log"
        if not findings and log_path.is_file():
            import re
            finding_pattern = re.compile(r"^\[([a-zA-Z0-9_-]+)\]\s+\[([a-zA-Z0-9_-]+)\]\s+\[([a-zA-Z0-9_-]+)\]\s+(https?://\S+)")
            try:
                with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
                    for line in lf:
                        clean_line = line.strip()
                        m = finding_pattern.match(clean_line)
                        if m:
                            tid, proto, sev, matched_url = m.groups()
                            if not any(f.get("template_id") == tid and f.get("matched_at") == matched_url for f in findings):
                                findings.append({
                                    "template_id": tid,
                                    "template-id": tid,
                                    "name": f"DAST: {tid}",
                                    "severity": sev.upper(),
                                    "matched_at": matched_url,
                                    "type": "dast_injection",
                                    "description": f"Nuclei DAST live detection for template '{tid}'",
                                    "remediation": "Validate, sanitize, and encode all user-supplied input parameters.",
                                    "cve_ids": [],
                                    "cvss_score": None,
                                    "extracted_results": [],
                                    "request": "",
                                    "response": "",
                                    "curl_command": "",
                                    "timestamp": "",
                                    "raw": {"line": clean_line},
                                })
            except Exception as log_parse_err:
                logger.debug(f"[Nuclei DAST Server] Notice parsing log fallback: {log_parse_err}")

        return findings


# Singleton instance for platform-wide reuse
nuclei_dast_server = NucleiDASTServerManager()
