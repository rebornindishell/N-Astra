import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.sqlmap")


def run_sqlmap_smart_verification(
    target_urls: List[str],
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 120,
    max_targets: int = 35,
    allowed_host: Optional[str] = None,
    tamper: Optional[str] = None,
    dbms: Optional[str] = None,
    proxy: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Run SQLMap in non-destructive verification mode (--batch --level=2 --risk=1).
    Extracts deterministic proof of SQL injection (DBMS type, banner, and injection vector).
    Supports adaptive tamper script injection and DBMS target hints.
    """
    sqlmap_bin = config.sqlmap_path
    if not sqlmap_bin or not Path(sqlmap_bin).exists():
        logger.debug(f"SQLMap not found at '{sqlmap_bin}'. Skipping SQLMap verification.")
        return []

    from urllib.parse import urlparse
    expected_host = allowed_host.split(":")[0].lower() if allowed_host else None

    # Normalize targets: support either string URLs or structured request dicts
    clean_targets = []
    for t in target_urls:
        item = t if isinstance(t, dict) else ({"url": t, "method": "GET"} if isinstance(t, str) else None)
        if not item:
            continue
        u = item.get("url", "")
        if expected_host and u:
            try:
                t_host = urlparse(u).netloc.split(":")[0].lower()
                if t_host != expected_host and not t_host.endswith("." + expected_host):
                    logger.warning(f"[SQLMap Scope Guard] Rejecting out-of-scope URL: {u}")
                    continue
            except Exception:
                continue
        clean_targets.append(item)

    param_targets = []
    for item in clean_targets:
        u = item.get("url", "")
        if "?" in u or item.get("data") or item.get("body") or item.get("post_data") or item.get("json") or item.get("params") or item.get("method") in ("POST", "PUT", "PATCH"):
            param_targets.append(item)

    if not param_targets:
        return []

    # Prioritize endpoints with likely injection parameters
    def _target_priority(item: Dict[str, Any]) -> int:
        u_str = (item.get("url", "") + " " + str(item.get("data") or "") + " " + str(item.get("body") or "") + " " + str(item.get("post_data") or "")).lower()
        if any(k in u_str for k in ("sqli", "id=", "id&", "cat=", "user", "search=", "query=", "artist=", "title=", "action=", "name=", "target=", "item=", "page=", "file=", "comment=", "msg=")):
            return 0
        return 1

    param_targets.sort(key=_target_priority)

    findings: List[Dict[str, Any]] = []

    for item in param_targets[:max_targets]:
        target = item.get("url", "")
        method = item.get("method", "GET").upper()
        post_data = item.get("data") or item.get("body") or item.get("post_data") or item.get("json") or item.get("params")
        target_headers = dict(headers or {})
        if item.get("headers"):
            target_headers.update(item["headers"])

        with tempfile.TemporaryDirectory() as out_dir:
            cmd = [
                sys.executable,
                str(sqlmap_bin),
                "-u", target,
                "--batch",
                "--smart",
                "--level", "1",
                "--risk", "1",
                "--banner",
                "--output-dir", out_dir,
                "--random-agent",
                "--disable-coloring",
                "--threads", "2",
            ]

            if method in ("POST", "PUT", "PATCH") and post_data:
                import json
                if isinstance(post_data, (dict, list)):
                    post_data_str = json.dumps(post_data)
                    if not any(k.lower() == "content-type" for k in target_headers):
                        target_headers["Content-Type"] = "application/json"
                else:
                    post_data_str = str(post_data)
                    if not any(k.lower() == "content-type" for k in target_headers):
                        s_str = post_data_str.strip()
                        if s_str.startswith(("{", "[")) and s_str.endswith(("}", "]")):
                            target_headers["Content-Type"] = "application/json"
                        elif s_str.startswith("<") and s_str.endswith(">"):
                            target_headers["Content-Type"] = "application/xml"
                cmd.extend(["--method", method, "--data", post_data_str])

            if tamper:
                cmd.extend(["--tamper", str(tamper)])

            if dbms:
                cmd.extend(["--dbms", str(dbms)])

            effective_proxy = proxy or getattr(config, "proxy", None)
            if effective_proxy:
                p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
                cmd.extend(["--proxy", p_url])

            if target_headers:
                cookie_val = target_headers.get("Cookie")
                if cookie_val:
                    cmd.extend(["--cookie", cookie_val])
                for k, v in target_headers.items():
                    if k.lower() != "cookie":
                        cmd.extend(["--header", f"{k}: {v}"])

            sub_env = dict(os.environ)
            if effective_proxy:
                p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
                sub_env["HTTP_PROXY"] = p_url
                sub_env["HTTPS_PROXY"] = p_url
                sub_env["ALL_PROXY"] = p_url
                if "NO_PROXY" in sub_env:
                    del sub_env["NO_PROXY"]

            try:
                logger.info(f"[*] Running SQLMap smart check on {target} (proxy: {effective_proxy or 'direct'})...")
                proc = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=timeout,
                    shell=False,
                    env=sub_env,
                )
                output = proc.stdout or ""

                # Check if SQLMap confirmed vulnerability
                is_vulnerable = "is vulnerable" in output.lower() or "sqlmap identified the following injection point" in output.lower()
                if is_vulnerable:
                    # Extract DBMS and injection technique
                    dbms_m = re.search(r"back-end DBMS:\s*(.*)", output, re.IGNORECASE)
                    dbms_info = dbms_m.group(1).strip() if dbms_m else "Relational Database"

                    param_m = re.search(r"Parameter:\s*(\w+)", output)
                    vuln_param = param_m.group(1) if param_m else "parameter"

                    banner_m = re.search(r"banner:\s*'(.*?)'", output, re.DOTALL)
                    banner = banner_m.group(1).strip() if banner_m else ""

                    finding = {
                        "name": f"SQL Injection (Confirmed by SQLMap) on '{vuln_param}'",
                        "template_id": "sqlmap-sqli",
                        "severity": "CRITICAL",
                        "matched_at": target,
                        "cve_ids": ["CWE-89"],
                        "cvss_score": 9.8,
                        "description": f"SQLMap confirmed database injection on parameter '{vuln_param}'. Back-end DBMS: {dbms_info}. {('Banner: ' + banner) if banner else ''}",
                        "remediation": "Apply parameterized prepared statements across all database queries. Validate input against a strict allowlist.",
                        "raw": {
                            "template-id": "sqlmap-sqli",
                            "info": {
                                "name": f"SQL Injection (Confirmed by SQLMap) on '{vuln_param}'",
                                "severity": "critical",
                                "description": f"Direct database command injection confirmed by SQLMap on parameter '{vuln_param}'.",
                                "impact": "Complete database compromise, data exfiltration, authentication bypass, and potential host takeover.",
                                "remediation": "Use parameterized queries with bound variables.",
                                "classification": {
                                    "cvss-score": 9.8,
                                    "cwe-id": ["CWE-89"],
                                },
                            },
                            "matched-at": target,
                            "request": f"{method} {target} HTTP/1.1\nHost: {target.split('/')[2] if '/' in target else 'target'}\n\n{post_data if method == 'POST' else f'[SQLMap Payload: {dbms_info}]'}",
                            "response": f"Back-end DBMS: {dbms_info}\nBanner: {banner}\n\nEvidence snippet from SQLMap:\n" + "\n".join([line for line in output.splitlines() if "injection point" in line.lower() or "dbms:" in line.lower() or "banner:" in line.lower()][:8]),
                            "curl-command": f"curl -i -s '{target}'",
                        },
                    }
                    findings.append(finding)
                    logger.info(f"[+] SQLMap confirmed finding: {finding['name']}")

            except subprocess.TimeoutExpired:
                logger.warning(f"SQLMap check timed out on {target}")
            except Exception as exc:
                logger.warning(f"SQLMap check notice: {exc}")

    return findings
