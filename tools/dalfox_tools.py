import json
import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Any, Optional
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.dalfox")


def run_dalfox_xss_scan(
    target_urls: List[str],
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 60,
    allowed_host: Optional[str] = None,
    proxy: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Run Dalfox parameter-based XSS scanner to confirm DOM, Reflected, and Stored XSS.
    Returns structured vulnerability findings with wire-level evidence.
    """
    dalfox_bin = config.dalfox_path
    if not dalfox_bin or not Path(dalfox_bin).exists():
        logger.debug(f"Dalfox binary not found at '{dalfox_bin}'. Skipping Dalfox scan.")
        return []

    if not target_urls:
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
                    logger.warning(f"[Dalfox Scope Guard] Rejecting out-of-scope URL: {u}")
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

    # Prioritize targets with parameters most susceptible to XSS
    def _xss_target_priority(item: Dict[str, Any]) -> int:
        u = (item.get("url") or "").lower()
        b = str(item.get("data") or item.get("body") or item.get("post_data") or item.get("json") or "").lower()
        high_value = (
            "name=", "query=", "q=", "search=", "keyword=", "id=", "msg=",
            "message=", "comment=", "text=", "title=", "author=", "actor=",
            "content=", "desc=", "description=", "input=", "val=", "value=",
            "callback=", "redirect=", "url=", "page="
        )
        score = 0
        if any(p in u for p in high_value):
            score += 10
        if any(p in b for p in high_value):
            score += 10
        if "?" in u:
            score += 5
        if item.get("data") or item.get("body") or item.get("post_data") or item.get("json"):
            score += 5
        return -score

    param_targets.sort(key=_xss_target_priority)
    max_targets = 35

    findings: List[Dict[str, Any]] = []

    for item in param_targets[:max_targets]:
        target = item.get("url", "")
        method = item.get("method", "GET").upper()
        post_data = item.get("data") or item.get("body") or item.get("post_data") or item.get("json") or item.get("params")
        target_headers = dict(headers or {})
        if item.get("headers"):
            target_headers.update(item["headers"])

        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json") as tmp:
            out_file = tmp.name

        cmd = [
            dalfox_bin,
            "url",
            "--url", target,
            "--format", "json",
            "-o", out_file,
            "--silence",
            "--no-color",
            "--timeout", "8",
            "--on-session-loss", "continue",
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
            cmd.extend(["--method", method, "-d", post_data_str])

        if target_headers:
            cookie_val = None
            for k, v in target_headers.items():
                if k.lower() == "cookie":
                    cookie_val = v
                else:
                    cmd.extend(["-H", f"{k}: {v}"])
            if cookie_val:
                cmd.extend(["--cookies", cookie_val])

        effective_proxy = proxy or getattr(config, "proxy", None)
        if effective_proxy:
            p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            cmd.extend(["--proxy", p_url])

        sub_env = dict(os.environ)
        if effective_proxy:
            p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            sub_env["HTTP_PROXY"] = p_url
            sub_env["HTTPS_PROXY"] = p_url
            sub_env["ALL_PROXY"] = p_url
            if "NO_PROXY" in sub_env:
                del sub_env["NO_PROXY"]

        try:
            logger.info(f"[*] Running Dalfox XSS scan on: {target} (proxy: {effective_proxy or 'direct'})")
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

            raw_text = ""
            out_path = Path(out_file)
            if out_path.exists() and out_path.stat().st_size > 0:
                raw_text = out_path.read_text(encoding="utf-8", errors="ignore")
            elif proc.stdout and proc.stdout.strip().startswith("{"):
                raw_text = proc.stdout

            if raw_text:
                raw_items = []
                try:
                    parsed_json = json.loads(raw_text)
                    if isinstance(parsed_json, dict) and "findings" in parsed_json:
                        raw_items = parsed_json["findings"]
                    elif isinstance(parsed_json, list):
                        raw_items = parsed_json
                    elif isinstance(parsed_json, dict):
                        raw_items = [parsed_json]
                except Exception:
                    for line in raw_text.splitlines():
                        if line.strip().startswith("{"):
                            try:
                                raw_items.append(json.loads(line))
                            except Exception:
                                pass

                for item in raw_items:
                    f_type = item.get("type", "Reflected XSS")
                    type_desc = item.get("type_description") or f_type
                    param = item.get("param", "query")
                    poc_url = item.get("data", target)
                    evidence = item.get("evidence", "") or item.get("message_str", "")
                    sev = str(item.get("severity", "HIGH")).upper()
                    if sev == "INFO" and f_type in ("V", "R"):
                        sev = "MEDIUM" if f_type == "R" else "HIGH"

                    finding = {
                        "name": f"Cross-Site Scripting ({type_desc}) on '{param}'",
                        "template_id": "dalfox-xss",
                        "severity": sev if sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL") else "HIGH",
                        "matched_at": poc_url,
                        "cve_ids": ["CWE-79"],
                        "cvss_score": 7.5 if sev != "CRITICAL" else 9.0,
                        "description": f"Verified Cross-Site Scripting (XSS) detected by Dalfox on parameter '{param}'. {evidence}",
                        "remediation": "Contextually encode user input before rendering into HTML/DOM. Apply strict Content-Security-Policy (CSP).",
                        "raw": {
                            "template-id": "dalfox-xss",
                            "info": {
                                "name": f"Cross-Site Scripting ({type_desc}) on '{param}'",
                                "severity": sev.lower(),
                                "description": f"Verified XSS injection on parameter '{param}'.",
                                "impact": "Session hijacking, client-side data theft, and arbitrary JavaScript execution in user browser.",
                                "remediation": "Contextually encode all user-controlled data before rendering.",
                                "classification": {
                                    "cvss-score": 7.5,
                                    "cwe-id": ["CWE-79"],
                                },
                            },
                            "matched-at": poc_url,
                            "request": f"{method} {poc_url} HTTP/1.1\nUser-Agent: Dalfox\n\n{post_data if method == 'POST' else ''}",
                            "response": evidence or "Verified DOM/Reflected execution in browser context.",
                            "curl-command": f"curl -i -s '{poc_url}'",
                        },
                    }
                    findings.append(finding)
                    logger.info(f"[+] Dalfox confirmed XSS finding: {finding['name']}")

        except subprocess.TimeoutExpired:
            logger.warning(f"Dalfox timed out on {target}")
        except Exception as exc:
            logger.warning(f"Dalfox execution error: {exc}")
        finally:
            try:
                Path(out_file).unlink(missing_ok=True)
            except Exception:
                pass

    return findings
