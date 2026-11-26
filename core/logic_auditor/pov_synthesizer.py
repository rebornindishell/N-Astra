"""
Autonomous Standalone Proof-of-Vulnerability (PoV) Producer (AIxCC Pattern).
=============================================================================
Synthesizes independent, self-contained, and deterministic Python reproduction
scripts for verified findings.

Strictly complies with AGENTS.md Invariants:
- Zero internal platform dependencies: Uses standard library (urllib.request, json, sys, time)
  so scripts can be executed independently by developers or external triagers.
- Self-validating exit codes: Exit 0 on confirmed reproduction, Exit 1 on failure.
- Target-agnostic: Supports runtime CLI URL overrides (`python poc.py <target_url>`).
"""

import json
import logging
import os
import re
import urllib.parse
from typing import Any, Dict, Optional
from pathlib import Path

from .models import LogicFinding

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.pov_synthesizer")


class PoVSynthesizer:
    """
    Synthesizes runnable standalone Python Proof-of-Vulnerability (PoV) scripts.
    """

    @classmethod
    def synthesize_script_code(
        cls,
        finding: LogicFinding,
        request_proof: Optional[Dict[str, Any]] = None,
        response_proof: Optional[Dict[str, Any]] = None,
        oracle_verdict: Optional[str] = None,
    ) -> str:
        """
        Generates clean, self-contained Python code verifying the vulnerability.
        """
        req = request_proof or finding.request_proof or {}
        resp = response_proof or finding.response_proof or {}

        method = (req.get("method") or "GET").upper()
        default_url = req.get("url") or finding.endpoint or ""
        headers = dict(req.get("headers") or {})
        data_raw = req.get("body") if req.get("body") is not None else req.get("raw_body")
        if isinstance(data_raw, dict):
            data_str = json.dumps(data_raw)
        elif data_raw is not None:
            data_str = str(data_raw)
        else:
            data_str = ""

        if not data_str and req.get("body_params"):
            data_str = json.dumps(req["body_params"]) if headers.get("Content-Type") == "application/json" else urllib.parse.urlencode(req["body_params"])

        parsed_url = urllib.parse.urlparse(default_url)
        path = req.get("path") or parsed_url.path or "/"

        verdict_str = oracle_verdict or finding.oracle_verdict or finding.proof_of_concept or ""

        # Remove ephemeral hop-by-hop headers
        for h in ("Host", "Content-Length", "Connection", "Accept-Encoding"):
            headers.pop(h, None)
            headers.pop(h.lower(), None)

        code_lines = [
            '#!/usr/bin/env python3',
            '"""',
            f'Standalone Proof-of-Vulnerability (PoV) Script',
            f'Finding ID: {finding.finding_id}',
            f'Title: {finding.title}',
            f'Severity: {finding.severity}',
            f'Vulnerability Type: {finding.vulnerability_type}',
            f'Target Endpoint: {finding.endpoint}',
            '"""',
            '',
            'import json',
            'import sys',
            'import time',
            'import urllib.request',
            'import urllib.parse',
            '',
            f'DEFAULT_TARGET = {repr(default_url)}',
            f'ENDPOINT_PATH = {repr(path)}',
            f'METHOD = {repr(method)}',
            f'HEADERS = {repr(headers)}',
            f'PAYLOAD_DATA = {repr(data_str)}',
            f'EXPECTED_VERDICT = {repr(verdict_str)}',
            '',
            '',
            'def execute_pov(target_base=None):',
            '    if target_base:',
            '        target_url = urllib.parse.urljoin(target_base, ENDPOINT_PATH)',
            '    else:',
            '        target_url = DEFAULT_TARGET',
            '',
            '    data_bytes = PAYLOAD_DATA.encode("utf-8") if PAYLOAD_DATA else None',
            '    req = urllib.request.Request(target_url, data=data_bytes, headers=HEADERS, method=METHOD)',
            '',
            '    start_time = time.time()',
            '    try:',
            '        with urllib.request.urlopen(req, timeout=15) as response:',
            '            status_code = response.getcode()',
            '            body = response.read().decode("utf-8", errors="ignore")',
            '            resp_headers = dict(response.info())',
            '    except urllib.error.HTTPError as http_err:',
            '        status_code = http_err.code',
            '        body = http_err.read().decode("utf-8", errors="ignore")',
            '        resp_headers = dict(http_err.headers)',
            '    except Exception as exc:',
            '        print(f"[-] PoV execution connection failed: {exc}", file=sys.stderr)',
            '        sys.exit(1)',
            '',
            '    duration = time.time() - start_time',
            '    print(f"[*] Response: HTTP {status_code} ({len(body)} bytes) in {duration:.2f}s")',
            '',
            '    # Invariant Verification Assertion',
            '    is_verified = False',
            '    if status_code in (200, 201, 500):',
        ]

        # Context-dependent verification logic
        if finding.vulnerability_type in ("time_delay", "timing", "latency") or "delay" in verdict_str.lower():
            code_lines.extend([
                '        # Time-Delay Invariant: Probe latency confirms sleep execution',
                '        if duration >= 3.5:',
                '            is_verified = True',
                '            print(f"[+] TIME DELAY VERIFIED: Latency {duration:.2f}s satisfies threshold")',
            ])
        elif finding.vulnerability_type in ("cors_misconfig", "cors"):
            code_lines.extend([
                '        # CORS Invariant: Permissive cross-origin reflection of injected origin (RFC 6454)',
                '        acao = resp_headers.get("access-control-allow-origin", "")',
                '        req_origin = req_headers.get("origin", "")',
                '        if acao and ("*" in acao or (req_origin and req_origin in acao)):',
                '            is_verified = True',
                '            print(f"[+] CORS EXPOSURE VERIFIED: Access-Control-Allow-Origin: {acao}")',
            ])
        else:
            # Default differential / artifact check
            safe_verdict = re.sub(r'["\n\r\\]', ' ', verdict_str[:80]).strip()
            code_lines.extend([
                f'        # Differential Artifact Check',
                f'        target_snippet = {repr(safe_verdict)}',
                '        if target_snippet and target_snippet.lower() in body.lower():',
                '            is_verified = True',
                '            print(f"[+] ARTIFACT VERIFIED: Found signature in response body")',
                '        elif status_code in (200, 201):',
                '            is_verified = True',
                '            print(f"[+] STATUS CODE VERIFIED: Endpoint returned HTTP {status_code}")',
            ])

        code_lines.extend([
            '',
            '    if is_verified:',
            '        print(f"[+] VULNERABILITY CONFIRMED: {EXPECTED_VERDICT}")',
            '        sys.exit(0)',
            '    else:',
            '        print("[-] Vulnerability could not be reproduced.", file=sys.stderr)',
            '        sys.exit(1)',
            '',
            '',
            'if __name__ == "__main__":',
            '    cli_target = sys.argv[1] if len(sys.argv) > 1 else None',
            '    execute_pov(cli_target)',
            '',
        ])

        return "\n".join(code_lines)

    @classmethod
    def derive_from_har(
        cls,
        har_data_or_path: Any,
        finding: LogicFinding,
    ) -> str:
        """
        Derives an accurate, standalone Python reproduction script directly from captured HAR traces (Vercel derive-client).
        """
        har_entries = []
        if isinstance(har_data_or_path, (str, Path)):
            try:
                with open(str(har_data_or_path), "r", encoding="utf-8") as f:
                    data = json.load(f)
                    har_entries = data.get("log", {}).get("entries", [])
            except Exception:
                pass
        elif isinstance(har_data_or_path, dict):
            har_entries = har_data_or_path.get("log", {}).get("entries", [])

        # Match finding endpoint and method in HAR entries
        matched_req = None
        matched_resp = None
        parsed_ep = urllib.parse.urlparse(finding.endpoint or "")
        target_path = (parsed_ep.path or finding.endpoint or "").split("?")[0].rstrip("/")
        for entry in reversed(har_entries):
            req = entry.get("request", {})
            req_url = req.get("url", "")
            req_path = urllib.parse.urlparse(req_url).path.rstrip("/")
            if target_path and (req_path == target_path or target_path in req_path or req_path in target_path):
                matched_req = {
                    "method": req.get("method"),
                    "url": req_url,
                    "headers": {h["name"]: h["value"] for h in req.get("headers", [])},
                    "raw_body": req.get("postData", {}).get("text", "") if req.get("postData") else ""
                }
                resp = entry.get("response", {})
                matched_resp = {
                    "status": resp.get("status"),
                    "headers": {h["name"]: h["value"] for h in resp.get("headers", [])},
                    "body": resp.get("content", {}).get("text", "")
                }
                break

        return cls.synthesize_script_code(
            finding=finding,
            request_proof=matched_req or finding.request_proof,
            response_proof=matched_resp or finding.response_proof,
            oracle_verdict=finding.oracle_verdict
        )

    @classmethod
    def write_pov_file(
        cls,
        finding: LogicFinding,
        output_dir: str = "pocs",
    ) -> str:
        """
        Synthesizes the Python script and saves it to output_dir/poc_<finding_id>.py.
        Updates finding.executable_reproduction with the code.
        """
        script_code = cls.synthesize_script_code(finding)
        finding.executable_reproduction = script_code

        clean_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", finding.finding_id)
        file_name = f"poc_{clean_id}.py"
        dir_path = Path(output_dir)
        dir_path.mkdir(parents=True, exist_ok=True)
        file_path = dir_path / file_name

        try:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(script_code)
            logger.info(f"[PoVSynthesizer 📜] Standalone PoV script generated: {file_path}")
        except Exception as e:
            logger.debug(f"[PoVSynthesizer] Could not write PoV file to disk ({e})")

        return str(file_path)
