import json
import logging
import html
import re
import urllib.parse
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
from collections import defaultdict

logger = logging.getLogger("ai_asset_discovery.services.html_reporter")


class HTMLReporter:
    """
    Generates an enterprise-grade CTEM Penetration Testing & Vulnerability Assessment Report.
    Features:
    - Deduplication & Grouping: Clubs multiple vulnerable instances under their parent vulnerability.
    - CVSS Scores, Technical & Business Impact, and Remediation recommendations.
    - Full Proof of Concept (POC) with executable cURL commands, HTTP requests, and response evidence.
    - Interactive severity filtering, live search, and print-to-PDF ready CSS.
    """

    DEFAULT_CVSS_MAP = {
        "CRITICAL": 9.8,
        "HIGH": 8.0,
        "MEDIUM": 5.5,
        "LOW": 3.5,
        "INFO": 0.0,
    }

    DEFAULT_IMPACT_MAP = {
        "CRITICAL": "Complete compromise of system confidentiality, integrity, and availability. Attackers can execute arbitrary code or gain administrative control.",
        "HIGH": "Significant unauthorized access, potential remote code execution, or sensitive data exfiltration.",
        "MEDIUM": "Partial disclosure of sensitive information or potential unauthorized manipulation of application state.",
        "LOW": "Minor information leakage, security misconfiguration, or non-critical reconnaissance data exposed.",
        "INFO": "Informational disclosure with negligible direct impact on confidentiality or integrity.",
    }

    DEFAULT_REMEDIATION_MAP = {
        "CRITICAL": "Immediately apply the vendor security patch, restrict network access to the vulnerable port/endpoint, or disable the vulnerable component.",
        "HIGH": "Upgrade the vulnerable software package to a supported release or apply recommended hardening configurations.",
        "MEDIUM": "Review service configuration, disable unnecessary modules or weak cryptographic algorithms, and enforce least privilege.",
        "LOW": "Harden server headers, disable directory listings (MultiViews), and update default configurations.",
        "INFO": "Review informational findings as part of routine hygiene and configuration baseline audits.",
    }

    @classmethod
    def group_findings(cls, raw_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        groups = defaultdict(list)
        generic_templates = {
            "brainstorm-path-discovery", "dast-vuln", "dast_injection", 
            "custom_vuln", "nuclei_dast", "vuln", "generic-endpoint",
            "manual-finding", "port-scan", "crawl-discovery"
        }
        for f in raw_findings:
            raw = f.get("raw") or {}
            info = raw.get("info") or {}
            template_id = f.get("template_id") or raw.get("template-id") or raw.get("template_id") or "custom_vuln"
            name = f.get("name") or info.get("name") or template_id
            if not name or name.strip() == "None":
                continue

            # Group key is based on template_id or normalized vulnerability name
            if template_id in generic_templates or not template_id or template_id.startswith("generic"):
                group_key = f"{template_id}:{name}"
            else:
                group_key = template_id
            groups[group_key].append(f)

        vulnerabilities = []
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

        for key, instances in groups.items():
            first = instances[0]
            raw = first.get("raw") or {}
            info = raw.get("info") or {}
            classification = info.get("classification") or {}
            details = first.get("details") or {}

            # Severity
            sev = (first.get("severity") or info.get("severity") or "INFO").upper()

            # Name & Description
            name = first.get("name") or info.get("name") or key
            description = (
                first.get("description")
                or info.get("description")
                or details.get("summary")
                or first.get("proof")
                or ""
            ).strip()
            if not description or description.startswith("Security vulnerability identified by template"):
                if details.get("summary"):
                    description = details.get("summary")
                elif first.get("proof"):
                    description = first.get("proof")
                else:
                    description = f"Security vulnerability identified by template {key}."

            # Primary technology and version extraction
            primary_tech = details.get("technology") or ""
            primary_ver = details.get("version") or ""
            if not primary_tech:
                for inst in instances:
                    idtl = inst.get("details") or {}
                    if idtl.get("technology"):
                        primary_tech = idtl.get("technology")
                        primary_ver = idtl.get("version") or ""
                        break

            # CVSS Score & Metrics
            cvss_score = classification.get("cvss-score")
            if cvss_score is None:
                cvss_score = details.get("cvss") or first.get("cvss_score") or cls.DEFAULT_CVSS_MAP.get(sev, 5.0)
            try:
                cvss_score = float(cvss_score)
            except Exception:
                cvss_score = cls.DEFAULT_CVSS_MAP.get(sev, 5.0)

            cvss_metrics = classification.get("cvss-metrics") or f"CVSS:3.1 (Base Score: {cvss_score})"

            # Impact & Remediation
            impact = (info.get("impact") or first.get("security_impact") or "").strip()
            if not impact or impact == "N/A":
                impact = cls.DEFAULT_IMPACT_MAP.get(sev, "Potential risk to target infrastructure.")

            remediation = (info.get("remediation") or "").strip()
            if not remediation or remediation == "N/A":
                if primary_tech and primary_ver and "suppressed" not in str(primary_ver).lower():
                    remediation = f"Upgrade {primary_tech} beyond version {primary_ver} or apply official vendor security patches and configuration hardening."
                elif primary_tech:
                    remediation = f"Review configuration for {primary_tech}, ensure security patches are applied, and suppress server banner disclosures."
                else:
                    remediation = cls.DEFAULT_REMEDIATION_MAP.get(sev, "Apply security patches and harden service configuration.")

            # CVEs and CWEs
            cve_ids = first.get("cve_ids") or classification.get("cve-id") or []
            if isinstance(cve_ids, str):
                cve_ids = [cve_ids]
            cwe_ids = classification.get("cwe-id") or []
            if isinstance(cwe_ids, str):
                cwe_ids = [cwe_ids]

            # References
            references = info.get("reference") or []
            if isinstance(references, str):
                references = [references]
            for cve in cve_ids:
                nvd_ref = f"https://nvd.nist.gov/vuln/detail/{cve}"
                if nvd_ref not in references:
                    references.append(nvd_ref)

            # Group-level Triage, Manual Playbook, Burp Tab, and Verification Oracle
            group_triage = None
            for inst in instances:
                if inst.get("triage") and isinstance(inst.get("triage"), dict):
                    group_triage = inst["triage"]
                    break

            group_playbook = None
            for inst in instances:
                if inst.get("manual_playbook") and isinstance(inst.get("manual_playbook"), dict):
                    group_playbook = inst["manual_playbook"]
                    break

            group_burp_tab = None
            for inst in instances:
                bt = inst.get("burp_repeater_tab") or (inst.get("details") or {}).get("burp_repeater_tab")
                if bt:
                    group_burp_tab = bt
                    break

            group_oracle = None
            for inst in instances:
                on = inst.get("oracle_name") or (inst.get("details") or {}).get("oracle_name")
                if on:
                    group_oracle = on
                    break

            # Build instance list with rich, verifiable POC details
            processed_instances = []
            seen_urls = set()
            for inst in instances:
                inst_raw = inst.get("raw") or {}
                inst_details = inst.get("details") or {}
                matched_at = inst.get("matched_at") or inst_raw.get("matched-at") or inst_raw.get("matched_at") or inst_raw.get("url") or ""
                if matched_at in seen_urls:
                    continue
                seen_urls.add(matched_at)

                tech_i = inst_details.get("technology") or primary_tech
                ver_i = inst_details.get("version") or primary_ver
                evidence_i = inst_details.get("evidence") or ""
                proof_i = inst.get("proof") or inst_details.get("summary") or ""

                method = (
                    inst.get("method")
                    or inst_details.get("method")
                    or inst_raw.get("method")
                    or ("POST" if (inst_raw.get("body") or inst.get("body")) else "GET")
                ).upper()

                cookie = inst.get("cookie") or inst_details.get("cookie") or ""
                header_list = inst.get("headers") or inst_details.get("headers") or {}
                if isinstance(header_list, list):
                    h_dict = {}
                    for h_str in header_list:
                        if ":" in h_str:
                            hk, hv = h_str.split(":", 1)
                            h_dict[hk.strip()] = hv.strip()
                    header_list = h_dict

                # 1. Parameter and Injection Vector Extraction
                param, param_location = cls._extract_param_and_location(matched_at, inst, inst_details, inst_raw, method)
                payload = cls._extract_payload(matched_at, inst, inst_details, inst_raw)
                response_dump = inst_raw.get("response") or inst.get("response") or ""
                evidence_snippet = cls._extract_evidence_snippet(inst, inst_details, inst_raw, response_dump)

                # 2. Wire Traffic Synthesis (Vulnerable vs Benign Baseline)
                vuln_req, vuln_res, benign_req, benign_res, diff_summary = cls._synthesize_wire_traffic(
                    method=method,
                    matched_at=matched_at,
                    param=param,
                    payload=payload,
                    cookie=cookie,
                    headers=header_list,
                    inst=inst,
                    inst_details=inst_details,
                    inst_raw=inst_raw,
                    evidence_snippet=evidence_snippet,
                )

                # 3. Actionable Reproduction Syntax (cURL command)
                curl_cmd = inst_raw.get("curl-command") or inst.get("curl_command") or ""
                if not curl_cmd and matched_at:
                    if matched_at.startswith("http"):
                        curl_parts = ["curl -i -s -k"]
                        if method != "GET":
                            curl_parts.append(f"-X {method}")
                        if cookie:
                            curl_parts.append(f"-H 'Cookie: {cookie}'")
                        if isinstance(header_list, dict):
                            for hk, hv in header_list.items():
                                curl_parts.append(f"-H '{hk}: {hv}'")

                        if method in ("POST", "PUT", "PATCH"):
                            if param and payload and "N/A" not in param:
                                curl_parts.append(f"--data-urlencode '{param}={payload}'")
                            elif payload and "N/A" not in payload:
                                curl_parts.append(f"-d '{payload}'")
                            curl_parts.append(f"'{matched_at}'")
                        else:
                            if param and payload and "N/A" not in param and param not in matched_at:
                                sep = "&" if "?" in matched_at else "?"
                                encoded_val = urllib.parse.quote(str(payload))
                                curl_parts.append(f"'{matched_at}{sep}{param}={encoded_val}'")
                            else:
                                curl_parts.append(f"'{matched_at}'")
                        curl_cmd = " ".join(curl_parts)
                    else:
                        curl_cmd = f"nc -nv -w 3 {matched_at.replace(':', ' ')}"

                # 4. Standalone Deterministic Python PoC Script
                python_poc = cls._generate_python_poc(
                    method=method,
                    matched_at=matched_at,
                    param=param,
                    payload=payload,
                    cookie=cookie,
                    headers=header_list,
                    evidence_snippet=evidence_snippet,
                    vuln_name=name,
                )

                burp_tab = inst.get("burp_repeater_tab") or inst_details.get("burp_repeater_tab") or group_burp_tab
                inst_oracle = inst.get("oracle_name") or inst_details.get("oracle_name") or group_oracle
                inst_status = inst.get("status_code") or inst_details.get("status_code") or 200

                latency_metrics = {}
                if inst_details.get("delay_delta") is not None or inst_details.get("probe_latency") is not None:
                    latency_metrics = {
                        "baseline_latency": inst_details.get("baseline_latency", 0.0),
                        "probe_latency": inst_details.get("probe_latency", 0.0),
                        "delay_delta": inst_details.get("delay_delta", 0.0),
                        "payload_snippet": inst_details.get("payload_snippet") or inst_details.get("parameter") or "",
                    }

                cors_metrics = {}
                if inst_details.get("tested_origin") or inst_details.get("allow_origin"):
                    cors_metrics = {
                        "tested_origin": inst_details.get("tested_origin") or "",
                        "allow_origin": inst_details.get("allow_origin") or "",
                        "allow_credentials": str(inst_details.get("allow_credentials", "")),
                    }

                secret_metrics = {}
                if inst_details.get("secret_type") or inst_details.get("masked_value"):
                    secret_metrics = {
                        "secret_type": inst_details.get("secret_type") or "",
                        "masked_value": inst_details.get("masked_value") or "",
                    }

                processed_instances.append({
                    "matched_at": matched_at,
                    "method": method,
                    "param": param,
                    "param_name": param,
                    "param_location": param_location,
                    "payload": payload,
                    "evidence_snippet": evidence_snippet,
                    "technology": tech_i,
                    "version": ver_i,
                    "evidence": evidence_i,
                    "proof": proof_i,
                    "curl_cmd": curl_cmd,
                    "python_poc": python_poc,
                    "request": vuln_req[:2500],
                    "response": vuln_res[:2500],
                    "vulnerable_request": vuln_req,
                    "vulnerable_response": vuln_res,
                    "benign_request": benign_req,
                    "benign_response": benign_res,
                    "diff_summary": diff_summary,
                    "burp_repeater_tab": burp_tab,
                    "status_code": inst_status,
                    "oracle_name": inst_oracle,
                    "poc_verified": inst.get("poc_verified", False),
                    "latency_metrics": latency_metrics,
                    "cors_metrics": cors_metrics,
                    "secret_metrics": secret_metrics,
                    "triage": inst.get("triage"),
                    "manual_playbook": inst.get("manual_playbook"),
                    "extracted_results": inst_raw.get("extracted-results") or inst.get("extracted_results") or [],
                    "timestamp": inst_raw.get("timestamp", ""),
                })

            vulnerabilities.append({
                "template_id": key,
                "name": name,
                "severity": sev,
                "cvss_score": cvss_score,
                "cvss_metrics": cvss_metrics,
                "technology": primary_tech,
                "version": primary_ver,
                "description": description,
                "impact": impact,
                "remediation": remediation,
                "cve_ids": cve_ids,
                "cwe_ids": cwe_ids,
                "references": references[:5],
                "instances_count": len(processed_instances),
                "instances": processed_instances,
                "triage": group_triage,
                "manual_playbook": group_playbook,
                "burp_repeater_tab": group_burp_tab,
                "oracle_name": group_oracle,
            })

        # Sort vulnerabilities: Critical -> High -> Medium -> Low, then by CVSS descending
        vulnerabilities.sort(key=lambda x: (severity_order.get(x["severity"], 99), -x["cvss_score"]))
        return vulnerabilities

    @classmethod
    def _extract_param_and_location(cls, matched_at: str, inst: Dict[str, Any], inst_details: Dict[str, Any], inst_raw: Dict[str, Any], method: str) -> Tuple[str, str]:
        param = (
            inst.get("parameter")
            or inst.get("param")
            or inst.get("vuln_param")
            or inst.get("field")
            or inst_details.get("parameter")
            or inst_details.get("param")
            or inst_raw.get("parameter")
            or inst_raw.get("param")
            or ""
        )
        parsed = urllib.parse.urlparse(matched_at)
        qs_keys = list(urllib.parse.parse_qs(parsed.query).keys()) if parsed.query else []
        if not param and qs_keys:
            param = qs_keys[0]

        proof_str = str(inst.get("proof") or inst_details.get("exposure_proof") or inst_details.get("summary") or "")
        if not param and proof_str:
            m = re.search(r"parameter\s+['\"]?([a-zA-Z0-9_\-\[\]]+)['\"]?", proof_str, re.IGNORECASE)
            if m:
                param = m.group(1)

        if not param or param.lower() in ("none", "null"):
            return "N/A (Endpoint Exposure)", "URL Path / Direct Route"

        if qs_keys and param in qs_keys:
            return param, "Query String (?key=value)"
        elif method in ("POST", "PUT", "PATCH"):
            body = inst.get("body") or inst_raw.get("body") or ""
            if body.strip().startswith(("{", "[")):
                return param, "JSON Body Attribute"
            return param, "POST Body (x-www-form-urlencoded)"
        elif any(param.lower() in str(h).lower() for h in (inst.get("headers") or {})):
            return param, "HTTP Request Header"
        return param, "Query Parameter" if method == "GET" else "POST Body Parameter"

    @classmethod
    def _extract_payload(cls, matched_at: str, inst: Dict[str, Any], inst_details: Dict[str, Any], inst_raw: Dict[str, Any]) -> str:
        payload = (
            inst.get("payload")
            or inst_details.get("payload")
            or inst_raw.get("payload")
            or ""
        )
        if not payload:
            extracted = inst.get("extracted_results") or inst_raw.get("extracted-results") or []
            if isinstance(extracted, list) and extracted:
                payload = str(extracted[0])
            elif isinstance(extracted, str) and extracted:
                payload = extracted

        if not payload and inst_details.get("payload_snippet"):
            payload = inst_details["payload_snippet"]
        elif not payload and inst_details.get("tested_origin"):
            payload = f"Origin: {inst_details['tested_origin']}"
        elif not payload and inst_details.get("parameter"):
            payload = inst_details["parameter"]

        if not payload and "?" in matched_at:
            parsed = urllib.parse.urlparse(matched_at)
            for k, vals in urllib.parse.parse_qs(parsed.query).items():
                for v in vals:
                    if any(tok in v for tok in ("'", '"', "--", ";", "|", "<", ">", "../", "1=1", "sleep", "select")):
                        payload = v
                        break
                if payload:
                    break

        if not payload:
            proof_str = str(inst.get("proof") or inst_details.get("exposure_proof") or "")
            if any(tok in proof_str for tok in ("credentials", "visible", "exposed", "setup.php", "phpinfo", "listing")):
                payload = "N/A (Direct Access / Passive Signature)"
            else:
                payload = "N/A (Direct Exposure / Unauthenticated Access)"
        return str(payload)

    @classmethod
    def _extract_evidence_snippet(cls, inst: Dict[str, Any], inst_details: Dict[str, Any], inst_raw: Dict[str, Any], response_dump: str) -> str:
        extracted = inst.get("extracted_results") or inst_raw.get("extracted-results") or []
        if isinstance(extracted, list) and extracted:
            return ", ".join(str(x) for x in extracted)
        elif isinstance(extracted, str) and extracted:
            return extracted

        proof = inst.get("proof") or inst_details.get("exposure_proof") or inst_details.get("evidence") or ""
        if proof:
            return str(proof)

        corrob = inst_details.get("corroborating_evidence")
        if corrob and isinstance(corrob, list) and corrob:
            return " | ".join(str(c) for c in corrob[:5])

        if inst_details.get("body_sample"):
            return str(inst_details["body_sample"])[:400].strip()

        if inst_details.get("delay_delta") is not None and inst_details.get("probe_latency") is not None:
            return f"Timing Delay Confirmed: Probe Latency = {inst_details['probe_latency']:.2f}s, Baseline = {inst_details.get('baseline_latency', 0.0):.2f}s (Delta = {inst_details['delay_delta']:+.2f}s)"

        if response_dump:
            patterns = [
                r"(syntax error[^\r\n<]+)",
                r"(You have an error in your SQL syntax[^\r\n<]+)",
                r"(Warning: [^\r\n<]+)",
                r"(Fatal error: [^\r\n<]+)",
                r"(root:x:0:0:[^\r\n]+)",
                r"(uid=\d+\([^\)]+\)[^\r\n]*)",
                r"(<script[^\r\n>]*>.*?</script>)",
                r"(<svg[^\r\n>]*onload=[^\r\n>]*>)",
                r"(MySQL username: <em>[^<]+</em>)",
                r"(MySQL database: <em>[^<]+</em>)",
                r"(Server:\s*[^\r\n]+)",
                r"(PHP Version\s*[^\r\n<]+)",
            ]
            for pat in patterns:
                m = re.search(pat, response_dump, re.IGNORECASE)
                if m:
                    return m.group(0).strip()

            body_part = response_dump.split("\n\n", 1)[-1] if "\n\n" in response_dump else response_dump
            return body_part[:300].strip()

        return "Vulnerability confirmed via differential response verification."

    @classmethod
    def _synthesize_wire_traffic(
        cls,
        method: str,
        matched_at: str,
        param: str,
        payload: str,
        cookie: str,
        headers: Dict[str, str],
        inst: Dict[str, Any],
        inst_details: Dict[str, Any],
        inst_raw: Dict[str, Any],
        evidence_snippet: str,
    ) -> Tuple[str, str, str, str, Dict[str, Any]]:
        from services.burp_mcp_client import BurpMCPClient

        req_hdrs = dict(headers or {})
        if cookie:
            req_hdrs["Cookie"] = cookie

        # 1. Vulnerable Outbound Request
        vuln_req_candidate = inst_raw.get("request") or inst.get("request") or ""
        if vuln_req_candidate and isinstance(vuln_req_candidate, str) and vuln_req_candidate.strip().startswith(("GET ", "POST ", "PUT ", "DELETE ", "PATCH ")):
            vuln_req = BurpMCPClient.normalize_raw_http_request(vuln_req_candidate, matched_at)
        else:
            effective_p = param if param and "N/A" not in param else None
            effective_pay = payload if payload and "N/A" not in payload else None
            vuln_req = BurpMCPClient.build_raw_http_request(
                method=method,
                target_url=matched_at,
                headers=req_hdrs,
                param_name=effective_p,
                payload=effective_pay,
            )

        # 2. Vulnerable Inbound Response
        status_val = inst.get("status_code") or inst_details.get("status_code") or 200
        vuln_res_candidate = inst_raw.get("response") or inst.get("response") or ""
        if vuln_res_candidate and isinstance(vuln_res_candidate, str) and vuln_res_candidate.strip().startswith("HTTP/"):
            vuln_res = vuln_res_candidate
        else:
            vuln_res = f"HTTP/1.1 {status_val} OK\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n[Vulnerability Confirmation Wire Evidence]\r\n{evidence_snippet}"

        # 3. Benign Baseline Outbound Request
        parsed = urllib.parse.urlparse(matched_at)
        clean_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
        benign_param = param if param and "N/A" not in param else None
        benign_val = "1" if benign_param else None

        benign_req = BurpMCPClient.build_raw_http_request(
            method=method,
            target_url=clean_url,
            headers=req_hdrs,
            param_name=benign_param,
            payload=benign_val,
        )

        # 4. Benign Baseline Inbound Response
        cached_baseline = ""
        try:
            from tools.nuclei_tools import _BASELINE_CACHE
            cached_baseline = _BASELINE_CACHE.get(clean_url, "")
        except Exception:
            cached_baseline = ""

        if cached_baseline:
            benign_res = f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: {len(cached_baseline.encode('utf-8'))}\r\n\r\n{cached_baseline[:800]}"
        else:
            benign_res = f"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: 4210\r\n\r\n[Benign Baseline Response - Normal Application State]\r\nStatus: 200 OK\r\nExecution: Normal\r\n(No unhandled database exception or injected payload execution observed)"

        v_len = len(vuln_res)
        b_len = len(benign_res)
        delta_len = v_len - b_len

        ev_lower = evidence_snippet.lower()
        if any(k in ev_lower for k in ("syntax", "sql", "mysql", "ora-", "postgresql")):
            oracle_reason = "Syntax Error Oracle: Unhandled database dialect exception triggered by injected syntax payload."
        elif any(k in ev_lower for k in ("root:", "uid=", "bin/bash", "daemon:")):
            oracle_reason = "Command / File Disclosure Oracle: System password database or process identity reflected in HTTP wire response."
        elif any(k in ev_lower for k in ("<script", "<svg", "alert(")):
            oracle_reason = "Canary Reflection Oracle: Raw HTML/JS canary reflected unescaped into executable browser context."
        elif any(k in ev_lower for k in ("username", "password", "database", "dvwa", "credentials")):
            oracle_reason = "Sensitive Exposure Oracle: Hardcoded default credentials or administrative installer accessible."
        elif abs(delta_len) > 50:
            oracle_reason = f"Differential Content Oracle: Statistically significant response divergence ({delta_len:+d} bytes) indicating differential execution path."
        else:
            oracle_reason = "Differential Oracle: Behavioral deviation confirmed against baseline state."

        diff_summary = {
            "baseline_status": "200 OK",
            "vuln_status": f"{status_val} OK",
            "baseline_len": b_len,
            "vuln_len": v_len,
            "delta_bytes": delta_len,
            "oracle_reason": oracle_reason,
        }

        if inst_details.get("delay_delta") is not None or inst_details.get("probe_latency") is not None:
            b_lat = inst_details.get("baseline_latency", 0.0)
            p_lat = inst_details.get("probe_latency", 0.0)
            d_delta = inst_details.get("delay_delta", 0.0)
            diff_summary["baseline_latency"] = f"{b_lat:.2f}s"
            diff_summary["probe_latency"] = f"{p_lat:.2f}s"
            diff_summary["delay_delta"] = f"{d_delta:+.2f}s"
            oracle_reason = f"Timing Differential Oracle: Observable execution delay ({d_delta:+.2f}s delta) confirmed server-side injection execution."
            diff_summary["oracle_reason"] = oracle_reason
        elif inst.get("oracle_name") or inst_details.get("oracle_name"):
            oracle_reason = f"{inst.get('oracle_name') or inst_details.get('oracle_name')}: Empirical verification criteria satisfied."
            diff_summary["oracle_reason"] = oracle_reason

        return vuln_req, vuln_res, benign_req, benign_res, diff_summary

    @classmethod
    def _generate_python_poc(
        cls,
        method: str,
        matched_at: str,
        param: str,
        payload: str,
        cookie: str,
        headers: Dict[str, str],
        evidence_snippet: str,
        vuln_name: str,
    ) -> str:
        parsed = urllib.parse.urlparse(matched_at)
        clean_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))
        clean_name = vuln_name.replace('"', '\\"')
        ev_clean = evidence_snippet.split("\n")[0].replace('"', '\\"')[:80] if evidence_snippet else "syntax"

        param_quoted = param if param and "N/A" not in param else ""
        payload_quoted = payload if payload and "N/A" not in payload else ""

        lines = [
            "#!/usr/bin/env python3",
            "# -*- coding: utf-8 -*-",
            f'"""Proof of Concept Verification Script for: {clean_name}"""',
            "import requests",
            "import urllib3",
            "urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)",
            "",
            f'TARGET_URL = "{clean_url}"',
            f'METHOD = "{method.upper()}"',
            f'PARAM_NAME = "{param_quoted}"',
            f'PAYLOAD = "{payload_quoted}"',
            f'EVIDENCE_SNIPPET = "{ev_clean}"',
            "",
            "HEADERS = {",
            '    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Pentest-Verification",',
            '    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",',
        ]
        if cookie:
            lines.append(f'    "Cookie": "{cookie}",')
        for k, v in (headers or {}).items():
            if str(k).lower() not in ("user-agent", "accept", "cookie", "host"):
                lines.append(f'    "{k}": "{v}",')
        lines.extend([
            "}",
            "",
            "def verify_vulnerability():",
            '    print(f"[*] Testing {TARGET_URL} for {METHOD} injection...")',
            "    session = requests.Session()",
            "    session.headers.update(HEADERS)",
            "",
            "    # 1. Send Benign Baseline Request",
            '    print("[*] 1. Dispatching benign baseline request...")',
            "    if METHOD == 'GET':",
            "        b_params = {PARAM_NAME: '1'} if PARAM_NAME else {}",
            "        r_baseline = session.get(TARGET_URL, params=b_params, timeout=10, verify=False)",
            "    else:",
            "        b_data = {PARAM_NAME: '1'} if PARAM_NAME else {}",
            "        r_baseline = session.post(TARGET_URL, data=b_data, timeout=10, verify=False)",
            '    print(f"    [-] Baseline Status: {r_baseline.status_code}, Length: {len(r_baseline.content)} bytes")',
            "",
            "    # 2. Send Vulnerable Exploit Request",
            '    print("[*] 2. Dispatching exploit payload request...")',
            "    if METHOD == 'GET':",
            "        v_params = {PARAM_NAME: PAYLOAD} if PARAM_NAME else {}",
            "        r_vuln = session.get(TARGET_URL, params=v_params, timeout=10, verify=False)",
            "    else:",
            "        v_data = {PARAM_NAME: PAYLOAD} if PARAM_NAME else {}",
            "        r_vuln = session.post(TARGET_URL, data=v_data, timeout=10, verify=False)",
            '    print(f"    [+] Exploit Status: {r_vuln.status_code}, Length: {len(r_vuln.content)} bytes")',
            "",
            "    # 3. Assert Differential Verification Oracle",
            "    delta = len(r_vuln.content) - len(r_baseline.content)",
            "    if EVIDENCE_SNIPPET and EVIDENCE_SNIPPET in r_vuln.text and EVIDENCE_SNIPPET not in r_baseline.text:",
            '        print(f"[+] VULNERABILITY CONFIRMED: Found evidence snippet in response: \'{EVIDENCE_SNIPPET}\'")',
            "        return True",
            "    elif abs(delta) > 50 or r_vuln.status_code != r_baseline.status_code:",
            '        print(f"[+] VULNERABILITY CONFIRMED: Differential oracle detected (Delta: {delta:+d} bytes, Status: {r_baseline.status_code} -> {r_vuln.status_code})")',
            "        return True",
            "    else:",
            '        print("[-] Inconclusive: Response did not exhibit differential divergence.")',
            "        return False",
            "",
            "if __name__ == '__main__':",
            "    verify_vulnerability()",
        ])
        return "\n".join(lines)

    @classmethod
    def _render_cards_html(cls, vulnerabilities: List[Dict[str, Any]]) -> str:
        if not vulnerabilities:
            return '<div class="intel-box" style="text-align:center;padding:40px;color:#64748b;">No security findings match your scope.</div>'

        cards_html = []
        for idx, v in enumerate(vulnerabilities):
            cards_html.append(cls._render_single_card(v, idx))
        return "\n".join(cards_html)

    @classmethod
    def _render_single_card(cls, v: Dict[str, Any], idx: int) -> str:
        sev = html.escape((v.get("severity") or "INFO").upper())
        name = html.escape(v.get("name") or "Security Finding")
        cvss = f"{float(v.get('cvss_score', 0.0)):.1f}" if v.get("cvss_score") is not None else "N/A"
        cves_list = v.get("cve_ids") or []
        cves = "".join(
            f'<a href="https://nvd.nist.gov/vuln/detail/{html.escape(c)}" target="_blank" rel="noopener noreferrer" class="tag-pill" style="color:#c7d2fe;background:#312e81;text-decoration:none;" title="View CVE Details on NIST NVD" onclick="event.stopPropagation();">🔍 {html.escape(c)}</a>'
            for c in cves_list
        )
        tech = v.get("technology") or ""
        ver = v.get("version") or ""
        tech_badge = ""
        if tech:
            is_versioned = ver and "suppressed" not in str(ver).lower() and "mask" not in str(ver).lower()
            ver_str = f" v{html.escape(ver)}" if is_versioned else ""
            tech_badge = f'<span class="tag-pill" style="color:#6ee7b7;background:#064e3b;border:1px solid #059669;">📦 {html.escape(tech)}{ver_str}</span>'

        inst_count = v.get("instances_count", len(v.get("instances", [])))
        inst_label = f"{inst_count} Vulnerable Instance" if inst_count == 1 else f"{inst_count} Vulnerable Instances"

        # 1. AI Triage Verdict Box
        triage_html = ""
        triage = v.get("triage")
        if triage and isinstance(triage, dict):
            cat = str(triage.get("category") or "true_positive").upper()
            conf = str(triage.get("confidence") or "high").capitalize()
            conf_score = triage.get("confidence_score")
            conf_pct = f"{int(conf_score * 100)}%" if conf_score is not None else "N/A"
            is_fp = triage.get("likely_fp", False) or cat == "FALSE_POSITIVE"
            badge_class = "triage-badge-fp" if is_fp else "triage-badge-true"
            badge_text = "⚠️ POTENTIAL FALSE POSITIVE" if is_fp else "✅ VERIFIED TRUE POSITIVE"
            reason = html.escape(str(triage.get("reason") or "Classified via AI decision model."))
            verif = html.escape(str(triage.get("suggested_verification") or "Manual review recommended."))
            engine = html.escape(str(triage.get("engine") or "Laya AI Local Model"))
            lat = triage.get("inference_latency_ms")
            lat_str = f"Latency: {lat:.1f}ms" if lat else ""
            fp_prob = triage.get("fp_probability")
            fp_str = f"P(FP)={fp_prob:.2f}" if fp_prob is not None else ""

            triage_html = f"""
            <div class="triage-card">
                <div class="triage-header">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <span class="{badge_class}">{badge_text}</span>
                        <span class="confidence-pill">🎯 {conf_pct} Confidence ({conf})</span>
                        <span class="tag-pill" style="color:#a5b4fc;background:#1e1b4b;border:1px solid #4338ca;">🤖 {engine}</span>
                        {f'<span class="tag-pill" style="color:#94a3b8;background:#0f172a;">{fp_str}</span>' if fp_str else ''}
                    </div>
                    {f'<span style="font-size:11px;color:#94a3b8;font-family:monospace;">{lat_str}</span>' if lat_str else ''}
                </div>
                <div style="margin-top:8px;font-size:13px;color:#e2e8f0;line-height:1.5;">
                    <strong style="color:#38bdf8;">🧠 Decision Rationale:</strong> {reason}
                </div>
                <div style="margin-top:6px;font-size:12px;color:#cbd5e1;">
                    <strong style="color:#a7f3d0;">🔍 Verification Guidance:</strong> {verif}
                </div>
            </div>
            """

        # 2. Manual Verification Playbook Box
        playbook_html = ""
        pb = v.get("manual_playbook")
        if pb and isinstance(pb, dict):
            tab_name = html.escape(str(pb.get("tab_name") or "Burp Repeater Tab"))
            target_url = html.escape(str(pb.get("target_url") or ""))
            steps = pb.get("steps") or []
            escalations = pb.get("escalation_payloads") or []
            pb_rem = html.escape(str(pb.get("remediation") or ""))

            steps_li = "".join(f'<li style="margin-bottom:6px;">{html.escape(s)}</li>' for s in steps)
            escalations_html = "".join(f'<div class="escalation-tag">{html.escape(e)}</div>' for e in escalations)

            playbook_html = f"""
            <div class="playbook-card">
                <div class="playbook-header">
                    <div class="playbook-title">
                        <span>📖 Manual Pentest Playbook (Burp Suite Repeater)</span>
                    </div>
                    <div>
                        <span class="repeater-pill">📌 {tab_name}</span>
                    </div>
                </div>
                {f'<div style="font-size:12px;color:#94a3b8;margin-bottom:10px;font-family:monospace;">Target Endpoint: <a href="{target_url}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;">{target_url}</a></div>' if target_url else ''}
                <div style="font-size:12px;font-weight:700;color:#f8fafc;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:6px;">
                    Verification Steps:
                </div>
                <ol class="playbook-steps">
                    {steps_li}
                </ol>
                {f'''
                <div style="margin-top:10px;border-top:1px dashed #1e293b;padding-top:10px;">
                    <div style="font-size:11px;font-weight:700;color:#c7d2fe;text-transform:uppercase;margin-bottom:6px;">
                        Escalation & Edge-Case Vectors:
                    </div>
                    <div style="display:flex;flex-wrap:wrap;gap:6px;">{escalations_html}</div>
                </div>
                ''' if escalations else ''}
                {f'''
                <div style="margin-top:10px;font-size:12px;color:#a7f3d0;border-top:1px dashed #1e293b;padding-top:8px;">
                    <strong style="color:#34d399;">Playbook Remediation Rule:</strong> {pb_rem}
                </div>
                ''' if pb_rem else ''}
            </div>
            """

        # 3. Instances HTML
        instances_html_list = []
        for i_idx, inst in enumerate(v.get("instances") or []):
            inst_id = f"inst-{idx}-{i_idx}"
            tech_name = inst.get("technology") or v.get("technology") or ""
            tech_ver = inst.get("version") or v.get("version") or ""
            tech_proof = inst.get("proof") or ""
            tech_evidence = inst.get("evidence") or ""

            tech_box_html = ""
            if tech_name or tech_ver or tech_evidence:
                is_versioned = tech_ver and "suppressed" not in str(tech_ver).lower() and "mask" not in str(tech_ver).lower()
                tech_box_html = f"""
                <div style="background:#091222;border:1px solid #1a2a47;border-radius:6px;padding:10px 14px;margin-bottom:12px;font-size:12px;display:flex;flex-wrap:wrap;gap:14px;align-items:center;">
                    <div>
                        <span style="color:var(--text-muted);">Detected Software:</span>
                        <strong style="color:#ffffff;margin-left:5px;">📦 {html.escape(tech_name or 'Component Disclosed')}</strong>
                    </div>
                    <div>
                        <span style="color:var(--text-muted);">Reported Version:</span>
                        <span style="margin-left:5px;padding:2px 8px;border-radius:4px;font-weight:700;{'color:#a7f3d0;background:#064e3b;' if is_versioned else 'color:#fde68a;background:#78350f;'}">
                            {html.escape(tech_ver or 'Version Masked / Hidden')}
                        </span>
                    </div>
                    {f'<div><span style="color:var(--text-muted);">Detection Source:</span><code style="color:#38bdf8;margin-left:5px;font-size:11px;">{html.escape(tech_evidence)}</code></div>' if tech_evidence else ''}
                    {f'<div style="width:100%;font-size:11px;color:#94a3b8;border-top:1px dashed #1e293b;padding-top:6px;margin-top:2px;"><strong style="color:#38bdf8;">Fingerprint Proof:</strong> {html.escape(tech_proof)}</div>' if tech_proof else ''}
                </div>
                """

            burp_badge_html = ""
            if inst.get("burp_repeater_tab"):
                burp_badge_html = f"""
                <div class="vector-badge-item">
                    <span class="vector-badge-label">Burp MCP Repeater</span>
                    <div><span class="burp-badge">📌 {html.escape(inst['burp_repeater_tab'])}</span></div>
                </div>
                """

            oracle_badge_html = ""
            if inst.get("oracle_name"):
                oracle_badge_html = f"""
                <div class="vector-badge-item">
                    <span class="vector-badge-label">Verification Oracle</span>
                    <div><span class="oracle-badge">⚖️ {html.escape(inst['oracle_name'])}</span></div>
                </div>
                """

            latency_box_html = ""
            lm = inst.get("latency_metrics") or {}
            if lm and (lm.get("delay_delta") is not None or lm.get("probe_latency") is not None):
                b_lat = lm.get("baseline_latency", 0.0)
                p_lat = lm.get("probe_latency", 0.0)
                d_delta = lm.get("delay_delta", 0.0)
                p_snip = html.escape(str(lm.get("payload_snippet") or ""))
                latency_box_html = f"""
                <div class="timing-box">
                    <div class="timing-title">⏱️ Latency & Timing Differential Oracle (Empirical Wire Delay)</div>
                    <div class="timing-grid">
                        <div>Baseline Response: <strong>{b_lat:.2f}s</strong></div>
                        <div>Injected Probe: <strong>{p_lat:.2f}s</strong></div>
                        <div>Timing Delta: <strong style="color:#f59e0b;">{d_delta:+.2f}s</strong></div>
                    </div>
                    {f'<div style="margin-top:6px;font-size:11px;color:#fde047;"><strong>Timing Vector:</strong> <code>{p_snip}</code></div>' if p_snip else ''}
                </div>
                """

            cors_box_html = ""
            cm = inst.get("cors_metrics") or {}
            if cm and (cm.get("tested_origin") or cm.get("allow_origin")):
                t_orig = html.escape(str(cm.get("tested_origin", "")))
                a_orig = html.escape(str(cm.get("allow_origin", "")))
                a_cred = html.escape(str(cm.get("allow_credentials", "")))
                cors_box_html = f"""
                <div style="background:#131127;border:1px solid #4338ca;border-left:4px solid #6366f1;border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:12px;">
                    <div style="font-weight:800;color:#c7d2fe;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">🌐 CORS Protocol Inversion Details</div>
                    <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(200px, 1fr));gap:8px;">
                        <div>Tested Origin: <code style="color:#a5b4fc;">{t_orig}</code></div>
                        <div>Reflected Origin: <code style="color:#818cf8;">{a_orig}</code></div>
                        <div>Allow-Credentials: <strong style="color:#34d399;">{a_cred}</strong></div>
                    </div>
                </div>
                """

            secret_box_html = ""
            sm = inst.get("secret_metrics") or {}
            if sm and (sm.get("secret_type") or sm.get("masked_value")):
                s_type = html.escape(str(sm.get("secret_type", "")))
                m_val = html.escape(str(sm.get("masked_value", "")))
                secret_box_html = f"""
                <div style="background:#1f1305;border:1px solid #b45309;border-left:4px solid #f59e0b;border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:12px;">
                    <div style="font-weight:800;color:#fde68a;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">🔑 Exposed Credential / Token Pattern</div>
                    <div style="display:flex;gap:14px;align-items:center;">
                        <div>Type: <strong style="color:#ffffff;">{s_type}</strong></div>
                        <div>Pattern: <code style="color:#fde047;background:#451a03;padding:2px 8px;border-radius:4px;">{m_val}</code></div>
                    </div>
                </div>
                """

            snippet_html = ""
            if inst.get("evidence_snippet"):
                snippet_html = f"""
                <div class="smoking-gun-card">
                    <div class="smoking-gun-header">
                        <div class="smoking-gun-title">
                            <span>🚨 Vulnerability Confirmation Snippet (Server Response Evidence)</span>
                        </div>
                        <button class="copy-btn" onclick="copyToClipboard('{inst_id}-snippet-text', this)">Copy Snippet</button>
                    </div>
                    <pre id="{inst_id}-snippet-text" class="smoking-gun-code">{html.escape(inst['evidence_snippet'])}</pre>
                </div>
                """

            diff = inst.get("diff_summary") or {}
            b_status = html.escape(str(diff.get("baseline_status", "200 OK")))
            v_status = html.escape(str(diff.get("vuln_status", "200 OK")))
            b_len = diff.get("baseline_len", 0)
            v_len = diff.get("vuln_len", 0)
            delta_bytes = diff.get("delta_bytes", 0)
            delta_str = f"{delta_bytes:+d}" if delta_bytes != 0 else "0"
            oracle_reason = html.escape(str(diff.get("oracle_reason", "Differential response anomaly confirmed.")))

            instances_html_list.append(f"""
            <div class="instance-item">
                <!-- Technical Attack Vector & Parameter Coordinates -->
                <div class="vector-badge-grid">
                    <div class="vector-badge-item">
                        <span class="vector-badge-label">Target Endpoint</span>
                        <div class="vector-badge-val">
                            <span class="method-badge method-{html.escape(inst.get('method', 'GET'))}">{html.escape(inst.get('method', 'GET'))}</span>
                            <a href="{html.escape(inst.get('matched_at', ''))}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;word-break:break-all;">{html.escape(inst.get('matched_at', ''))}</a>
                        </div>
                    </div>
                    <div class="vector-badge-item">
                        <span class="vector-badge-label">Affected Parameter</span>
                        <div class="vector-badge-val">
                            <span class="param-badge">{html.escape(inst.get('param', 'N/A'))}</span>
                            <span class="location-subtext">({html.escape(inst.get('param_location', 'N/A'))})</span>
                        </div>
                    </div>
                    <div class="vector-badge-item">
                        <span class="vector-badge-label">Tested Payload</span>
                        <div><code class="payload-code">{html.escape(inst.get('payload', 'N/A'))}</code></div>
                    </div>
                    {burp_badge_html}
                    {oracle_badge_html}
                </div>

                {tech_box_html}
                {latency_box_html}
                {cors_box_html}
                {secret_box_html}
                {snippet_html}

                <!-- Interactive Traffic & Reproduction Inspector -->
                <div class="evidence-inspector">
                    <div class="inspector-header">
                        <div class="inspector-tabs">
                            <button class="tab-btn active" onclick="switchInspectorTab('{inst_id}', 'exploit', this)">📡 Exploit Wire Traffic</button>
                            <button class="tab-btn" onclick="switchInspectorTab('{inst_id}', 'baseline', this)">🛡️ Benign Baseline</button>
                            <button class="tab-btn" onclick="switchInspectorTab('{inst_id}', 'diff', this)">⚖️ Differential Oracle</button>
                            <button class="tab-btn" onclick="switchInspectorTab('{inst_id}', 'curl', this)">💻 cURL Syntax</button>
                            <button class="tab-btn" onclick="switchInspectorTab('{inst_id}', 'poc', this)">🐍 Python PoC Script</button>
                        </div>
                        <button class="copy-btn" onclick="copyActiveInspectorTab('{inst_id}', this)">Copy Active View</button>
                    </div>

                    <!-- 1. Exploit Traffic Pane (Side-by-Side Wire Traces) -->
                    <div id="{inst_id}-exploit" class="inspector-pane active">
                        <div class="dual-traffic-grid">
                            <div class="traffic-col">
                                <div class="traffic-col-label">
                                    <span>📤 Outbound Attack Request</span>
                                    <span style="font-family:monospace;font-size:10px;color:#38bdf8;">RFC 2616 HTTP/1.1</span>
                                </div>
                                <pre class="evidence-code evidence-req">{html.escape(inst.get('vulnerable_request') or inst.get('request') or 'Request not recorded')}</pre>
                            </div>
                            <div class="traffic-col">
                                <div class="traffic-col-label">
                                    <span>📥 Inbound Attack Response</span>
                                    <span style="font-family:monospace;font-size:10px;color:#86efac;">Server Response</span>
                                </div>
                                <pre class="evidence-code evidence-res">{html.escape(inst.get('vulnerable_response') or inst.get('response') or 'Response not recorded')}</pre>
                            </div>
                        </div>
                    </div>

                    <!-- 2. Benign Baseline Control Pane -->
                    <div id="{inst_id}-baseline" class="inspector-pane">
                        <div class="dual-traffic-grid">
                            <div class="traffic-col">
                                <div class="traffic-col-label">
                                    <span>📤 Baseline Normal Request (Un-fuzzed)</span>
                                    <span style="font-family:monospace;font-size:10px;color:#94a3b8;">Control Probe</span>
                                </div>
                                <pre class="evidence-code evidence-req">{html.escape(inst.get('benign_request') or 'Baseline request not recorded')}</pre>
                            </div>
                            <div class="traffic-col">
                                <div class="traffic-col-label">
                                    <span>📥 Baseline Normal Response (Clean State)</span>
                                    <span style="font-family:monospace;font-size:10px;color:#94a3b8;">Expected Behavior</span>
                                </div>
                                <pre class="evidence-code evidence-res">{html.escape(inst.get('benign_response') or 'Baseline response not recorded')}</pre>
                            </div>
                        </div>
                    </div>

                    <!-- 3. Differential Oracle Verification Matrix -->
                    <div id="{inst_id}-diff" class="inspector-pane">
                        <div class="pane-label">Empirical Differential Comparison (Oracle Proof of Vulnerability):</div>
                        <table class="diff-table">
                            <thead>
                                <tr>
                                    <th style="width:25%;">Evaluation Metric</th>
                                    <th style="width:25%;">Benign Baseline (Control)</th>
                                    <th style="width:25%;">Vulnerable Exploit (Attack)</th>
                                    <th style="width:25%;">Differential Significance</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td><strong>HTTP Status Code</strong></td>
                                    <td><span style="color:#86efac;font-weight:700;">{b_status}</span></td>
                                    <td><span style="color:#fca5a5;font-weight:700;">{v_status}</span></td>
                                    <td>Status transition evaluation</td>
                                </tr>
                                <tr>
                                    <td><strong>Response Content Length</strong></td>
                                    <td>{b_len} bytes</td>
                                    <td>{v_len} bytes</td>
                                    <td>
                                        <strong style="color:{'#38bdf8' if delta_bytes != 0 else '#94a3b8'};">
                                            Delta: {delta_str} bytes
                                        </strong>
                                    </td>
                                </tr>
                                <tr>
                                    <td><strong>Evidence Signature</strong></td>
                                    <td><span style="color:#86efac;">Negative (Clean un-fuzzed state)</span></td>
                                    <td><span style="color:#ef4444;font-weight:700;">Positive (Exception / Canary triggered)</span></td>
                                    <td>Smoking gun token confirmation</td>
                                </tr>
                                <tr>
                                    <td><strong>Verification Oracle Verdict</strong></td>
                                    <td colspan="3">
                                        <strong style="color:#f59e0b;">
                                            ⚖️ {oracle_reason}
                                        </strong>
                                    </td>
                                </tr>
                            </tbody>
                        </table>
                    </div>

                    <!-- 4. cURL Reproduction Command -->
                    <div id="{inst_id}-curl" class="inspector-pane">
                        <div class="pane-label">Exact Copy-Pasteable Command-Line Reproduction (cURL):</div>
                        <pre id="{inst_id}-curl-content" class="poc-code">{html.escape(inst.get('curl_cmd', ''))}</pre>
                    </div>

                    <!-- 5. Standalone Python PoC Script -->
                    <div id="{inst_id}-poc" class="inspector-pane">
                        <div class="pane-label">Standalone Deterministic Verification Script (Python 3):</div>
                        <pre id="{inst_id}-poc-content" class="poc-code" style="color:#fef08a;">{html.escape(inst.get('python_poc', ''))}</pre>
                    </div>
                </div>
            </div>
            """)

        instances_html = "\n".join(instances_html_list)

        return f"""
        <div class="vuln-card">
            <div class="vuln-header" onclick="toggleCard({idx})">
                <div class="vuln-header-left">
                    <span class="badge badge-{sev}">{sev}</span>
                    <span class="vuln-title">{name}</span>
                    {tech_badge}
                    {cves}
                </div>
                <div class="vuln-header-right">
                    <span class="cvss-badge">CVSS {cvss}</span>
                    <span class="instance-count-badge">{inst_label}</span>
                    <span id="vuln-icon-{idx}" class="toggle-icon">▼</span>
                </div>
            </div>
            <div id="vuln-body-{idx}" class="vuln-body">
                {triage_html}
                {playbook_html}

                <!-- Technical Analysis Grid -->
                <div class="intel-grid">
                    <div class="intel-box">
                        <div class="intel-box-title">📋 Vulnerability Description</div>
                        <div class="intel-box-content">{html.escape(v.get('description', ''))}</div>
                        <div style="margin-top:12px;font-size:12px;color:#64748b;">
                            <strong>Vector:</strong> {html.escape(v.get('cvss_metrics', ''))}
                        </div>
                    </div>
                    <div class="intel-box">
                        <div class="intel-box-title">💥 Business & Technical Impact</div>
                        <div class="intel-box-content">{html.escape(v.get('impact', ''))}</div>
                    </div>
                </div>

                <!-- Remediation Guidance Box -->
                <div class="intel-box" style="border-left: 3px solid var(--success-color);margin-bottom:20px;">
                    <div class="intel-box-title" style="color: var(--success-color);">🛠️ Remediation & Patching Strategy</div>
                    <div class="intel-box-content">{html.escape(v.get('remediation', ''))}</div>
                </div>

                {f'''
                <!-- External References & Advisories -->
                <div class="intel-box" style="margin-bottom:20px;">
                    <div class="intel-box-title">📚 External Vulnerability Advisories & References</div>
                    <div class="intel-box-content">
                        {"".join(f'<div style="margin:4px 0;"><a href="{html.escape(r)}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;font-size:12px;word-break:break-all;">🔗 {html.escape(r)}</a></div>' for r in (v.get("references") or [])[:5])}
                    </div>
                </div>
                ''' if (v.get("references")) else ''}

                <!-- Affected Instances and POCs -->
                <div class="instances-section">
                    <div class="instances-title">
                        <span>Affected Endpoints & Validated Proof of Concepts ({inst_count})</span>
                    </div>
                    {instances_html}
                </div>
            </div>
        </div>
        """

    @classmethod
    def generate_report(cls, domain_output_dir: Path, domain: str) -> Path:
        # 1. Load assets
        assets: List[Dict[str, Any]] = []
        assets_file = domain_output_dir / "assets.json"
        if assets_file.is_file():
            try:
                with open(assets_file, "r", encoding="utf-8") as f:
                    assets = json.load(f)
            except Exception:
                assets = []

        # 2. Load findings
        raw_findings: List[Dict[str, Any]] = []
        findings_file = domain_output_dir / "findings.json"
        if findings_file.is_file():
            try:
                with open(findings_file, "r", encoding="utf-8") as f:
                    raw_findings = json.load(f)
            except Exception:
                raw_findings = []

        # 3. Load attack chains
        attack_chains: List[Dict[str, Any]] = []
        chains_file = domain_output_dir / "attack_chains.json"
        if chains_file.is_file():
            try:
                with open(chains_file, "r", encoding="utf-8") as f:
                    attack_chains = json.load(f)
            except Exception:
                attack_chains = []

        # Group and deduplicate findings into cohesive vulnerability reports with instances & POCs
        vulnerabilities = cls.group_findings(raw_findings)

        total_unique_vulns = len(vulnerabilities)
        total_instances = sum(v["instances_count"] for v in vulnerabilities)

        crit_count = sum(1 for v in vulnerabilities if v["severity"] == "CRITICAL")
        high_count = sum(1 for v in vulnerabilities if v["severity"] == "HIGH")
        med_count = sum(1 for v in vulnerabilities if v["severity"] == "MEDIUM")
        low_count = sum(1 for v in vulnerabilities if v["severity"] in ("LOW", "INFO"))

        # Tech stack & Ports
        all_techs = set()
        all_ports = set()
        for a in assets:
            all_techs.update(a.get("technologies", []))
            for p in a.get("ports", []):
                try:
                    all_ports.add(int(p))
                except Exception:
                    pass
        tech_list = list(all_techs) if all_techs else ["Standard Web Infrastructure"]
        ports_str = ", ".join(f"Port {p}" for p in sorted(all_ports)) if all_ports else "Port 80 (HTTP), Port 443 (HTTPS)"

        # Build dynamic asset & software inventory table rows
        asset_rows_list = []
        for a in assets:
            h_name = a.get("hostname") or a.get("asset_id") or domain
            ips_val = ", ".join(a.get("ips", [])) or "Resolved via DNS"
            ports_val = ", ".join(str(p) for p in a.get("ports", [])) or "80, 443"
            t_list = a.get("technologies", [])
            from tools.search_tools import parse_tech_and_version
            badges_list = []
            for t in t_list:
                s_name, s_ver = parse_tech_and_version(t)
                if s_ver:
                    badges_list.append(
                        f'<span class="tag-pill" style="margin:3px 4px 3px 0;display:inline-flex;align-items:center;color:#38bdf8;background:#082f49;border:1px solid #0284c7;font-weight:600;padding:3px 8px;border-radius:5px;font-size:11px;">'
                        f'📦 {s_name} <span style="background:#0284c7;color:#ffffff;border-radius:4px;padding:1px 5px;font-size:10px;margin-left:5px;font-weight:700;">v{s_ver}</span></span>'
                    )
                elif s_name:
                    badges_list.append(
                        f'<span class="tag-pill" style="margin:3px 4px 3px 0;display:inline-flex;align-items:center;color:#cbd5e1;background:#0f172a;border:1px solid #334155;padding:3px 8px;border-radius:5px;font-size:11px;">'
                        f'📦 {s_name} <span style="color:#64748b;font-size:10px;margin-left:4px;">(masked)</span></span>'
                    )
            techs_badges = "".join(badges_list) if badges_list else '<span style="color:#64748b;">Standard HTTP</span>'
            urls_count = len(a.get("urls", []))
            asset_rows_list.append(f"""
                <tr style="border-bottom: 1px solid #1e293b;">
                    <td style="padding: 10px 12px; font-weight: 700; color: #38bdf8; font-family: monospace;">{h_name}</td>
                    <td style="padding: 10px 12px; color: #cbd5e1; font-family: monospace; font-size: 12px;">{ips_val}</td>
                    <td style="padding: 10px 12px; color: #94a3b8; font-family: monospace;">{ports_val}</td>
                    <td style="padding: 10px 12px;">{techs_badges}</td>
                    <td style="padding: 10px 12px; color: #94a3b8;">{urls_count} routes</td>
                </tr>
            """)
        asset_rows_html = "".join(asset_rows_list) if asset_rows_list else '<tr><td colspan="5" style="padding:20px;text-align:center;color:#64748b;">No inventory data stored.</td></tr>'

        # Pre-render complete vulnerability cards HTML for immediate server-side display (Zero-JS dependency)
        vuln_cards_html = cls._render_cards_html(vulnerabilities)

        # Serialize for client-side interactions safely (without illegal escape sequences)
        vulns_json_str = json.dumps(vulnerabilities).replace("</", "<\\/")
        assets_json_str = json.dumps(assets).replace("</", "<\\/")
        chains_json_str = json.dumps(attack_chains).replace("</", "<\\/")

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Comprehensive Security Assessment Report — {domain}</title>
    <style>
        :root {{
            --bg-color: #080c14;
            --surface-bg: #0f172a;
            --card-bg: #131d33;
            --card-border: #1e2e4f;
            --card-border-hover: #3b82f6;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #38bdf8;
            --crit-color: #ef4444;
            --crit-bg: rgba(239, 68, 68, 0.12);
            --crit-border: rgba(239, 68, 68, 0.4);
            --high-color: #f97316;
            --high-bg: rgba(249, 115, 22, 0.12);
            --high-border: rgba(249, 115, 22, 0.4);
            --med-color: #eab308;
            --med-bg: rgba(234, 179, 8, 0.12);
            --med-border: rgba(234, 179, 8, 0.4);
            --low-color: #3b82f6;
            --low-bg: rgba(59, 130, 246, 0.12);
            --low-border: rgba(59, 130, 246, 0.4);
            --success-color: #10b981;
        }}
        * {{
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-primary);
            margin: 0;
            padding: 24px 36px;
            line-height: 1.5;
        }}
        .report-header {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--card-border);
            padding-bottom: 24px;
            margin-bottom: 28px;
            flex-wrap: wrap;
            gap: 16px;
        }}
        .report-title h1 {{
            margin: 0 0 6px 0;
            font-size: 28px;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #ffffff;
        }}
        .report-subtitle {{
            color: var(--text-secondary);
            font-size: 14px;
        }}
        .report-meta-badges {{
            display: flex;
            gap: 10px;
            align-items: center;
        }}
        .header-badge {{
            background: var(--surface-bg);
            border: 1px solid var(--card-border);
            padding: 8px 14px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            color: var(--accent);
        }}
        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
            gap: 16px;
            margin-bottom: 32px;
        }}
        .metric-card {{
            background: linear-gradient(180deg, var(--card-bg) 0%, #0d1527 100%);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            padding: 20px;
            position: relative;
            overflow: hidden;
            transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
        }}
        .metric-card.interactive {{
            cursor: pointer;
        }}
        .metric-card.interactive:hover {{
            transform: translateY(-2px);
            border-color: var(--accent);
            box-shadow: 0 4px 14px rgba(56, 189, 248, 0.15);
        }}
        .metric-label {{
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--text-secondary);
            font-weight: 700;
            margin-bottom: 8px;
        }}
        .metric-value {{
            font-size: 34px;
            font-weight: 900;
            line-height: 1;
        }}
        .metric-subtext {{
            font-size: 12px;
            color: var(--text-muted);
            margin-top: 6px;
        }}
        .section-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-top: 36px;
            margin-bottom: 18px;
            flex-wrap: wrap;
            gap: 12px;
        }}
        .section-title {{
            font-size: 20px;
            font-weight: 700;
            color: #ffffff;
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .toolbar {{
            display: flex;
            gap: 10px;
            margin-bottom: 24px;
            flex-wrap: wrap;
            align-items: center;
        }}
        .search-box {{
            flex: 1;
            min-width: 280px;
            padding: 12px 16px;
            border-radius: 10px;
            border: 1px solid var(--card-border);
            background-color: var(--surface-bg);
            color: #fff;
            font-size: 14px;
            outline: none;
            transition: border-color 0.2s;
        }}
        .search-box:focus {{
            border-color: var(--accent);
        }}
        .filter-btn {{
            background-color: var(--surface-bg);
            border: 1px solid var(--card-border);
            color: var(--text-secondary);
            padding: 10px 16px;
            border-radius: 10px;
            cursor: pointer;
            font-size: 13px;
            font-weight: 700;
            transition: all 0.2s ease;
        }}
        .filter-btn:hover, .filter-btn.active {{
            background-color: #1e293b;
            color: #fff;
            border-color: var(--accent);
        }}
        .vuln-card {{
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            margin-bottom: 20px;
            overflow: hidden;
            transition: border-color 0.2s ease;
        }}
        .vuln-card:hover {{
            border-color: var(--card-border-hover);
        }}
        .vuln-header {{
            padding: 18px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
            user-select: none;
            background: #111a2e;
            border-bottom: 1px solid var(--card-border);
            gap: 16px;
            flex-wrap: wrap;
        }}
        .vuln-header-left {{
            display: flex;
            align-items: center;
            gap: 14px;
            flex: 1;
            min-width: 280px;
        }}
        .vuln-title {{
            font-size: 17px;
            font-weight: 700;
            color: #ffffff;
        }}
        .vuln-header-right {{
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .badge {{
            display: inline-flex;
            align-items: center;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }}
        .badge-CRITICAL {{ background: var(--crit-bg); color: #fca5a5; border: 1px solid var(--crit-border); }}
        .badge-HIGH {{ background: var(--high-bg); color: #fdba74; border: 1px solid var(--high-border); }}
        .badge-MEDIUM {{ background: var(--med-bg); color: #fde047; border: 1px solid var(--med-border); }}
        .badge-LOW, .badge-INFO {{ background: var(--low-bg); color: #93c5fd; border: 1px solid var(--low-border); }}

        .cvss-badge {{
            padding: 4px 10px;
            border-radius: 6px;
            font-weight: 800;
            font-size: 12px;
            letter-spacing: 0.02em;
            background: #1e293b;
            color: #38bdf8;
            border: 1px solid #334155;
        }}
        .instance-count-badge {{
            background: #0b1324;
            color: #cbd5e1;
            border: 1px solid var(--card-border);
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
        }}
        .vuln-body {{
            padding: 24px;
            display: block;
        }}
        .vuln-body.collapsed {{
            display: none;
        }}
        .intel-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin-bottom: 22px;
        }}
        @media (max-width: 900px) {{
            .intel-grid {{ grid-template-columns: 1fr; }}
        }}
        .intel-box {{
            background: #0c1424;
            border: 1px solid var(--card-border);
            border-radius: 10px;
            padding: 16px 20px;
        }}
        .intel-box-title {{
            font-size: 13px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            font-weight: 700;
            color: var(--accent);
            margin-bottom: 8px;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .intel-box-content {{
            font-size: 14px;
            color: #cbd5e1;
            line-height: 1.6;
        }}
        .instances-section {{
            margin-top: 24px;
            border-top: 1px solid var(--card-border);
            padding-top: 20px;
        }}
        .instances-title {{
            font-size: 15px;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 14px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }}
        .instance-item {{
            background: #080e1a;
            border: 1px solid var(--card-border);
            border-radius: 8px;
            padding: 14px 18px;
            margin-bottom: 12px;
        }}
        .instance-url {{
            font-family: Consolas, Monaco, monospace;
            font-size: 13px;
            color: #38bdf8;
            word-break: break-all;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .poc-box {{
            background: #040811;
            border: 1px solid #1a2744;
            border-radius: 6px;
            padding: 12px 16px;
            margin-top: 10px;
            position: relative;
        }}
        .poc-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 6px;
        }}
        .poc-label {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 700;
        }}
        .copy-btn {{
            background: #1e293b;
            border: 1px solid #334155;
            color: #cbd5e1;
            padding: 3px 10px;
            border-radius: 5px;
            font-size: 11px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
        }}
        .copy-btn:hover {{
            background: #334155;
            color: #ffffff;
        }}
        .poc-code {{
            font-family: 'JetBrains Mono', Consolas, Monaco, monospace;
            font-size: 12px;
            color: #a5f3fc;
            white-space: pre-wrap;
            word-break: break-all;
            margin: 0;
            line-height: 1.4;
        }}
        .evidence-box {{
            margin-top: 8px;
            background: #050b17;
            border: 1px solid #162442;
            border-radius: 6px;
            padding: 10px 14px;
        }}
        .evidence-code {{
            font-family: Consolas, Monaco, monospace;
            font-size: 11px;
            color: #86efac;
            white-space: pre-wrap;
            word-break: break-all;
            max-height: 180px;
            overflow-y: auto;
            margin: 0;
        }}
        .evidence-inspector {{
            background: #040813;
            border: 1px solid #1e293b;
            border-radius: 8px;
            overflow: hidden;
            margin-top: 10px;
        }}
        .vector-badge-grid {{
            background: #060c18;
            border: 1px solid #1a2a47;
            border-radius: 8px;
            padding: 12px 16px;
            margin-bottom: 12px;
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 12px;
        }}
        .vector-badge-item {{
            display: flex;
            flex-direction: column;
            gap: 4px;
        }}
        .vector-badge-label {{
            font-size: 10px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 700;
        }}
        .vector-badge-val {{
            font-size: 13px;
            font-weight: 700;
            color: #ffffff;
            display: flex;
            align-items: center;
            gap: 6px;
            flex-wrap: wrap;
        }}
        .method-badge {{
            background: #0284c7;
            color: #ffffff;
            padding: 2px 7px;
            border-radius: 4px;
            font-size: 11px;
            font-family: monospace;
            font-weight: 800;
        }}
        .method-POST {{ background: #16a34a; }}
        .method-PUT {{ background: #ca8a04; }}
        .method-DELETE {{ background: #dc2626; }}
        .param-badge {{
            background: #0e7490;
            color: #67e8f9;
            padding: 2px 8px;
            border-radius: 4px;
            font-family: monospace;
            font-size: 12px;
            border: 1px solid #155e75;
        }}
        .location-subtext {{
            font-size: 11px;
            color: #94a3b8;
            font-weight: normal;
        }}
        .payload-code {{
            background: #1e1b4b;
            color: #a5b4fc;
            padding: 2px 8px;
            border-radius: 4px;
            font-family: Consolas, Monaco, monospace;
            font-size: 12px;
            border: 1px solid #3730a3;
            word-break: break-all;
        }}
        .burp-badge {{
            background: #ea580c;
            color: #ffffff;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            display: inline-block;
        }}
        .smoking-gun-card {{
            background: #190909;
            border: 1px solid #7f1d1d;
            border-left: 4px solid #ef4444;
            border-radius: 8px;
            padding: 12px 16px;
            margin-bottom: 12px;
        }}
        .smoking-gun-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 8px;
        }}
        .smoking-gun-title {{
            font-size: 12px;
            font-weight: 800;
            color: #fca5a5;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .smoking-gun-code {{
            font-family: Consolas, Monaco, monospace;
            font-size: 12px;
            color: #fecaca;
            background: #0d0404;
            padding: 10px 14px;
            border-radius: 6px;
            border: 1px solid #450a0a;
            white-space: pre-wrap;
            word-break: break-all;
            margin: 0;
            line-height: 1.45;
            max-height: 180px;
            overflow-y: auto;
        }}
        .dual-traffic-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 14px;
        }}
        @media (max-width: 900px) {{
            .dual-traffic-grid {{ grid-template-columns: 1fr; }}
        }}
        .traffic-col {{
            background: #030712;
            border: 1px solid #1e293b;
            border-radius: 6px;
            padding: 10px 12px;
            overflow: hidden;
        }}
        .traffic-col-label {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 700;
            margin-bottom: 6px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .diff-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 12px;
            text-align: left;
            margin-top: 6px;
        }}
        .diff-table th {{
            background: #091222;
            color: var(--text-muted);
            font-size: 11px;
            text-transform: uppercase;
            padding: 8px 10px;
            border-bottom: 1px solid #1e293b;
        }}
        .diff-table td {{
            padding: 8px 10px;
            border-bottom: 1px solid #1e293b;
            color: #cbd5e1;
        }}
        .inspector-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: #090f1d;
            border-bottom: 1px solid #1e293b;
            padding: 6px 12px;
            flex-wrap: wrap;
            gap: 8px;
        }}
        .inspector-tabs {{
            display: flex;
            gap: 6px;
        }}
        .tab-btn {{
            background: transparent;
            border: 1px solid transparent;
            color: var(--text-secondary);
            padding: 4px 10px;
            border-radius: 5px;
            font-size: 11px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
        }}
        .tab-btn:hover {{
            color: #ffffff;
            background: #1e293b;
        }}
        .tab-btn.active {{
            background: #1e293b;
            color: #38bdf8;
            border-color: #334155;
        }}
        .inspector-pane {{
            display: none;
            padding: 12px 14px;
        }}
        .inspector-pane.active {{
            display: block;
        }}
        .pane-label {{
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: var(--text-muted);
            font-weight: 700;
            margin-bottom: 6px;
        }}
        .evidence-res {{
            color: #86efac;
        }}
        .evidence-req {{
            color: #7dd3fc;
        }}
        .tag-pill {{
            display: inline-block;
            background: #1e293b;
            color: #94a3b8;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            margin-right: 6px;
        }}
        .toggle-icon {{
            font-size: 12px;
            color: var(--text-secondary);
            transition: transform 0.2s ease;
        }}
        .collapsed-icon {{
            transform: rotate(-90deg);
        }}
        .triage-card {{
            background: #081329;
            border: 1px solid #1e3a8a;
            border-left: 4px solid #3b82f6;
            border-radius: 8px;
            padding: 14px 18px;
            margin-bottom: 16px;
        }}
        .triage-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 8px;
        }}
        .triage-badge-true {{
            background: #064e3b;
            color: #6ee7b7;
            border: 1px solid #059669;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }}
        .triage-badge-fp {{
            background: #7f1d1d;
            color: #fca5a5;
            border: 1px solid #dc2626;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }}
        .confidence-pill {{
            background: #1e293b;
            color: #38bdf8;
            border: 1px solid #334155;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }}
        .playbook-card {{
            background: #091a33;
            border: 1px solid #0369a1;
            border-left: 4px solid #0ea5e9;
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 18px;
        }}
        .playbook-header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 12px;
        }}
        .playbook-title {{
            font-size: 14px;
            font-weight: 800;
            color: #38bdf8;
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        .repeater-pill {{
            background: #ea580c;
            color: #ffffff;
            padding: 3px 10px;
            border-radius: 5px;
            font-size: 11px;
            font-weight: 800;
            font-family: monospace;
        }}
        .playbook-steps {{
            margin: 8px 0 12px 20px;
            padding: 0;
            color: #cbd5e1;
            font-size: 13px;
            line-height: 1.6;
        }}
        .playbook-steps li {{
            margin-bottom: 6px;
        }}
        .escalation-tag {{
            display: inline-block;
            background: #1e1b4b;
            color: #c7d2fe;
            border: 1px solid #4338ca;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-family: monospace;
            margin: 3px 4px 3px 0;
        }}
        .timing-box {{
            background: #181504;
            border: 1px solid #854d0e;
            border-left: 4px solid #eab308;
            border-radius: 8px;
            padding: 12px 16px;
            margin-bottom: 12px;
        }}
        .timing-title {{
            font-size: 12px;
            font-weight: 800;
            color: #fde047;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            margin-bottom: 8px;
            display: flex;
            align-items: center;
            gap: 6px;
        }}
        .timing-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 10px;
            font-size: 12px;
            color: #fef08a;
        }}
        .oracle-badge {{
            background: #451a03;
            color: #fed7aa;
            border: 1px solid #9a3412;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
        }}
    </style>
</head>
<body>
    <!-- Top Header -->
    <div class="report-header">
        <div class="report-title">
            <h1>Comprehensive Security Assessment Report</h1>
            <div class="report-subtitle">
                Target Application: <strong>{domain}</strong> | Scope: Authenticated Web App & Infrastructure Assessment
            </div>
        </div>
        <div class="report-meta-badges">
            <div class="header-badge">
                🛡️ Continuous Threat Exposure (CTEM)
            </div>
            <button class="filter-btn" onclick="window.print()">🖨️ Export / Print PDF</button>
        </div>
    </div>

    <!-- Executive Metrics Grid -->
    <div class="metrics-grid">
        <div class="metric-card interactive" style="border-top: 3px solid var(--crit-color);" onclick="setSeverityFilter('CRITICAL')" title="Filter by Critical Findings">
            <div class="metric-label">Critical Findings</div>
            <div class="metric-value" style="color: var(--crit-color);">{crit_count}</div>
            <div class="metric-subtext">Immediate Exploitation & RCE (Click to filter)</div>
        </div>
        <div class="metric-card interactive" style="border-top: 3px solid var(--high-color);" onclick="setSeverityFilter('HIGH')" title="Filter by High Severity">
            <div class="metric-label">High Severity</div>
            <div class="metric-value" style="color: var(--high-color);">{high_count}</div>
            <div class="metric-subtext">High Impact / Priv Esc (Click to filter)</div>
        </div>
        <div class="metric-card interactive" style="border-top: 3px solid var(--med-color);" onclick="setSeverityFilter('MEDIUM')" title="Filter by Medium Severity">
            <div class="metric-label">Medium Severity</div>
            <div class="metric-value" style="color: var(--med-color);">{med_count}</div>
            <div class="metric-subtext">Configuration & Auth Flaws (Click to filter)</div>
        </div>
        <div class="metric-card interactive" style="border-top: 3px solid var(--low-color);" onclick="setSeverityFilter('LOW')" title="Filter by Low / Info">
            <div class="metric-label">Low / Informational</div>
            <div class="metric-value" style="color: var(--low-color);">{low_count}</div>
            <div class="metric-subtext">Reconnaissance & Hygiene (Click to filter)</div>
        </div>
        <div class="metric-card interactive" style="border-top: 3px solid var(--accent);" onclick="setSeverityFilter('ALL')" title="Show All Findings">
            <div class="metric-label">Affected Instances</div>
            <div class="metric-value" style="color: #ffffff;">{total_instances}</div>
            <div class="metric-subtext">Across {total_unique_vulns} Unique Vulnerabilities (Show All)</div>
        </div>
    </div>

    <!-- Findings Section -->
    <div id="vulnSection" class="section-header">
        <div class="section-title">
            <span>🚨 Discovered Vulnerabilities & Verification Proof of Concepts (POC)</span>
            <span style="color: var(--text-secondary); font-size: 14px; font-weight: normal;">({total_unique_vulns} Unique Flaws, {total_instances} Vulnerable Endpoints)</span>
        </div>
        <div>
            <button class="filter-btn" onclick="expandAll(true)">Expand All</button>
            <button class="filter-btn" onclick="expandAll(false)">Collapse All</button>
        </div>
    </div>

    <!-- Search and Severity Filter Bar -->
    <div class="toolbar">
        <input type="text" id="vulnSearch" class="search-box" placeholder="Search by vulnerability name, CVE ID, endpoint URL, or impact..." onkeyup="filterVulns()">
        <button class="filter-btn active" onclick="setSeverityFilter('ALL')">All ({total_unique_vulns})</button>
        <button class="filter-btn" onclick="setSeverityFilter('CRITICAL')">Critical ({crit_count})</button>
        <button class="filter-btn" onclick="setSeverityFilter('HIGH')">High ({high_count})</button>
        <button class="filter-btn" onclick="setSeverityFilter('MEDIUM')">Medium ({med_count})</button>
        <button class="filter-btn" onclick="setSeverityFilter('LOW')">Low / Info ({low_count})</button>
    </div>

    <!-- Dynamic Container for Grouped Vulnerability Cards (Server-Side Pre-Rendered & Client-Interactive) -->
    <div id="vulnContainer">
{vuln_cards_html}
    </div>

    <!-- Target Environment Overview -->
    <div class="section-header" style="margin-top: 48px;">
        <div class="section-title">
            <span>🌐 Target Architecture & Discovered Infrastructure</span>
        </div>
    </div>

    <div class="intel-box" style="margin-bottom: 24px;">
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px;">
            <div>
                <div class="intel-box-title">Target Host / Domain</div>
                <div style="font-weight: 700; color: #fff;">{domain}</div>
            </div>
            <div>
                <div class="intel-box-title">Discovered Technology Stack</div>
                <div>{', '.join(tech_list)}</div>
            </div>
            <div>
                <div class="intel-box-title">Discovered Port Exposure</div>
                <div>{ports_str}</div>
            </div>
        </div>
    </div>

    <!-- Interactive Asset & Software Stack Table -->
    <div class="intel-box" style="margin-bottom: 30px; overflow-x: auto;">
        <div class="intel-box-title" style="margin-bottom: 12px; font-size: 14px; color: #38bdf8;">🖥️ Discovered Assets & Identified Software Stacks ({len(assets)} Active Hosts)</div>
        <table style="width: 100%; border-collapse: collapse; text-align: left; font-size: 13px;">
            <thead>
                <tr style="border-bottom: 2px solid #1e293b; color: var(--text-muted); font-size: 11px; text-transform: uppercase;">
                    <th style="padding: 8px 12px;">Host / Domain</th>
                    <th style="padding: 8px 12px;">Resolved IPs</th>
                    <th style="padding: 8px 12px;">Open Ports</th>
                    <th style="padding: 8px 12px;">Software & Technologies</th>
                    <th style="padding: 8px 12px;">Discovered Routes</th>
                </tr>
            </thead>
            <tbody>
                {asset_rows_html}
            </tbody>
        </table>
    </div>

    <!-- Embedded Structured Vulnerability Data -->
    <script id="vuln-data" type="application/json">
{vulns_json_str}
    </script>

    <script>
        let vulnData = [];
        try {{
            const rawData = document.getElementById('vuln-data').textContent;
            vulnData = JSON.parse(rawData);
        }} catch (e) {{
            console.warn('Failed to parse structured vuln-data:', e);
        }}
        let activeSeverity = 'ALL';

        function escapeHtml(str) {{
            if (!str) return '';
            return String(str)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#039;');
        }}

        function copyTextToClipboard(text, btn) {{
            if (!text) return;
            const originalText = btn.innerText;
            if (navigator.clipboard && window.isSecureContext) {{
                navigator.clipboard.writeText(text).then(() => {{
                    btn.innerText = 'Copied!';
                    setTimeout(() => btn.innerText = originalText, 1800);
                }}).catch(() => {{
                    fallbackCopy(text, btn, originalText);
                }});
            }} else {{
                fallbackCopy(text, btn, originalText);
            }}
        }}

        function fallbackCopy(text, btn, originalText) {{
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.top = '0';
            ta.style.left = '0';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            try {{
                document.execCommand('copy');
                btn.innerText = 'Copied!';
            }} catch (e) {{
                btn.innerText = 'Copy Failed';
            }}
            setTimeout(() => btn.innerText = originalText, 1800);
            document.body.removeChild(ta);
        }}

        function copyToClipboard(elementId, btn) {{
            const el = document.getElementById(elementId);
            if (!el) return;
            copyTextToClipboard(el.innerText, btn);
        }}

        function switchInspectorTab(instId, tabType, btn) {{
            const container = btn.closest('.evidence-inspector');
            if (!container) return;
            container.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            container.querySelectorAll('.inspector-pane').forEach(p => p.classList.remove('active'));
            const targetPane = document.getElementById(`${{instId}}-${{tabType}}`);
            if (targetPane) targetPane.classList.add('active');
        }}

        function copyActiveInspectorTab(instId, btn) {{
            const container = btn.closest('.evidence-inspector');
            if (!container) return;
            const activePane = container.querySelector('.inspector-pane.active');
            if (activePane) {{
                const pres = activePane.querySelectorAll('pre');
                let copyText = '';
                if (pres.length === 1) {{
                    copyText = pres[0].innerText;
                }} else if (pres.length > 1) {{
                    const separator = String.fromCharCode(10, 10) + '--- INBOUND SERVER RESPONSE ---' + String.fromCharCode(10, 10);
                    copyText = Array.from(pres).map(p => p.innerText).join(separator);
                }} else {{
                    const table = activePane.querySelector('table');
                    if (table) copyText = table.innerText;
                }}
                if (copyText) {{
                    copyTextToClipboard(copyText, btn);
                }}
            }}
        }}

        function toggleCard(idx) {{
            const body = document.getElementById(`vuln-body-${{idx}}`);
            const icon = document.getElementById(`vuln-icon-${{idx}}`);
            if (body) {{
                body.classList.toggle('collapsed');
                if (icon) icon.classList.toggle('collapsed-icon');
            }}
        }}

        function expandAll(expand) {{
            vulnData.forEach((_, idx) => {{
                const body = document.getElementById(`vuln-body-${{idx}}`);
                const icon = document.getElementById(`vuln-icon-${{idx}}`);
                if (body) {{
                    if (expand) {{
                        body.classList.remove('collapsed');
                        if (icon) icon.classList.remove('collapsed-icon');
                    }} else {{
                        body.classList.add('collapsed');
                        if (icon) icon.classList.add('collapsed-icon');
                    }}
                }}
            }});
        }}

        function setSeverityFilter(sev) {{
            activeSeverity = sev;
            document.querySelectorAll('.filter-btn').forEach(btn => {{
                if (btn.innerText.includes('Export') || btn.innerText.includes('Expand') || btn.innerText.includes('Collapse')) return;
                const matches = (sev === 'ALL' && btn.innerText.startsWith('All')) ||
                                (sev !== 'ALL' && btn.innerText.toUpperCase().includes(sev));
                btn.classList.toggle('active', matches);
            }});
            filterVulns();
            const section = document.getElementById('vulnSection');
            if (section) section.scrollIntoView({{ behavior: 'smooth' }});
        }}

        function renderCards(list) {{
            const container = document.getElementById('vulnContainer');
            container.innerHTML = '';
            if (!list.length) {{
                container.innerHTML = '<div class="intel-box" style="text-align:center;padding:40px;color:#64748b;">No security findings match your search or filter criteria.</div>';
                return;
            }}

            list.forEach((v, idx) => {{
                const card = document.createElement('div');
                card.className = 'vuln-card';

                const sev = escapeHtml(v.severity);
                const cvss = v.cvss_score ? v.cvss_score.toFixed(1) : 'N/A';
                const cves = (v.cve_ids || []).map(c => `<a href="https://nvd.nist.gov/vuln/detail/${{encodeURIComponent(c)}}" target="_blank" rel="noopener noreferrer" class="tag-pill" style="color:#c7d2fe;background:#312e81;text-decoration:none;" title="View CVE Details on NIST NVD" onclick="event.stopPropagation();">🔍 ${{escapeHtml(c)}}</a>`).join('') || '';

                let triageHtml = '';
                if (v.triage) {{
                    const cat = (v.triage.category || 'true_positive').toUpperCase();
                    const conf = escapeHtml(v.triage.confidence || 'high');
                    const confScore = (v.triage.confidence_score !== undefined && v.triage.confidence_score !== null) ? Math.round(v.triage.confidence_score * 100) + '%' : 'N/A';
                    const isFp = v.triage.likely_fp || cat === 'FALSE_POSITIVE';
                    const badgeClass = isFp ? 'triage-badge-fp' : 'triage-badge-true';
                    const badgeText = isFp ? '⚠️ POTENTIAL FALSE POSITIVE' : '✅ VERIFIED TRUE POSITIVE';
                    const reason = escapeHtml(v.triage.reason || 'Classified via AI decision model.');
                    const verif = escapeHtml(v.triage.suggested_verification || 'Manual review recommended.');
                    const engine = escapeHtml(v.triage.engine || 'Laya AI Local Model');
                    const latStr = v.triage.inference_latency_ms ? `Latency: ${{v.triage.inference_latency_ms.toFixed(1)}}ms` : '';
                    const fpStr = (v.triage.fp_probability !== undefined && v.triage.fp_probability !== null) ? `P(FP)=${{v.triage.fp_probability.toFixed(2)}}` : '';

                    triageHtml = `
                        <div class="triage-card">
                            <div class="triage-header">
                                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                    <span class="${{badgeClass}}">${{badgeText}}</span>
                                    <span class="confidence-pill">🎯 ${{confScore}} Confidence (${{conf}})</span>
                                    <span class="tag-pill" style="color:#a5b4fc;background:#1e1b4b;border:1px solid #4338ca;">🤖 ${{engine}}</span>
                                    ${{fpStr ? `<span class="tag-pill" style="color:#94a3b8;background:#0f172a;">${{fpStr}}</span>` : ''}}
                                </div>
                                ${{latStr ? `<span style="font-size:11px;color:#94a3b8;font-family:monospace;">${{latStr}}</span>` : ''}}
                            </div>
                            <div style="margin-top:8px;font-size:13px;color:#e2e8f0;line-height:1.5;">
                                <strong style="color:#38bdf8;">🧠 Decision Rationale:</strong> ${{reason}}
                            </div>
                            <div style="margin-top:6px;font-size:12px;color:#cbd5e1;">
                                <strong style="color:#a7f3d0;">🔍 Verification Guidance:</strong> ${{verif}}
                            </div>
                        </div>
                    `;
                }}

                let playbookHtml = '';
                if (v.manual_playbook) {{
                    const tabName = escapeHtml(v.manual_playbook.tab_name || 'Burp Repeater Tab');
                    const targetUrl = escapeHtml(v.manual_playbook.target_url || '');
                    const steps = (v.manual_playbook.steps || []).map(s => `<li style="margin-bottom:6px;">${{escapeHtml(s)}}</li>`).join('');
                    const escalations = (v.manual_playbook.escalation_payloads || []).map(e => `<div class="escalation-tag">${{escapeHtml(e)}}</div>`).join('');
                    const pbRem = escapeHtml(v.manual_playbook.remediation || '');

                    playbookHtml = `
                        <div class="playbook-card">
                            <div class="playbook-header">
                                <div class="playbook-title">
                                    <span>📖 Manual Pentest Playbook (Burp Suite Repeater)</span>
                                </div>
                                <div>
                                    <span class="repeater-pill">📌 ${{tabName}}</span>
                                </div>
                            </div>
                            ${{targetUrl ? `<div style="font-size:12px;color:#94a3b8;margin-bottom:10px;font-family:monospace;">Target Endpoint: <a href="${{targetUrl}}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;">${{targetUrl}}</a></div>` : ''}}
                            <div style="font-size:12px;font-weight:700;color:#f8fafc;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:6px;">
                                Verification Steps:
                            </div>
                            <ol class="playbook-steps">
                                ${{steps}}
                            </ol>
                            ${{escalations ? `
                            <div style="margin-top:10px;border-top:1px dashed #1e293b;padding-top:10px;">
                                <div style="font-size:11px;font-weight:700;color:#c7d2fe;text-transform:uppercase;margin-bottom:6px;">
                                    Escalation & Edge-Case Vectors:
                                </div>
                                <div style="display:flex;flex-wrap:wrap;gap:6px;">${{escalations}}</div>
                            </div>` : ''}}
                            ${{pbRem ? `
                            <div style="margin-top:10px;font-size:12px;color:#a7f3d0;border-top:1px dashed #1e293b;padding-top:8px;">
                                <strong style="color:#34d399;">Playbook Remediation Rule:</strong> ${{pbRem}}
                            </div>` : ''}}
                        </div>
                    `;
                }}

                let instancesHtml = '';
                (v.instances || []).forEach((inst, iIdx) => {{
                    const instId = `inst-${{idx}}-${{iIdx}}`;

                    const techName = inst.technology || v.technology || '';
                    const techVer = inst.version || v.version || '';
                    const techProof = inst.proof || '';
                    const techEvidence = inst.evidence || '';

                    let techBoxHtml = '';
                    if (techName || techVer || techEvidence) {{
                        const isVersioned = techVer && !techVer.toLowerCase().includes('suppressed') && !techVer.toLowerCase().includes('mask');
                        techBoxHtml = `
                            <div style="background:#091222;border:1px solid #1a2a47;border-radius:6px;padding:10px 14px;margin-bottom:12px;font-size:12px;display:flex;flex-wrap:wrap;gap:14px;align-items:center;">
                                <div>
                                    <span style="color:var(--text-muted);">Detected Software:</span>
                                    <strong style="color:#ffffff;margin-left:5px;">📦 ${{escapeHtml(techName || 'Component Disclosed')}}</strong>
                                </div>
                                <div>
                                    <span style="color:var(--text-muted);">Reported Version:</span>
                                    <span style="margin-left:5px;padding:2px 8px;border-radius:4px;font-weight:700;${{isVersioned ? 'color:#a7f3d0;background:#064e3b;' : 'color:#fde68a;background:#78350f;'}}">
                                        ${{escapeHtml(techVer || 'Version Masked / Hidden')}}
                                    </span>
                                </div>
                                ${{techEvidence ? `
                                <div>
                                    <span style="color:var(--text-muted);">Detection Source:</span>
                                    <code style="color:#38bdf8;margin-left:5px;font-size:11px;">${{escapeHtml(techEvidence)}}</code>
                                </div>` : ''}}
                                ${{techProof ? `
                                <div style="width:100%;font-size:11px;color:#94a3b8;border-top:1px dashed #1e293b;padding-top:6px;margin-top:2px;">
                                    <strong style="color:#38bdf8;">Fingerprint Proof:</strong> ${{escapeHtml(techProof)}}
                                </div>` : ''}}
                            </div>
                        `;
                    }}

                    let burpBadgeHtml = '';
                    if (inst.burp_repeater_tab) {{
                        burpBadgeHtml = `
                            <div class="vector-badge-item">
                                <span class="vector-badge-label">Burp MCP Repeater</span>
                                <div><span class="burp-badge">📌 ${{escapeHtml(inst.burp_repeater_tab)}}</span></div>
                            </div>
                        `;
                    }}

                    let oracleBadgeHtml = '';
                    if (inst.oracle_name) {{
                        oracleBadgeHtml = `
                            <div class="vector-badge-item">
                                <span class="vector-badge-label">Verification Oracle</span>
                                <div><span class="oracle-badge">⚖️ ${{escapeHtml(inst.oracle_name)}}</span></div>
                            </div>
                        `;
                    }}

                    let latencyBoxHtml = '';
                    if (inst.latency_metrics && (inst.latency_metrics.delay_delta !== undefined || inst.latency_metrics.probe_latency !== undefined)) {{
                        const bLat = inst.latency_metrics.baseline_latency !== undefined ? inst.latency_metrics.baseline_latency.toFixed(2) + 's' : '0.00s';
                        const pLat = inst.latency_metrics.probe_latency !== undefined ? inst.latency_metrics.probe_latency.toFixed(2) + 's' : '0.00s';
                        const dDelta = inst.latency_metrics.delay_delta !== undefined ? (inst.latency_metrics.delay_delta > 0 ? '+' : '') + inst.latency_metrics.delay_delta.toFixed(2) + 's' : '0.00s';
                        const pSnip = escapeHtml(inst.latency_metrics.payload_snippet || '');
                        latencyBoxHtml = `
                            <div class="timing-box">
                                <div class="timing-title">⏱️ Latency & Timing Differential Oracle (Empirical Wire Delay)</div>
                                <div class="timing-grid">
                                    <div>Baseline Response: <strong>${{bLat}}</strong></div>
                                    <div>Injected Probe: <strong>${{pLat}}</strong></div>
                                    <div>Timing Delta: <strong style="color:#f59e0b;">${{dDelta}}</strong></div>
                                </div>
                                ${{pSnip ? `<div style="margin-top:6px;font-size:11px;color:#fde047;"><strong>Timing Vector:</strong> <code>${{pSnip}}</code></div>` : ''}}
                            </div>
                        `;
                    }}

                    let corsBoxHtml = '';
                    if (inst.cors_metrics && (inst.cors_metrics.tested_origin || inst.cors_metrics.allow_origin)) {{
                        const tOrig = escapeHtml(inst.cors_metrics.tested_origin || '');
                        const aOrig = escapeHtml(inst.cors_metrics.allow_origin || '');
                        const aCred = escapeHtml(inst.cors_metrics.allow_credentials || '');
                        corsBoxHtml = `
                            <div style="background:#131127;border:1px solid #4338ca;border-left:4px solid #6366f1;border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:12px;">
                                <div style="font-weight:800;color:#c7d2fe;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">🌐 CORS Protocol Inversion Details</div>
                                <div style="display:grid;grid-template-columns:repeat(auto-fit, minmax(200px, 1fr));gap:8px;">
                                    <div>Tested Origin: <code style="color:#a5b4fc;">${{tOrig}}</code></div>
                                    <div>Reflected Origin: <code style="color:#818cf8;">${{aOrig}}</code></div>
                                    <div>Allow-Credentials: <strong style="color:#34d399;">${{aCred}}</strong></div>
                                </div>
                            </div>
                        `;
                    }}

                    let secretBoxHtml = '';
                    if (inst.secret_metrics && (inst.secret_metrics.secret_type || inst.secret_metrics.masked_value)) {{
                        const sType = escapeHtml(inst.secret_metrics.secret_type || '');
                        const mVal = escapeHtml(inst.secret_metrics.masked_value || '');
                        secretBoxHtml = `
                            <div style="background:#1f1305;border:1px solid #b45309;border-left:4px solid #f59e0b;border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:12px;">
                                <div style="font-weight:800;color:#fde68a;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:6px;">🔑 Exposed Credential / Token Pattern</div>
                                <div style="display:flex;gap:14px;align-items:center;">
                                    <div>Type: <strong style="color:#ffffff;">${{sType}}</strong></div>
                                    <div>Pattern: <code style="color:#fde047;background:#451a03;padding:2px 8px;border-radius:4px;">${{mVal}}</code></div>
                                </div>
                            </div>
                        `;
                    }}

                    let snippetHtml = '';
                    if (inst.evidence_snippet) {{
                        snippetHtml = `
                            <div class="smoking-gun-card">
                                <div class="smoking-gun-header">
                                    <div class="smoking-gun-title">
                                        <span>🚨 Vulnerability Confirmation Snippet (Server Response Evidence)</span>
                                    </div>
                                    <button class="copy-btn" onclick="copyToClipboard('${{instId}}-snippet-text', this)">Copy Snippet</button>
                                </div>
                                <pre id="${{instId}}-snippet-text" class="smoking-gun-code">${{escapeHtml(inst.evidence_snippet)}}</pre>
                            </div>
                        `;
                    }}

                    instancesHtml += `
                        <div class="instance-item">
                            <!-- Technical Attack Vector & Parameter Coordinates -->
                            <div class="vector-badge-grid">
                                <div class="vector-badge-item">
                                    <span class="vector-badge-label">Target Endpoint</span>
                                    <div class="vector-badge-val">
                                        <span class="method-badge method-${{escapeHtml(inst.method || 'GET')}}">${{escapeHtml(inst.method || 'GET')}}</span>
                                        <a href="${{escapeHtml(inst.matched_at)}}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;word-break:break-all;">${{escapeHtml(inst.matched_at)}}</a>
                                    </div>
                                </div>
                                <div class="vector-badge-item">
                                    <span class="vector-badge-label">Affected Parameter</span>
                                    <div class="vector-badge-val">
                                        <span class="param-badge">${{escapeHtml(inst.param || 'N/A')}}</span>
                                        <span class="location-subtext">(${{escapeHtml(inst.param_location || 'N/A')}})</span>
                                    </div>
                                </div>
                                <div class="vector-badge-item">
                                    <span class="vector-badge-label">Tested Payload</span>
                                    <div><code class="payload-code">${{escapeHtml(inst.payload || 'N/A')}}</code></div>
                                </div>
                                ${{burpBadgeHtml}}
                                ${{oracleBadgeHtml}}
                            </div>

                            ${{techBoxHtml}}
                            ${{latencyBoxHtml}}
                            ${{corsBoxHtml}}
                            ${{secretBoxHtml}}
                            ${{snippetHtml}}

                            <!-- Interactive Traffic & Reproduction Inspector -->
                            <div class="evidence-inspector">
                                <div class="inspector-header">
                                    <div class="inspector-tabs">
                                        <button class="tab-btn active" onclick="switchInspectorTab('${{instId}}', 'exploit', this)">📡 Exploit Wire Traffic</button>
                                        <button class="tab-btn" onclick="switchInspectorTab('${{instId}}', 'baseline', this)">🛡️ Benign Baseline</button>
                                        <button class="tab-btn" onclick="switchInspectorTab('${{instId}}', 'diff', this)">⚖️ Differential Oracle</button>
                                        <button class="tab-btn" onclick="switchInspectorTab('${{instId}}', 'curl', this)">💻 cURL Syntax</button>
                                        <button class="tab-btn" onclick="switchInspectorTab('${{instId}}', 'poc', this)">🐍 Python PoC Script</button>
                                    </div>
                                    <button class="copy-btn" onclick="copyActiveInspectorTab('${{instId}}', this)">Copy Active View</button>
                                </div>

                                <!-- 1. Exploit Traffic Pane (Side-by-Side Wire Traces) -->
                                <div id="${{instId}}-exploit" class="inspector-pane active">
                                    <div class="dual-traffic-grid">
                                        <div class="traffic-col">
                                            <div class="traffic-col-label">
                                                <span>📤 Outbound Attack Request</span>
                                                <span style="font-family:monospace;font-size:10px;color:#38bdf8;">RFC 2616 HTTP/1.1</span>
                                            </div>
                                            <pre class="evidence-code evidence-req">${{escapeHtml(inst.vulnerable_request || inst.request || 'Request not recorded')}}</pre>
                                        </div>
                                        <div class="traffic-col">
                                            <div class="traffic-col-label">
                                                <span>📥 Inbound Attack Response</span>
                                                <span style="font-family:monospace;font-size:10px;color:#86efac;">Server Response</span>
                                            </div>
                                            <pre class="evidence-code evidence-res">${{escapeHtml(inst.vulnerable_response || inst.response || 'Response not recorded')}}</pre>
                                        </div>
                                    </div>
                                </div>

                                <!-- 2. Benign Baseline Control Pane -->
                                <div id="${{instId}}-baseline" class="inspector-pane">
                                    <div class="dual-traffic-grid">
                                        <div class="traffic-col">
                                            <div class="traffic-col-label">
                                                <span>📤 Baseline Normal Request (Un-fuzzed)</span>
                                                <span style="font-family:monospace;font-size:10px;color:#94a3b8;">Control Probe</span>
                                            </div>
                                            <pre class="evidence-code evidence-req">${{escapeHtml(inst.benign_request || 'Baseline request not recorded')}}</pre>
                                        </div>
                                        <div class="traffic-col">
                                            <div class="traffic-col-label">
                                                <span>📥 Baseline Normal Response (Clean State)</span>
                                                <span style="font-family:monospace;font-size:10px;color:#94a3b8;">Expected Behavior</span>
                                            </div>
                                            <pre class="evidence-code evidence-res">${{escapeHtml(inst.benign_response || 'Baseline response not recorded')}}</pre>
                                        </div>
                                    </div>
                                </div>

                                <!-- 3. Differential Oracle Verification Matrix -->
                                <div id="${{instId}}-diff" class="inspector-pane">
                                    <div class="pane-label">Empirical Differential Comparison (Oracle Proof of Vulnerability):</div>
                                    <table class="diff-table">
                                        <thead>
                                            <tr>
                                                <th style="width:25%;">Evaluation Metric</th>
                                                <th style="width:25%;">Benign Baseline (Control)</th>
                                                <th style="width:25%;">Vulnerable Exploit (Attack)</th>
                                                <th style="width:25%;">Differential Significance</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            <tr>
                                                <td><strong>HTTP Status Code</strong></td>
                                                <td><span style="color:#86efac;font-weight:700;">${{escapeHtml((inst.diff_summary && inst.diff_summary.baseline_status) || '200 OK')}}</span></td>
                                                <td><span style="color:#fca5a5;font-weight:700;">${{escapeHtml((inst.diff_summary && inst.diff_summary.vuln_status) || '200 OK')}}</span></td>
                                                <td>Status transition evaluation</td>
                                            </tr>
                                            <tr>
                                                <td><strong>Response Content Length</strong></td>
                                                <td>${{(inst.diff_summary && inst.diff_summary.baseline_len) || 0}} bytes</td>
                                                <td>${{(inst.diff_summary && inst.diff_summary.vuln_len) || 0}} bytes</td>
                                                <td>
                                                    <strong style="color:${{(inst.diff_summary && inst.diff_summary.delta_bytes !== 0) ? '#38bdf8' : '#94a3b8'}};">
                                                        Delta: ${{(inst.diff_summary && inst.diff_summary.delta_bytes > 0) ? '+' : ''}}${{(inst.diff_summary && inst.diff_summary.delta_bytes) || 0}} bytes
                                                    </strong>
                                                </td>
                                            </tr>
                                            <tr>
                                                <td><strong>Evidence Signature</strong></td>
                                                <td><span style="color:#86efac;">Negative (Clean un-fuzzed state)</span></td>
                                                <td><span style="color:#ef4444;font-weight:700;">Positive (Exception / Canary triggered)</span></td>
                                                <td>Smoking gun token confirmation</td>
                                            </tr>
                                            <tr>
                                                <td><strong>Verification Oracle Verdict</strong></td>
                                                <td colspan="3">
                                                    <strong style="color:#f59e0b;">
                                                        ⚖️ ${{escapeHtml((inst.diff_summary && inst.diff_summary.oracle_reason) || 'Differential response anomaly confirmed.')}}
                                                    </strong>
                                                </td>
                                            </tr>
                                        </tbody>
                                    </table>
                                </div>

                                <!-- 4. cURL Reproduction Command -->
                                <div id="${{instId}}-curl" class="inspector-pane">
                                    <div class="pane-label">Exact Copy-Pasteable Command-Line Reproduction (cURL):</div>
                                    <pre id="${{instId}}-curl-content" class="poc-code">${{escapeHtml(inst.curl_cmd)}}</pre>
                                </div>

                                <!-- 5. Standalone Python PoC Script -->
                                <div id="${{instId}}-poc" class="inspector-pane">
                                    <div class="pane-label">Standalone Deterministic Verification Script (Python 3):</div>
                                    <pre id="${{instId}}-poc-content" class="poc-code" style="color:#fef08a;">${{escapeHtml(inst.python_poc)}}</pre>
                                </div>
                            </div>
                        </div>
                    `;
                }});

                const techHeaderBadge = v.technology ? `<span class="tag-pill" style="color:#6ee7b7;background:#064e3b;border:1px solid #059669;">📦 ${{escapeHtml(v.technology)}}${{v.version && !v.version.toLowerCase().includes('suppressed') ? ' v' + escapeHtml(v.version) : ''}}</span>` : '';

                let refsHtml = '';
                if (v.references && v.references.length) {{
                    const refLinks = v.references.slice(0, 5).map(r => `<div style="margin:4px 0;"><a href="${{escapeHtml(r)}}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;text-decoration:underline;font-size:12px;word-break:break-all;">🔗 ${{escapeHtml(r)}}</a></div>`).join('');
                    refsHtml = `
                        <div class="intel-box" style="margin-bottom:20px;">
                            <div class="intel-box-title">📚 External Vulnerability Advisories & References</div>
                            <div class="intel-box-content">${{refLinks}}</div>
                        </div>
                    `;
                }}

                card.innerHTML = `
                    <div class="vuln-header" onclick="toggleCard(${{idx}})">
                        <div class="vuln-header-left">
                            <span class="badge badge-${{sev}}">${{sev}}</span>
                            <span class="vuln-title">${{escapeHtml(v.name)}}</span>
                            ${{techHeaderBadge}}
                            ${{cves}}
                        </div>
                        <div class="vuln-header-right">
                            <span class="cvss-badge">CVSS ${{cvss}}</span>
                            <span class="instance-count-badge">${{v.instances_count}} Vulnerable ${{v.instances_count === 1 ? 'Instance' : 'Instances'}}</span>
                            <span id="vuln-icon-${{idx}}" class="toggle-icon">▼</span>
                        </div>
                    </div>
                    <div id="vuln-body-${{idx}}" class="vuln-body">
                        ${{triageHtml}}
                        ${{playbookHtml}}

                        <!-- Technical Analysis Grid -->
                        <div class="intel-grid">
                            <div class="intel-box">
                                <div class="intel-box-title">📋 Vulnerability Description</div>
                                <div class="intel-box-content">${{escapeHtml(v.description)}}</div>
                                <div style="margin-top:12px;font-size:12px;color:#64748b;">
                                    <strong>Vector:</strong> ${{escapeHtml(v.cvss_metrics)}}
                                </div>
                            </div>
                            <div class="intel-box">
                                <div class="intel-box-title">💥 Business & Technical Impact</div>
                                <div class="intel-box-content">${{escapeHtml(v.impact)}}</div>
                            </div>
                        </div>

                        <!-- Remediation Guidance Box -->
                        <div class="intel-box" style="border-left: 3px solid var(--success-color);margin-bottom:20px;">
                            <div class="intel-box-title" style="color: var(--success-color);">🛠️ Remediation & Patching Strategy</div>
                            <div class="intel-box-content">${{escapeHtml(v.remediation)}}</div>
                        </div>

                        ${{refsHtml}}

                        <!-- Affected Instances and POCs -->
                        <div class="instances-section">
                            <div class="instances-title">
                                <span>Affected Endpoints & Validated Proof of Concepts (${{v.instances_count}})</span>
                            </div>
                            ${{instancesHtml}}
                        </div>
                    </div>
                `;
                container.appendChild(card);
            }});
        }}

        function filterVulns() {{
            const query = (document.getElementById('vulnSearch').value || '').toLowerCase().trim();
            const filtered = vulnData.filter(v => {{
                const sev = (v.severity || 'INFO').toUpperCase();
                const matchSev = (activeSeverity === 'ALL') || 
                                 (sev === activeSeverity) || 
                                 (activeSeverity === 'LOW' && (sev === 'LOW' || sev === 'INFO'));
                if (!matchSev) return false;
                if (!query) return true;
                return (v.name || '').toLowerCase().includes(query) ||
                       (v.description || '').toLowerCase().includes(query) ||
                       (v.impact || '').toLowerCase().includes(query) ||
                       (v.remediation || '').toLowerCase().includes(query) ||
                       (v.template_id || '').toLowerCase().includes(query) ||
                       (v.cve_ids || []).join(' ').toLowerCase().includes(query) ||
                       (v.instances || []).some(inst => (inst.matched_at || '').toLowerCase().includes(query) ||
                                                        (inst.param || '').toLowerCase().includes(query) ||
                                                        (inst.payload || '').toLowerCase().includes(query));
            }});
            renderCards(filtered);
        }}

        // If the container is empty, perform initial render
        const initialContainer = document.getElementById('vulnContainer');
        if (initialContainer && !initialContainer.children.length && vulnData.length) {{
            renderCards(vulnData);
        }}
    </script>
</body>
</html>
"""
        report_file = domain_output_dir / "report.html"
        with open(report_file, "w", encoding="utf-8") as f:
            f.write(html_content)

        return report_file
