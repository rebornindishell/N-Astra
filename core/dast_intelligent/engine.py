"""
core/dast_intelligent/engine.py

Intelligent DAST Engine Coordinator.
Features:
- Microsoft RESTler Operation Dependency Graph (producer-consumer resolution and synthetic entity cleanup)
- LAYA schema-preserving mutation with data-type awareness
- Supports both GET query parameters and POST forms/bodies
- UCB1 Multi-Armed Bandit parameter exploration and budget control (5-15 requests/endpoint)
- Universal Verification Oracles (Canary Echo, Differential, Database Error Leak, System File Leak)
- Bounded probe budgets with zero target flooding
"""

import hashlib
import json
import logging
import os
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
import requests

from core.dast_intelligent.dependency_graph import DASTDependencyGraph, DASTEntityStore
from core.dast_intelligent.laya_mutator import LAYAMutator
from core.dast_intelligent.models import (
    DASTCandidateOperation,
    DASTFinding,
    DASTProbeResult,
    ParameterDataType,
    ParameterLocation,
    ParameterNode,
    SurgicalProbePlan,
)
from core.dast_intelligent.oracles import UniversalDASTOracles
from core.dast_intelligent.payload_synthesizer import PayloadSynthesizer
from core.dast_intelligent.ucb_bandit import DASTParameterBandit

logger = logging.getLogger("ai_asset_discovery.dast_intelligent.engine")


class IntelligentDASTEngine:
    """
    Precision autonomous DAST engine that replaces blind fuzzing sprays with
    RESTler dependency chaining, LAYA grammar-aware mutations, UCB1 bandit scheduling,
    and Universal Verification Oracles.
    """

    def __init__(
        self,
        base_url: str = "",
        auth_headers: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        probe_budget_per_endpoint: int = 15,
        timeout: int = 8,
        output_dir: Optional[Any] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.auth_headers = auth_headers or {}
        self.proxy = proxy
        self.probe_budget_per_endpoint = probe_budget_per_endpoint
        self.timeout = timeout
        self.output_dir = output_dir

        self.entity_store = DASTEntityStore()
        self.dependency_graph = DASTDependencyGraph(entity_store=self.entity_store)
        self.bandit = DASTParameterBandit()
        self.synthesizer = PayloadSynthesizer()

        # Initialize requests session with proxy and default headers
        self.session = requests.Session()
        if self.proxy:
            p_val = self.proxy if self.proxy.startswith("http") else f"http://{self.proxy}"
            self.session.proxies = {"http": p_val, "https": p_val}
        self.session.verify = False

        # Set default auth headers directly on session
        if self.auth_headers:
            for k, v in self.auth_headers.items():
                if k.lower() == "cookie":
                    # Parse cookies into session cookiejar
                    for part in v.split(";"):
                        if "=" in part:
                            ck, cv = part.strip().split("=", 1)
                            self.session.cookies.set(ck, cv)
                else:
                    self.session.headers[k] = v

    def _execute_request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
        form_data: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, str], str, float, Optional[str]]:
        """Executes an HTTP request and measures status, headers, body, latency, and errors."""
        req_headers = dict(self.auth_headers)
        if headers:
            req_headers.update(headers)

        # Ensure cookies are properly populated in the session cookiejar
        if "Cookie" in req_headers:
            c_val = req_headers.pop("Cookie")
            for part in c_val.split(";"):
                if "=" in part:
                    ck, cv = part.strip().split("=", 1)
                    self.session.cookies.set(ck, cv)

        start_time = time.time()
        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                headers=req_headers,
                json=json_body if json_body is not None else None,
                data=form_data if form_data is not None else None,
                timeout=self.timeout,
                allow_redirects=True,
            )
            lat_ms = (time.time() - start_time) * 1000.0
            resp_headers = {k: v for k, v in resp.headers.items()}

            # If response got redirected to a login page when auditing an in-app page, flag it
            if "/login.php" in getattr(resp, "url", "").lower() and "/login.php" not in url.lower():
                logger.debug(f"[IntelligentDASTEngine] Request was redirected to login: {url}")
                return 401, resp_headers, resp.text, lat_ms, "Session Expired / Redirected to Login"

            # If response got redirected to a 404 / not found / error page inside proxy, flag as 404
            from core.redirect_resolver import RedirectResolver, NOT_FOUND_REDIRECT_PATTERNS
            final_u_low = getattr(resp, "url", "").lower()
            if resp.status_code == 404 or (getattr(resp, "history", None) and resp.status_code in (404, 502, 503)):
                return 404, resp_headers, resp.text, lat_ms, "Not Found (Terminal 404)"
            if any(pat in final_u_low for pat in NOT_FOUND_REDIRECT_PATTERNS) and not any(pat in url.lower() for pat in NOT_FOUND_REDIRECT_PATTERNS):
                return 404, resp_headers, resp.text, lat_ms, "Redirected to 404/Error Page"
            if RedirectResolver.is_body_soft_404(resp.text):
                return 404, resp_headers, resp.text, lat_ms, "Soft-404 Not Found"

            return resp.status_code, resp_headers, resp.text, lat_ms, None
        except Exception as exc:
            lat_ms = (time.time() - start_time) * 1000.0
            return 0, {}, "", lat_ms, str(exc)

    def _stream_finding_to_disk(self, finding: DASTFinding) -> None:
        """Immediately flushes verified finding to an append-only JSONL stream on disk."""
        if not self.output_dir:
            return
        try:
            out_p = Path(self.output_dir)
            if not out_p.is_absolute():
                from config import config as _cfg
                out_p = _cfg.output_dir / out_p
            raw_dir = out_p / "raw" if (out_p / "raw").exists() or "port_" in str(out_p) else out_p
            raw_dir.mkdir(parents=True, exist_ok=True)
            stream_file = raw_dir / "live_findings_stream.jsonl"
            f_dict = finding.to_dict() if hasattr(finding, "to_dict") else finding.__dict__
            line = json.dumps(f_dict, default=str) + "\n"
            with open(stream_file, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except Exception:
                    pass
        except Exception as se:
            logger.debug(f"[IntelligentDASTEngine] Streaming notice: {se}")

    def run_assessment(
        self,
        candidate_endpoints: List[Union[str, Dict[str, Any]]],
        api_structured_endpoints: Optional[List[Dict[str, Any]]] = None,
        structured_forms: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Executes surgical intelligent DAST assessment across candidate endpoints and forms.
        Supports query parameters, POST forms, and JSON bodies.
        Returns a list of verified findings dictionaries.
        """
        findings: List[DASTFinding] = []
        confirmed_signatures = set()

        # 1. Register structured API routes in the RESTler Dependency Graph
        if api_structured_endpoints:
            for api_ep in api_structured_endpoints:
                u = api_ep.get("url") or ""
                m = api_ep.get("method", "GET")
                tmpl = api_ep.get("path_template")
                b_body = api_ep.get("body")
                self.dependency_graph.register_operation(m, u, path_template=tmpl, body_template=b_body)

        all_candidates: List[Dict[str, Any]] = []

        # Convert URL strings to candidate dicts
        for item in candidate_endpoints:
            if isinstance(item, str):
                all_candidates.append({"url": item, "method": "GET"})
            elif isinstance(item, dict):
                all_candidates.append(item)

        # Include structured forms if provided
        if structured_forms:
            for form in structured_forms:
                all_candidates.append(form)

        logger.info(f"[IntelligentDASTEngine 🚀] Starting precision assessment across {len(all_candidates)} candidates.")

        for c_idx, cand in enumerate(all_candidates):
            raw_url = cand.get("url") or cand.get("base_url") or ""
            if not raw_url:
                continue

            method = (cand.get("method") or "GET").upper()
            raw_body = cand.get("body")
            content_type = cand.get("content_type", "")

            try:
                # 2. Resolve RESTler path template dependencies if present
                resolved_url, _ = self.dependency_graph.resolve_path_template(
                    raw_url,
                    session=self.session,
                    auth_headers=self.auth_headers,
                )

                # 3. Extract candidate parameters based on method and location
                parameters: List[ParameterNode] = []
                form_data: Optional[Dict[str, Any]] = None
                json_data: Optional[Any] = None

                if method == "POST" and raw_body:
                    if isinstance(raw_body, str):
                        if raw_body.strip().startswith("--") or "WebKitFormBoundary" in raw_body:
                            # Multipart form-data body: parse actual fields and skip binary boundaries
                            import re as _re
                            parts = _re.findall(r'name=["\']([^"\']+)["\'](?:\s*;\s*filename=["\']([^"\']*)["\'])?(?:[^\r\n]*\r?\n)*\r?\n\r?\n([^\r\n]*)', raw_body)
                            form_data = {}
                            for p_name, p_file, p_val in parts:
                                if p_name and not p_file and not p_name.startswith("-"):
                                    form_data[p_name] = p_val
                                    parameters.append(
                                        ParameterNode(
                                            name=p_name,
                                            location=ParameterLocation.FORM_BODY,
                                            data_type=LAYAMutator.infer_data_type(p_val),
                                            baseline_value=p_val,
                                        )
                                    )
                        elif "=" in raw_body and ("&" in raw_body or not raw_body.startswith("{")):
                            parsed_qs = urllib.parse.parse_qs(raw_body, keep_blank_values=True)
                            form_data = {k: v[0] if v else "" for k, v in parsed_qs.items()}
                            for k, v in form_data.items():
                                parameters.append(
                                    ParameterNode(
                                        name=k,
                                        location=ParameterLocation.FORM_BODY,
                                        data_type=LAYAMutator.infer_data_type(v),
                                        baseline_value=v,
                                    )
                                )
                        elif raw_body.strip().startswith(("{", "[")):
                            try:
                                json_data = json.loads(raw_body)
                                parameters = LAYAMutator.extract_parameters_from_json(json_data)
                            except Exception:
                                pass
                    elif isinstance(raw_body, dict):
                        if "json" in content_type or not any(isinstance(v, (list, dict)) for v in raw_body.values()):
                            form_data = raw_body
                            for k, v in form_data.items():
                                parameters.append(
                                    ParameterNode(
                                        name=k,
                                        location=ParameterLocation.FORM_BODY,
                                        data_type=LAYAMutator.infer_data_type(v),
                                        baseline_value=v,
                                    )
                                )
                        else:
                            json_data = raw_body
                            parameters = LAYAMutator.extract_parameters_from_json(json_data)

                # Fallback to query parameters on URL if no body parameters
                if not parameters:
                    parameters = LAYAMutator.extract_parameters_from_url(resolved_url)

                # Bare REST / SPA route parameter synthesis
                if not parameters:
                    p_path = urllib.parse.urlparse(resolved_url).path.lower()
                    if any(k in p_path for k in ("/api", "/rest", "/v1", "/v2", "/v3", "/service", "/attack", "/lesson", "/action")) or not any(p_path.endswith(ext) for ext in (".html", ".htm", ".txt")):
                        parameters = [
                            ParameterNode(
                                name="id",
                                location=ParameterLocation.QUERY,
                                data_type=ParameterDataType.INTEGER,
                                baseline_value="1",
                                visits=0,
                                ucb1_score=1000.0,
                            ),
                            ParameterNode(
                                name="input",
                                location=ParameterLocation.QUERY,
                                data_type=ParameterDataType.STRING,
                                baseline_value="test",
                                visits=0,
                                ucb1_score=1000.0,
                            ),
                        ]

                if not parameters:
                    continue

                # 4. Calibrate baseline
                b_status, b_headers, b_body, b_lat, b_err = self._execute_request(
                    method=method,
                    url=resolved_url,
                    form_data=form_data,
                    json_body=json_data,
                )
                if b_status == 0 or (b_status == 401 and "Login" in (b_err or "")):
                    logger.debug(f"[IntelligentDASTEngine] Baseline bounced/failed for {resolved_url}: {b_err}")
                    continue

                b_hash = hashlib.md5(b_body.encode("utf-8", errors="ignore")).hexdigest()
                op = DASTCandidateOperation(
                    url=resolved_url,
                    method=method,
                    parameters=parameters,
                    baseline_status=b_status,
                    baseline_body=b_body,
                    baseline_hash=b_hash,
                    baseline_latency_ms=b_lat,
                )

                # 5. UCB1 Multi-Armed Bandit Parameter Fuzzing Loop
                probes_sent = 0
                max_probes = min(self.probe_budget_per_endpoint, len(parameters) * 4)

                while probes_sent < max_probes:
                    target_param, arm_idx = self.bandit.select_next_arm(op.parameters)
                    if not target_param or arm_idx is None:
                        # All arms exhausted or inert
                        break

                    # Synthesize initial surgical probe plans via Vector RAG & parameter context
                    plans = self.synthesizer.generate_initial_probes_for_parameter(
                        candidate_url=resolved_url,
                        method=method,
                        param_name=target_param.name,
                        location=target_param.location,
                        data_type=target_param.data_type,
                        dot_path=target_param.dot_path,
                        baseline_val=target_param.baseline_value,
                    )

                    plan_idx = 0
                    while plan_idx < len(plans):
                        if probes_sent >= max_probes:
                            break

                        plan = plans[plan_idx]
                        plan_idx += 1

                        # Mutate request with LAYA schema preservation
                        probe_url = resolved_url
                        p_form = None
                        p_json = None

                        if target_param.location == ParameterLocation.FORM_BODY and form_data is not None:
                            p_form = LAYAMutator.mutate_form_body(form_data, plan.target_parameter, plan.payload)
                            from core.dast_intelligent.csrf_synchronizer import CSRFTokenSynchronizer
                            p_form = CSRFTokenSynchronizer.inject_token_if_needed(p_form, resolved_url, self.session, self.auth_headers)
                        elif target_param.location == ParameterLocation.JSON_BODY and json_data is not None:
                            p_json = LAYAMutator.mutate_json_dotpath(json_data, plan.dot_path or plan.target_parameter, plan.payload)
                        else:
                            probe_url = LAYAMutator.mutate_query_param(resolved_url, plan.target_parameter, plan.payload)

                        p_status, p_headers, p_body, p_lat, p_err = self._execute_request(
                            method=plan.method,
                            url=probe_url,
                            form_data=p_form,
                            json_body=p_json,
                        )
                        probes_sent += 1

                        if p_status == 0:
                            continue

                        if p_status == 401 and "Login" in (p_err or ""):
                            logger.debug(f"[IntelligentDASTEngine] Probe bounced to login for {probe_url}. Skipping parameter.")
                            break

                        # Check if parameter is completely inert (byte-identical hash to baseline)
                        if self.bandit.check_and_mark_inert(target_param, p_status, p_body, b_status, b_hash):
                            break

                        probe_res = DASTProbeResult(
                            plan=plan,
                            status_code=p_status,
                            headers=p_headers,
                            body=p_body,
                            latency_ms=p_lat,
                            error=p_err,
                        )

                        # Evaluate Universal Oracles
                        verified_finding = None
                        if plan.expected_oracle == "canary_echo":
                            verified_finding = UniversalDASTOracles.verify_canary_echo(probe_res, b_body)
                        elif plan.expected_oracle == "contrastive_diff":
                            verified_finding = UniversalDASTOracles.verify_contrastive_diff(probe_res, b_status, b_body)
                        elif plan.expected_oracle == "nosql_auth_bypass":
                            verified_finding = UniversalDASTOracles.verify_nosql_auth_bypass(probe_res, b_status, b_body)
                        elif plan.expected_oracle == "timing_differential":
                            verified_finding = UniversalDASTOracles.verify_timing_differential(probe_res, b_lat)

                        if not verified_finding:
                            verified_finding = UniversalDASTOracles.verify_business_logic_mutation(probe_res, b_status, b_body)

                        # Update observation reward in UCB1 Bandit
                        is_vuln = verified_finding is not None
                        reward = self.bandit.compute_observation_reward(
                            status_code=p_status,
                            body=p_body,
                            baseline_status=b_status,
                            baseline_body=b_body,
                            is_verified_vuln=is_vuln,
                        )
                        target_param.record_observation(reward)

                        if verified_finding:
                            sig = (verified_finding.template_id, verified_finding.matched_at, verified_finding.target_parameter)
                            if sig not in confirmed_signatures:
                                confirmed_signatures.add(sig)
                                findings.append(verified_finding)
                                self._stream_finding_to_disk(verified_finding)
                                logger.info(
                                    f"[IntelligentDASTEngine 💥 FINDING CONFIRMED] {verified_finding.name} "
                                    f"on {verified_finding.matched_at} ({verified_finding.target_parameter})"
                                )
                            break  # Early exit on confirmed finding for this parameter

                        # Cognitive Adaptation: if server revealed feedback (reward >= 0.4), dynamically adapt payloads
                        if reward >= 0.4 and plan_idx >= len(plans):
                            adaptive_plans = self.synthesizer.adapt_probes_on_feedback(
                                candidate_url=resolved_url,
                                method=method,
                                param_name=target_param.name,
                                location=target_param.location,
                                failed_payload=plan.payload,
                                response_status=p_status,
                                response_body=p_body,
                                dot_path=target_param.dot_path,
                            )
                            if adaptive_plans:
                                plans.extend(adaptive_plans)

            except Exception as cand_err:
                logger.debug(f"[IntelligentDASTEngine] Error testing candidate {raw_url}: {cand_err}")

        # 6. RESTler Teardown: Clean up any dynamically created synthetic test entities
        cleaned = self.entity_store.teardown_all(session=self.session)

        logger.info(
            f"[IntelligentDASTEngine 🏁] Completed assessment across {len(all_candidates)} candidates. "
            f"Findings confirmed: {len(findings)}, Synthetic entities cleaned: {cleaned}."
        )

        return [f.model_dump() for f in findings]
