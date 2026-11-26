"""
core/experiment/executor.py
Dynamic Experiment Execution Engine.

Bridges typed ExperimentPlans to live HTTP probe execution,
captures HTTPExchange evidence, builds VerificationContext,
and evaluates formal invariants via InvariantVerifier.
"""

import json
import logging
import ssl
import time
import urllib.parse
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional, Tuple

from core.evidence.models import CausalEvidence, EvidenceRecord, HTTPExchange, Probe, ProbePurpose
from core.experiment.models import ExperimentPlan, ProbeDefinition
from core.invariants.base import VerificationContext, VerificationResult
from core.invariant_verifier import InvariantVerifier

logger = logging.getLogger("ai_asset_discovery.core.experiment.executor")


class ExperimentExecutor:
    """
    Executes ExperimentPlans against targets and produces formal VerificationResults.
    """

    def __init__(
        self,
        default_headers: Optional[Dict[str, str]] = None,
        timeout: int = 8,
    ):
        self.default_headers = dict(default_headers or {})
        self.timeout = timeout

    def _dispatch_http(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
    ) -> Tuple[int, Dict[str, str], str, float]:
        """
        Dispatches an HTTP probe via Burp MCP or native HTTP fallback,
        measuring precise elapsed execution time in milliseconds.
        """
        clean_u = url.strip() if url else ""
        if clean_u and "://" not in clean_u:
            clean_u = f"http://{clean_u}"
        parsed_url = urllib.parse.urlparse(clean_u)
        from services.burp_mcp_client import burp_mcp_client
        if not burp_mcp_client.is_host_in_scope(parsed_url.hostname or clean_u):
            logger.warning(f"[Experiment Executor] BLOCKED out-of-scope dispatch to '{parsed_url.hostname}' ({url})")
            return 403, {}, "BLOCKED: Target host is outside authorized scope", 0.0

        combined_headers = dict(self.default_headers)
        if headers:
            combined_headers.update(headers)

        t_start = time.time()
        status_code = 0
        resp_headers = {}
        resp_body = ""

        try:
            from services.burp_mcp_client import burp_mcp_client
            res = burp_mcp_client.send_http1_request(
                method=method.upper(),
                target_url=url,
                headers=combined_headers,
                body=body,
                timeout=self.timeout,
            )
            status_code = res.get("status_code", 0)
            resp_headers = res.get("headers", {})
            resp_body = res.get("body", "")
        except Exception as burp_err:
            logger.debug(f"[Experiment Executor] Burp MCP dispatch note: {burp_err}, using fallback")
            from config import config
            try:
                data_bytes = body.encode("utf-8") if body else None
                req = urllib.request.Request(url, data=data_bytes, headers=combined_headers, method=method.upper())
                effective_proxy = getattr(config, "proxy", None)
                handlers = []
                if effective_proxy:
                    p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
                    handlers.append(urllib.request.ProxyHandler({"http": p_val, "https": p_val}))
                ssl_ctx = ssl._create_unverified_context()
                handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
                opener = urllib.request.build_opener(*handlers)
                with opener.open(req, timeout=self.timeout) as r:
                    status_code = r.status
                    resp_headers = dict(r.headers)
                    resp_body = r.read().decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as he:
                status_code = he.code
                resp_headers = dict(he.headers)
                resp_body = he.read().decode("utf-8", errors="ignore")
            except Exception as e:
                logger.debug(f"[Experiment Executor] Fallback HTTP error: {e}")
                resp_body = str(e)

        elapsed_ms = (time.time() - t_start) * 1000.0
        return status_code, resp_headers, resp_body, elapsed_ms

    def execute_plan(
        self,
        plan: ExperimentPlan,
    ) -> Tuple[VerificationResult, EvidenceRecord, List[Dict[str, Any]]]:
        """
        Executes all probes defined in an ExperimentPlan, constructs
        VerificationContext, and evaluates InvariantVerifier.
        """
        probes: List[Probe] = []
        baseline_probe: Optional[Probe] = None
        control_probe: Optional[Probe] = None

        logger.debug(f"[*] [Executor] Executing Experiment: {plan.experiment_id} ({plan.vulnerability}) on {plan.target}")

        for p_def in plan.probes:
            target_url = p_def.url_override or plan.target
            method = p_def.method.upper()
            body_str = p_def.body

            # Dynamic parameter injection if mutation not already baked into URL/body
            if not p_def.url_override and not body_str and plan.injection_point:
                parsed = urllib.parse.urlparse(target_url)
                q_dict = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                q_dict[plan.injection_point] = [p_def.mutation]
                new_q = urllib.parse.urlencode(q_dict, doseq=True)
                target_url = urllib.parse.urlunparse(parsed._replace(query=new_q))

            status_code, resp_headers, resp_body, elapsed_ms = self._dispatch_http(
                method=method,
                url=target_url,
                headers=p_def.headers,
                body=body_str,
            )

            exchange = HTTPExchange(
                request_id=f"req_{p_def.probe_id}",
                url=target_url,
                method=method,
                headers=p_def.headers,
                body=resp_body,
                status_code=status_code,
                elapsed_ms=elapsed_ms,
            )

            probe = Probe(
                id=p_def.probe_id,
                purpose=p_def.purpose,
                mutation=p_def.mutation,
                exchange=exchange,
                metadata=dict(p_def.metadata),
            )
            probes.append(probe)

            if p_def.purpose == ProbePurpose.BASELINE:
                baseline_probe = probe
            elif p_def.purpose == ProbePurpose.CONTROL:
                control_probe = probe

        # Construct VerificationContext
        identities = {}
        if "request_user" in plan.metadata:
            identities["request_user"] = plan.metadata["request_user"]
        resources = {}
        if "owner" in plan.metadata:
            resources["owner"] = plan.metadata["owner"]
        if "resource_data" in plan.metadata:
            resources["resource_data"] = plan.metadata["resource_data"]

        ctx = VerificationContext(
            target_url=plan.target,
            parameter=plan.injection_point,
            vuln_type=plan.vulnerability,
            baseline=baseline_probe,
            control=control_probe,
            probes=probes,
            identities=identities,
            resources=resources,
            metadata=dict(plan.metadata),
        )

        # Deterministic Verification via InvariantVerifier
        result = InvariantVerifier.verify(ctx)

        # Build formal EvidenceRecord
        evidence = EvidenceRecord(
            experiment_id=plan.experiment_id,
            vulnerability_type=plan.vulnerability,
            target=plan.target,
            parameter=plan.injection_point,
            probes=probes,
            causal_evidence=result.causal_evidence,
            metadata=dict(plan.metadata),
        )

        # Translate into standardized platform findings if confirmed
        findings: List[Dict[str, Any]] = []
        if result.is_confirmed:
            finding = {
                "name": f"Verified {plan.vulnerability.upper()}: {plan.injection_point or plan.target}",
                "template_id": f"behavioral-{plan.vulnerability}",
                "severity": plan.metadata.get("severity", "HIGH"),
                "matched_at": plan.target,
                "type": f"verified_{plan.vulnerability}",
                "description": f"Deterministic invariant verification confirmed {plan.vulnerability} on parameter '{plan.injection_point}'. {plan.hypothesis}",
                "proof": "\n".join(result.evidence) if result.evidence else "Formal invariant verification confirmed.",
                "details": {
                    "experiment_id": plan.experiment_id,
                    "vulnerability": plan.vulnerability,
                    "parameter": plan.injection_point,
                    "confidence": result.confidence,
                    "invariants_passed": [chk.name for chk in result.invariants if chk.passed],
                },
                "triage_status": "NEW",
            }
            findings.append(finding)
            logger.warning(f"\x1b[31m[💥 INVARIANT CONFIRMED] {finding['name']} on {plan.target}\x1b[0m")

        return result, evidence, findings
