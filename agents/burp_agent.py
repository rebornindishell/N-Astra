"""
agents/burp_agent.py

Autonomous Interactive Burp Suite Investigation Agent.
Operates Burp Suite as an interactive pentesting environment rather than a one-shot scanner:
Observe -> Understand -> Retrieve PortSwigger Knowledge -> Form Invariant Hypothesis ->
Controlled Minimum-Effective-Delta Mutation -> Semantic Differential Analysis ->
Multi-Stage Validation -> Evidence Compilation & Burp Repeater Tab Handoff.
"""

import json
import logging
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from agent_framework import Agent, BaseChatClient, FunctionTool
from core.burp_adapter import BurpAdapter, NormalizedRequest, NormalizedResponse
from core.burp_knowledge_interface import BurpKnowledgeInterface
from core.burp_validator import BurpValidator, ConfirmedFinding
from core.hypothesis_engine import BurpHypothesisEngine
from core.investigation_state import (
    Hypothesis,
    HypothesisStatus,
    InvestigationPhase,
    InvestigationSession,
)
from core.pentest_controller import PentestController
from integrations.burp.burp_client import BurpSuiteClient
from integrations.burp.collaborator_client import OASTCollaboratorClient
from services.burp_mcp_client import BurpMCPClient, burp_mcp_client

logger = logging.getLogger("ai_asset_discovery.agents.burp_agent")

burp_client_instance = BurpSuiteClient()
oast_client_instance = OASTCollaboratorClient()


class BurpInvestigatorAgent:
    """
    Autonomous Interactive Burp Suite Investigator.
    Enforces deterministic state transitions, safety budgets, and PortSwigger methodology.
    """

    def __init__(
        self,
        mcp_client: Optional[BurpMCPClient] = None,
        scope_host: Optional[str] = None,
    ):
        self.mcp_client = mcp_client or burp_mcp_client
        self.kb_interface = BurpKnowledgeInterface()
        self.controller = PentestController(mcp_client=self.mcp_client, scope_host=scope_host)
        self.validator = BurpValidator(controller=self.controller, mcp_client=self.mcp_client)

    def investigate_endpoint(
        self,
        baseline_req: NormalizedRequest,
        baseline_resp: Optional[NormalizedResponse] = None,
        engagement_id: str = "ENG-BURP-001",
    ) -> InvestigationSession:
        """
        Executes an autonomous, hypothesis-driven investigation for a single endpoint.
        """
        parsed_url = urllib.parse.urlparse(baseline_req.url)
        endpoint_id = f"EP-{abs(hash(baseline_req.method + parsed_url.path)) % 10000:04d}"

        session = InvestigationSession(
            engagement_id=engagement_id,
            endpoint_id=endpoint_id,
            target_url=baseline_req.url,
            method=baseline_req.method,
        )

        # 1. Establish Baseline
        if baseline_resp is None:
            session.transition_to(InvestigationPhase.OBSERVING, "Querying live baseline from Burp")
            baseline_resp = self.mcp_client.send_normalized_request(baseline_req)

        session.set_baseline(baseline_req, baseline_resp)
        session.transition_to(InvestigationPhase.UNDERSTANDING, "Profiling parameters and auth context")

        # 2. Formulate Invariant Hypotheses
        collaborator_gen = self.mcp_client.generate_collaborator_payload if self.mcp_client.is_available() else None
        hypotheses = BurpHypothesisEngine.formulate_hypotheses(
            session=session,
            kb_interface=self.kb_interface,
            collaborator_generator=collaborator_gen,
            max_hypotheses=session.budget.max_hypotheses_per_endpoint,
        )

        if not hypotheses:
            logger.info(f"[BurpInvestigator] No viable attack hypotheses for {baseline_req.url}. Completed.")
            session.transition_to(InvestigationPhase.COMPLETED, "No applicable hypotheses")
            return session

        # 3. Investigation & Mutation Loop (Minimum Effective Delta)
        hyp_idx = 0
        while hyp_idx < len(session.hypotheses):
            hyp = session.hypotheses[hyp_idx]
            hyp_idx += 1

            if not session.can_execute_test(hyp.id):
                break

            hyp.status = HypothesisStatus.ACTIVE
            session.active_hypothesis_id = hyp.id

            # Determine actual parameter value from baseline request
            p_val = ""
            if hyp.param_location == "query":
                p_val = baseline_req.query_params.get(hyp.target_param, [""])[0] if baseline_req.query_params.get(hyp.target_param) else ""
            elif hyp.param_location == "form_body":
                p_val = baseline_req.form_params.get(hyp.target_param, [""])[0] if baseline_req.form_params.get(hyp.target_param) else ""
            elif hyp.param_location == "json_body" and isinstance(baseline_req.json_body, dict):
                p_val = baseline_req.json_body.get(hyp.target_param, "")
            elif hyp.param_location == "cookie":
                p_val = baseline_req.cookies.get(hyp.target_param, "")
            elif hyp.param_location == "path":
                for seg in reversed(baseline_req.path.split("?")[0].split("/")):
                    if seg and (seg.isdigit() or seg == hyp.target_param):
                        p_val = seg
                        break

            # Retrieve playbook mutations (or custom mutations for derivative hypotheses)
            playbooks = self.kb_interface.get_playbooks_for_context(
                method=baseline_req.method,
                path=baseline_req.path,
                param_name=hyp.target_param,
                param_value=p_val,
                param_location=hyp.param_location,
                content_type=baseline_req.content_type,
                headers=session.baseline_response.headers if session.baseline_response else baseline_req.headers,
            )
            matching_pb = next((p for p in playbooks if p.category == hyp.category), None)
            mutations = hyp.custom_mutations if hyp.custom_mutations else (matching_pb.mutations if matching_pb else [])

            for mut in mutations:
                if not session.can_execute_test(hyp.id):
                    break

                new_val = mut.get("value")
                # Substitute collaborator placeholder if present
                if new_val == "<COLLABORATOR_URL>" and hyp.collaborator_payload:
                    new_val = f"http://{hyp.collaborator_payload}/"

                mut_desc = f"Mutating {hyp.target_param} to '{new_val}' ({mut.get('label')})"
                mutated_req = baseline_req.clone_with_mutation(
                    param_name=hyp.target_param,
                    new_value=new_val,
                    location=hyp.param_location,
                )

                obs, diff = self.controller.execute_controlled_test(
                    session=session,
                    hypothesis=hyp,
                    mutated_req=mutated_req,
                    mutation_description=mut_desc,
                    injected_token=str(new_val),
                )

                if obs and obs.eval_verdict == "SUPPORTED":
                    # 4. Multi-Stage Validation & Repeater Handoff
                    finding = self.validator.validate_and_finalize(session, hyp, obs)
                    if finding:
                        hyp.status = HypothesisStatus.CONFIRMED
                        break  # Vulnerability confirmed on this parameter

                # Adaptive Clue-Driven Branching: evaluate clues to branch into counter-skills dynamically
                if obs and session.budget.can_add_hypothesis(len(session.hypotheses)):
                    BurpHypothesisEngine.evaluate_response_clues_and_branch(session, hyp, obs)

        if session.confirmed_findings:
            if session.phase != InvestigationPhase.EVIDENCE and session.can_transition_to(InvestigationPhase.EVIDENCE):
                session.transition_to(InvestigationPhase.EVIDENCE, "Confirmed findings recorded")
        else:
            if session.phase != InvestigationPhase.COMPLETED and session.can_transition_to(InvestigationPhase.COMPLETED):
                session.transition_to(InvestigationPhase.COMPLETED, "Investigation finished")

        return session

    def investigate_proxy_history(
        self,
        regex_filter: str = "",
        count: int = 20,
        engagement_id: str = "ENG-BURP-001",
    ) -> List[InvestigationSession]:
        """
        Ingests traffic from Burp Proxy HTTP history and investigates candidate endpoints.
        Prioritizes interactions with rich attack surfaces (forms, JSON bodies, query params).
        """
        sessions: List[InvestigationSession] = []
        fetch_count = max(count * 3, 60)
        if regex_filter:
            history_items = self.mcp_client.get_proxy_http_history_regex(regex=regex_filter, count=fetch_count)
        else:
            history_items = self.mcp_client.get_proxy_http_history(count=fetch_count)

        logger.info(f"[BurpInvestigator] Ingested {len(history_items)} HTTP proxy history interactions.")

        # Prioritize interactions with testable attack surfaces
        def _priority_score(item):
            r, _ = item
            score = 0
            if r.form_params:
                score += 10
            if r.json_body:
                score += 10
            if r.query_params:
                score += 5
            if r.method in ("POST", "PUT", "PATCH"):
                score += 3
            if any(seg.isdigit() for seg in r.path.split("?")[0].split("/")):
                score += 4
            return score

        history_items.sort(key=_priority_score, reverse=True)

        seen_endpoints = set()
        for req, resp in history_items:
            if len(sessions) >= count:
                break

            # Filter out static files (.js, .css, .png, .woff, .ico)
            p_low = req.path.lower()
            if any(p_low.endswith(ext) for ext in (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".woff", ".ico", ".gif")):
                continue

            ep_key = (req.method, req.path.split("?")[0])
            if ep_key in seen_endpoints:
                continue
            seen_endpoints.add(ep_key)

            sess = self.investigate_endpoint(req, resp, engagement_id=engagement_id)
            sessions.append(sess)

        return sessions


# --- Multi-Agent Framework (MAF) Tool Bindings ---

def investigate_burp_proxy_traffic(filter_regex: str = "") -> str:
    """
    MAF Tool function: Ingests Burp Suite Proxy HTTP history, selects parameterized endpoints,
    forms PortSwigger security hypotheses, runs controlled mutations, and creates Repeater tabs for confirmed issues.
    """
    investigator = BurpInvestigatorAgent()
    sessions = investigator.investigate_proxy_history(regex_filter=filter_regex, count=15)
    total_findings = sum(len(s.confirmed_findings) for s in sessions)

    results = {
        "status": "completed",
        "endpoints_investigated": len(sessions),
        "total_confirmed_findings": total_findings,
        "sessions": [s.to_dict() for s in sessions],
    }
    return json.dumps(results, indent=2)


def investigate_target_endpoint(
    method: str,
    url: str,
    headers_json: str = "{}",
    body: str = "",
) -> str:
    """
    MAF Tool function: Runs an interactive hypothesis-driven Burp investigation against a specific HTTP request.
    """
    try:
        hdrs = json.loads(headers_json) if headers_json else {}
    except Exception:
        hdrs = {}

    investigator = BurpInvestigatorAgent()
    req = BurpAdapter.parse_raw_http_request(
        BurpMCPClient.build_raw_http_request(method, url, headers=hdrs, body=body)
    )
    session = investigator.investigate_endpoint(req)
    return json.dumps(session.to_dict(), indent=2)


def run_burp_dast_scan(target_urls_json: str) -> str:
    """
    Legacy DAST scan fallback tool.
    """
    targets = []
    try:
        parsed = json.loads(target_urls_json)
        targets = parsed if isinstance(parsed, list) else [str(target_urls_json)]
    except Exception:
        targets = [s.strip() for s in target_urls_json.splitlines() if s.strip()]

    if not targets:
        return json.dumps({"status": "error", "message": "No target URLs provided"})

    scan_res = burp_client_instance.trigger_active_scan(targets)
    task_id = scan_res.get("task_id")
    if task_id:
        issues = burp_client_instance.poll_active_scan_issues(task_id, max_wait_seconds=45)
    else:
        issues = burp_client_instance.fetch_scan_issues(task_id)

    return json.dumps({
        "status": "completed",
        "targets_scanned": targets,
        "burp_issues_found": len(issues),
        "issues": issues,
    }, indent=2)


def generate_oast_collaborator_payload(parameter_context: str) -> str:
    """
    Generate an Out-of-Band (OAST) interaction domain for blind SSRF / RCE testing.
    """
    if burp_mcp_client.is_available():
        payload = burp_mcp_client.generate_collaborator_payload(custom_data=parameter_context)
        if payload:
            return json.dumps({
                "status": "success",
                "oast_domain": payload,
                "provider": "Burp Collaborator (Native MCP)",
            })

    payload_domain = oast_client_instance.generate_payload(context_tag=parameter_context)
    return json.dumps({
        "status": "success",
        "oast_domain": payload_domain,
        "provider": "Platform Local Listener",
    })


burp_investigate_history_tool = FunctionTool(
    name="investigate_burp_proxy_traffic",
    description="Ingest intercepted HTTP proxy history from Burp Suite, formulate hypotheses, test mutations, and validate findings.",
    func=investigate_burp_proxy_traffic,
)

burp_investigate_endpoint_tool = FunctionTool(
    name="investigate_target_endpoint",
    description="Conduct an interactive hypothesis-driven pentest investigation on a specific HTTP endpoint.",
    func=investigate_target_endpoint,
)

burp_scan_tool = FunctionTool(
    name="run_burp_dast_scan",
    description="Run Burp Suite active DAST scan against target URLs and return discovered issues.",
    func=run_burp_dast_scan,
)

oast_payload_tool = FunctionTool(
    name="generate_oast_collaborator_payload",
    description="Generate unique Burp Collaborator domain for Blind SSRF and callback testing.",
    func=generate_oast_collaborator_payload,
)

BURP_AGENT_INSTRUCTIONS = """
You are the Autonomous Burp Suite Investigation Specialist Agent.

You operate Burp Suite like an expert penetration tester using Burp MCP:
1. Ingest proxy HTTP traffic and sitemaps using `investigate_burp_proxy_traffic`.
2. For specific API endpoints or web forms, launch surgical investigations using `investigate_target_endpoint`.
3. Follow the scientific method:
   - Observe baseline response structure
   - Query PortSwigger Academy and HackTricks for attack invariants
   - Formulate targeted security hypotheses (BOLA, SQLi, XSS, SSRF, Mass Assignment)
   - Apply the Minimum Effective Delta (mutate exactly ONE parameter at a time)
   - Measure semantic differentials (ignoring dynamic timestamps and tokens)
   - Validate findings and export reproduction tabs directly into Burp Repeater.
4. For blind injection vectors, utilize native Burp Collaborator payloads via `generate_oast_collaborator_payload`.
"""


def create_burp_agent(client: BaseChatClient) -> Agent:
    return Agent(
        client=client,
        name="BurpSuiteInvestigatorAgent",
        instructions=BURP_AGENT_INSTRUCTIONS,
        tools=[
            burp_investigate_history_tool,
            burp_investigate_endpoint_tool,
            burp_scan_tool,
            oast_payload_tool,
        ],
    )
