import os
import asyncio
import ast
import json
import logging
import re
import urllib.parse
import urllib.request
import uuid
from typing import Dict, List, Any, Optional, Tuple

try:
    from json_repair import repair_json
except ImportError:
    def repair_json(s: str, return_objects: bool = True) -> Any:
        return json.loads(s)

from .models import (
    ContextEnvelope,
    DynamicTestPlan,
    InvestigationHypothesis,
    LogicFinding,
    VerificationOracle,
    FrontierClass,
    FrontierItemStatus,
    NON_DATA_PARAMETERS,
    LLMProviderFailureError,
)
from .scalpel_engine import ScalpelEngine
from .prompt_synthesizer import DynamicPromptSynthesizer
from .workflow_chainer import ArazzoWorkflowEngine, ArazzoWorkflow, ArazzoStep
from services.burp_mcp_client import BurpMCPClient, burp_mcp_client

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.investigator")



def classify_structural_type(val: Any) -> str:
    """
    Classifies an input value into an abstract data type for serialization
    without heuristic attack mapping.
    """
    if val is None:
        return "EMPTY"
    if isinstance(val, bool):
        return "BOOLEAN_SCALAR"
    if isinstance(val, int):
        return "INTEGER_SCALAR"
    if isinstance(val, float):
        return "NUMERIC_SCALAR"
    if isinstance(val, (dict, list)):
        return "OBJECT_CONTAINER"

    val_str = str(val).strip()
    if not val_str:
        return "EMPTY"

    if val_str.isdigit():
        return "INTEGER_SCALAR"
    try:
        float(val_str)
        return "NUMERIC_SCALAR"
    except ValueError:
        pass

    if re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', val_str):
        return "UUID_SCALAR"

    return "STRING_SCALAR"


def is_metadata_or_static_endpoint(url: str, path: str = "") -> bool:
    """
    Identifies endpoints that represent public documentation metadata, static assets,
    or bundlers which cannot possess multi-tenant private data or BOLA/IDOR.
    (Fulfills AGENTS.md Section 9.4).
    """
    target = f"{url.strip()} {path.strip()}".strip().lower()
    # Strip any query parameters or fragments for extension checking
    clean_target = target.split("?")[0].split("#")[0].strip()
    STATIC_EXTENSIONS = (
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
        ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot"
    )
    if any(clean_target.endswith(ext) for ext in STATIC_EXTENSIONS):
        return True

    METADATA_SUBSTRINGS = (
        "swagger", "openapi", "api-docs", "/v2/api-docs", "/v3/api-docs",
        "robots.txt", "/.well-known/", "application-configuration",
        "load-styles.php", "load-scripts.php"
    )
    return any(sub in target for sub in METADATA_SUBSTRINGS)



class TestPlanSafetyGate:
    """
    Enforces dispatch-time scope and safety checks on test plans:
    1. Rejects null/malformed plans or plans with empty oracles.
    2. Enforces single-parameter mutation integrity.
    3. Prohibits destructive commands when allow_destructive is False.
    """
    DESTRUCTIVE_COMMAND_PATTERNS = [
        re.compile(r'\b(?:rm\s+-[rf]{1,2}|drop\s+database|format\s+[a-z]:|mkfs|reboot|shutdown|del\s+/[fqs])\b', re.IGNORECASE),
    ]

    @classmethod
    def validate_plan(
        cls,
        plan: Optional[DynamicTestPlan],
        envelope: ContextEnvelope,
        target_param: str,
        allow_destructive: bool = False,
    ) -> Tuple[bool, str]:
        if not plan:
            return False, "Null test plan"

        if not plan.oracle:
            return False, "Missing verification oracle"

        valid_oracle = bool(
            plan.oracle.expected_value
            or plan.oracle.oracle_type in (
                "status_equals", "length_delta", "boolean_differential", "boolean_delta", "differential",
                "state_mutation", "delay", "time_delay", "oast_callback", "syntax_diagnostic",
                "location_redirect", "redirect", "cors", "cors_misconfig", "race_condition",
                "race", "rate_limit", "burst_rate_limiting", "semantic_critic"
            )
            or (plan.oracle.min_length_delta and plan.oracle.min_length_delta > 0)
            or plan.oracle.secondary_payload
        )
        if not valid_oracle:
            return False, "Incomplete or missing verification oracle"

        if plan.target_parameter and target_param and plan.target_parameter.lower() != target_param.lower():
            return False, f"Plan mutated parameter '{plan.target_parameter}' instead of target parameter '{target_param}'"

        if not allow_destructive and plan.payload and isinstance(plan.payload, str):
            for pattern in cls.DESTRUCTIVE_COMMAND_PATTERNS:
                if pattern.search(plan.payload):
                    return False, f"Destructive payload pattern detected: '{pattern.pattern}'"

        # AGENTS.md Section 4.3 Zero-Leak Contract: Reject unresolved meta-syntactic placeholders in payload or oracle
        fields_to_check = [
            ("payload", plan.payload),
            ("target_parameter", plan.target_parameter),
            ("oracle.expected_value", plan.oracle.expected_value if plan.oracle else None),
            ("oracle.secondary_payload", plan.oracle.secondary_payload if plan.oracle else None),
            ("oracle.control_payload", getattr(plan.oracle, "control_payload", None) if plan.oracle else None),
        ]
        for field_name, field_val in fields_to_check:
            if field_val and isinstance(field_val, str):
                unresolved = re.findall(r'<[A-Z0-9_]{3,30}>', field_val)
                if unresolved:
                    return False, f"Unresolved meta-syntactic placeholder(s) {unresolved} in {field_name} (AGENTS.md Section 4.3)"

        return True, "Passed safety gate"


class HypothesisInvestigator:
    """
    Dynamic RAG-Grounding Security Investigation Engine (Loop 2).
    Zero Target Hardcoding & Zero Procedural Rule Sets:
    1. Cognitive Perception: Uses LLM to understand application semantics and form intent.
    2. RAG Grounding: Dynamically queries PortSwigger Academy (HybridGraphRAG) and HackTricks
       to retrieve offensive methodologies, non-destructive probe payloads, and proof criteria.
    3. Scalpel Execution Arm: Executes formulated DynamicTestPlan objects through Burp MCP
       and verifies findings strictly based on concrete execution proof.
    """

    def __init__(
        self,
        secondary_auth_headers: Optional[Dict[str, str]] = None,
        session_headers: Optional[Dict[str, str]] = None,
        allow_destructive: bool = False,
        burp_client: Optional[BurpMCPClient] = None,
        llm_client: Any = None,
        session_manager: Optional[Any] = None,
        world_model: Optional[Any] = None,
        hybrid_graph_rag: Optional[Any] = None,
        hacktricks_rag: Optional[Any] = None,
        payload_rag: Optional[Any] = None,
        nuclei_rag: Optional[Any] = None,
        token_budget: Optional[Any] = None,
        browser_engine: Optional[Any] = None,
    ):
        self.secondary_auth = dict(secondary_auth_headers or {})
        self.session_headers: Dict[str, str] = dict(session_headers or {})
        self.allow_destructive = allow_destructive
        self.burp_client = burp_client or burp_mcp_client
        self.llm_client = llm_client
        if self.llm_client is None:
            try:
                from services.llm_factory import get_llm_client
                self.llm_client = get_llm_client()
            except Exception as e:
                logger.debug(f"[Investigator] LLM client auto-discovery notice: {e}")
        self.session_manager = session_manager
        self.world_model = world_model
        self.token_budget = token_budget
        self.browser_engine = browser_engine
        self._hacktricks_rag = hacktricks_rag
        self._hybrid_graph_rag = hybrid_graph_rag
        self._payload_rag = payload_rag
        self._nuclei_rag = nuclei_rag
        self.prompt_synthesizer = DynamicPromptSynthesizer(
            llm_client=self.llm_client,
            hybrid_rag=self.hybrid_graph_rag,
            hacktricks_rag=self.hacktricks_rag,
            token_budget=self.token_budget,
        )
        self.scalpel = ScalpelEngine(
            mcp_client=self.burp_client,
            secondary_auth_headers=self.secondary_auth,
            session_headers=self.session_headers,
            session_manager=self.session_manager,
            llm_client=self.llm_client,
            world_model=self.world_model,
            browser_engine=self.browser_engine,
        )
        self.arazzo_engine = ArazzoWorkflowEngine()

    @property
    def hacktricks_rag(self):
        if self._hacktricks_rag is None:
            try:
                from core.hacktricks_rag import HackTricksVectorRAG
                self._hacktricks_rag = HackTricksVectorRAG()
            except Exception as e:
                logger.debug(f"[Investigator] HackTricks RAG initialization notice: {e}")
        return self._hacktricks_rag

    @property
    def hybrid_graph_rag(self):
        if self._hybrid_graph_rag is None:
            try:
                from core.hybrid_graph_rag import hybrid_graph_rag
                self._hybrid_graph_rag = hybrid_graph_rag
            except Exception as e:
                logger.debug(f"[Investigator] PortSwigger Academy (HybridGraphRAG) initialization notice: {e}")
        return self._hybrid_graph_rag

    @property
    def payload_rag(self):
        if self._payload_rag is None:
            try:
                from core.payload_rag import payload_vector_rag
                self._payload_rag = payload_vector_rag
            except Exception as e:
                logger.debug(f"[Investigator] SecLists Payload RAG initialization notice: {e}")
        return self._payload_rag

    @property
    def nuclei_rag(self):
        if self._nuclei_rag is None:
            try:
                from core.nuclei_rag import nuclei_vector_rag
                self._nuclei_rag = nuclei_vector_rag
            except Exception as e:
                logger.debug(f"[Investigator] Nuclei DAST Vector RAG initialization notice: {e}")
        return self._nuclei_rag

    # -------------------------------------------------------------------------
    # Tier 1: AI Cognitive Perception & Dynamic Hypothesis Synthesis
    # -------------------------------------------------------------------------

    async def synthesize_hypotheses_with_llm(self, envelope: ContextEnvelope) -> List[Dict[str, Any]]:
        """
        Cognitive reasoning step:
        Uses DynamicPromptSynthesizer to analyze the interaction context,
        generate specialized prompts with RAG guidance, and extract candidate hypotheses.
        """
        ui_ctx = envelope.business_action or (envelope.ui_action.get("label") if envelope.ui_action else None) or "Web Form"
        client_form = envelope.client_state.get("current_form") if envelope.client_state else None

        wf_hist = getattr(envelope, "workflow_history", None) or (envelope.client_state.get("workflow_history") if envelope.client_state else None) or envelope.workflow_sequence
        baseline_prof = getattr(envelope, "baseline_profile", None)
        candidates = await self.prompt_synthesizer.synthesize_hypotheses(
            request=envelope.request,
            response=envelope.response,
            ui_context=ui_ctx,
            client_form=client_form,
            semantic_variables=envelope.semantic_variables,
            workflow_history=wf_hist,
            baseline_profile=baseline_prof,
        )
        return candidates


    def _discover_controllable_inputs(self, envelope: ContextEnvelope) -> List[Dict[str, Any]]:
        """
        Discovers controllable input parameters from HTTP wire data and UI form bindings
        without fabricating vulnerability categories or heuristic flaw mappings.
        """
        discovered = []
        req = envelope.request or {}

        # 1. Query parameters
        for p_name, p_val in (req.get("query_params") or {}).items():
            if str(p_name).lower() not in NON_DATA_PARAMETERS:
                discovered.append({
                    "parameter": str(p_name),
                    "location": "query_params",
                    "baseline_value": p_val,
                    "structural_type": classify_structural_type(p_val),
                })

        # 2. Body parameters (JSON or form)
        b_params = req.get("body_params") or {}
        if isinstance(b_params, dict):
            for p_name, p_val in b_params.items():
                if str(p_name).lower() not in NON_DATA_PARAMETERS:
                    if not any(d["parameter"] == str(p_name) for d in discovered):
                        discovered.append({
                            "parameter": str(p_name),
                            "location": "body_params",
                            "baseline_value": p_val,
                            "structural_type": classify_structural_type(p_val),
                        })

        # 3. Path entities (strictly structural format or explicit schema contract - zero wordlists)
        path = req.get("path") or ""
        path_segments = [s for s in path.split("/") if s]
        path_defaults = req.get("path_defaults") or req.get("path_params") or {}

        for seg in path_segments:
            seg_low = seg.lower()
            is_entity = False

            # 1. Structural serialization types: Numeric integer, UUID, Hex/Mongo ObjectID, or runtime coerced placeholder
            if re.match(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24,32})$", seg) or seg_low in ("nan", "undefined", "null"):
                is_entity = True
            # 2. Explicitly mapped in schema / path_defaults contract or semantic_variables from triage
            elif any(k.lower() == seg_low or str(v).lower() == seg_low for k, v in path_defaults.items()) or any(k == f"path_id_{seg}" for k in (envelope.semantic_variables or {})):
                is_entity = True
            # 3. Dynamic EntityStore runtime match: Value matches known observed entities/principals
            elif hasattr(self, "world_model") and self.world_model and hasattr(self.world_model, "entity_store"):
                if seg in self.world_model.entity_store._values:
                    is_entity = True

            if is_entity:
                p_name = f"path_id_{seg}"
                if not any(d["parameter"] == p_name for d in discovered):
                    discovered.append({
                        "parameter": p_name,
                        "location": "path",
                        "baseline_value": seg,
                        "structural_type": classify_structural_type(seg),
                    })

        # 4. Semantic variables provided by crawler/UI triage
        for var_name, var_info in (envelope.semantic_variables or {}).items():
            if str(var_name).lower() not in NON_DATA_PARAMETERS:
                if not any(d["parameter"] == str(var_name) for d in discovered):
                    discovered.append({
                        "parameter": str(var_name),
                        "location": "semantic",
                        "baseline_value": var_info,
                        "structural_type": classify_structural_type(var_info),
                    })

        # 5. Structured Schema Response Fields (OpenAPI JSON or structured API error payloads)
        # Note: In accordance with AGENTS.md Section 4.2, natural language prose regex matching
        # (e.g. matching 'target as parameter' -> 'et') is strictly banned. Only formal structural keys
        # from parsed JSON bodies (e.g. {"missing_field": "username"} or {"required": ["id"]}) are extracted.
        resp = envelope.response or {}
        resp_body = resp.get("body_sample") or resp.get("body") or ""
        if isinstance(resp_body, str) and resp_body.strip().startswith(("{", "[")):
            try:
                parsed_resp = json.loads(resp_body)
                if isinstance(parsed_resp, dict):
                    # Check for formal API validation error schemas listing missing/required parameters
                    for key in ("missing", "required", "missing_fields", "missing_parameters", "fields"):
                        field_val = parsed_resp.get(key)
                        if isinstance(field_val, list):
                            for item in field_val:
                                if isinstance(item, str) and item.isidentifier() and item.lower() not in NON_DATA_PARAMETERS:
                                    if not any(d["parameter"].lower() == item.lower() for d in discovered):
                                        discovered.append({
                                            "parameter": item,
                                            "location": "body_hint",
                                            "baseline_value": "1",
                                            "structural_type": "string",
                                            "probe_mode": "additive",
                                        })
                        elif isinstance(field_val, str) and field_val.isidentifier() and field_val.lower() not in NON_DATA_PARAMETERS:
                            if not any(d["parameter"].lower() == field_val.lower() for d in discovered):
                                discovered.append({
                                    "parameter": field_val,
                                    "location": "body_hint",
                                    "baseline_value": "1",
                                    "structural_type": "string",
                                    "probe_mode": "additive",
                                })
            except Exception:
                pass

        # 6. Technical Wire Request Headers
        # If an endpoint has zero query, body, or path inputs (e.g. CGI scripts, health endpoints, or header-routed APIs),
        # HTTP request headers represent the primary controllable wire input vector (Constitution Section 8).
        if not discovered:
            for hdr_name in ("User-Agent", "Referer", "Content-Type", "X-Forwarded-For", "Cookie"):
                discovered.append({
                    "parameter": hdr_name,
                    "location": "headers",
                    "baseline_value": (req.get("headers") or {}).get(hdr_name, ""),
                    "structural_type": "string",
                })

        return discovered

    def _extract_candidate_parameters(self, envelope: ContextEnvelope) -> List[Dict[str, Any]]:
        """
        Discovers controllable inputs for the envelope as technical candidates for AI investigation.
        Zero hardcoded flaw archetypes.
        """
        inputs = self._discover_controllable_inputs(envelope)
        return [
            {
                "parameter": inp["parameter"],
                "location": inp["location"],
                "baseline_value": inp["baseline_value"],
                "structural_type": inp.get("structural_type", classify_structural_type(inp["baseline_value"])),
                "vulnerability_family": "Dynamic_AI_Investigation",
                "rationale": f"Controllable input parameter '{inp['parameter']}' discovered on '{envelope.request.get('path', '/')}'",
            }
            for inp in inputs
        ]


    # -------------------------------------------------------------------------
    # Tier 2: Dynamic RAG Strategy & Payload Grounding
    # -------------------------------------------------------------------------

    def query_rag_guidance(self, vuln_family: str, param: str) -> Dict[str, Any]:
        """
        Unified Multi-Source Offensive RAG Query Engine:
        1. PortSwigger Web Security Academy (HybridGraphRAG) - official lab explanations & solutions
        2. HackTricks Encyclopedia (HackTricksVectorRAG) - tactical offensive exploitation methodology
        3. SecLists Payload RAG (PayloadVectorRAG) - real-world evasive candidate fuzzing vectors
        4. Nuclei DAST RAG (NucleiVectorRAG) - verification matcher patterns & condition definitions
        """
        guidance = {
            "vuln_family": vuln_family,
            "portswigger_labs": [],
            "hacktricks_sections": [],
            "payload_candidates": [],
            "detection_signatures": [],
        }

        query_term = f"{vuln_family} {param}"

        # 1. PortSwigger Academy & PayloadsAllTheThings
        if self.hybrid_graph_rag and getattr(self.hybrid_graph_rag, "is_indexed", lambda: False)():
            try:
                ps_res = self.hybrid_graph_rag.search(query_term, top_k=3)
                for r in ps_res:
                    guidance["portswigger_labs"].append({
                        "title": r.get("title", ""),
                        "url": r.get("url", ""),
                        "category": r.get("category", ""),
                        "source": r.get("source", "PortSwigger Academy"),
                        "solution_preview": (r.get("solution") or r.get("content", ""))[:300],
                    })
            except Exception as e:
                logger.debug(f"[Investigator] PortSwigger RAG query notice: {e}")

        # 2. HackTricks Offensive Security Encyclopedia
        if self.hacktricks_rag and getattr(self.hacktricks_rag, "vectors", None) is not None:
            try:
                ht_res = self.hacktricks_rag.query_semantic(f"{vuln_family} exploitation methodology", top_k=2)
                for r in ht_res:
                    guidance["hacktricks_sections"].append({
                        "title": r.get("title", ""),
                        "content_preview": (r.get("content") or r.get("content_preview") or "")[:300],
                    })
            except Exception as e:
                logger.debug(f"[Investigator] HackTricks RAG query notice: {e}")

        # 3. SecLists Context-Aware Evasion Payloads
        if self.payload_rag and getattr(self.payload_rag, "vectors", None) is not None:
            try:
                pl_res = self.payload_rag.query_semantic(query_term, top_k=3)
                for r in pl_res:
                    p = r.get("payload", "").strip()
                    if p:
                        guidance["payload_candidates"].append({
                            "payload": p,
                            "type": r.get("vuln_type", ""),
                        })
            except Exception as e:
                logger.debug(f"[Investigator] SecLists Payload RAG query notice: {e}")

        # 4. Nuclei DAST Matcher & Detection Signatures
        if self.nuclei_rag and getattr(self.nuclei_rag, "vectors", None) is not None:
            try:
                nuc_res = self.nuclei_rag.query_semantic(query_term, top_k=2)
                for r in nuc_res:
                    template_id = r.get("template_id") or r.get("id", "")
                    guidance["detection_signatures"].append({
                        "id": template_id,
                        "template_id": template_id,
                        "name": r.get("name", ""),
                        "severity": r.get("severity", ""),
                        "filepath": r.get("filepath") or r.get("template_path", ""),
                        "description": (r.get("description") or "")[:200],
                    })
            except Exception as e:
                logger.debug(f"[Investigator] Nuclei DAST RAG query notice: {e}")

        # 5. Synthesize Structured Actionable Attack Recipe
        guidance["actionable_recipe"] = self._synthesize_actionable_recipe(vuln_family, param, guidance)
        return guidance

    def _synthesize_actionable_recipe(self, vuln_family: str, param: str, guidance: Dict[str, Any]) -> Dict[str, Any]:
        """
        Synthesizes an Actionable Offensive Recipe from multi-source RAG guidance:
        Maps knowledge (PortSwigger labs, HackTricks methodology, SecLists payloads, Nuclei signatures)
        into a structured, executable 4-phase testing plan:
        1. Baseline Observation
        2. Precision Mutation
        3. Falsifiable Oracle Verification
        4. Exploitation / Escalation
        """
        recipe = {
            "target_parameter": param,
            "vulnerability_family": vuln_family,
            "attack_scenario": f"Dynamic verification of {vuln_family.replace('_', ' ')} on parameter '{param}'",
            "primary_source": None,
            "payload_cluster": [],
            "execution_steps": [],
            "executable": False,
        }

        # Select primary source dynamically based on actual retrieved source metadata (Defect E)
        if guidance.get("portswigger_labs"):
            top_lab = guidance["portswigger_labs"][0]
            lab_source = top_lab.get("source") or "PortSwigger Academy"
            recipe["primary_source"] = f"{lab_source}: {top_lab.get('title')}"
            recipe["attack_scenario"] = f"{lab_source} Scenario: {top_lab.get('title')}"
        elif guidance.get("hacktricks_sections"):
            top_ht = guidance["hacktricks_sections"][0]
            recipe["primary_source"] = f"HackTricks: {top_ht.get('title')}"
            recipe["attack_scenario"] = f"HackTricks Methodology: {top_ht.get('title')}"
        elif guidance.get("detection_signatures"):
            top_sig = guidance["detection_signatures"][0]
            recipe["primary_source"] = f"Nuclei DAST: {top_sig.get('name')}"

        # Collect top payload cluster
        payloads = [p.get("payload") for p in guidance.get("payload_candidates", []) if p.get("payload")]
        recipe["payload_cluster"] = payloads[:5]

        # Verification signatures
        signatures = [
            s.get("template_id") or s.get("id")
            for s in guidance.get("detection_signatures", [])
            if (s.get("template_id") or s.get("id"))
        ]

        # Formulate execution steps
        recipe["execution_steps"] = [
            {
                "step": 1,
                "intent": "Baseline Observation",
                "action": "capture_benign_response",
                "oracle": {"type": "status_code", "expected": 200},
            },
            {
                "step": 2,
                "intent": "Precision Mutation",
                "action": "inject_probe_payload",
                "payloads": recipe["payload_cluster"],
            },
            {
                "step": 3,
                "intent": "Falsifiable Oracle Verification",
                "action": "evaluate_differential_criteria",
                "signatures": signatures,
            },
            {
                "step": 4,
                "intent": "Exploit Escalation Confirmation",
                "action": "verify_state_change_or_reflection",
            },
        ]

        # Invariant: A recipe with empty verification criteria cannot be marked executable
        has_falsifiable_criteria = bool(signatures) or (bool(recipe["payload_cluster"]) and bool(recipe["primary_source"]))
        recipe["executable"] = has_falsifiable_criteria
        return recipe

    # -------------------------------------------------------------------------
    # Tier 3: Unified Dynamic Investigation & Zero-Simulation Verification
    # -------------------------------------------------------------------------

    async def _call_execute_dynamic_hypothesis(
        self,
        envelope: ContextEnvelope,
        param: str,
        v_fam: str,
        rat: str,
        cand: Dict[str, Any],
    ) -> Tuple[Optional[InvestigationHypothesis], Optional[LogicFinding]]:
        """Invokes _execute_dynamic_hypothesis with cand_data while preserving compatibility with legacy test mocks."""
        import inspect
        # Fast path: call native async implementation on active loop
        if getattr(self._execute_dynamic_hypothesis, "__func__", None) == HypothesisInvestigator._execute_dynamic_hypothesis:
            return await self._execute_dynamic_hypothesis_async(envelope, param, v_fam, rat, cand_data=cand)
        try:
            sig = inspect.signature(self._execute_dynamic_hypothesis)
            kwargs = {}
            if "cand_data" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
                kwargs["cand_data"] = cand
            res = self._execute_dynamic_hypothesis(envelope, param, v_fam, rat, **kwargs)
            if inspect.isawaitable(res):
                return await res
            return res
        except TypeError:
            res = self._execute_dynamic_hypothesis(envelope, param, v_fam, rat)
            if inspect.isawaitable(res):
                return await res
            return res

    async def investigate_envelope_async(
        self, envelope: ContextEnvelope
    ) -> Tuple[List[InvestigationHypothesis], List[LogicFinding]]:
        """
        Asynchronously investigates an envelope using dynamic LLM hypothesis synthesis,
        RAG tactical guidance, and verified execution.
        Adheres to Candidate Survival Invariant: evaluating one hypothesis never aborts
        or drops remaining hypotheses for this candidate operation.
        """
        hypotheses: List[InvestigationHypothesis] = []
        findings: List[LogicFinding] = []

        if envelope.triage_classification == "boring":
            return hypotheses, findings

        if self._is_destructive(envelope) and not self.allow_destructive:
            logger.warning(
                f"[Investigator] Safety Gate: Envelope '{envelope.envelope_id}' ({envelope.request['method']} "
                f"{envelope.request['path']}) involves state-destructive action. Skipping active mutation."
            )
            return hypotheses, findings

        # 1. Synthesize candidate hypotheses dynamically
        candidates = await self.synthesize_hypotheses_with_llm(envelope)
        if not candidates:
            envelope.investigation_status = "benign"
            return hypotheses, findings

        # Generic LLM Parameter Alignment Guard: ensure candidate target_parameter exists on wire
        real_inputs = self._discover_controllable_inputs(envelope)
        real_param_map = {inp["parameter"].lower(): inp["parameter"] for inp in real_inputs}
        real_val_map = {
            str(inp["baseline_value"]).strip().lower(): inp["parameter"]
            for inp in real_inputs
            if inp.get("baseline_value") is not None and str(inp["baseline_value"]).strip()
        }

        # 2. Retrieve tactical RAG guidance & execute targeted probe for each hypothesis independently
        for cand in candidates:
            param = cand["parameter"]
            p_low = str(param).strip().lower()

            # Align hallucinated parameter name to real wire parameter if necessary
            if p_low in real_param_map:
                param = real_param_map[p_low]
                cand["parameter"] = param
            elif p_low in real_val_map:
                aligned_p = real_val_map[p_low]
                logger.info(
                    f"[Investigator 🛡️ Alignment Guard] Remapped candidate parameter value '{param}' "
                    f"to wire parameter '{aligned_p}'"
                )
                param = aligned_p
                cand["parameter"] = param
            elif len(real_inputs) == 1 and not param.startswith("header_") and param not in ("Cookie", "User-Agent", "Referer"):
                single_wire_p = real_inputs[0]["parameter"]
                is_additive_cand = (
                    cand.get("probe_mode") == "additive"
                    or cand.get("extra_parameter_name")
                    or any(inp.get("location") == "body_hint" and inp.get("parameter").lower() == p_low for inp in real_inputs)
                )
                if not is_additive_cand:
                    logger.info(
                        f"[Investigator 🛡️ Alignment Guard] Single controllable wire input detected. "
                        f"Aligned candidate parameter '{param}' to '{single_wire_p}'"
                    )
                    param = single_wire_p
                    cand["parameter"] = param
                else:
                    cand["probe_mode"] = "additive"
                    cand["extra_parameter_name"] = param

            v_fam = cand["vulnerability_family"]
            rat = cand.get("rationale", "")

            # Oracle Contract Scope Guard (AGENTS.md Section 4.6 & 9.4):
            # Exclude public metadata, API specs, static assets, and script loaders from state-mutation and boundary oracles
            req_url = str(envelope.request.get("url") or "")
            req_path = str(envelope.request.get("path") or "")
            is_state_or_boundary_oracle = cand.get("oracle_type") in ("state_mutation", "protocol_inversion")
            if is_metadata_or_static_endpoint(req_url, req_path) and is_state_or_boundary_oracle:
                logger.info(f"[Investigator 🛡️ Metadata Guard] Skipping state-mutation oracle candidate on non-tenant metadata/static endpoint: {req_path or req_url}")
                continue

            f_item = None
            if self.world_model:
                target_str = f"{envelope.request.get('method', 'GET')} {envelope.request.get('path', '/')} : {param} ({v_fam})"
                f_item = self.world_model.add_frontier_item(
                    frontier_class=FrontierClass.HYPOTHESIS,
                    target_ref=target_str,
                    metadata={"envelope_id": envelope.envelope_id, "param": param, "family": v_fam},
                )
                self.world_model.update_frontier_status(f_item.item_id, FrontierItemStatus.IN_PROGRESS)

            try:
                hyp, finding = await self._call_execute_dynamic_hypothesis(envelope, param, v_fam, rat, cand)
                if hyp:
                    hypotheses.append(hyp)
                if finding:
                    findings.append(finding)
                    if self.world_model and f_item:
                        self.world_model.update_frontier_status(
                            f_item.item_id, FrontierItemStatus.VERIFIED, result_summary=f"Confirmed: {finding.title}"
                        )
                else:
                    if self.world_model and f_item:
                        self.world_model.update_frontier_status(
                            f_item.item_id, FrontierItemStatus.FALSIFIED, result_summary="Disproven by verification oracle"
                        )
            except LLMProviderFailureError as pfe:
                logger.warning(f"[Investigator] Provider failure on hypothesis {v_fam} on parameter '{param}': {pfe}")
                if self.world_model and f_item:
                    self.world_model.update_frontier_status(
                        f_item.item_id, FrontierItemStatus.RETRYABLE_BLOCKED, block_reason=str(pfe)
                    )
            except Exception as e:
                logger.warning(f"[Investigator] Error executing hypothesis {v_fam} on parameter '{param}': {e}")
                if self.world_model and f_item:
                    self.world_model.update_frontier_status(
                        f_item.item_id, FrontierItemStatus.BLOCKED, block_reason=str(e)
                    )

        envelope.investigation_status = "investigated" if hypotheses else "benign"
        return hypotheses, findings

    def investigate_envelope(
        self, envelope: ContextEnvelope
    ) -> Tuple[List[InvestigationHypothesis], List[LogicFinding]]:
        """
        Synchronous entrypoint for callers and unit tests.
        Always executes the canonical AI investigation pipeline.
        """
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            raise RuntimeError(
                "investigate_envelope cannot run inside an event loop; "
                "await investigate_envelope_async instead"
            )
        return asyncio.run(self.investigate_envelope_async(envelope))


    async def _execute_dynamic_hypothesis_async(
        self,
        envelope: ContextEnvelope,
        param: str,
        vuln_family: str,
        rationale: str,
        cand_data: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Optional[InvestigationHypothesis], Optional[LogicFinding]]:
        """
        Unified dynamic hypothesis execution engine (Async):
        1. Formulates testable hypothesis grounded in RAG guidance directly on the active loop.
        2. Scalpel executes the test plan through Burp Suite MCP (or direct HTTP).
        3. Evaluates response against the plan's verification oracle.
        4. When confirmed, creates an official issue and repeater tab in Burp Suite via MCP.
        """
        v_norm = vuln_family.lower().replace("-", "_").replace(" ", "_")
        plan_id = f"{v_norm[:6]}_{uuid.uuid4().hex[:6]}"

        # Oracle Contract Scope Guard (AGENTS.md Section 4.6 & 9.4)
        req_u = str(envelope.request.get("url") or "") if isinstance(envelope.request, dict) else ""
        req_p = str(envelope.request.get("path") or "") if isinstance(envelope.request, dict) else ""
        is_state_or_boundary = bool(cand_data and cand_data.get("oracle_type") in ("state_mutation", "protocol_inversion"))
        if is_metadata_or_static_endpoint(req_u, req_p) and is_state_or_boundary:
            logger.info(f"[Investigator 🛡️ Metadata Guard] Skipping state-mutation execution on non-tenant metadata/static endpoint: {req_p or req_u}")
            return None, None

        # Retrieve RAG guidance for this vulnerability class
        rag_info = self.query_rag_guidance(vuln_family, param)
        ps_labs = rag_info.get("portswigger_labs", [])
        lab_ref = ""
        if ps_labs:
            target_lab = ps_labs[0]
            lab_ref = f"Grounding: PortSwigger Academy - {target_lab['title']} ({target_lab['url']})"

        # Formulate vulnerability-agnostic test plan via dynamic AI reasoning grounded in RAG offensive methodology
        test_plan = await self._synthesize_test_plan_async(
            envelope=envelope,
            param=param,
            vuln_family=vuln_family,
            rationale=rationale,
            rag_info=rag_info,
            plan_id=plan_id,
            lab_ref=lab_ref,
            cand_data=cand_data,
        )

        # Enforce dispatch-time scope and safety gate on test plan
        is_safe, safety_reason = TestPlanSafetyGate.validate_plan(
            test_plan, envelope, target_param=param, allow_destructive=self.allow_destructive
        )
        if not is_safe:
            logger.warning(f"[Investigator] TestPlanSafetyGate rejected plan for '{param}': {safety_reason}")
            return None, None

        # Synchronize session headers and auth contexts to Scalpel
        self.scalpel.session_headers = dict(self.session_headers)
        self.scalpel.secondary_auth = dict(self.secondary_auth)

        # Scalpel executes the test plan via Burp MCP and verifies the oracle (Turn 1 Diagnostic Probe)
        hyp, finding = await self.scalpel.execute_test_plan_async(envelope, test_plan)
        if finding:
            return hyp, finding

        # Adaptive Interactive Refinement Loop (Signal-Driven up to MAX_INTERACTIVE_TURNS)
        max_turns = int(os.getenv("MAX_INTERACTIVE_TURNS", "4"))
        active_plan = test_plan
        last_hyp = hyp
        seen_wire_sigs = set()

        while True:
            exec_res = getattr(last_hyp, "execution_result", None) or getattr(self.scalpel, "last_execution_result", None)
            last_status = exec_res.status_code if exec_res else getattr(self.scalpel, "last_probe_status", 0)
            last_body = exec_res.response_body if exec_res else getattr(self.scalpel, "last_probe_body", "")
            wire_sig = (last_status, hash(last_body or ""))

            if active_plan.turn >= max_turns or not self._should_refine_with_feedback(last_status, last_body, active_plan):
                break
            if active_plan.turn > 1 and last_status == 200 and wire_sig in seen_wire_sigs:
                break
            seen_wire_sigs.add(wire_sig)

            next_turn = getattr(active_plan, "turn", 1) + 1
            logger.info(
                f"[Investigator 🏹 Turn {next_turn} Refinement] Server feedback on '{param}' (HTTP {last_status}, body len {len(last_body)}). "
                f"Synthesizing refined probe with AI..."
            )
            refined_plan = await self._refine_test_plan_with_feedback_async(
                envelope=envelope,
                original_plan=active_plan,
                server_status=last_status,
                server_body=last_body,
            )
            if not refined_plan:
                break
            is_safe_next, _ = TestPlanSafetyGate.validate_plan(
                refined_plan, envelope, target_param=param, allow_destructive=self.allow_destructive
            )
            if not is_safe_next:
                break
            logger.info(f"[Investigator 🏹 Turn {next_turn} Shot] Executing refined probe for '{param}': {refined_plan.payload}")
            refined_hyp, refined_finding = await self.scalpel.execute_test_plan_async(envelope, refined_plan)
            if refined_finding:
                return refined_hyp, refined_finding
            active_plan = refined_plan
            last_hyp = refined_hyp or last_hyp

        return last_hyp, None

    def _execute_dynamic_hypothesis(
        self,
        envelope: ContextEnvelope,
        param: str,
        vuln_family: str,
        rationale: str,
        cand_data: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Optional[InvestigationHypothesis], Optional[LogicFinding]]:
        """Synchronous wrapper for legacy callers and unit tests."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            raise RuntimeError(
                "_execute_dynamic_hypothesis cannot run inside an event loop; "
                "await _execute_dynamic_hypothesis_async instead"
            )
        return asyncio.run(
            self._execute_dynamic_hypothesis_async(envelope, param, vuln_family, rationale, cand_data)
        )

    def _should_refine_with_feedback(self, server_status: int, server_body: str, plan: DynamicTestPlan) -> bool:
        """
        Determines whether server wire feedback warrants an adaptive refined probe.
        Signal-driven up to MAX_INTERACTIVE_TURNS (default 4) across server errors,
        WAF blocks, validation rejections, or divergent responses.
        """
        max_turns = int(os.getenv("MAX_INTERACTIVE_TURNS", "4"))
        if getattr(plan, "turn", 1) >= max_turns:
            return False

        if server_status == 0:
            return False

        # Exclude network-dead, unauthenticated kickouts, non-existent routes, or wrong HTTP methods
        if server_status in (401, 404, 405):
            return False

        return True

    async def _refine_test_plan_with_feedback_async(
        self,
        envelope: ContextEnvelope,
        original_plan: DynamicTestPlan,
        server_status: int,
        server_body: str,
    ) -> Optional[DynamicTestPlan]:
        """
        Synthesizes a Turn 2 refined DynamicTestPlan by asking the LLM to analyze
        the server's wire error/feedback on the active event loop.
        """
        param = original_plan.target_parameter
        v_fam = original_plan.vulnerability_family
        orig_payload = original_plan.payload

        try:
            refined_dict = await self.prompt_synthesizer.refine_hypothesis(
                request=envelope.request,
                param=param,
                vuln_family=v_fam,
                original_payload=orig_payload,
                server_status=server_status,
                server_body=server_body,
            )
        except Exception as e:
            logger.debug(f"[Investigator] Refinement execution notice: {e}")
            return None

        if not refined_dict or not refined_dict.get("probe_payload"):
            return None

        ref_payload = str(refined_dict["probe_payload"]).strip()
        # Sanitize path scalar parameters from accidental URL prefixes emitted by LLM
        if (param.startswith("path_id_") or original_plan.mutation_type == "path_id") and "/" in ref_payload:
            if not any(traversal in ref_payload for traversal in ("..", "%2e")):
                if "://" in ref_payload:
                    ref_payload = urllib.parse.urlparse(ref_payload).path.strip("/").split("/")[-1]
                else:
                    ref_payload = ref_payload.strip("/").split("/")[-1]

        orig_oracle_type = str(original_plan.oracle.oracle_type or "").strip().lower()
        dict_oracle = str(refined_dict.get("oracle_type") or "").strip().lower()
        if not dict_oracle or dict_oracle.startswith("none"):
            ref_oracle_type = orig_oracle_type
            ref_expected_val = str(original_plan.oracle.expected_value or "").strip()
        else:
            ref_oracle_type = dict_oracle
            ref_expected_val = str(refined_dict.get("expected_value") or original_plan.oracle.expected_value or "").strip()
            if ref_oracle_type in ("boolean_differential", "state_mutation"):
                ref_expected_val = ""

        additional_oracles = list(original_plan.additional_oracles or [])
        if orig_oracle_type and orig_oracle_type != ref_oracle_type:
            additional_oracles.append(original_plan.oracle)

        oracle = VerificationOracle(
            oracle_type=ref_oracle_type,
            expected_value=ref_expected_val,
            secondary_payload=refined_dict.get("secondary_payload") or original_plan.oracle.secondary_payload,
            min_length_delta=original_plan.oracle.min_length_delta,
            baseline_absence=True,
        )

        plan_id = f"ref_{original_plan.plan_id[:8]}_{uuid.uuid4().hex[:4]}"
        insight = refined_dict.get("diagnostic_insight", "Refined based on wire diagnostic feedback")

        # Synchronize category, title, and type to prevent cross-category false positives
        refined_v_fam = str(refined_dict.get("vulnerability_family") or v_fam).strip()
        refined_v_type = str(refined_dict.get("vulnerability_type") or refined_v_fam).strip()
        refined_title = str(refined_dict.get("finding_title") or f"{refined_v_fam.replace('_', ' ').title()} on Parameter '{param}'").strip()

        # Link parent plan if refined family differs or for lineage tracking
        parent_id = original_plan.plan_id

        refined_plan = DynamicTestPlan(
            plan_id=plan_id,
            parent_plan_id=parent_id,
            vulnerability_family=refined_v_fam,
            target_parameter=param,
            rationale=f"{original_plan.rationale} | Turn 2 Insight: {insight}",
            mutation_type=refined_dict.get("mutation_type", original_plan.mutation_type),
            payload=ref_payload,
            oracle=oracle,
            additional_oracles=additional_oracles,
            rag_reference=original_plan.rag_reference,
            severity=original_plan.severity,
            remediation=original_plan.remediation,
            burst_count=original_plan.burst_count,
            finding_title=refined_title,
            vulnerability_type=refined_v_type,
            workflow_chain=original_plan.workflow_chain,
            is_refined=True,
            turn=getattr(original_plan, "turn", 1) + 1,
            diagnostic_feedback=insight,
        )
        return refined_plan

    def _refine_test_plan_with_feedback(
        self,
        envelope: ContextEnvelope,
        original_plan: DynamicTestPlan,
        server_status: int,
        server_body: str,
    ) -> Optional[DynamicTestPlan]:
        """Synchronous wrapper for legacy callers."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            raise RuntimeError(
                "_refine_test_plan_with_feedback cannot run inside an event loop; "
                "await _refine_test_plan_with_feedback_async instead"
            )
        return asyncio.run(
            self._refine_test_plan_with_feedback_async(envelope, original_plan, server_status, server_body)
        )

    def _synthesize_arazzo_workflow(
        self,
        envelope: ContextEnvelope,
        plan: DynamicTestPlan,
        cand_data: Optional[Dict[str, Any]] = None,
    ) -> Optional[ArazzoWorkflow]:
        """
        Synthesizes or binds a multi-step ArazzoWorkflow when explicit workflow data is
        provided or when a boundary/state_mutation oracle targets a parameterized endpoint
        whose antecedent POST creation operation exists in the ApplicationWorldModel.
        """
        if cand_data and cand_data.get("arazzo_workflow"):
            raw_wf = cand_data["arazzo_workflow"]
            if isinstance(raw_wf, ArazzoWorkflow):
                return raw_wf
            if isinstance(raw_wf, dict):
                try:
                    return ArazzoWorkflow(**raw_wf)
                except Exception as e:
                    logger.debug(f"[Investigator] Invalid explicit arazzo_workflow notice: {e}")

        oracle_type = str(getattr(plan.oracle, "oracle_type", "") or "").lower()
        is_boundary = oracle_type in ("state_mutation", "entity_boundary", "cross_tenant", "bola", "idor")
        if not is_boundary or not self.world_model or not hasattr(self.world_model, "graph"):
            return None

        req = envelope.request or {}
        target_url = str(req.get("url") or "")
        if not target_url:
            return None
        parsed = urllib.parse.urlparse(target_url)
        target_path = parsed.path.rstrip("/")
        if "/" not in target_path:
            return None

        last_seg = target_path.rsplit("/", 1)[-1]
        is_entity_locator = bool(
            getattr(plan, "mutation_type", "") == "path_id"
            or str(getattr(plan, "target_parameter", "") or "").startswith("path_id_")
            or req.get("path_params")
            or last_seg.isdigit()
            or (last_seg.startswith("{") and last_seg.endswith("}"))
            or last_seg.startswith(":")
            or bool(re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", last_seg))
        )
        if not is_entity_locator:
            return None

        collection_path = target_path.rsplit("/", 1)[0]
        if not collection_path:
            return None

        target_method = str(req.get("method") or "GET").upper()
        base_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
        collection_url = f"{base_origin}{collection_path}"

        # Search WorldModel Observation nodes for an antecedent POST creation on collection_path
        matched_post_url = None
        matched_post_body = None
        matched_id_key = None

        for _nid, ndata in self.world_model.graph.nodes(data=True):
            if ndata.get("node_type") != "Observation":
                continue
            if str(ndata.get("method") or "").upper() != "POST":
                continue
            obs_url = str(ndata.get("raw_url") or ndata.get("url") or "")
            obs_path = urllib.parse.urlparse(obs_url).path.rstrip("/")
            if obs_path != collection_path:
                continue
            status = int(ndata.get("status_code") or 0)
            if not (200 <= status < 300):
                continue

            resp_body_raw = ndata.get("response_sample") or ndata.get("response_body") or ndata.get("body_sample") or ""
            try:
                resp_json = json.loads(resp_body_raw) if isinstance(resp_body_raw, str) else resp_body_raw
            except Exception:
                resp_json = None

            if isinstance(resp_json, dict):
                # Prefer scalar key ending with 'id' or 'bid' or 'uuid', otherwise first scalar key
                scalar_keys = [k for k, v in resp_json.items() if isinstance(v, (str, int)) and str(v).strip()]
                id_like = [k for k in scalar_keys if k.lower() == "id" or k.lower().endswith("_id") or k.lower().endswith("id") or k.lower() == "uuid"]
                chosen_key = id_like[0] if id_like else (scalar_keys[0] if scalar_keys else None)
                if chosen_key:
                    matched_post_url = obs_url or collection_url
                    matched_id_key = chosen_key
                    req_body_raw = ndata.get("post_data") or ndata.get("request_body")
                    if isinstance(req_body_raw, str) and req_body_raw.strip():
                        try:
                            matched_post_body = json.loads(req_body_raw)
                        except Exception:
                            matched_post_body = req_body_raw
                    elif isinstance(req_body_raw, dict):
                        matched_post_body = req_body_raw
                    break

        if not matched_post_url or not matched_id_key:
            return None

        return ArazzoWorkflow(
            workflow_id=f"auto_arazzo_{plan.plan_id}",
            description=f"Autonomous stateful chain: POST {collection_path} -> {target_method} {target_path}",
            steps=[
                ArazzoStep(
                    step_id="create_entity",
                    operation_id=f"POST:{collection_path}",
                    url=matched_post_url,
                    method="POST",
                    request_body=matched_post_body,
                    identity="active_user",
                    output_mappings={"entity_id": f"body.{matched_id_key}"},
                ),
                ArazzoStep(
                    step_id="access_entity",
                    operation_id=f"{target_method}:{target_path}",
                    url=f"{collection_url}/{{$steps.create_entity.outputs.entity_id}}",
                    method=target_method,
                    identity="user_B",
                    depends_on=["create_entity"],
                ),
            ],
        )

    async def _synthesize_test_plan_async(
        self,
        envelope: ContextEnvelope,
        param: str,
        vuln_family: str,
        rationale: str,
        rag_info: Dict[str, Any],
        plan_id: str,
        lab_ref: str,
        cand_data: Optional[Dict[str, Any]] = None,
    ) -> DynamicTestPlan:
        """
        Asynchronously formulates a falsifiable DynamicTestPlan on the active loop.
        If single-pass synthesis already formulated probe_payload and expected_value, builds directly.
        Otherwise uses dynamic LLM reasoning directly on the caller's event loop.
        Strictly raises LLMProviderFailureError when reasoning fails; never falls back to canned exploit ladders.
        """
        req = envelope.request
        path = req.get("path") or urllib.parse.urlparse(req.get("url", "")).path or "/"

        if cand_data and cand_data.get("probe_payload") and str(cand_data.get("probe_payload")).strip():
            raw_payload = str(cand_data["probe_payload"]).strip()
            o_type = str(cand_data.get("oracle_type", "contains")).strip().lower()
            exp_val = str(cand_data.get("expected_value", "")).strip()

            oracle = VerificationOracle(
                oracle_type=o_type,
                expected_value=exp_val,
                secondary_payload=cand_data.get("secondary_payload"),
                baseline_absence=bool(cand_data.get("baseline_absence", True)),
                min_length_delta=int(cand_data.get("min_length_delta", 5)) if cand_data.get("min_length_delta") is not None else None,
                description=f"Synthesized verification oracle for {vuln_family}",
            )

            plan = DynamicTestPlan(
                plan_id=plan_id,
                vulnerability_family=vuln_family,
                target_parameter=param,
                rationale=rationale or cand_data.get("rationale", f"Dynamic verification of {vuln_family} on '{param}'."),
                mutation_type=str(cand_data.get("mutation_type", "replace")).strip(),
                payload=raw_payload,
                oracle=oracle,
                burst_count=int(cand_data.get("burst_count", 1)),
                rag_reference=lab_ref,
                severity=str(cand_data.get("severity", "HIGH")).strip().upper(),
                finding_title=str(cand_data.get("finding_title", f"{vuln_family.replace('_', ' ').title()} on Parameter '{param}' at '{path}'")).strip(),
                vulnerability_type=str(cand_data.get("vulnerability_type", vuln_family.lower())).strip(),
                remediation=str(cand_data.get("remediation", "Implement strict input validation and contextual encoding.")).strip(),
                python_generator_code=cand_data.get("python_generator_code"),
                target_keypath=cand_data.get("target_keypath"),
                probe_mode=str(cand_data.get("probe_mode", "replace")).strip(),
                extra_parameter_name=cand_data.get("extra_parameter_name"),
            )
            plan.arazzo_workflow = self._synthesize_arazzo_workflow(envelope, plan, cand_data)
            is_safe, safety_reason = TestPlanSafetyGate.validate_plan(
                plan, envelope, target_param=param, allow_destructive=self.allow_destructive
            )
            if is_safe:
                return plan
            logger.warning(f"[Investigator] Safety gate rejected synthesized plan: {safety_reason}")

        if self.llm_client:
            try:
                plan_timeout = float(os.getenv("LLM_SYNTHESIS_TIMEOUT", "60.0"))
                plan = await asyncio.wait_for(
                    self._synthesize_test_plan_with_llm(
                        envelope, param, vuln_family, rationale, rag_info, plan_id, lab_ref
                    ),
                    timeout=plan_timeout,
                )
                if plan:
                    if cand_data and cand_data.get("probe_mode") == "additive":
                        plan.probe_mode = "additive"
                        plan.extra_parameter_name = cand_data.get("extra_parameter_name") or param
                    elif not getattr(plan, "extra_parameter_name", None) and getattr(plan, "probe_mode", "replace") == "additive":
                        plan.extra_parameter_name = param

                    if not getattr(plan, "arazzo_workflow", None):
                        plan.arazzo_workflow = self._synthesize_arazzo_workflow(envelope, plan, cand_data)

                    is_safe, safety_reason = TestPlanSafetyGate.validate_plan(
                        plan, envelope, target_param=param, allow_destructive=self.allow_destructive
                    )
                    if is_safe:
                        return plan
                    logger.warning(f"[Investigator] Safety gate rejected LLM plan: {safety_reason}")
                    raise ValueError(f"Plan rejected by safety gate: {safety_reason}")
            except LLMProviderFailureError:
                raise
            except asyncio.TimeoutError as te:
                logger.warning(f"[Investigator] LLM test plan synthesis timed out after {plan_timeout}s for {vuln_family} on '{param}'")
                raise LLMProviderFailureError(f"LLM synthesis timed out after {plan_timeout}s") from te
            except Exception as e:
                logger.warning(f"[Investigator] LLM test plan synthesis exception: {e}")
                raise LLMProviderFailureError(f"LLM test plan synthesis failed: {e}") from e

        raise LLMProviderFailureError(f"No LLM provider available to formulate test plan for {vuln_family} on '{param}'")

    def _synthesize_test_plan(
        self,
        envelope: ContextEnvelope,
        param: str,
        vuln_family: str,
        rationale: str,
        rag_info: Dict[str, Any],
        plan_id: str,
        lab_ref: str,
        cand_data: Optional[Dict[str, Any]] = None,
    ) -> DynamicTestPlan:
        """Synchronous wrapper for legacy callers and unit tests."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            raise RuntimeError(
                "_synthesize_test_plan cannot run inside an event loop; "
                "await _synthesize_test_plan_async instead"
            )
        return asyncio.run(
            self._synthesize_test_plan_async(
                envelope, param, vuln_family, rationale, rag_info, plan_id, lab_ref, cand_data
            )
        )


    async def _synthesize_test_plan_with_llm(
        self,
        envelope: ContextEnvelope,
        param: str,
        vuln_family: str,
        rationale: str,
        rag_info: Dict[str, Any],
        plan_id: str,
        lab_ref: str,
    ) -> Optional[DynamicTestPlan]:
        """
        Cognitive reasoning: LLM analyzes the vulnerability hypothesis, target parameter,
        and RAG methodology to dynamically author a precision probe payload and verification oracle.
        """
        if not self.llm_client:
            return None

        req = envelope.request
        method = (req.get("method") or "GET").upper()
        path = req.get("path") or urllib.parse.urlparse(req.get("url", "")).path or "/"

        rag_notes = []
        for lab in rag_info.get("portswigger_labs", []):
            rag_notes.append(f"PortSwigger Lab: {lab.get('title')} ({lab.get('url')}) - {lab.get('solution_preview', '')}")
        for sec in rag_info.get("hacktricks_sections", []):
            rag_notes.append(f"HackTricks Methodology: {sec.get('title')} - {sec.get('content_preview', '')}")
        for pl in rag_info.get("payload_candidates", []):
            rag_notes.append(f"SecLists Evasion Vector ({pl.get('type')}): {pl.get('payload')}")
        for sig in rag_info.get("detection_signatures", []):
            rag_notes.append(f"Nuclei DAST Oracle Pattern ({sig.get('severity')}): {sig.get('name')} - {sig.get('description')}")
        rag_context = "\n".join(f"- {n}" for n in rag_notes) if rag_notes else "- General offensive security testing methodology."

        prompt = f"""You are an elite offensive security automation engine.
Formulate a precise, non-destructive, and falsifiable dynamic test plan to verify the suspected vulnerability.

Endpoint: {method} {path}
Suspected Vulnerability Class: {vuln_family}
Target Parameter: {param}
Hypothesis Rationale: {rationale}
Tactical RAG Guidance:
{rag_context}

Requirements:
1. Minimum Effective Delta: Mutate only parameter '{param}' (or path/headers as required).
2. Verifiable Oracle: Define an oracle that definitively confirms vulnerability (e.g. reflection of unique canary token, mathematical evaluation result, boolean content length difference, status code, or rate limiting behavior).
3. Safe Non-Destructive Payload: Use non-destructive proof-of-concept probe.
4. Raw Injected Value: 'payload' must be strictly the raw value to inject into parameter '{param}'. Do NOT include the parameter name or '=' sign (e.g. use "../../../../etc/passwd" NOT "{param}=../../../../etc/passwd", use "' OR 1=1--" NOT "{param}=' OR 1=1--").

Respond ONLY with valid JSON (no markdown fences, no explanatory text, no thinking blocks):
{{
  "payload": "string payload to inject",
  "mutation_type": "replace",
  "oracle_type": "contains",
  "expected_value": "expected token or regex or status code",
  "secondary_payload": "",
  "baseline_absence": true,
  "min_length_delta": 20,
  "severity": "CRITICAL",
  "finding_title": "Descriptive Finding Title",
  "vulnerability_type": "canonical_vuln_type",
  "remediation": "Concise remediation guidance"
}}"""

        try:
            resp = await self.llm_client.get_response(prompt)
        except Exception as e:
            logger.warning(f"[Investigator] LLM client communication exception: {e}")
            raise LLMProviderFailureError(f"LLM Provider failure: {e}") from e

        try:
            raw = resp.text if hasattr(resp, "text") else str(resp)
            cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw).strip()
            cleaned = re.sub(r"(?s)<thinking>.*?</thinking>", "", cleaned).strip()

            def _safe_parse_plan_json(text_chunk: str) -> Optional[Dict[str, Any]]:
                try:
                    return json.loads(text_chunk, strict=False)
                except Exception:
                    pass
                sanitized = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', text_chunk).strip()
                sanitized = re.sub(r',\s*([\]}])', r'\1', sanitized)
                try:
                    return json.loads(sanitized, strict=False)
                except Exception:
                    pass
                # Python dict / single-quote fallback
                try:
                    py_syntax = re.sub(r'\btrue\b', 'True', sanitized)
                    py_syntax = re.sub(r'\bfalse\b', 'False', py_syntax)
                    py_syntax = re.sub(r'\bnull\b', 'None', py_syntax)
                    parsed = ast.literal_eval(py_syntax)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    pass
                try:
                    repaired = re.sub(r"(?<=[\{\s,\[])'([^'\\]*(?:\\.[^'\\]*)*)'(?=\s*[:,\}\]])", r'"\1"', sanitized)
                    return json.loads(repaired, strict=False)
                except Exception:
                    pass
                s = text_chunk.find("{")
                if s != -1:
                    try:
                        decoder = json.JSONDecoder(strict=False)
                        obj, _ = decoder.raw_decode(text_chunk[s:])
                        if isinstance(obj, dict):
                            return obj
                    except Exception:
                        pass
                return None

            data = None
            m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
            json_candidate = m.group(1) if m else (cleaned[cleaned.find("{"):cleaned.rfind("}") + 1] if "{" in cleaned else cleaned)
            try:
                data = repair_json(json_candidate, return_objects=True)
            except Exception:
                data = None

            if not data or not isinstance(data, dict):
                data = _safe_parse_plan_json(json_candidate)

            if not data or not isinstance(data, dict):
                data = _safe_parse_plan_json(cleaned)

            if not data or not isinstance(data, dict):
                return None

            raw_payload = str(data.get("payload", "")).strip()
            if not raw_payload:
                return None

            # Clean parameter assignment prefix if the LLM included it (e.g. "param=value" -> "value")
            prefix_pattern = rf"^(?:[?&]?\s*{re.escape(param)}\s*[:=]\s*)"
            payload = re.sub(prefix_pattern, "", raw_payload, flags=re.IGNORECASE).strip()

            raw_sec_payload = str(data.get("secondary_payload", "")).strip()
            secondary_payload = re.sub(prefix_pattern, "", raw_sec_payload, flags=re.IGNORECASE).strip() if raw_sec_payload else None

            oracle = VerificationOracle(
                oracle_type=str(data.get("oracle_type", "contains")).strip(),
                expected_value=str(data.get("expected_value", "")).strip(),
                secondary_payload=secondary_payload,
                baseline_absence=bool(data.get("baseline_absence", True)),
                min_length_delta=int(data.get("min_length_delta", 20)),
                description=f"LLM-synthesized verification oracle for {vuln_family}",
            )

            return DynamicTestPlan(
                plan_id=plan_id,
                vulnerability_family=vuln_family,
                target_parameter=param,
                rationale=rationale or f"Dynamic verification of {vuln_family} on '{param}'.",
                mutation_type=str(data.get("mutation_type", "replace")).strip(),
                payload=payload,
                oracle=oracle,
                rag_reference=lab_ref,
                severity=str(data.get("severity", "HIGH")).strip().upper(),
                finding_title=str(data.get("finding_title", f"{vuln_family.replace('_', ' ').title()} on Parameter '{param}' at '{path}'")).strip(),
                vulnerability_type=str(data.get("vulnerability_type", vuln_family.lower())).strip(),
                remediation=str(data.get("remediation", "Implement strict input validation and contextual encoding.")).strip(),
                python_generator_code=data.get("python_generator_code"),
                target_keypath=data.get("target_keypath"),
                probe_mode=str(data.get("probe_mode", "replace")).strip(),
                extra_parameter_name=data.get("extra_parameter_name"),
            )
        except Exception as e:
            logger.warning(f"[Investigator] LLM test plan synthesis parsing error: {e}")
            raise LLMProviderFailureError(f"Failed to parse LLM test plan: {e}") from e


    # Delegation Helpers to ScalpelEngine
    # -------------------------------------------------------------------------

    def _mutate_request(
        self,
        req: Dict[str, Any],
        var_name: str,
        payload: str,
    ) -> Tuple[str, Optional[str], Dict[str, str]]:
        return self.scalpel.mutate_request(req, var_name, payload)

    def _send_probe(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None,
    ) -> Tuple[int, str]:
        return self.scalpel._send_raw(url, method=method, headers=headers, data=data)


    def _is_destructive(self, envelope: ContextEnvelope) -> bool:
        """
        Safety check for destructive HTTP operations.
        Identifies HTTP DELETE (RFC 7231) or explicit destructive business actions.
        """
        req = envelope.request or {}
        method = req.get("method", "GET").upper()
        if method == "DELETE":
            return True
        action_text = f"{envelope.business_action or ''} {req.get('path', '')}".lower()
        destructive_terms = ("delete", "cancel", "drop", "purge", "destroy", "terminate", "deactivate", "wipe")
        if any(term in action_text for term in destructive_terms):
            return True
        return False
