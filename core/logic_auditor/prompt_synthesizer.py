import asyncio
import json
import logging
import re
import time
import urllib.parse
from typing import Dict, List, Any, Optional, Tuple
try:
    from json_repair import repair_json
except ImportError:
    def repair_json(s: str, return_objects: bool = True) -> Any:
        return json.loads(s)

from .models import (
    LLMProviderFailureError,
    NON_DATA_PARAMETERS,
    SynthesisResponseSchema,
    CandidateHypothesisSchema,
)

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.prompt_synthesizer")

class DynamicPromptSynthesizer:
    """
    AI-Native Scenario-Specific Prompt Synthesizer & Cognitive Perception Engine.
    Strictly complies with AGENTS.md Invariants #2 and #7:
    - Zero regex error pre-parsing
    - Zero closed vulnerability taxonomies
    - Feeds raw HTTP reality (request headers, parameters, body, response status, headers, body)
      directly to the LLM grounded in multi-source offensive RAG.
    """

    _last_request_time: float = 0.0
    REQUEST_PACING_SECONDS: float = 6.0

    def __init__(self, llm_client: Any = None, hybrid_rag: Any = None, hacktricks_rag: Any = None, token_budget: Any = None, fallback_client: Any = None):
        self.llm_client = llm_client
        self.hybrid_rag = hybrid_rag
        self.hacktricks_rag = hacktricks_rag
        self.token_budget = token_budget
        self._fallback_client = fallback_client

    @property
    def fallback_client(self) -> Any:
        if self._fallback_client is None:
            try:
                from services.llm_factory import get_nav_client
                self._fallback_client = get_nav_client()
            except Exception:
                self._fallback_client = None
        return self._fallback_client

    def analyze_context_features(
        self,
        request: Dict[str, Any],
        response: Dict[str, Any],
        ui_context: Optional[str] = None,
        client_form: Optional[Dict[str, Any]] = None,
        semantic_variables: Optional[Dict[str, str]] = None,
        client_state: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Extracts structural HTTP characteristics without heuristic regex pre-parsing.
        Provides the exact wire-level transaction facts for AI reasoning.
        """
        method = (request.get("method") or "GET").upper()
        url = request.get("url") or ""
        parsed_url = urllib.parse.urlparse(url)
        path = request.get("path") or parsed_url.path or "/"
        q_params = dict(request.get("query_params") or {})
        b_params = dict(request.get("body_params") or {})
        raw_body = str(request.get("raw_body") or "")

        status_code = int(response.get("status_code", 200))
        resp_sample = str(response.get("body_sample") or "")
        resp_headers = {k.lower(): str(v) for k, v in (response.get("headers") or {}).items()}
        req_headers = {k.lower(): str(v) for k, v in (request.get("headers") or {}).items()}
        content_type = resp_headers.get("content-type", "")

        all_params = {}
        p_params = dict(request.get("path_params") or {})
        for p, v in q_params.items():
            if p and str(p).lower() not in NON_DATA_PARAMETERS and not any(nd in str(p).lower() for nd in ("csrf", "xsrf", "submit", "btn_")):
                all_params[p] = v
        for p, v in b_params.items():
            if p == "_multipart_files":
                continue
            if p and str(p).lower() not in NON_DATA_PARAMETERS and not any(nd in str(p).lower() for nd in ("csrf", "xsrf", "submit", "btn_")):
                all_params[p] = v
        for p, v in p_params.items():
            if p and str(p).lower() not in NON_DATA_PARAMETERS:
                all_params[p] = v

        # Structural path segments and REST path entity segments (numeric IDs, UUIDs, hex ObjectIDs, or file resources)
        path_segments = [s for s in path.split("/") if s]
        path_entities = dict(p_params)
        STATIC_BUNDLE_EXTS = (".css", ".js", ".map", ".woff", ".woff2", ".ico", ".svg", ".png", ".jpg", ".jpeg", ".gif")
        for idx, seg in enumerate(path_segments):
            seg_low = seg.lower()
            if any(seg_low.endswith(ext) for ext in STATIC_BUNDLE_EXTS) or any(c in seg for c in ('"', '\\', '%')):
                continue
            is_entity = False
            # Technical structural type recognition: Integer ID, UUID, Hex/Mongo ObjectID, or runtime coerced placeholder
            if re.match(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24,32})$", seg) or seg_low in ("nan", "undefined", "null") or f"path_id_{seg}" in (semantic_variables or {}):
                is_entity = True

            if is_entity:
                path_entities[f"path_id_{seg}"] = seg
                all_params[f"path_id_{seg}"] = seg

        # Response body structural reflection check (verbatim wire values in response; zero prose regex inference)

        # Structural reflection check: raw string values appearing verbatim in response
        reflected_params: List[Tuple[str, str]] = []
        for p_name, p_val in all_params.items():
            if p_name.lower() in NON_DATA_PARAMETERS:
                continue
            val_str = str(p_val or "").strip()
            if len(val_str) >= 2 and val_str.lower() in resp_sample.lower():
                reflected_params.append((p_name, val_str))

        features = {
            "method": method,
            "path": path,
            "url": url,
            "status_code": status_code,
            "content_type": content_type,
            "request_headers": req_headers,
            "response_headers": resp_headers,
            "all_params": all_params,
            "raw_body": raw_body,
            "path_segments": path_segments,
            "path_entities": path_entities,
            "reflected_params": reflected_params,
            "semantic_variables": dict(semantic_variables or {}),
            "ui_context": ui_context or "",
            "ui_url": (client_state or {}).get("ui_url", ""),
            "linked_ui_routes": list((client_state or {}).get("linked_ui_routes") or []),
            "content_length": response.get("content_length"),
            "mean_latency_ms": response.get("mean_latency_ms"),
            "latency_jitter_ms": response.get("latency_jitter_ms"),
            "structural_hash": response.get("structural_hash"),
        }

        return features

    def compose_scenario_prompt(
        self,
        request: Dict[str, Any],
        response: Dict[str, Any],
        features: Dict[str, Any],
        ui_context: Optional[str] = None,
        client_form: Optional[Dict[str, Any]] = None,
        workflow_history: Optional[List[Any]] = None,
        baseline_profile: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Dynamically constructs an open-ended, cognitive assessment prompt.
        Presents raw HTTP reality, multi-step workflow sequence history, empirical baseline profile, and dynamic RAG grounding directly to the LLM.
        """
        method = features["method"]
        path = features["path"]
        resp_sample = (response.get("body_sample") or "")[:2000]
        raw_body = features.get("raw_body", "")

        typed_params = {}
        for p, v in features.get("all_params", {}).items():
            val_str = str(v or "").strip()
            if val_str.isdigit():
                stype = "INTEGER_SCALAR"
            elif re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', val_str):
                stype = "UUID_SCALAR"
            elif isinstance(v, bool) or val_str.lower() in ("true", "false"):
                stype = "BOOLEAN_SCALAR"
            elif isinstance(v, (dict, list)):
                stype = "COMPLEX_OBJECT"
            else:
                stype = "STRING_TEXT"

            refl_context = "not_reflected"
            resp_sample_l = resp_sample.lower()
            if len(val_str) >= 2 and val_str.lower() in resp_sample_l:
                if "<script" in resp_sample_l:
                    script_matches = re.findall(r'<script[^>]*>(.*?)</script>', resp_sample, re.DOTALL | re.IGNORECASE)
                    if any(val_str.lower() in sm.lower() for sm in script_matches):
                        refl_context = "inline_script_context"
                    else:
                        refl_context = "html_markup_context"
                elif f'="{val_str}' in resp_sample or f"='{val_str}" in resp_sample:
                    refl_context = "html_attribute_context"
                else:
                    refl_context = "html_markup_context"

            wire_slot = "QUERY_SCALAR"
            if p in features.get("path_entities", {}) or p.startswith("path_id_"):
                wire_slot = "URL_PATH_SEGMENT"
            elif features.get("raw_body") and p in features.get("all_params", {}):
                wire_slot = "BODY_PARAM"

            typed_params[p] = {
                "structural_type": stype,
                "wire_slot": wire_slot,
                "baseline_value": v,
                "reflection_context": refl_context
            }
        params_json = json.dumps(typed_params, indent=2) if typed_params else "{}"

        # Compact headers to security-relevant fields to minimize local LLM token footprint
        SECURITY_RELEVANT_REQ_HEADERS = {
            "authorization", "cookie", "content-type", "origin", "host",
            "referer", "x-forwarded-for", "x-requested-with", "soapaction"
        }
        SECURITY_RELEVANT_RESP_HEADERS = {
            "content-type", "set-cookie", "location", "server",
            "www-authenticate", "access-control-allow-origin"
        }
        compact_req_hdrs = {
            k: v for k, v in features.get("request_headers", {}).items()
            if k.lower() in SECURITY_RELEVANT_REQ_HEADERS
        }
        compact_resp_hdrs = {
            k: v for k, v in features.get("response_headers", {}).items()
            if k.lower() in SECURITY_RELEVANT_RESP_HEADERS
        }
        headers_json = json.dumps(compact_req_hdrs, indent=2)
        resp_headers_json = json.dumps(compact_resp_hdrs, indent=2)
        resp_sample = (response.get("body_sample") or "")[:2000]
        raw_body = features.get("raw_body", "")
        ui_desc = ui_context or features.get("ui_context") or "Direct HTTP interaction"

        # Multi-Step Stateful Workflow History
        wf_block = ""
        if workflow_history:
            wf_lines = []
            for i, step in enumerate(workflow_history, 1):
                if isinstance(step, dict):
                    s_action = step.get("business_action") or step.get("action") or f"Action {i}"
                    s_method = step.get("method") or (step.get("request") or {}).get("method", "HTTP")
                    s_url = step.get("url") or (step.get("request") or {}).get("url", "")
                    s_status = step.get("status") or (step.get("response") or {}).get("status_code", "")
                    wf_lines.append(f"- Step {i}: {s_action} | {s_method} {s_url} [Status: {s_status}]")
                else:
                    wf_lines.append(f"- Step {i}: {step}")
            wf_block = f"\n=== Stateful Workflow & Sequence History ===\n" + "\n".join(wf_lines) + "\n"

        # Dynamic Multi-Source RAG & Modular Skill Grounding
        rag_sections = []
        param_keys = " ".join(features.get("all_params", {}).keys())
        query_context = f"{path} {param_keys}".strip()

        # 1. Modular Offensive Skills (~/.gemini/config/skills)
        try:
            from .skill_loader import skill_loader
            matched_skills = skill_loader.select_relevant_skills(features, top_k=2)
            for sk in matched_skills:
                rag_sections.append(
                    f"- [Autonomous Skill - {sk.name}]: {sk.description}\n"
                    f"  Playbook Methodology: {sk.actionable_summary}"
                )
        except Exception as sk_err:
            logger.debug("SkillLoader query notice: %s", sk_err)

        # 2. Hybrid Graph RAG
        if self.hybrid_rag and getattr(self.hybrid_rag, "is_indexed", lambda: False)():
            try:
                hits = self.hybrid_rag.search(query_context, top_k=2)
                for h in hits:
                    rag_sections.append(
                        f"- [{h.get('source')} - {h.get('category')}]: {h.get('title')}\n"
                        f"  Context: {h.get('content', '')[:300]}..."
                    )
            except Exception as e:
                logger.debug("HybridGraphRAG query error: %s", e)

        # 3. HackTricks Vector RAG
        if self.hacktricks_rag and getattr(self.hacktricks_rag, "vectors", None) is not None:
            try:
                h_hits = self.hacktricks_rag.query_semantic(f"{query_context} attack methodology", top_k=2)
                for h in h_hits:
                    rag_sections.append(
                        f"- [HackTricks - {h.get('category')}]: {h.get('title')} > {h.get('section')}\n"
                        f"  Context: {h.get('content', '')[:300]}..."
                    )
            except Exception as e:
                logger.debug("HackTricksVectorRAG query error: %s", e)

        rag_block = "\n\n".join(rag_sections) if rag_sections else "Standard web application interaction."

        # Structural observations (without vulnerability labeling)
        structural_notes = []
        if features.get("reflected_params"):
            refl_names = [p[0] for p in features["reflected_params"]]
            structural_notes.append(f"- Parameter value reflection observed in response body: {refl_names}")
        if features.get("path_segments"):
            structural_notes.append(f"- URL path hierarchy segments: {features['path_segments']}")
        if features.get("ui_url") or features.get("linked_ui_routes"):
            ui_routes = features.get("linked_ui_routes") or [features.get("ui_url")]
            structural_notes.append(f"- Linked UI/SPA rendering routes triggering this operation: {ui_routes}")
        obs_block = "\n".join(structural_notes) if structural_notes else "- Standard HTTP parameter structure."

        calibrated_baseline_block = ""
        b_prof = baseline_profile or {}
        m_lat = b_prof.get("mean_latency_ms") or b_prof.get("latency_ms") or features.get("mean_latency_ms")
        if m_lat is not None:
            c_len = b_prof.get("content_length", features.get("content_length", 0))
            j_lat = b_prof.get("latency_jitter_ms", features.get("latency_jitter_ms", 25.0))
            s_hash = b_prof.get("structural_hash", features.get("structural_hash") or "n/a")
            refl_list = b_prof.get("reflected_parameters") or b_prof.get("naturally_reflected_inputs") or [p[0] for p in features.get("reflected_params", [])]
            calibrated_baseline_block = (
                f"\n<CALIBRATED_BENIGN_PROFILE>\n"
                f"<CONTENT_LENGTH>{c_len} bytes</CONTENT_LENGTH>\n"
                f"<BENIGN_LATENCY_JITTER>Mean: {float(m_lat):.1f}ms (+/-{float(j_lat):.1f}ms)</BENIGN_LATENCY_JITTER>\n"
                f"<STRUCTURAL_HASH>{s_hash}</STRUCTURAL_HASH>\n"
                f"<NATURALLY_REFLECTED_INPUTS>{refl_list}</NATURALLY_REFLECTED_INPUTS>\n"
                f"</CALIBRATED_BENIGN_PROFILE>\n"
            )

        prompt = f"""You are an autonomous cognitive application penetration testing agent.
Analyze the raw HTTP transaction and workflow state below, understand the backend architecture, and formulate high-impact attack hypotheses.

<RAW_HTTP_REQUEST>
<METHOD_AND_PATH>{method} {path}</METHOD_AND_PATH>
<UI_INTENT>{ui_desc}</UI_INTENT>
<REQUEST_HEADERS>
{headers_json}
</REQUEST_HEADERS>
<REQUEST_PARAMETERS>
{params_json}
</REQUEST_PARAMETERS>
<REQUEST_BODY>
{raw_body[:1000] if raw_body else "(empty body)"}
</REQUEST_BODY>
</RAW_HTTP_REQUEST>

<RAW_BASELINE_RESPONSE>
<STATUS_CODE>{features['status_code']}</STATUS_CODE>
<RESPONSE_HEADERS>
{resp_headers_json}
</RESPONSE_HEADERS>
<RESPONSE_BODY_SAMPLE>
{resp_sample[:1000] if resp_sample else "(empty body)"}
</RESPONSE_BODY_SAMPLE>{calibrated_baseline_block}
</RAW_BASELINE_RESPONSE>
{wf_block}
<STRUCTURAL_OBSERVATIONS>
{obs_block}
</STRUCTURAL_OBSERVATIONS>

<OFFENSIVE_SECURITY_KNOWLEDGE_GROUNDING>
{rag_block}
</OFFENSIVE_SECURITY_KNOWLEDGE_GROUNDING>

=== Cognitive Analysis Task ===
1. Backend Functional & Workflow State Inference:
   - What business logic, backend operation, or state machine transition does this interaction perform?
   - If a multi-step workflow sequence is present above, what state guarantees, preconditions, or order-of-operation constraints does the application assume?
   - Consider state-machine manipulation: Can intermediate steps be skipped, executed out of order, or repeated with stale tokens/parameters?
2. Deep Technical Premise & Sink Traceability:
   - Explain the technical PREMISE: WHY would the backend process this input unsafely?
   - Trace the conceptual data flow from parameter ingestion to the backend execution sink (dynamic SQL query construction without parameter binding, OS shell execution via popen/system, unkeyed cache lookup, parser desynchronization, cross-tenant ID query without session validation). Reject shallow superficial assumptions.
3. Input Surface & Technical Wire Analysis:
   - Identify user-controllable attack parameters (exclude non-data controls like CSRF tokens and submit buttons).
   - Target observed request parameters, request headers, or URL path segments (which represent resource identifiers suitable for Broken Object Level Authorization / BOLA).
   - For state-modifying JSON endpoints (e.g. registration, profile update, or role management), you may also hypothesize Mass Assignment / Parameter Tampering by evaluating unadvertised privilege attributes (e.g., 'admin', 'role', 'is_admin') if technically relevant.
   - If the request currently lacks query/body parameters, carefully inspect the RAW_BASELINE_RESPONSE body sample and headers:
     * In web applications and APIs, baseline responses frequently disclose or demand expected parameters (e.g., "Missing parameter 'xyz'", "Please input ID as parameter", "Parameter 'query' required", or structured error hints).
     * Infer the expected parameter name directly from the response semantics and formulate hypotheses targeting that inferred parameter (e.g. as a query parameter or body field).
   - If there are truly no controllable inputs, headers, or inferable parameters from the baseline response, return empty "candidate_hypotheses": [].
   - Analyze technical wire data types neutrally (integers, UUIDs, strings, paths, XML/JSON documents, commands, serialized blobs).
   - Formulate probes tailored to technical `structural_type` and `reflection_context`:
     * If structural_type == "INTEGER_SCALAR": The backend may process the input in mathematical calculations/eval, arithmetic formulas, quantity/logic limits, or unquoted query clauses. Consider arithmetic execution / code injection (e.g. arithmetic differentials '7*7' vs computed result, '1-0' vs '1-1'), business logic quantity/boundary tampering, or unquoted numeric clauses ("1 AND 1=1" vs "1 AND 1=2") rather than quoted strings.
     * If reflection_context == "inline_script_context": The parameter reflects inside a JavaScript block. Hypothesize script context breakout (e.g. "-alert(1)-" or "; alert(1)//").
     * If reflection_context == "html_attribute_context": The parameter reflects inside an HTML attribute. Hypothesize attribute breakout (e.g. '" onfocus=alert(1) autofocus="').
     * If reflection_context == "html_markup_context": Evaluate diverse HTML execution carriers (<img src=x onerror=alert(1)>, <svg onload=alert(1)>, <script>alert(1)</script>).
   - Do NOT assume attack vectors based on English parameter names; evaluate inputs neutrally based on their structural wire type and how the backend processes them.
4. Grounded Hypothesis Formulation & SOTA Structured Task Tree Coverage (COLM 2025 / CheckMate):
   - Dynamically formulate diverse attack hypotheses spanning protocol flaws, state-machine violations, privilege boundary crossing (BOLA/IDOR), business logic bypasses, and injection vectors.
   - For endpoints handling user authentication, login, or credentials, evaluate SQL Injection / Tautology Bypass on the principal/user identity parameter (e.g. "' OR 1=1--" or "admin'--") to test for unparameterized authentication queries.
   - For endpoints containing object or resource identifiers in the path or body (e.g. /users/{id}, /documents/{id}, /basket/{id}, /orders/{id}), evaluate Broken Object Level Authorization (BOLA/IDOR) by substituting target identifiers to verify cross-user or unauthenticated access boundaries.
   - For endpoints accepting calculations, formulas, numeric expressions, or data transformations, do NOT restrict reasoning to SQLi; evaluate Dynamic Language Expression Execution / Server-Side JavaScript/Template Injection (SSJI/SSTI, e.g. '7*7' asserting on 49, or dynamic eval expressions).
   - For GraphQL endpoints, evaluate multi-vector structural abuse: (1) schema introspection, (2) nested circular relationship depth DoS, (3) query array batching, and (4) argument injection.
   - For user profile, registration, or state mutation endpoints accepting JSON or form objects, evaluate Mass Assignment / Privilege Escalation (e.g. injecting 'isAdmin': true, 'role': 'admin', or namespaced parameters).
   - For endpoints accepting file or resource paths, evaluate Local File Inclusion / Path Traversal (e.g. "../../../../etc/passwd").
   - For Bearer tokens or session headers, evaluate authentication token integrity (signature stripping, alg: "none", or unauthenticated header drop).
   - Do NOT restrict yourself to a single vulnerability category; formulate multiple distinct hypotheses across the task tree when applicable.
   - Non-Destructive Invariant: NEVER generate destructive payloads (such as 'DROP TABLE', 'TRUNCATE', 'DELETE FROM', 'rm -rf', 'shutdown', or database-mutating DDL). Testing MUST be strictly non-destructive (e.g., boolean tautologies like ' OR '1'='1, read-only SELECT, sleep delays, arithmetic eval, or diagnostic syntax delimiters).
5. Falsifiable Verification Oracle Rules:
   - Choose the appropriate generalized verification oracle type:
     * "boolean_differential": For data-driven queries where true/false logic alters response content, record count, or body length. Set 'probe_payload' to True condition and 'secondary_payload' to False condition.
       - For string parameters: Use portable balanced quotes or standard clauses ("1' OR '1'='1" vs "1' AND '1'='2", or "1' OR 1=1 OR 'a'='a").
       - For INTEGER_SCALAR parameters: Use unquoted numeric clauses ("1 AND 1=1" vs "1 AND 1=2", or arithmetic "1-0" vs "1-1").
       Set 'expected_value' to "" (empty string).
     * "syntax_diagnostic": For unhandled backend exceptions, tracebacks, or database dialect errors. Set 'expected_value' to a short error token (e.g. "syntax error", "fatal error", "traceback") or "" for differential 500 status checks.
     * "contains": For exact independent backend execution artifacts (e.g. "root:x:0:0", "uid="). 'expected_value' MUST be a concrete technical token (1-3 words), NEVER the injected payload itself, and NEVER an English sentence!
     * "time_delay": For time-based blind injection asserting on network latency delay (e.g. 'sleep 5' or 'WAITFOR DELAY'). Set 'expected_value' to the delay in seconds (e.g. "5").
     * "location_redirect": For open redirects asserting on destination host in Location header. Set 'expected_value' to the external domain (e.g. "https://example.com").
     * "arithmetic_eval": For template expression execution asserting on calculated output (e.g. '{{7*7}}' yielding '49'). Set 'expected_value' to the computed result (e.g. "49").
     * "oast_callback": For blind out-of-band network interaction (SSRF, XXE, blind RCE). Set 'expected_value' to "<COLLABORATOR_URL>".
     * "state_mutation": For broken access control, privilege boundary crossing, BOLA/IDOR, or parameter tampering. Set 'probe_payload' to the mutated identifier or attribute and 'expected_value' to the updated entity/field or "" (empty string).

Respond ONLY with valid JSON using standard double quotes for all keys and string values (do not use single quotes, no markdown formatting, no explanatory text, no thinking blocks).
Follow this exact schema structure with contrasting oracle examples:
{{
  "backend_function": "concise description of inferred backend functionality",
  "candidate_hypotheses": [
    {{
      "parameter": "<OBSERVED_INPUT_NAME_FROM_REQUEST>",
      "vulnerability_family": "sql_tautology_bypass",
      "rationale": "Dynamic query construction allows boolean tautology to return unfiltered records differing from baseline",
      "suggested_probe_direction": "Inject syntax-appropriate boolean tautology",
      "probe_payload": "<SYNTAX_APPROPRIATE_TAUTOLOGY_PAYLOAD>",
      "secondary_payload": "<CONTRASTIVE_DIFFERENTIAL_PAYLOAD>",
      "mutation_type": "replace",
      "oracle_type": "boolean_differential",
      "expected_value": "",
      "baseline_absence": true,
      "severity": "CRITICAL"
    }},
    {{
      "parameter": "<OBSERVED_INPUT_NAME_FROM_REQUEST>",
      "vulnerability_family": "command_injection",
      "rationale": "Input parameter passed to backend process execution",
      "suggested_probe_direction": "Inject dynamic calculated expression or session-unique canary token",
      "probe_payload": "<DYNAMIC_CANARY_COMMAND_PAYLOAD>",
      "mutation_type": "replace",
      "oracle_type": "contains",
      "expected_value": "<DYNAMIC_CALCULATED_OR_CANARY_RESULT>",
      "baseline_absence": true,
      "severity": "CRITICAL"
    }},
    {{
      "parameter": "<OBSERVED_INPUT_NAME_FROM_REQUEST>",
      "vulnerability_family": "server_side_template_injection",
      "rationale": "Input parameter evaluated by backend template engine without sanitization",
      "suggested_probe_direction": "Inject mathematical expression to evaluate template engine calculation",
      "probe_payload": "<SYNTAX_APPROPRIATE_ARITHMETIC_EXPRESSION>",
      "mutation_type": "replace",
      "oracle_type": "arithmetic_eval",
      "expected_value": "<CALCULATED_MATHEMATICAL_RESULT>",
      "baseline_absence": true,
      "severity": "CRITICAL"
    }},
    {{
      "parameter": "<OBSERVED_INPUT_NAME_FROM_REQUEST>",
      "vulnerability_family": "database_syntax_error",
      "rationale": "Syntax delimiter breaks literal interpretation triggering database diagnostic exception",
      "suggested_probe_direction": "Inject single quote delimiter",
      "probe_payload": "'",
      "mutation_type": "append",
      "oracle_type": "syntax_diagnostic",
      "expected_value": "<DATABASE_ERROR_DIAGNOSTIC_MARKER>",
      "baseline_absence": true,
      "severity": "HIGH"
    }},
    {{
      "parameter": "<OBSERVED_OBJECT_PROPERTY_PATH>",
      "vulnerability_family": "mass_assignment",
      "rationale": "Structured body accepts unadvertised privilege attribute to alter authorization state",
      "suggested_probe_direction": "Mutate property preserving surrounding schema",
      "probe_payload": "<ELEVATED_PRIVILEGE_VALUE>",
      "mutation_type": "json_tamper",
      "oracle_type": "state_mutation",
      "expected_value": "<ELEVATED_PRIVILEGE_VALUE>",
      "baseline_absence": true,
      "severity": "CRITICAL"
    }}
  ]
}}

=== OUTPUT INSTRUCTION ===
Now, carefully analyze the specific RAW_HTTP_REQUEST and RAW_BASELINE_RESPONSE provided above.
Formulate high-impact candidate attack hypotheses and return your output as a single valid JSON object adhering strictly to the schema structure demonstrated above.
CRITICAL REQUIREMENT: In your thinking, do NOT repeat arguments or loop. Conclude your thoughts concisely and immediately output the final valid JSON object.
Do NOT output any conversational text or explanation outside the JSON object.
"""
        return prompt

    async def synthesize_hypotheses(
        self,
        request: Dict[str, Any],
        response: Dict[str, Any],
        ui_context: Optional[str] = None,
        client_form: Optional[Dict[str, Any]] = None,
        semantic_variables: Optional[Dict[str, str]] = None,
        workflow_history: Optional[List[Any]] = None,
        baseline_profile: Optional[Dict[str, Any]] = None,
        client_state: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Orchestrates structural feature extraction, open-ended prompt composition, LLM reasoning,
        and output validation.
        Falls back to deterministic exploratory parameter analysis if LLM is unavailable.
        """
        features = self.analyze_context_features(
            request=request,
            response=response,
            ui_context=ui_context,
            client_form=client_form,
            semantic_variables=semantic_variables,
            client_state=client_state,
        )


        # Parameterless requests governance: If there are no query, body, or path parameters,
        # skip calling the LLM entirely unless it represents a functional dynamic API or script route.
        # Pure static, root, or unparameterized read pages have no controllable attack surface.
        has_params = bool(features.get("all_params")) or bool(features.get("path_entities"))
        req_path = (request.get("path") if isinstance(request, dict) else "") or (request.get("url") if isinstance(request, dict) else "")
        req_path_clean = req_path.split("?")[0].lower()
        is_dynamic_route = any(req_path_clean.endswith(ext) for ext in (".php", ".jsp", ".asp", ".aspx", ".action", ".do", ".py", ".cgi", ".pl")) or any(s in req_path_clean for s in ("/api/", "/v1/", "/v2/", "/v3/", "/rest/"))

        if not has_params and not is_dynamic_route:
            logger.debug("[DynamicPromptSynthesizer] No controllable parameters or dynamic route found; skipping LLM prompt.")
            return []

        # Cognitive Token Governance Gate (Team Atlanta Atlantis Pattern)
        if self.token_budget and self.token_budget.should_use_deterministic_only():
            logger.info("[DynamicPromptSynthesizer 🛡️ Token Budget] Tier is EXHAUSTION_FALLBACK; bypassing LLM hypothesis synthesis to conserve tokens.")
            return []

        if not self.llm_client:
            raise LLMProviderFailureError("No LLM client configured for dynamic hypothesis synthesis")

        # In CONSERVE tier, compact body samples to reduce prompt tokens
        is_conserve = bool(self.token_budget and self.token_budget.get_tier() == "CONSERVE")
        if is_conserve:
            compact_resp = dict(response or {})
            compact_resp["body_sample"] = (response.get("body_sample") or "")[:400]
            prompt = self.compose_scenario_prompt(
                request, compact_resp, features, ui_context, client_form, workflow_history, baseline_profile
            )
        else:
            prompt = self.compose_scenario_prompt(
                request, response, features, ui_context, client_form, workflow_history, baseline_profile
            )

        max_attempts = 3
        last_error = None
        for attempt in range(max_attempts):
            try:
                # On retry after model error / token limit, compact prompt context to relieve LLM window
                active_prompt = prompt
                if attempt > 0:
                    compact_resp = dict(response or {})
                    compact_resp["body_sample"] = (response.get("body_sample") or "")[:400]
                    active_prompt = self.compose_scenario_prompt(
                        request, compact_resp, features, ui_context, client_form, workflow_history, baseline_profile
                    )

                # Tiered System-1/System-2 routing: Use fast System-1 client for rapid candidate hypotheses,
                # reserving DeepSeek 9B for deep Turn-2 exploit refinement and fallback retries.
                active_client = self.llm_client or self.fallback_client
                if attempt > 0 and self.fallback_client:
                    active_client = self.fallback_client if active_client == self.llm_client else (self.llm_client or self.fallback_client)
                    logger.info(f"[PromptSynthesizer] Retry attempt {attempt} switching to alternate model client.")

                # Pacing guard: fast 0.5s for local navigation client, 6.0s for remote client
                pacing_secs = 0.5 if (self.fallback_client and active_client == self.fallback_client) else DynamicPromptSynthesizer.REQUEST_PACING_SECONDS
                elapsed = time.time() - DynamicPromptSynthesizer._last_request_time
                if elapsed < pacing_secs:
                    wait_needed = pacing_secs - elapsed
                    await asyncio.sleep(wait_needed)
                DynamicPromptSynthesizer._last_request_time = time.time()

                try:
                    resp = await active_client.get_response(
                        active_prompt,
                        format=SynthesisResponseSchema.model_json_schema(),
                    )
                except TypeError:
                    resp = await active_client.get_response(active_prompt)
                raw_text = resp.text if hasattr(resp, "text") else str(resp)

                # Track token usage in CognitiveTokenBudget
                if self.token_budget:
                    p_toks = self.token_budget.estimate_tokens(active_prompt)
                    c_toks = self.token_budget.estimate_tokens(raw_text)
                    self.token_budget.record_usage(p_toks, c_toks)

                # Strip reasoning blocks (e.g. <think>...</think>)
                cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw_text).strip()
                cleaned = re.sub(r"(?s)<thinking>.*?</thinking>", "", cleaned).strip()

                # Robust extraction and typed validation via Pydantic v2 + json_repair
                m = re.search(r"```(?:json)?\s*([\{\[].*[\}\]])\s*```", cleaned, re.DOTALL)
                if m:
                    json_str = m.group(1).strip()
                else:
                    first_brace = cleaned.find("{")
                    first_bracket = cleaned.find("[")
                    if first_bracket != -1 and (first_brace == -1 or first_bracket < first_brace):
                        last_bracket = cleaned.rfind("]")
                        json_str = cleaned[first_bracket:last_bracket + 1].strip() if last_bracket > first_bracket else cleaned[first_bracket:].strip()
                    elif first_brace != -1:
                        last_brace = cleaned.rfind("}")
                        if last_brace != -1 and last_brace > first_brace:
                            json_str = cleaned[first_brace:last_brace + 1].strip()
                        else:
                            json_str = cleaned[first_brace:].strip()
                    else:
                        json_str = ""

                if not json_str:
                    # Check raw_text in case reasoning block was unclosed
                    f_b = raw_text.find("{")
                    if f_b != -1:
                        l_b = raw_text.rfind("}")
                        if l_b != -1 and l_b > f_b:
                            json_str = raw_text[f_b:l_b + 1].strip()
                        else:
                            json_str = raw_text[f_b:].strip()

                if not json_str:
                    logger.warning(f"[PromptSynthesizer] No JSON braces found in LLM output (length={len(raw_text)}): {raw_text[:200]}")
                    raise ValueError("No JSON object extracted from LLM output")

                repaired_data = repair_json(json_str, return_objects=True)
                if isinstance(repaired_data, list):
                    repaired_data = {"candidate_hypotheses": [item for item in repaired_data if isinstance(item, dict)]}
                if not isinstance(repaired_data, dict):
                    raise ValueError(f"Expected JSON object from LLM, got {type(repaired_data).__name__}")

                # Defensive normalization of candidate hypothesis fields before validation
                raw_cands = repaired_data.get("candidate_hypotheses", [])
                if isinstance(raw_cands, list):
                    filtered_cands = []
                    for rc in raw_cands:
                        if isinstance(rc, dict):
                            mut_raw = str(rc.get("mutation_type") or "").strip().lower()
                            if mut_raw in ("add", "insert"):
                                rc["mutation_type"] = "append"
                            elif mut_raw not in ("replace", "append", "prepend", "json_tamper", "header_inject", "omit", "path_id", "concurrent"):
                                rc["mutation_type"] = "replace"
                            for field in ("probe_payload", "secondary_payload", "expected_value", "parameter", "rationale", "suggested_probe_direction"):
                                if field in rc and rc[field] is not None and not isinstance(rc[field], str):
                                    rc[field] = str(rc[field])
                            filtered_cands.append(rc)
                    repaired_data["candidate_hypotheses"] = filtered_cands

                synthesis_obj = SynthesisResponseSchema.model_validate(repaired_data)
                candidates = synthesis_obj.candidate_hypotheses
                valid = []

                # Build dictionary of all known, real parameters observed in the request/envelope
                known_valid_params: Dict[str, str] = {}
                for p_source in (
                    features.get("all_params", {}).keys(),
                    features.get("semantic_variables", {}).keys(),
                    features.get("path_entities", {}).keys(),
                    (request.get("query_params") or {}).keys(),
                    (request.get("body_params") or {}).keys(),
                ):
                    for p in p_source:
                        if p and str(p).lower() not in NON_DATA_PARAMETERS:
                            known_valid_params[str(p).lower()] = str(p)

                # Ground path segment identifiers and semantic aliases
                path_segs = features.get("path_segments", [])
                STATIC_BUNDLE_EXTS = (".css", ".js", ".map", ".woff", ".woff2", ".ico", ".svg", ".png", ".jpg", ".jpeg", ".gif")
                for idx, seg in enumerate(path_segs):
                    seg_str = str(seg)
                    seg_low = seg_str.lower()
                    if any(seg_low.endswith(ext) for ext in STATIC_BUNDLE_EXTS) or any(c in seg_str for c in ('"', '\\', '%')):
                        continue
                    is_entity = False
                    # Technical structural type recognition: Integer ID, UUID, Hex/Mongo ObjectID, or runtime coerced placeholder
                    if re.match(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24,32})$", seg_str) or seg_low in ("nan", "undefined", "null") or f"path_id_{seg_str}".lower() in known_valid_params:
                        is_entity = True

                    if is_entity:
                        known_valid_params[seg_low] = f"path_id_{seg_str}"
                        known_valid_params[f"path_id_{seg_str}".lower()] = f"path_id_{seg_str}"
                        known_valid_params[f"path_id_{idx}"] = f"path_id_{seg_str}"
                        known_valid_params[f"path_segment_{idx}"] = f"path_id_{seg_str}"
                        if "id" not in known_valid_params:
                            known_valid_params["id"] = f"path_id_{seg_str}"
                        # Strict structural binding (AGENTS.md Section 4.7):
                        # Binds segment index and value without natural language noun-chopping or speculative wordlists
                        pass

                known_valid_headers: Dict[str, str] = {}
                for h in (request.get("headers") or {}).keys():
                    if h and str(h).lower() not in ("content-length", "connection", "accept-encoding"):
                        known_valid_headers[str(h).lower()] = str(h)
                        known_valid_headers[f"header_{str(h).lower()}"] = f"header_{str(h)}"

                # Build reverse mapping from baseline value -> param name
                value_to_param_map: Dict[str, str] = {}
                for p_name, p_val in (request.get("query_params") or {}).items():
                    if p_val is not None:
                        val_str = str(p_val).strip()
                        if val_str and len(val_str) <= 150:
                            value_to_param_map[val_str.lower()] = str(p_name)
                b_params = request.get("body_params") or {}
                if isinstance(b_params, dict):
                    for p_name, p_val in b_params.items():
                        if p_val is not None:
                            val_str = str(p_val).strip()
                            if val_str and len(val_str) <= 150:
                                value_to_param_map[val_str.lower()] = str(p_name)

                for c in candidates:
                    raw_param = c.parameter.strip()
                    v_fam = c.vulnerability_family.strip()
                    rat = c.rationale.strip()
                    probe_dir = c.suggested_probe_direction.strip()

                    p_low = raw_param.lower()
                    # Reject non-data UI/CSRF control parameters that do not represent application inputs
                    if p_low in NON_DATA_PARAMETERS or any(nd in p_low for nd in ("csrf", "xsrf", "submit", "button")):
                        continue

                    # Reject meta-syntactic prompt placeholders copied literally by the model (AGENTS.md Section 4.3)
                    has_placeholder = False
                    for val_to_check in (raw_param, c.probe_payload, c.expected_value, c.secondary_payload):
                        if val_to_check and isinstance(val_to_check, str):
                            if re.search(r'<[A-Z0-9_]{3,30}>', val_to_check):
                                has_placeholder = True
                                break
                    if has_placeholder:
                        logger.debug(f"[PromptSynthesizer] Rejected candidate repeating meta-syntactic placeholder(s) in parameter/payload/oracle.")
                        continue

                    # Canonical Parameter Resolution: Map to technical wire entity or retain raw parameter directly
                    canon_param = known_valid_params.get(p_low) or known_valid_headers.get(p_low)
                    if not canon_param:
                        # Value-to-Parameter reverse lookup (when LLM outputs the parameter value instead of name)
                        if p_low in value_to_param_map:
                            canon_param = value_to_param_map[p_low]
                        elif len(known_valid_params) == 1:
                            # Single-input endpoint guard: exactly one controllable wire input exists on this endpoint
                            canon_param = next(iter(known_valid_params.values()))
                        elif known_valid_params:
                            # Multiple known parameters exist, but LLM returned an unrecognized parameter name -> drop hallucination
                            logger.debug(f"[PromptSynthesizer] Dropped ungrounded parameter '{raw_param}' not found in known endpoint inputs ({list(known_valid_params.values())}).")
                            continue
                        elif known_valid_headers and p_low in known_valid_headers:
                            canon_param = known_valid_headers[p_low]
                        else:
                            # Endpoint has ZERO observed parameters and parameter is not a header.
                            # Pursuant to AGENTS.md Section 4.2 ("Parameter-name guessing as a substitute for application understanding is strictly prohibited"),
                            # reject ungrounded hallucinated parameters on parameterless endpoints.
                            logger.debug(f"[PromptSynthesizer] Rejected hallucinated parameter '{raw_param}' on parameterless endpoint.")
                            continue
                    if canon_param and v_fam:
                        raw_pp = (c.probe_payload or "").strip()
                        clean_payload = ""
                        if raw_pp:
                            prefix_pat = rf"^(?:[?&]?\s*{re.escape(canon_param)}\s*[:=]\s*)"
                            clean_payload = re.sub(prefix_pat, "", raw_pp, flags=re.IGNORECASE).strip()

                            # Non-Destructive Safety Invariant: Disallow database/system destructive DDL/OS commands
                            destructive_patterns = [
                                r"\bdrop\s+(?:table|database|schema|view)\b",
                                r"\btruncate\s+(?:table)?\b",
                                r"\bdelete\s+from\b",
                                r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b",
                                r"\bshutdown\b",
                                r"\bformat\s+[a-z]:\b",
                            ]
                            if any(re.search(pat, clean_payload, re.IGNORECASE) for pat in destructive_patterns):
                                logger.warning(
                                    f"[PromptSynthesizer 🛡️ Safety Guard] Intercepted destructive payload '{clean_payload}' "
                                    f"on parameter '{canon_param}'. Rejecting candidate pursuant to Safety Invariant."
                                )
                                continue

                        raw_o_type = c.oracle_type or "contains"
                        raw_exp_val = (c.expected_value or "").strip()

                        # Structural Wire Invariant: Differential and state-mutation oracles do not require a literal token
                        if raw_o_type in ("boolean_differential", "state_mutation"):
                            raw_exp_val = ""

                        # Falsifiable Wire Token Guard: Token-based oracles require a concise technical token.
                        # When expected_value is a descriptive narrative (> 6 words), route to Cognitive Critic.
                        if raw_o_type in ("contains", "exact") and raw_exp_val and len(raw_exp_val.split()) > 6:
                            logger.info(f"[PromptSynthesizer] Narrative expected_value on '{canon_param}' routed to Cognitive Critic: '{raw_exp_val[:40]}...'")
                            raw_o_type = "syntax_diagnostic"

                        cand_dict = {
                            "parameter": canon_param,
                            "vulnerability_family": v_fam,
                            "rationale": rat,
                            "suggested_probe_direction": probe_dir,
                            "backend_function": synthesis_obj.backend_function,
                            "probe_payload": clean_payload,
                            "secondary_payload": (c.secondary_payload or "").strip() if getattr(c, "secondary_payload", None) else None,
                            "mutation_type": c.mutation_type or "replace",
                            "oracle_type": raw_o_type,
                            "expected_value": raw_exp_val,
                            "baseline_absence": c.baseline_absence,
                            "severity": c.severity or "HIGH",
                            "python_generator_code": getattr(c, "python_generator_code", None),
                        }
                        valid.append(cand_dict)

                return valid

            except Exception as e:
                last_error = e
                err_str = str(e)
                logger.warning(f"[PromptSynthesizer] LLM synthesis attempt {attempt+1} failed: {e}")
                if attempt < max_attempts - 1:
                    # Check for provider rate-limit / quota error (429 RESOURCE_EXHAUSTED)
                    if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str or "quota" in err_str.lower():
                        delay = 9.0
                        delay_match = re.search(r"retry\s+(?:in\s+)?(\d+(?:\.\d+)?)\s*s", err_str, re.IGNORECASE)
                        if delay_match:
                            try:
                                delay = max(float(delay_match.group(1)) + 1.0, 5.0)
                            except Exception:
                                delay = 9.0
                        logger.info(f"[PromptSynthesizer] Rate-limit backoff: pausing {delay:.1f}s before retry {attempt+2}...")
                        await asyncio.sleep(delay)
                    elif any(k in err_str.lower() for k in ("repeat limit", "context length", "out of memory", "timeout", "500")):
                        logger.info(f"[PromptSynthesizer] Model resource/repeat limit backoff: pausing 3.0s before retry {attempt+2}...")
                        await asyncio.sleep(3.0)
                    else:
                        await asyncio.sleep(1.0)

        # Constitution Sec 20: Do not add fallback scanners when AI fails
        if last_error is not None:
            raise LLMProviderFailureError(f"LLM synthesis failed to formulate valid hypotheses: {last_error}")
        return []

    async def refine_hypothesis(
        self,
        request: Dict[str, Any],
        param: str,
        vuln_family: str,
        original_payload: str,
        server_status: int,
        server_body: str,
    ) -> Optional[Dict[str, Any]]:
        """
        Synthesizes an adaptive Turn 2 refined probe based on the server's wire error/feedback.
        Strictly AI-native: feeds raw HTTP status and response wire sample directly to the LLM.
        Zero regex error pre-parsing, zero hardcoded payload ladders.
        """
        if not self.llm_client:
            return None

        body_sample = (server_body or "").strip()[:1500] if server_body else "(empty body)"
        method = (request.get("method") or "GET").upper()
        url = request.get("url") or request.get("path") or "/"

        prompt = f"""You are an Elite Autonomous AI Penetration Testing Agent performing surgical validation.
In Turn 1, you dispatched a diagnostic probe against parameter '{param}' on endpoint '{method} {url}'.

Original Probe Payload:
{original_payload}

Server Wire Feedback (The Clue):
- HTTP Status: {server_status}
- Response Body Wire Sample:
{body_sample}

Offensive Methodology Guidance:
- Listen to the Server: If the server returns HTTP 500, 502, 400, or 422 with a syntax error or stack trace (e.g., unmatched quotation mark, parenthesis mismatch, subquery syntax error, JSON parser error), DO NOT abandon the hypothesis! Exploit the clue.
- Balance the Syntax: Formulate a refined payload that repairs the syntax or balances the delimiter (e.g. if the error was "unexpected ')'", balance with "') OR 1=1--" or adjust quotes).
- WAF Evasion / Filter Adaptation: If the status is 403 or the response indicates a filter/WAF blocked a specific character or token, use alternate encoding, comments (e.g. /**/), or equivalent primitives.
- Path Traversal Depth: For file inclusion/path traversal, web applications are deployed inside multi-level document roots (typically 4 to 8 directories deep, e.g. /var/www/html/...); shallow probes (e.g. ../../) fail; synthesize deep traversal (e.g. ../../../../../../etc/passwd) or direct absolute paths (/etc/passwd).
- Single Surgical Shot: Synthesize an adapted, refined payload for Turn 2.

Respond ONLY with valid JSON (no markdown formatting, no thinking tags, no conversational text) matching this schema:
{{
  "parameter": "{param}",
  "vulnerability_family": "{vuln_family}",
  "diagnostic_insight": "concise explanation of what the server wire response revealed",
  "probe_payload": "refined_payload",
  "secondary_payload": "optional falsifying counterpart for differential oracles",
  "mutation_type": "replace",
  "oracle_type": "contains (or boolean_differential / syntax_diagnostic / time_delay)",
  "expected_value": "expected independent verification token (e.g. 'root:x:0:0', 'uid=', or empty for boolean_differential)"
}}"""

        try:
            # Pacing guard
            elapsed = time.time() - DynamicPromptSynthesizer._last_request_time
            if elapsed < DynamicPromptSynthesizer.REQUEST_PACING_SECONDS:
                wait_needed = DynamicPromptSynthesizer.REQUEST_PACING_SECONDS - elapsed
                await asyncio.sleep(wait_needed)
            DynamicPromptSynthesizer._last_request_time = time.time()

            try:
                from .models import Turn2RefinementSchema
                resp = await self.llm_client.get_response(
                    prompt,
                    format=Turn2RefinementSchema.model_json_schema(),
                )
            except TypeError:
                resp = await self.llm_client.get_response(prompt)
            raw_text = resp.text if hasattr(resp, "text") else str(resp)

            cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw_text).strip()
            cleaned = re.sub(r"(?s)<thinking>.*?</thinking>", "", cleaned).strip()

            m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
            if m:
                json_str = m.group(1).strip()
            else:
                first_b = cleaned.find("{")
                if first_b != -1:
                    last_b = cleaned.rfind("}")
                    if last_b != -1 and last_b > first_b:
                        json_str = cleaned[first_b:last_b + 1].strip()
                    else:
                        json_str = cleaned[first_b:].strip()
                else:
                    json_str = ""
            if not json_str or "{" not in json_str:
                return None

            repaired_data = repair_json(json_str, return_objects=True)
            if not isinstance(repaired_data, dict):
                return None

            ref_payload = str(repaired_data.get("probe_payload") or "").strip()
            if not ref_payload or ref_payload == original_payload:
                return None

            mut_raw = str(repaired_data.get("mutation_type") or "").strip().lower()
            if mut_raw in ("add", "insert"):
                repaired_data["mutation_type"] = "append"
            elif mut_raw not in ("replace", "append", "prepend", "json_tamper", "header_inject", "omit", "path_id", "concurrent"):
                repaired_data["mutation_type"] = "replace"

            return repaired_data
        except Exception as e:
            logger.debug(f"[PromptSynthesizer] Refinement reasoning encountered notice: {e}")
            return None

