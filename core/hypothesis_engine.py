import os
import json
import logging
import re
import urllib.parse
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.hypothesis_engine")


class SecurityHypothesis(BaseModel):
    id: str
    target: str  # host:port or URL
    vector_type: str  # Technical wire vector (e.g. "infrastructure_port", "web_parameter", "api_endpoint", "auth_form")
    parameter: Optional[str] = None
    method: str = "GET"
    vulnerability_class: str  # Dynamic, open-ended vulnerability descriptor (from RAG or AI reasoning)
    confidence: float = 0.85  # 0.0 to 1.0
    rationale: str
    recommended_tool: str = "direct_dast"  # Dynamic execution harness or specialized engine
    tool_args: Dict[str, Any] = Field(default_factory=dict)
    status: str = "pending"  # "pending", "executing", "confirmed", "disproven", "skipped"
    research_references: List[Dict[str, str]] = Field(default_factory=list)
    bounty_prompt_key: Optional[str] = None


class HypothesisReasoningEngine:
    """
    Tactical Hypothesis & Reasoning Engine (Layer 2 of Autonomous Security Brain).
    Applies expert penetration tester OODA logic (Observe -> Orient -> Decide -> Act)
    to convert raw discovered assets and parameters into surgical, high-confidence attack hypotheses.
    Driven dynamically by Hybrid Graph RAG (PortSwigger/OWASP API/BChecks),
    BountyPrompt Engine, and Local LLMs.
    Zero static port dictionaries.
    """

    _hacktricks_rag_instance = None
    _hybrid_graph_rag_instance = None
    _bounty_prompt_instance = None

    @classmethod
    def _get_hacktricks_rag(cls):
        if cls._hacktricks_rag_instance is None:
            try:
                from core.hacktricks_rag import HackTricksVectorRAG
                cls._hacktricks_rag_instance = HackTricksVectorRAG()
            except Exception as e:
                logger.debug(f"[Hypothesis] HackTricksVectorRAG init note: {e}")
        return cls._hacktricks_rag_instance

    @classmethod
    def _get_hybrid_graph_rag(cls):
        if cls._hybrid_graph_rag_instance is None:
            try:
                from core.hybrid_graph_rag import hybrid_graph_rag
                cls._hybrid_graph_rag_instance = hybrid_graph_rag
            except Exception as e:
                logger.debug(f"[Hypothesis] HybridGraphRAG init note: {e}")
        return cls._hybrid_graph_rag_instance

    @classmethod
    def _get_bounty_prompt_engine(cls):
        if cls._bounty_prompt_instance is None:
            try:
                from core.bounty_prompt_engine import bounty_prompt_engine
                cls._bounty_prompt_instance = bounty_prompt_engine
            except Exception as e:
                logger.debug(f"[Hypothesis] BountyPromptEngine init note: {e}")
        return cls._bounty_prompt_instance


    @classmethod
    def generate_infrastructure_hypotheses(
        cls,
        target_host: str,
        open_ports: List[int],
        service_banners: Optional[Dict[int, str]] = None,
    ) -> List[SecurityHypothesis]:
        """
        Orient: Analyzes open ports and banners dynamically using HackTricks Vector RAG
        across all 65,535 possible ports. Zero hardcoded port dictionaries.
        """
        hypotheses = []
        banners = service_banners or {}
        ht_rag = cls._get_hacktricks_rag()

        for port in open_ports:
            banner = banners.get(port, "")
            h_id = f"hyp_infra_{port}"
            b_low = banner.lower()

            # 1. Wire-level HTTP / Web Protocol Detection
            if b_low.startswith("http/") or "http/" in b_low or any(k in b_low for k in ("http", "apache", "nginx", "iis", "caddy", "lighttpd", "html")):
                hypotheses.append(SecurityHypothesis(
                    id=f"{h_id}_web",
                    target=f"{target_host}:{port}",
                    vector_type="infrastructure_port",
                    vulnerability_class="Web_Exposure",
                    confidence=0.85,
                    rationale=f"HTTP/Web service identified on port {port} ({banner}). Inspect via dynamic crawler and Nuclei DAST templates.",
                    recommended_tool="nuclei",
                    tool_args={"tags": "cve,exposure,misconfig,dast"},
                ))
                continue

            # 2. Dynamic HackTricks Grounding for ANY network port
            matched_guide = None
            if ht_rag and hasattr(ht_rag, "metadata") and ht_rag.metadata:
                # Direct lookup in HackTricks network services catalog
                port_str = str(port)
                for m in ht_rag.metadata:
                    m_title = m.get("title", "")
                    if re.search(r'\b' + port_str + r'\b', m_title):
                        matched_guide = m
                        break

            rag_results = []
            if not matched_guide and ht_rag:
                try:
                    rag_results = ht_rag.query_semantic(f"port {port} {banner}".strip(), top_k=2)
                    if rag_results:
                        matched_guide = rag_results[0]
                except Exception as e:
                    logger.debug(f"[Hypothesis] HackTricks query for port {port} note: {e}")

            if matched_guide:
                title = matched_guide.get("title") or f"Port {port}"
                section = matched_guide.get("section") or "Enumeration"
                clean_title = re.sub(r"^[0-9,\s\-]+", "", title).strip()
                svc_tag = clean_title.split("Pentesting")[-1].strip().split()[0] if "Pentesting" in clean_title else clean_title

                # Read actual HackTricks offensive intelligence document text dynamically
                doc_text = ""
                fp = matched_guide.get("filepath")
                if fp and os.path.isfile(fp):
                    try:
                        with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                            doc_text = f.read().lower()
                    except Exception:
                        pass

                # Dynamic offensive capability inference from methodology knowledge
                if re.search(r'\b(?:rce|command execution|remote code|code execution|arbitrary code|command injection|psexec|smbexec|distccd)\b', doc_text):
                    vclass = "RCE"
                elif re.search(r'\b(?:default cred|blank password|weak password|unauthenticated|null session|authentication bypass|anonymous login|brute force|no auth)\b', doc_text):
                    vclass = "DefaultCreds"
                else:
                    vclass = f"{re.sub(r'[^a-zA-Z0-9_]', '_', svc_tag)}_Exposure"

                tag_candidate = re.sub(r"[^a-zA-Z0-9_-]", "", svc_tag.lower())
                hypotheses.append(SecurityHypothesis(
                    id=f"{h_id}_{vclass.lower()}",
                    target=f"{target_host}:{port}",
                    vector_type="infrastructure_port",
                    vulnerability_class=vclass,
                    confidence=0.90,
                    rationale=f"Service on port {port} matches HackTricks offensive intelligence '{title}' ({section}). Capability: {vclass}.",
                    recommended_tool="nuclei",
                    tool_args={"tags": tag_candidate or f"port-{port}"},
                ))
            else:
                hypotheses.append(SecurityHypothesis(
                    id=f"{h_id}_discovery",
                    target=f"{target_host}:{port}",
                    vector_type="infrastructure_port",
                    vulnerability_class="Protocol_Discovery",
                    confidence=0.70,
                    rationale=f"Network service listening on port {port}. Test banner grabbing and protocol discovery.",
                    recommended_tool="nuclei",
                    tool_args={"tags": "network,discovery"},
                ))

        logger.info(f"[HYPOTHESIS] Generated {len(hypotheses)} dynamic infrastructure hypotheses for {target_host}")
        return hypotheses

    @classmethod
    def generate_web_hypotheses(
        cls,
        endpoints: List[Dict[str, Any]],
        detected_techs: Optional[List[str]] = None,
    ) -> List[SecurityHypothesis]:
        """
        Orient: Analyzes URL routes, forms, and parameter semantics to formulate surgical application hypotheses.
        """
        hypotheses = []
        seen_combos = set()
        techs = [t.lower() for t in (detected_techs or [])]

        for ep in endpoints:
            url = ep.get("url", "")
            method = ep.get("method", "GET").upper()
            params = ep.get("params", []) or ep.get("parameters", []) or []
            if isinstance(params, str):
                params = [params]

            url_lower = url.lower()
            url_path = urllib.parse.urlparse(url).path

            for param in params:
                p_name = param if isinstance(param, str) else param.get("name", "")
                if not p_name:
                    continue

                # 1. Dynamic Knowledge Graph & PortSwigger Research Retrieval
                hybrid_rag = cls._get_hybrid_graph_rag()
                bp_engine = cls._get_bounty_prompt_engine()
                dynamic_refs = []
                bounty_key = "vulnerable_parameters_issue" if bp_engine else None
                lab_categories = set()

                if hybrid_rag:
                    try:
                        g_info = hybrid_rag.get_attack_graph(tech=" ".join(techs), param=p_name)
                        url_path = urllib.parse.urlparse(url).path
                        if hybrid_rag.is_indexed():
                            for hit in hybrid_rag.search(f"{url_path} {p_name}", top_k=2):
                                dynamic_refs.append({
                                    "title": hit.get("title", ""),
                                    "url": hit.get("url", ""),
                                    "type": hit.get("source", "Knowledge Base"),
                                    "category": hit.get("category", ""),
                                })
                                hit_cat = hit.get("category", "")
                                if hit_cat:
                                    lab_categories.add(hit_cat)
                        for lab in g_info.get("relevant_portswigger_labs", []):
                            dynamic_refs.append({"title": lab["title"], "url": lab["url"], "type": "PortSwigger Lab"})
                        for bc in g_info.get("relevant_bchecks", []):
                            dynamic_refs.append({"title": bc["title"], "url": bc["url"], "type": "Burp BCheck"})
                        for vuln in g_info.get("suggested_vulnerabilities", []):
                            v_clean = vuln.strip()
                            if v_clean:
                                lab_categories.add(v_clean)
                    except Exception as e:
                        logger.debug(f"[Hypothesis] Graph lookup error for {p_name}: {e}")

                if not lab_categories:
                    lab_categories.add("Dynamic_Parameter_Investigation")

                sorted_classes = sorted(list(lab_categories))

                for vclass in sorted_classes:
                    key = (url, vclass, p_name)
                    if key in seen_combos:
                        continue
                    seen_combos.add(key)

                    v_low = vclass.lower()
                    tool_recommendations = {
                        "sql": ("sqlmap", {"batch": True, "level": 2, "risk": 2}),
                        "xss": ("dalfox", {"mining_dict": True}),
                        "bola": ("bola_tester", {"multi_user": True}),
                        "idor": ("bola_tester", {"multi_user": True}),
                    }
                    tool, t_args = "direct_dast", {}
                    for k, (t_name, t_config) in tool_recommendations.items():
                        if k in v_low:
                            tool, t_args = t_name, t_config
                            break

                    confidence = 0.85
                    rationale_text = f"Controllable input parameter '{p_name}' observed on {method} {url}."
                    if dynamic_refs:
                        ref_titles = ", ".join([r["title"] for r in dynamic_refs[:2]])
                        rationale_text += f" [Grounding: {ref_titles}]"

                    hypotheses.append(SecurityHypothesis(
                        id=f"hyp_web_{len(hypotheses)+1}_{re.sub(r'[^a-zA-Z0-9_]', '_', vclass.lower())}",
                        target=url,
                        vector_type="web_parameter",
                        parameter=p_name,
                        method=method,
                        vulnerability_class=vclass,
                        confidence=confidence,
                        rationale=rationale_text,
                        recommended_tool=tool,
                        tool_args=t_args,
                        research_references=dynamic_refs[:3],
                        bounty_prompt_key=bounty_key,
                    ))


        logger.info(f"[HYPOTHESIS] Generated {len(hypotheses)} dynamic web hypotheses.")
        return hypotheses

    @classmethod
    def chain_hypothesis(cls, finding: Dict[str, Any]) -> Optional[SecurityHypothesis]:
        """
        Synthesizes a chained attack hypothesis based on an established preliminary finding.
        Dynamically queries the Hybrid Graph attack pivots or infers causal capability transitions.
        """
        title = (finding.get("title") or finding.get("name") or "").lower()
        target = finding.get("target") or finding.get("matched_at") or ""
        param = finding.get("parameter") or ""

        # 1. Dynamic knowledge retrieval for offensive pivots & escalation playbooks
        hybrid_rag = cls._get_hybrid_graph_rag()
        if hybrid_rag and hybrid_rag.is_indexed():
            try:
                results = hybrid_rag.search(f"{title} pivot escalate chain rce takeover", top_k=2)
                if results:
                    top_hit = results[0]
                    hit_title = top_hit.get("title", "")
                    hit_content = top_hit.get("content", "")
                    combined_text = f"{hit_title} {hit_content}".lower()

                    capability_patterns = {
                        "RCE": ("remote code", "command", "rce", "execution", "shell"),
                        "AuthBypass": ("authentication", "access control", "login", "bypass", "idor", "privilege", "admin", "takeover"),
                        "Internal_Pivot": ("ssrf", "metadata", "internal", "pivot", "cloud"),
                    }
                    target_class = top_hit.get("category", "").replace(" ", "_")
                    for c_name, terms in capability_patterns.items():
                        if any(w in combined_text for w in terms):
                            target_class = c_name
                            break
                    if not target_class:
                        target_class = "Escalation"

                    tool = "direct_dast"
                    tool_args = {"tags": f"chain,{target_class.lower()}"}

                    return SecurityHypothesis(
                        id=f"hyp_chain_{target_class.lower()}_{len(title)}",
                        target=target,
                        vector_type="web_parameter",
                        parameter=param,
                        vulnerability_class=target_class,
                        confidence=0.88,
                        rationale=f"Escalation chain synthesized from offensive research ({top_hit.get('source')}: {hit_title}): pivot from verified primitive to {target_class}.",
                        recommended_tool=tool,
                        tool_args=tool_args,
                        research_references=[{"title": hit_title, "url": top_hit.get("url", ""), "type": top_hit.get("source", "Knowledge Base")}],
                    )
            except Exception as e:
                logger.debug(f"[Hypothesis] RAG chain synthesis error: {e}")

        # 2. Generalized fallback for arbitrary findings
        if title:
            return SecurityHypothesis(
                id=f"hyp_chain_escalation_{len(title)}",
                target=target,
                vector_type="web_parameter",
                parameter=param,
                vulnerability_class="PrivilegeEscalation",
                confidence=0.80,
                rationale=f"Pivot from confirmed security finding '{title}' to evaluate post-exploitation impact.",
                recommended_tool="direct_dast",
                tool_args={"tags": "chain,privilege-escalation"},
            )
        return None


class BurpHypothesisEngine:
    """
    Phase 6: Invariant-Based Hypothesis Formulation Engine for Burp Agent.
    Transforms normalized baseline HTTP interactions into structured security invariant hypotheses
    backed by PortSwigger Academy methodologies and attack graph concepts.
    """

    @classmethod
    def formulate_hypotheses(
        cls,
        session: Any,
        kb_interface: Any,
        collaborator_generator: Optional[Any] = None,
        max_hypotheses: int = 3,
    ) -> List[Any]:
        """
        Derives prioritized hypotheses for an investigation session based on baseline request structure.
        """
        from core.investigation_state import Hypothesis, HypothesisStatus, InvestigationPhase

        if not session.baseline_request:
            logger.warning("[BurpHypothesisEngine] Session has no baseline request to formulate hypotheses.")
            return []

        req = session.baseline_request
        candidate_playbooks = []

        # 1. Parameter-driven playbook lookup
        param_tuples = req.get_all_parameter_names()
        for p_name, p_loc in param_tuples:
            p_val = ""
            if p_loc == "query" and p_name in req.query_params:
                p_val = req.query_params[p_name][0] if req.query_params[p_name] else ""
            elif p_loc == "form_body" and p_name in req.form_params:
                p_val = req.form_params[p_name][0] if req.form_params[p_name] else ""
            elif p_loc == "json_body" and isinstance(req.json_body, dict):
                p_val = req.json_body.get(p_name, "")
            elif p_loc == "cookie" and p_name in req.cookies:
                p_val = req.cookies.get(p_name, "")

            playbooks = kb_interface.get_playbooks_for_context(
                method=req.method,
                path=req.path,
                param_name=p_name,
                param_value=p_val,
                param_location=p_loc,
                content_type=req.content_type,
                is_authenticated=bool(req.auth_context or req.cookies or "authorization" in req.headers),
                headers=req.headers,
            )
            for pb in playbooks:
                candidate_playbooks.append((pb, p_name, p_loc, p_val))

        # 2. Path-driven parameter discovery (e.g. /api/accounts/1001)
        path_segments = req.path.split("?")[0].split("/")
        for idx, seg in enumerate(path_segments):
            if seg.isdigit() and len(seg) < 8:
                playbooks = kb_interface.get_playbooks_for_context(
                    method=req.method,
                    path=req.path,
                    param_name="id",
                    param_value=seg,
                    param_location="path",
                    content_type=req.content_type,
                    headers=req.headers,
                )
                for pb in playbooks:
                    candidate_playbooks.append((pb, "id", "path", seg))

        # 3. Generic REST Collection route discovery (e.g. /api/... or collection routes ending in /)
        if not candidate_playbooks:
            clean_p = req.path.split("?")[0].rstrip("/")
            segments = [s for s in clean_p.split("/") if s]
            if segments and (any(s.lower() in ("api", "rest", "v1", "v2", "v3", "service") for s in segments) or req.path.rstrip("?").endswith("/")):
                playbooks = kb_interface.get_playbooks_for_context(
                    method=req.method,
                    path=f"{clean_p}/1",
                    param_name="id",
                    param_value="1",
                    param_location="path",
                    content_type=req.content_type,
                    headers=req.headers,
                )
                for pb in playbooks:
                    candidate_playbooks.append((pb, "id", "path", "1"))

        # 4. Deduplicate and score hypotheses
        seen_cats = set()
        formulated: List[Hypothesis] = []
        hyp_idx = 1

        for pb, p_name, p_loc, p_val in candidate_playbooks:
            key = (pb.category, p_name)
            if key in seen_cats:
                continue
            seen_cats.add(key)

            # Dynamic confidence weighting based on wire observation signals
            confidence = 0.80
            if str(p_val).isdigit() and len(str(p_val)) <= 10:
                confidence += 0.06
            if p_loc in ("query", "form_body", "json_body"):
                confidence += 0.04
            if req.method in ("POST", "PUT", "PATCH"):
                confidence += 0.03
            confidence = min(0.95, round(confidence, 2))

            # OAST / Collaborator integration: check if technique, oracle, or description requires out-of-band interaction
            collab_payload = None
            requires_oast = (
                getattr(pb, "requires_collaborator", False)
                or getattr(pb, "verification_oracle", "") == "oast"
                or any(k in f"{pb.category} {pb.technique} {pb.testing_strategy}".lower() for k in ("collaborator", "oast", "callback", "out-of-band", "blind", "ssrf", "rfi"))
            )
            if requires_oast and collaborator_generator:
                try:
                    collab_payload = collaborator_generator(custom_data=f"hyp_{hyp_idx}")
                except Exception as e:
                    logger.debug(f"[BurpHypothesisEngine] Collaborator generator notice: {e}")

            reasons = [
                f"Observed endpoint {req.method} {req.path}",
                f"Parameter '{p_name}' ({p_loc}) directly controls application data flow",
                f"PortSwigger methodology: {pb.technique}",
            ]

            hyp = Hypothesis(
                id=f"H{hyp_idx}",
                category=pb.category,
                target_param=p_name,
                param_location=p_loc,
                reason=reasons,
                confidence=confidence,
                security_invariant=pb.security_invariant,
                test_strategy=pb.testing_strategy,
                expected_secure=pb.expected_secure,
                expected_insecure=pb.expected_insecure,
                status=HypothesisStatus.PENDING,
                collaborator_payload=collab_payload,
            )
            formulated.append(hyp)
            hyp_idx += 1
            if len(formulated) >= max_hypotheses:
                break

        # Register with session
        for h in formulated:
            session.add_hypothesis(h)

        if formulated and session.phase in (InvestigationPhase.NEW, InvestigationPhase.OBSERVING, InvestigationPhase.UNDERSTANDING):
            session.transition_to(InvestigationPhase.HYPOTHESIS_CREATED, f"Formulated {len(formulated)} hypotheses")

        logger.info(f"[BurpHypothesisEngine] Generated {len(formulated)} hypotheses for {session.endpoint_id}")
        return formulated

    @classmethod
    def evaluate_response_clues_and_branch(
        cls,
        session: Any,
        hypothesis: Any,
        observation: Any,
    ) -> Optional[Any]:
        """
        Step 3: Adaptive Clue-Driven Hypothesis Formulation.
        Inspects runtime response clues (WAF blocks, stripping filters, reflection delimiters,
        and arithmetic evaluations) to dynamically formulate specialized derivative counter-hypotheses.
        """
        from core.investigation_state import Hypothesis, HypothesisStatus

        if not observation or not observation.response_received:
            return None

        resp = observation.response_received
        body = resp.body or ""
        body_low = body.lower()
        diff = observation.diff_summary or {}
        p_name = hypothesis.target_param
        p_loc = hypothesis.param_location
        orig_val = str(observation.original_val)
        mut_val = str(observation.mutated_val)

        existing_categories = set(h.category for h in session.hypotheses)

        # 1. WAF / Block Clue: HTTP 403 / 400 with WAF signature
        is_waf_block = (
            resp.status_code == 403
            or (resp.status_code == 400 and any(w in body_low for w in ("waf", "blocked", "firewall", "cloudflare", "attack detected", "forbidden", "access denied")))
            or diff.get("auth_barrier_hit")
        )
        if is_waf_block and "WAF_EVASION" not in existing_categories:
            logger.info(f"[BurpHypothesisEngine] CLUE DETECTED: WAF Block on {hypothesis.category}. Branching to WAF_EVASION.")
            # Dynamically derive bypass mutations using encoding and fragmentation operators
            waf_mutations = [
                {"label": "waf_url_double_encode", "value": urllib.parse.quote(urllib.parse.quote(str(mut_val)))},
                {"label": "waf_param_pollution", "value": f"{mut_val}&{p_name}={mut_val}"},
                {"label": "waf_null_byte_bypass", "value": f"{mut_val}%00"},
            ]
            if " " in str(mut_val) or any(t in str(mut_val).upper() for t in ("SELECT", "UNION", "OR", "AND")):
                waf_mutations.append({
                    "label": "waf_comment_interleave",
                    "value": str(mut_val).replace(" ", "/**/").replace("OR", "/*!50000OR*/"),
                })

            der_hyp = Hypothesis(
                id=f"H_DERIV_WAF_{len(session.hypotheses)+1}",
                category="WAF_EVASION",
                target_param=p_name,
                param_location=p_loc,
                reason=[
                    f"Prior {hypothesis.category} test triggered WAF block (HTTP {resp.status_code})",
                    "Adaptive pentest reasoning: test alternate encoding and token fragmentation bypasses",
                ],
                confidence=0.85,
                security_invariant="Application and WAF must block semantic attack payloads regardless of encoding variations",
                test_strategy="Execute URL double-encoding, comment interleaving, and filter evasion variants",
                expected_secure=["403 Forbidden on all variants"],
                expected_insecure=["HTTP 200 with vulnerability execution proving WAF bypass"],
                status=HypothesisStatus.PENDING,
                custom_mutations=waf_mutations,
            )
            session.add_hypothesis(der_hyp)
            return der_hyp

        # 2. Stripping Filter Clue: Application stripped traversal sequences leaving bare filename
        if any(seq in str(mut_val) for seq in ("../", "..\\", "%2e%2e%2f")) and "NESTED_TRAVERSAL" not in existing_categories:
            stripped_evidence = (
                any(err in body_low for err in ("no such file", "failed to open stream", "cannot find", "file not found"))
                or (any(fn in body for fn in ("passwd", "win.ini", "hosts")) and "../" not in body)
            )
            if stripped_evidence:
                logger.info(f"[BurpHypothesisEngine] CLUE DETECTED: Path traversal stripping filter observed. Branching to NESTED_TRAVERSAL.")
                nested_mutations = [
                    {"label": "nested_slash_posix", "value": str(mut_val).replace("../", "....//").replace("..\\", "....\\\\")},
                    {"label": "url_encoded_dotdot", "value": str(mut_val).replace("../", "..%252f").replace("..\\", "..%255c")},
                    {"label": "utf8_overlong_dotdot", "value": str(mut_val).replace("../", "%c0%ae%c0%ae%2f")},
                ]
                der_hyp = Hypothesis(
                    id=f"H_DERIV_NESTED_{len(session.hypotheses)+1}",
                    category="NESTED_TRAVERSAL",
                    target_param=p_name,
                    param_location=p_loc,
                    reason=[
                        "Observed potential non-recursive dot-dot-slash stripping filter in response",
                        "Adaptive pentest reasoning: test nested sequence '....//' which reverts to '../' after one pass",
                    ],
                    confidence=0.90,
                    security_invariant="Filesystem canonicalization must strictly constrain file resolution to storage root",
                    test_strategy="Inject recursive nested traversal sequences (....//) to bypass single-pass filters",
                    expected_secure=["404 Not Found", "Access Denied"],
                    expected_insecure=["Disclosed target filesystem content matched"],
                    status=HypothesisStatus.PENDING,
                    custom_mutations=nested_mutations,
                )
                session.add_hypothesis(der_hyp)
                return der_hyp

        # 3. HTML Attribute Reflection Clue: Canary reflected inside attribute quotes
        if "ai_sec_test" in body and "<xss_probe>" not in body and "ATTRIBUTE_BREAKOUT" not in existing_categories and "XSS_ATTRIBUTE_BREAKOUT" not in existing_categories:
            logger.info(f"[BurpHypothesisEngine] CLUE DETECTED: Reflection observed within attribute/context quotes.")
            attr_mutations = []
            try:
                from core.payload_rag import payload_vector_rag
                rag_hits = payload_vector_rag.query_semantic("onfocus onmouseover attribute breakout quote xss", top_k=5)
                for h in rag_hits:
                    val = h.get("payload") or h.get("text")
                    if val:
                        attr_mutations.append({"label": "rag_attr_breakout", "value": str(val)})
            except Exception:
                pass
            if attr_mutations:
                der_hyp = Hypothesis(
                    id=f"H_DERIV_ATTR_{len(session.hypotheses)+1}",
                    category="XSS_ATTRIBUTE_BREAKOUT",
                    target_param=p_name,
                    param_location=p_loc,
                    reason=[
                        "Reflection detected in response but HTML tags were filtered or enclosed in quotes",
                        "Adaptive pentest reasoning: inject quote breakout and JavaScript event handler",
                    ],
                    confidence=0.88,
                    security_invariant="Untrusted input within HTML attributes must be context-escaped including quote delimiters",
                    test_strategy="Inject quote breakout delimiters and DOM event handlers (onfocus, onmouseover)",
                    expected_secure=["Quotes entity encoded (&quot; &#39;)", "Event handlers stripped"],
                    expected_insecure=["Unescaped quote with executable event handler reflected"],
                    status=HypothesisStatus.PENDING,
                    custom_mutations=attr_mutations,
                )
                session.add_hypothesis(der_hyp)
                return der_hyp

        # 4. Injected Arithmetic Evaluated Clue: {{7*7}} evaluated to 49
        if "7*7" in str(mut_val) and "RCE_ESCALATION" not in existing_categories:
            from core.invariant_verifier import InvariantVerifier
            base_b = session.baseline_response.body if session.baseline_response else ""
            ssti_proven, _ = InvariantVerifier.verify_ssti_arithmetic(mut_val, body, base_b)
            if ssti_proven:
                logger.info(f"[BurpHypothesisEngine] CLUE DETECTED: Template arithmetic evaluated.")
                rce_mutations = []
                try:
                    from core.payload_rag import payload_vector_rag
                    rag_hits = payload_vector_rag.query_semantic("template sandbox breakout rce execution", top_k=3)
                    for h in rag_hits:
                        val = h.get("payload") or h.get("text")
                        if val:
                            rce_mutations.append({"label": "rag_rce_escalation", "value": str(val)})
                except Exception:
                    pass
                if rce_mutations:
                    der_hyp = Hypothesis(
                        id=f"H_DERIV_RCE_{len(session.hypotheses)+1}",
                        category="RCE_ESCALATION",
                        target_param=p_name,
                        param_location=p_loc,
                        reason=[
                            "Arithmetic proof verified: template engine evaluated expression server-side",
                            "Adaptive pentest reasoning: escalate to template sandbox breakout and command execution",
                        ],
                        confidence=0.95,
                        security_invariant="Template engine must enforce strict sandbox boundaries and disallow code execution",
                        test_strategy="Inject engine-specific template sandbox breakouts to execute diagnostic command (id)",
                        expected_secure=["Sandbox execution error", "Command execution prevented"],
                        expected_insecure=["Output of shell command reflected from server execution"],
                        status=HypothesisStatus.PENDING,
                        custom_mutations=rce_mutations,
                    )
                    session.add_hypothesis(der_hyp)
                    return der_hyp

        return None

