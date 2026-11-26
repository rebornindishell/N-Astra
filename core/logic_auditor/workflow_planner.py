import re
import ast
import json
import logging
from typing import Dict, List, Any, Optional, Tuple
import urllib.parse
from .models import WorkflowJourney, WorkflowStep, StateTransition

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.planner")


class MagenticLitePlanner:
    """
    MagenticLite Multi-Step Planner & State Machine Synthesizer.
    Formulates high-level exploration goals, decomposes them into concrete next steps,
    and maps the overarching state transitions and Mermaid diagram.
    """

    def __init__(self, llm_client=None, credentials: Optional[str] = None, allow_destructive: bool = False):
        self.llm_client = llm_client
        self.credentials = credentials
        self.allow_destructive = allow_destructive

    @staticmethod
    def _safe_parse_json(text_chunk: str) -> Optional[Dict[str, Any]]:
        if not text_chunk:
            return None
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
        # Fallback for Python dict / single-quote formatting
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
        e = text_chunk.rfind("}")
        if s != -1 and e != -1 and e > s:
            sub = text_chunk[s:e+1]
            try:
                return json.loads(sub, strict=False)
            except Exception:
                try:
                    py_sub = re.sub(r'\btrue\b', 'True', sub)
                    py_sub = re.sub(r'\bfalse\b', 'False', py_sub)
                    py_sub = re.sub(r'\bnull\b', 'None', py_sub)
                    p = ast.literal_eval(py_sub)
                    if isinstance(p, dict):
                        return p
                except Exception:
                    pass
        return None

    async def infer_application_domain_async(
        self,
        page_title: str,
        text_corpus: str,
        routes: List[str],
        meta_description: str = "",
        h1: str = "",
    ) -> Tuple[str, str]:
        """
        Derives application name and business domain purpose using configured LLM.
        Falls back to deterministic semantic analysis if LLM is unavailable.
        """
        if self.llm_client:
            try:
                sample_text = (text_corpus or "").strip()[:1500]
                routes_sample = ", ".join(routes[:15]) if routes else "None"
                user_msg = (
                    f"Page Title: {page_title}\n"
                    f"Heading H1: {h1}\n"
                    f"Meta Description: {meta_description}\n"
                    f"Discovered Routes: {routes_sample}\n"
                    f"Visible Content Sample:\n{sample_text}\n\n"
                    "Respond ONLY with valid JSON in this exact structure:\n"
                    "{\n"
                    '  "application_name": "Product or Application Name",\n'
                    '  "domain_purpose": "2-3 concise sentences explaining the business purpose and capabilities."\n'
                    "}\n"
                    "Do not include markdown codeblocks, notes, or extra text. Output strictly JSON."
                )

                raw_text = None
                try:
                    from agent_framework import Agent
                    agent = Agent(
                        client=self.llm_client,
                        name="ApplicationDomainPerceiver",
                        instructions=(
                            "You are an expert web application architect and security auditor. "
                            "Analyze the observed web application page title, headings, meta tags, text sample, and routes. "
                            "Identify the real application name and describe its core business purpose, primary functions, and domain. "
                            "Respond ONLY with valid JSON in this exact structure:\n"
                            "{\n"
                            '  "application_name": "Product or Application Name",\n'
                            '  "domain_purpose": "2-3 concise sentences explaining the business purpose and capabilities."\n'
                            "}\n"
                            "Do not include markdown codeblocks, notes, or extra text. Output strictly JSON."
                        ),
                    )
                    res = await agent.run(user_msg)
                    if res and getattr(res, "text", None):
                        raw_text = res.text
                except Exception:
                    pass

                if not raw_text and hasattr(self.llm_client, "get_response"):
                    res = await self.llm_client.get_response(user_msg)
                    raw_text = res.text if hasattr(res, "text") else str(res)

                if raw_text:
                    cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw_text).strip()
                    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
                    data = self._safe_parse_json(m.group(1)) if m else self._safe_parse_json(cleaned)
                    if data:
                        app_name = data.get("application_name", "").strip()
                        domain_purpose = data.get("domain_purpose", "").strip()
                        if app_name and domain_purpose:
                            logger.info(f"[MagenticLitePlanner] LLM Domain Perceived: '{app_name}' - '{domain_purpose[:60]}...'")
                            return app_name, domain_purpose
                        return app_name, domain_purpose
            except Exception as e:
                logger.warning(f"[MagenticLitePlanner] LLM domain inference fallback: {e}")

        return self.infer_application_domain(page_title, text_corpus, routes, meta_description, h1)

    def infer_application_domain(
        self,
        page_title: str,
        text_corpus: str,
        routes: List[str],
        meta_description: str = "",
        h1: str = "",
    ) -> Tuple[str, str]:
        """
        Deterministic, 100% target-agnostic semantic fallback deriving application name
        and business purpose directly from HTML metadata and structural signals.
        Zero hardcoded target names or application mappings.
        """
        # 1. Clean and determine application name dynamically
        app_name = ""
        if h1 and len(h1.strip()) < 40 and not any(k in h1.lower() for k in ("login", "sign in", "welcome", "home", "error")):
            app_name = h1.strip()
        elif page_title and len(page_title.strip()) > 0:
            # Strip common action suffixes like " - Log In", " | Dashboard", " :: Home", etc.
            cleaned_title = re.sub(r"\s*(?:::|[-|–—:»])+\s*(Log\s*in|Sign\s*in|Home|Welcome|Dashboard|Portal|Admin|Index|Overview).*$", "", page_title.strip(), flags=re.IGNORECASE)
            cleaned_title = re.sub(r"^(Log\s*in|Sign\s*in|Welcome\s+to)\s*(?:::|[-|–—:»])+\s*", "", cleaned_title.strip(), flags=re.IGNORECASE)
            cleaned_title = cleaned_title.strip(" -|–—:»\t\r\n")
            app_name = cleaned_title if len(cleaned_title) < 50 and len(cleaned_title) > 2 else page_title.strip()[:50]
        elif h1:
            app_name = h1.strip()[:40]
        else:
            app_name = "Enterprise Web Application"

        # 2. Determine business purpose dynamically
        purpose = ""
        if meta_description and len(meta_description.strip()) > 15:
            purpose = meta_description.strip()
        elif text_corpus and len(text_corpus.strip()) > 40:
            # Find the first substantive sentences (excluding single-word button labels)
            sentences = [s.strip() for s in re.split(r"[.\n]+", text_corpus) if len(s.strip()) > 25]
            if sentences:
                purpose = ". ".join(sentences[:2]) + "."
            else:
                snippet = " ".join(text_corpus.split()[:30])
                purpose = f"Interactive web application providing {snippet}..."
        else:
            purpose = "Interactive enterprise application providing web-based resource management and workflows."

        return app_name, purpose

    async def select_next_action_async(
        self,
        current_url: str,
        elements: List[Dict[str, Any]],
        visited_elements: List[str],
        current_step: int,
        page_title: str = "",
        domain_purpose: str = "",
    ) -> Optional[Dict[str, Any]]:
        """
        Cognitive Autonomous Action Selector driven by AI reasoning.
        Perceives interactive Set-of-Marks elements, reasons about tactical exploration value,
        and returns the next interaction (or signals completion of current view).
        Falls back to tactical heuristics if LLM client is unavailable or times out.
        """
        if not elements:
            return None

        # 0. Modal dialog isolation & Compound Form Bundling
        has_modal_elements = any(el.get("in_modal") for el in elements)
        active_pool = [el for el in elements if el.get("in_modal")] if has_modal_elements else elements
        active_form_action = self._bundle_compound_form(
            current_url=current_url,
            elements=active_pool,
            visited_elements=visited_elements,
            has_modal_elements=has_modal_elements,
        )
        if active_form_action:
            return active_form_action

        # If LLM client is available, leverage cognitive autonomy to select the next action
        if self.llm_client:
            try:
                # Build concise representation of interactive elements
                som_candidates = []
                curr_clean = current_url.split("#")[0].rstrip("/")
                for el in elements:
                    som_id = el.get("som_id")
                    if som_id is None:
                        continue
                    tag = el.get("tag", "")
                    role = el.get("role", "")
                    t = el.get("type", "")
                    txt = (el.get("text") or "").strip()[:40]
                    name = el.get("name") or el.get("placeholder") or ""
                    href = (el.get("href") or "").strip()[:50]
                    el_key = f"{tag}_{role}_{txt}_{href or name}"

                    # Destination URL resolution to prevent cross-page redundant link cycles
                    abs_dest = urllib.parse.urljoin(current_url, href).split("#")[0].rstrip("/") if href else ""
                    dest_path = urllib.parse.urlparse(abs_dest).path.lower() if abs_dest else ""
                    dest_host = (urllib.parse.urlparse(abs_dest).hostname or "").lower() if abs_dest else ""
                    curr_host = (urllib.parse.urlparse(current_url).hostname or "").lower()

                    p_u = urllib.parse.urlparse(current_url)
                    frag_clean = p_u.fragment.strip("/#?").replace("/", "_")
                    path_clean = p_u.path.strip("/").replace("/", "_")
                    path_scope = f"{path_clean}_{frag_clean}".strip("_") or "root"

                    is_visited = (
                        el_key in visited_elements
                        or f"input_{path_scope}_{name}" in visited_elements
                        or f"input_{name}" in visited_elements
                        or (abs_dest and abs_dest in visited_elements)
                        or (abs_dest and abs_dest == curr_clean)
                        or bool(dest_host and curr_host and dest_host != curr_host)
                    )

                    # Demote auxiliary / documentation / setup / reset links
                    if any(k in txt.lower() or k in dest_path for k in (
                        "logout", "signout", "logoff", "setup", "reset", "instruction",
                        "documentation", "help", "readme", "license", "changelog", "phpinfo"
                    )):
                        is_visited = True

                    som_candidates.append({
                        "som_id": som_id,
                        "tag": tag,
                        "role": role,
                        "type": t,
                        "text": txt,
                        "name": name,
                        "href": href,
                        "visited": is_visited,
                    })

                # Filter down to top unvisited candidates to preserve token context
                unvisited = [c for c in som_candidates if not c["visited"]][:20]
                if not unvisited:
                    # All visible elements on this page have been visited
                    return {"action_type": "complete", "description": "All interactive elements on current view explored."}

                prompt = (
                    f"Target URL: {current_url}\n"
                    f"Page Title: {page_title}\n"
                    f"Application Purpose: {domain_purpose}\n\n"
                    "Available Unvisited Interactive Elements (Set-of-Marks):\n"
                    f"{json.dumps(unvisited, indent=2)}\n\n"
                    "Analyze the elements above. Select the SINGLE most valuable next action to advance application security discovery:\n"
                    "- 'click': Navigate to a feature, sub-menu, button, or link.\n"
                    "- 'fill': Populate an input field with standard test input.\n"
                    "- 'select': Choose a dropdown option.\n"
                    "- 'complete': If all security-relevant workflows on this view have been covered.\n\n"
                    "Respond ONLY with valid JSON in this structure:\n"
                    "{\n"
                    '  "action_type": "click" | "fill" | "select" | "complete",\n'
                    '  "som_id": <som_id integer or null>,\n'
                    '  "value": <test string value or null>,\n'
                    '  "description": "<concise tactical reason>"\n'
                    "}"
                )

                raw_text = None
                try:
                    from agent_framework import Agent
                    agent = Agent(
                        client=self.llm_client,
                        name="AutonomousBrowserExplorationAgent",
                        instructions="You are an autonomous web application security exploration agent. Output strictly valid JSON with no conversational text or markdown.",
                    )
                    res = await agent.run(prompt)
                    if res and getattr(res, "text", None):
                        raw_text = res.text
                except Exception:
                    pass

                if not raw_text and hasattr(self.llm_client, "get_response"):
                    res = await self.llm_client.get_response(prompt)
                    raw_text = res.text if hasattr(res, "text") else str(res)

                if raw_text:
                    cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw_text).strip()
                    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
                    data = self._safe_parse_json(m.group(1)) if m else self._safe_parse_json(cleaned)
                    if not data:
                        logger.warning("[MagenticLitePlanner] Could not parse action plan JSON from LLM output")
                        return None

                    act_type = str(data.get("action_type", "")).lower()
                    if act_type == "complete":
                        return {"action_type": "complete", "description": data.get("description", "AI marked page complete.")}

                    target_som = data.get("som_id")
                    if target_som is not None:
                        matching_el = next((el for el in elements if el.get("som_id") == target_som), None)
                        if matching_el:
                            el_tag = matching_el.get("tag", "")
                            el_txt = (matching_el.get("text") or "").strip()
                            el_key = f"{el_tag}_{matching_el.get('role', '')}_{el_txt}_{matching_el.get('href', '') or matching_el.get('name', '')}"
                            val = data.get("value")
                            if act_type == "fill":
                                # Promote form inputs to complete compound form workflow
                                form_bundle = self._bundle_compound_form(
                                    current_url=current_url,
                                    elements=elements,
                                    visited_elements=visited_elements,
                                    has_modal_elements=has_modal_elements,
                                )
                                if form_bundle:
                                    return form_bundle
                                if not val:
                                    val = "test_audit"
                            return {
                                "som_id": target_som,
                                "action_type": act_type if act_type in ("click", "fill", "select") else "click",
                                "description": data.get("description", f"AI action on element {target_som}"),
                                "value": val,
                                "element_key": el_key,
                            }
            except Exception as e:
                logger.debug(f"[MagenticLitePlanner] AI cognitive action selection fallback: {e}")

        # Deterministic tactical heuristic fallback
        return self.select_next_action(
            current_url=current_url,
            elements=elements,
            visited_elements=visited_elements,
            current_step=current_step,
        )

    def select_next_action(
        self,
        current_url: str,
        elements: List[Dict[str, Any]],
        visited_elements: List[str],
        current_step: int,
    ) -> Optional[Dict[str, Any]]:
        """
        Decides the highest-value next tactical interaction based on Set-of-Marks.
        Features Compound Form Bundling, Active Modal prioritization, Form-Aware Link Demotion,
        and Tab/View exploration.
        """
        if not elements:
            return None

        # 0. Modal dialog isolation: if an open modal exists, confine interactions to inside the modal
        has_modal_elements = any(el.get("in_modal") for el in elements)
        active_pool = [el for el in elements if el.get("in_modal")] if has_modal_elements else elements

        # 1. Compound Form Bundling
        # Detect active forms or input containers (login forms, creation dialogs, settings)
        active_form_action = self._bundle_compound_form(
            current_url=current_url,
            elements=active_pool,
            visited_elements=visited_elements,
            has_modal_elements=has_modal_elements,
        )
        if active_form_action:
            return active_form_action

        # Derive URL path scope for robust cross-page element grounding (supporting SPAs with hash fragments)
        from urllib.parse import urlparse
        p_u = urlparse(current_url)
        frag_clean = p_u.fragment.strip("/#?").replace("/", "_")
        path_clean = p_u.path.strip("/").replace("/", "_")
        path_scope = f"{path_clean}_{frag_clean}".strip("_") or "root"

        # Form-Aware Link Demotion check: On login/auth views or active modals,
        # demote auxiliary navigation links so the agent does not escape the workflow before submitting.
        is_auth_or_modal_view = has_modal_elements or any((el.get("type") or "").lower() == "password" for el in active_pool)
        has_unsubmitted_inputs = is_auth_or_modal_view and any(
            (el.get("tag") in ("input", "textarea", "select") and (el.get("type") or "").lower() not in ("hidden", "submit", "button", "reset"))
            and f"input_{path_scope}_{el.get('name') or el.get('text') or el.get('placeholder') or 'field'}" not in visited_elements
            for el in active_pool
        )

        # 2. View Tabs & Sub-view Switches (role="tab") (e.g. Table, Chart, Evaluation, Runs)
        # Tabs are crucial for single-page apps (like MLflow) when not trapped in a modal
        if not has_modal_elements:
            for el in active_pool:
                txt = (el.get("text") or "").strip().lower()
                role = el.get("role") or ""
                som_id = el.get("som_id")
                el_key = f"tab_{txt}"
                if el_key in visited_elements:
                    continue

                if role == "tab" and len(txt) > 0 and len(txt) < 30:
                    return {
                        "som_id": som_id,
                        "action_type": "click",
                        "description": f"Switching view tab: '{el.get('text')}'",
                        "value": None,
                        "element_key": el_key,
                    }

        # 3. Major Navigation Section Links (Header/Sidebar)
        # Suppressed if the current page has unsubmitted form inputs
        if not has_unsubmitted_inputs:
            for el in active_pool:
                txt = (el.get("text") or "").strip().lower()
                tag = el.get("tag")
                som_id = el.get("som_id")
                href = (el.get("href") or "").strip()
                role = el.get("role") or ""
                el_key = f"{tag}_{role}_{txt}_{href}"
                if el_key in visited_elements:
                    continue

                # Skip session destruction and static diagnostic links
                if any(k in txt or k in href.lower() for k in (
                    "logout", "signout", "logoff", "log off", "setup", "reset", "phpinfo"
                )):
                    continue

                is_nav = False
                if role in ("menuitem", "link", "tab") or tag == "a":
                    # Check for external links and skip
                    if href.startswith("http://") or href.startswith("https://"):
                        href_host = (urlparse(href).hostname or "").lower()
                        curr_host = (urlparse(current_url).hostname or "").lower()
                        if href_host and curr_host and href_host != curr_host:
                            continue

                    if href and href not in ("", "#", "javascript:void(0)", "javascript:;"):
                        is_nav = True
                    elif tag == "a" or role in ("menuitem", "link"):
                        is_nav = True

                if is_nav and len(txt) > 0 and len(txt) < 35:
                    return {
                        "som_id": som_id,
                        "action_type": "click",
                        "description": f"Navigating to section: '{el.get('text')}'",
                        "value": None,
                        "element_key": el_key,
                    }

        # 4. Filter Dropdowns & View Selectors (role="combobox")
        for el in active_pool:
            txt = (el.get("text") or "").strip().lower()
            role = el.get("role") or ""
            som_id = el.get("som_id")
            el_key = f"combobox_{txt}"
            if el_key in visited_elements:
                continue

            if role == "combobox" and len(txt) > 0 and len(txt) < 35:
                return {
                    "som_id": som_id,
                    "action_type": "click",
                    "description": f"Triggering filter selector: '{el.get('text')}'",
                    "value": None,
                    "element_key": el_key,
                }

        # 5. Standalone Form Input fallback (promote to compound form workflow)
        fallback_form = self._bundle_compound_form(
            current_url=current_url,
            elements=active_pool,
            visited_elements=visited_elements,
            has_modal_elements=has_modal_elements,
        )
        if fallback_form:
            return fallback_form

        for el in active_pool:
            if el.get("tag") in ("input", "textarea") and el.get("type") not in ("hidden", "submit", "button", "checkbox", "radio"):
                som_id = el.get("som_id")
                name = el.get("name") or el.get("text") or el.get("placeholder") or "field"
                el_key = f"input_{path_scope}_{name}"
                if el_key in visited_elements or f"input_{name}" in visited_elements:
                    continue

                test_val = "test_audit"
                cred_user = None
                cred_pass = None
                if self.credentials and ":" in self.credentials:
                    parts = self.credentials.split(":", 1)
                    cred_user = parts[0].strip()
                    cred_pass = parts[1].strip()

                el_type = (el.get("type") or "").lower()
                if el_type == "password":
                    test_val = cred_pass or "AuditProbe_P@ss1"
                elif el_type == "email":
                    test_val = f"{cred_user}@example.local" if cred_user else "audit_tester@example.local"
                elif el_type == "number":
                    test_val = "1"
                elif el_type == "url":
                    test_val = "https://example.com"
                elif cred_user:
                    test_val = cred_user
                else:
                    test_val = "test_audit"

                return {
                    "som_id": som_id,
                    "action_type": "fill",
                    "description": f"Populating input field '{name}' with '{test_val}'",
                    "value": test_val,
                    "element_key": el_key,
                }

        # 6. Remaining interactive link or button
        for el in active_pool:
            txt = (el.get("text") or "").strip().lower()
            tag = el.get("tag")
            som_id = el.get("som_id")
            role = el.get("role") or ""
            href = (el.get("href") or "").strip()
            el_key = f"{tag}_{role}_{txt}_{href}"
            if el_key in visited_elements:
                continue

            # Skip carousel controls, arrows, and decorative single-glyph buttons
            if txt in ("‹", "›", "«", "»", "▲", "▼", "◄", "►", "<", ">", "", "•", "–"):
                continue

            if (tag in ("button", "a") or role in ("button", "link")) and len(txt) > 0 and len(txt) < 40:
                return {
                    "som_id": som_id,
                    "action_type": "click",
                    "description": f"Interacting with control: '{el.get('text')}'",
                    "value": None,
                    "element_key": el_key,
                }

        return None

    def _bundle_compound_form(
        self,
        current_url: str,
        elements: List[Dict[str, Any]],
        visited_elements: List[str],
        has_modal_elements: bool,
    ) -> Optional[Dict[str, Any]]:
        """
        Detects grouped form fields (credentials, creation modals, multi-input records)
        and bundles them into an atomic 'compound_form_submit' action.
        Integrates with FormWorkflowEngine to enforce safe submission policies and prevent stagnation.
        """
        from .form_workflow import FormWorkflowEngine
        from urllib.parse import urlparse
        p_u = urlparse(current_url)
        frag_clean = p_u.fragment.strip("/#?").replace("/", "_")
        path_clean = p_u.path.strip("/").replace("/", "_")
        path_scope = f"{path_clean}_{frag_clean}".strip("_") or "root"

        forms = FormWorkflowEngine.discover_forms(
            elements=elements,
            current_url=current_url,
            credentials=self.credentials,
            visited_elements=visited_elements,
        )
        if not forms:
            return None

        for form in forms:
            is_safe, reason = FormWorkflowEngine.is_safe_to_submit(
                form,
                allow_destructive=getattr(self, "allow_destructive", False),
            )
            if not is_safe:
                logger.info(f"[MagenticLitePlanner] {reason}")
                # Exhaust blocked form to prevent repeated attempts
                for f in form.fields:
                    visited_elements.append(f.element_key)
                sig = FormWorkflowEngine.compute_form_signature(path_scope, form)
                visited_elements.append(sig)
                continue

            sig = FormWorkflowEngine.compute_form_signature(path_scope, form)
            if sig in visited_elements:
                continue

            act = FormWorkflowEngine.build_compound_action(form, path_scope, visited_elements)
            if act:
                return act

        return None

    def synthesize_mermaid(self, transitions: List[StateTransition]) -> str:
        """
        Builds a clean, valid Mermaid state flowchart from observed transitions.
        """
        if not transitions:
            return "graph TD\n    A[Landing Page] --> B[Explored Dashboard]\n"

        lines = ["graph TD"]
        seen_edges = set()
        for idx, t in enumerate(transitions):
            f_clean = re.sub(r'[^a-zA-Z0-9_]', '', t.from_state.replace(" ", "_")) or "StateA"
            t_clean = re.sub(r'[^a-zA-Z0-9_]', '', t.to_state.replace(" ", "_")) or "StateB"
            edge_key = (f_clean, t_clean, t.trigger_action)
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                act_clean = t.trigger_action.replace('"', '').replace("'", "")[:30]
                lines.append(f'    {f_clean}["{t.from_state}"] -->|{act_clean}| {t_clean}["{t.to_state}"]')
        return "\n".join(lines)
