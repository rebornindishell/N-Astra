import re
import logging
from typing import Dict, List, Any, Optional, Tuple
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.form_workflow")


class FormFieldDescriptor(BaseModel):
    som_id: Optional[int] = None
    name: str = "field"
    type: str = "text"
    tag: str = "input"
    value: Optional[str] = None
    required: bool = False
    disabled: bool = False
    element_key: str = ""


class FormSubmitControl(BaseModel):
    som_id: Optional[int] = None
    label: str = "Submit"
    type: str = "submit"
    disabled: bool = False
    is_primary: bool = True
    is_destructive: bool = False


class FormDescriptor(BaseModel):
    form_id: str = "default_form"
    method: str = "GET"
    action: str = ""
    enctype: str = "application/x-www-form-urlencoded"
    fields: List[FormFieldDescriptor] = Field(default_factory=list)
    submit_controls: List[FormSubmitControl] = Field(default_factory=list)
    primary_submit_som_id: Optional[int] = None
    is_destructive: bool = False
    is_payment: bool = False
    is_consequential: bool = False
    is_logout: bool = False


class FormExecutionResult(BaseModel):
    form_id: str
    fields_filled: int = 0
    total_fields: int = 0
    submit_triggered: bool = False
    submit_method_used: str = "none"  # button_click, enter_press, request_submit, disabled_button, none
    request_generated: bool = False
    new_requests_count: int = 0
    validation_error: Optional[str] = None
    application_processed: bool = False
    response_status: Optional[int] = None
    navigated: bool = False
    status: str = "SUBMITTED"  # SUBMITTED, VALIDATION_ERROR, DISABLED_BUTTON, NO_REQUEST, SAFETY_BLOCKED, ERROR


class FormWorkflowEngine:
    """
    Coherent Form Filling & Submission Engine (Stage 2).
    Verifies each transition independently:
    1. Form discovery & control identification.
    2. Safe submission policy check (destructiveness, payment, session termination).
    3. Input population across diverse technical types (text, password, email, number, select, file, checkbox).
    4. Submission mechanism activation (button click, Enter key, requestSubmit).
    5. Request generation verification (network wire calls delta).
    6. Application response & progress verification (status code, navigation, validation state).
    """

    DESTRUCTIVE_ACTION_TOKENS = (
        "delete", "drop", "purge", "destroy", "wipe", "terminate",
        "reset", "factory reset", "cancel subscription", "deactivate",
        "remove account", "unlink", "revoke", "reinstall",
        "setup database", "reset database", "create / reset"
    )
    PAYMENT_ACTION_TOKENS = (
        "pay", "checkout", "purchase", "order", "charge", "transfer",
        "buy now", "confirm payment", "wire"
    )
    CONSEQUENTIAL_ACTION_TOKENS = (
        "send sms", "send email to all", "blast", "invite all", "mass email", "broadcast"
    )
    LOGOUT_ACTION_TOKENS = (
        "logout", "log out", "signout", "sign out", "disconnect", "exit"
    )

    @classmethod
    def discover_forms(
        cls,
        elements: List[Dict[str, Any]],
        current_url: str,
        credentials: Optional[str] = None,
        visited_elements: Optional[List[str]] = None,
    ) -> List[FormDescriptor]:
        """
        Discovers all HTML forms and grouped interactive inputs on the page,
        categorizes their controls, and determines safe submission mechanisms.
        Supports GET/POST, urlencoded/multipart, multiple buttons, required fields, and dynamic controls.
        """
        visited = visited_elements or []
        from urllib.parse import urlparse
        p_u = urlparse(current_url)
        frag_clean = p_u.fragment.strip("/#?").replace("/", "_")
        path_clean = p_u.path.strip("/").replace("/", "_")
        path_scope = f"{path_clean}_{frag_clean}".strip("_") or "root"

        # 1. Group interactive inputs and submit candidates by form_id / container
        grouped_inputs: Dict[str, List[Dict[str, Any]]] = {}
        submit_candidates: Dict[str, List[Dict[str, Any]]] = {}
        form_meta: Dict[str, Dict[str, str]] = {}

        for el in elements:
            if el.get("disabled"):
                continue
            tag = (el.get("tag") or "").lower()
            t = (el.get("type") or "").lower()
            fid = el.get("form_id") or "main_container"

            # Capture form attributes if provided by DOM extraction
            if tag == "form":
                form_meta[fid] = {
                    "method": el.get("method") or el.get("form_method") or "",
                    "action": el.get("action") or el.get("form_action") or "",
                    "enctype": el.get("enctype") or el.get("form_enctype") or "",
                }
            elif fid not in form_meta:
                form_meta[fid] = {
                    "method": el.get("form_method") or el.get("method") or "",
                    "action": el.get("form_action") or el.get("action") or "",
                    "enctype": el.get("form_enctype") or el.get("enctype") or "",
                }
            else:
                if not form_meta[fid]["method"] and (el.get("form_method") or el.get("method")):
                    form_meta[fid]["method"] = el.get("form_method") or el.get("method")
                if not form_meta[fid]["action"] and (el.get("form_action") or el.get("action")):
                    form_meta[fid]["action"] = el.get("form_action") or el.get("action")
                if not form_meta[fid]["enctype"] and (el.get("form_enctype") or el.get("enctype")):
                    form_meta[fid]["enctype"] = el.get("form_enctype") or el.get("enctype")

            if (tag in ("input", "textarea") and t not in ("hidden", "submit", "button", "reset", "image")) or tag == "select":
                grouped_inputs.setdefault(fid, []).append(el)
            elif t in ("submit", "image") or tag == "button" or (el.get("role") or "").lower() == "button":
                submit_candidates.setdefault(fid, []).append(el)

        all_form_ids = set(grouped_inputs.keys()) | {f for f in submit_candidates.keys() if f != "main_container"}
        if not all_form_ids:
            return []

        forms: List[FormDescriptor] = []
        cred_user = None
        cred_pass = None
        if credentials and ":" in credentials:
            parts = credentials.split(":", 1)
            cred_user = parts[0].strip()
            cred_pass = parts[1].strip()

        for fid in all_form_ids:
            raw_inputs = grouped_inputs.get(fid, [])
            # If inputs have no explicit container/form tag (main_container), only bundle if inside modal, has password, or multiple inputs
            if fid == "main_container" and not any(inp.get("in_modal") for inp in raw_inputs) and len(raw_inputs) < 2 and not any((inp.get("type") or "").lower() == "password" for inp in raw_inputs):
                continue

            form_fields: List[FormFieldDescriptor] = []
            has_file_input = False
            has_password_input = False

            for idx, inp in enumerate(raw_inputs):
                name = inp.get("name") or inp.get("text") or inp.get("placeholder") or f"field_{idx}"
                som_id = inp.get("som_id")
                itype = (inp.get("type") or "").lower()
                tag = (inp.get("tag") or "input").lower()
                el_key = f"input_{path_scope}_{name}"
                is_req = bool(inp.get("required") or inp.get("aria-required"))
                is_dis = bool(inp.get("disabled"))

                if itype == "file":
                    has_file_input = True
                if itype == "password":
                    has_password_input = True

                # Technical type determination (neutral wire generation without target hardcoding)
                if itype == "password":
                    val = cred_pass or "AuditProbe_P@ss1"
                elif itype == "email":
                    val = f"{cred_user}@example.local" if cred_user else "audit_tester@example.local"
                elif itype == "number":
                    val = "1"
                elif itype == "url":
                    val = "https://example.com"
                elif itype == "tel":
                    val = "+15555555555"
                elif itype == "date":
                    val = "2026-01-01"
                elif itype in ("checkbox", "radio"):
                    val = "true"
                elif itype == "file":
                    val = "probe_file"
                elif idx == 0 and (cred_user or "user" in name.lower()):
                    val = cred_user or "audit_tester"
                elif idx == 0 and len(raw_inputs) == 2 and (raw_inputs[1].get("type") or "").lower() == "password":
                    val = cred_user or "audit_tester"
                else:
                    val = "test_audit"

                form_fields.append(FormFieldDescriptor(
                    som_id=som_id,
                    name=name,
                    type=itype or "text",
                    tag=tag,
                    value=val,
                    required=is_req,
                    disabled=is_dis,
                    element_key=el_key,
                ))

            # Find matching submit buttons for this form
            btns = submit_candidates.get(fid, [])
            if not btns and fid != "main_container":
                # Fallback to pool if container is default or buttons share view
                btns = submit_candidates.get("main_container", [])

            submit_controls: List[FormSubmitControl] = []
            primary_som = None

            for btn in btns:
                b_som = btn.get("som_id")
                b_lbl = (btn.get("text") or btn.get("value") or btn.get("name") or "Submit").strip()
                b_type = (btn.get("type") or "submit").lower()
                b_disabled = bool(btn.get("disabled"))
                lbl_low = b_lbl.lower()

                # Detect reset/cancel controls
                is_cancel = any(c in lbl_low for c in ("cancel", "dismiss", "close", "abort", "back")) or b_type == "reset"
                is_btn_destruct = any(d in lbl_low for d in cls.DESTRUCTIVE_ACTION_TOKENS)

                if not is_cancel and not b_disabled and primary_som is None and not is_btn_destruct:
                    primary_som = b_som

                submit_controls.append(FormSubmitControl(
                    som_id=b_som,
                    label=b_lbl,
                    type=b_type,
                    disabled=b_disabled,
                    is_primary=(b_som == primary_som) if primary_som else (not is_cancel and not b_disabled),
                    is_destructive=is_btn_destruct,
                ))

            # If all buttons were destructive or none selected yet, pick first valid non-cancel
            if primary_som is None:
                for s in submit_controls:
                    if not s.disabled and s.type != "reset":
                        primary_som = s.som_id
                        break

            # Safe Submission Analysis
            form_text_corpus = " ".join([f.name for f in form_fields] + [s.label for s in submit_controls]).lower()
            is_destructive = any(d in form_text_corpus for d in cls.DESTRUCTIVE_ACTION_TOKENS)
            is_payment = any(p in form_text_corpus for p in cls.PAYMENT_ACTION_TOKENS)
            is_consequential = any(c in form_text_corpus for c in cls.CONSEQUENTIAL_ACTION_TOKENS)
            is_logout = any(lo in form_text_corpus for lo in cls.LOGOUT_ACTION_TOKENS)

            meta = form_meta.get(fid, {})
            explicit_method = meta.get("method", "").upper()
            if explicit_method in ("GET", "POST", "PUT", "DELETE"):
                method = explicit_method
            elif has_file_input or has_password_input or "post" in fid.lower():
                method = "POST"
            else:
                method = "GET"

            enctype = meta.get("enctype") or ("multipart/form-data" if has_file_input else "application/x-www-form-urlencoded")
            action = meta.get("action") or ""

            forms.append(FormDescriptor(
                form_id=fid,
                method=method,
                action=action,
                enctype=enctype,
                fields=form_fields,
                submit_controls=submit_controls,
                primary_submit_som_id=primary_som,
                is_destructive=is_destructive,
                is_payment=is_payment,
                is_consequential=is_consequential,
                is_logout=is_logout,
            ))

        return forms

    @classmethod
    def is_safe_to_submit(
        cls,
        form: FormDescriptor,
        allow_destructive: bool = False,
    ) -> Tuple[bool, str]:
        """
        Safe submission policy gatekeeper. Blocks destructive, payment, or session-terminating forms.
        """
        if form.is_logout:
            return False, "Safety Firewall: Form submission would destroy active session (Logout Protection)."
        if form.is_destructive and not allow_destructive:
            return False, f"Safety Firewall: Form '{form.form_id}' appears destructive. Blocked without --allow-destructive."
        if form.is_payment:
            return False, f"Safety Firewall: Form '{form.form_id}' appears to initiate payment or transaction. Blocked."
        if form.is_consequential:
            return False, f"Safety Firewall: Form '{form.form_id}' appears to trigger external communications/broadcast. Blocked."
        return True, "Safe to execute"

    @classmethod
    def compute_form_signature(cls, path_scope: str, form: FormDescriptor) -> str:
        """
        Calculates a deterministic structural signature of a form to prevent redundant identical submissions.
        """
        fields_sig = ",".join(f"{f.name}:{f.type}" for f in sorted(form.fields, key=lambda x: x.name))
        sub_sig = str(form.primary_submit_som_id or "none")
        return f"{path_scope}_{form.form_id}_{fields_sig}_{sub_sig}"

    @classmethod
    def build_compound_action(
        cls,
        form: FormDescriptor,
        path_scope: str,
        visited_elements: List[str],
    ) -> Optional[Dict[str, Any]]:
        """
        Constructs an atomic compound_form_submit action dictionary if the form has unvisited inputs.
        """
        unvisited = [f for f in form.fields if f.element_key not in visited_elements]
        if not unvisited:
            return None

        bundle_key = f"compound_form_{path_scope}_{form.form_id}_{','.join(f.name for f in unvisited)}"
        if bundle_key in visited_elements:
            return None

        primary_lbl = "Submit"
        for s in form.submit_controls:
            if s.som_id == form.primary_submit_som_id:
                primary_lbl = s.label
                break

        fields_dict = [
            {
                "som_id": f.som_id,
                "name": f.name,
                "type": f.type,
                "value": f.value,
                "element_key": f.element_key,
                "required": f.required,
            }
            for f in form.fields
        ]

        return {
            "som_id": form.primary_submit_som_id or (unvisited[0].som_id if unvisited else None),
            "action_type": "compound_form_submit",
            "description": f"Atomically populating {len(form.fields)} fields and submitting: {primary_lbl}",
            "value": None,
            "element_key": bundle_key,
            "fields": fields_dict,
            "submit_som_id": form.primary_submit_som_id,
            "form_id": form.form_id,
            "method": form.method,
            "enctype": form.enctype,
            "form_signature": cls.compute_form_signature(path_scope, form),
        }

    @classmethod
    def verify_transitions(
        cls,
        form_id: str,
        fields_filled_count: int,
        total_fields_count: int,
        submit_triggered: bool,
        submit_method: str,
        new_requests_count: int,
        page_url_before: str,
        page_url_after: str,
        validation_error: Optional[str] = None,
        response_status: Optional[int] = None,
        disabled_button: bool = False,
    ) -> FormExecutionResult:
        """
        Verifies each form lifecycle transition separately:
        - Transition 1: Population (fields filled)
        - Transition 2: Submit Activation (click / enter / requestSubmit)
        - Transition 3: Request Generation (new wire calls emitted)
        - Transition 4: Application Processing (status code, redirect, DOM validation)
        """
        request_generated = new_requests_count > 0
        navigated = page_url_before.rstrip("/") != page_url_after.rstrip("/")
        app_processed = request_generated or navigated

        if disabled_button:
            status = "DISABLED_BUTTON"
        elif validation_error and not request_generated:
            status = "VALIDATION_ERROR"
        elif request_generated:
            status = "SUBMITTED"
        elif submit_triggered:
            status = "NO_REQUEST"
        else:
            status = "ERROR"

        return FormExecutionResult(
            form_id=form_id,
            fields_filled=fields_filled_count,
            total_fields=total_fields_count,
            submit_triggered=submit_triggered,
            submit_method_used=submit_method,
            request_generated=request_generated,
            new_requests_count=new_requests_count,
            validation_error=validation_error,
            application_processed=app_processed,
            response_status=response_status,
            navigated=navigated,
            status=status,
        )

