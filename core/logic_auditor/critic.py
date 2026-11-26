"""
core/logic_auditor/critic.py

Cognitive Response Critic
=========================
AI-Native differential evaluation engine for raw HTTP transactions.
Evaluates (baseline_request, baseline_response, probe_request, probe_response)
to distinguish genuine backend execution side-effects (e.g. database syntax errors,
unhandled parser exceptions, calculated arithmetic, file leaks, privilege escalation)
from harmless user-input reflection in HTML.

Complies strictly with AGENTS.md and the Engineering Constitution:
- Zero hardcoded regex error dictionaries
- Zero closed vulnerability taxonomies
- Reasons over raw wire reality
"""

import json
import logging
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.critic")


def _normalize_wire_text(text: str) -> str:
    """Normalizes wire text for whitespace/JSON-spacing-tolerant substring grounding."""
    if not text:
        return ""
    collapsed = re.sub(r"\s+", " ", text).strip().lower()
    return collapsed


def _compact_json_spacing(text: str) -> str:
    """Strips optional whitespace around JSON delimiters so compact/pretty JSON match uniformly."""
    if not text:
        return ""
    return re.sub(r"\s*([:,{}\[\]])\s*", r"\1", text.strip().lower())


def verify_execution_proof_grounded(
    exec_proof: str,
    probe_body: str,
    probe_headers: Optional[Dict[str, Any]] = None,
    baseline_body: str = "",
    baseline_headers: Optional[Dict[str, Any]] = None,
    allow_baseline_overlap: bool = False,
) -> Tuple[bool, str]:
    """
    Verifies that an LLM-quoted execution_proof is grounded in the raw probe wire response
    (body or headers) while normalizing benign JSON spacing, wrapper prefixes, and multi-snippet
    joins, and rejecting artifacts already present in the benign baseline.
    """
    raw_proof = (exec_proof or "").strip()
    if not raw_proof:
        return False, "Empty execution proof."

    # Strip common descriptive prefixes added by LLMs before a quoted wire snippet
    cleaned = re.sub(
        r"^(?:probe\s+body|response\s+body|wire\s+response|probe\s+response|evidence)\s*:\s*",
        "",
        raw_proof,
        flags=re.IGNORECASE,
    ).strip()

    # Split multi-fragment proof clauses joined by 'with', 'and', '|', or '...'
    raw_fragments = [
        f.strip().strip("\"'")
        for f in re.split(r'\s+(?:with|and)\s+(?=["\'])|\s+\|\s+|\s+\.\.\.\s+', cleaned)
        if f and f.strip().strip("\"'")
    ]
    if not raw_fragments:
        raw_fragments = [cleaned.strip("\"'")]

    fragments = [f for f in raw_fragments if len(f) >= 4] or [cleaned.strip("\"'")]

    probe_hdr_str = str(probe_headers or "")
    probe_norm = _normalize_wire_text(f"{probe_body}\n{probe_hdr_str}")
    probe_compact = _compact_json_spacing(f"{probe_body}\n{probe_hdr_str}")

    base_hdr_str = str(baseline_headers or "")
    base_norm = _normalize_wire_text(f"{baseline_body}\n{base_hdr_str}")
    base_compact = _compact_json_spacing(f"{baseline_body}\n{base_hdr_str}")

    for frag in fragments:
        frag_norm = _normalize_wire_text(frag)
        frag_compact = _compact_json_spacing(frag)
        in_probe = bool(
            (frag_norm and frag_norm in probe_norm)
            or (frag_compact and frag_compact in probe_compact)
        )
        if not in_probe:
            return False, f"Fragment '{frag[:60]}' absent from wire response."

    if not allow_baseline_overlap and (base_norm or base_compact):
        all_in_baseline = all(
            (_normalize_wire_text(f) in base_norm) or (_compact_json_spacing(f) in base_compact)
            for f in fragments
        )
        if all_in_baseline:
            return False, "Execution proof already present in baseline response."

    return True, "Grounded in probe wire response."


@dataclass
class CriticJudgment:
    """Structured evaluation returned by the Cognitive Response Critic."""
    is_vulnerable: bool
    confidence: float
    is_raw_reflection: bool
    execution_proof: str
    reasoning: str


class CognitiveResponseCritic:
    """
    Evaluates HTTP responses against baselines and hypothesis intent
    using AI reasoning over raw text diffs.
    """

    CRITIC_PROMPT_TEMPLATE = """You are an expert autonomous security auditor evaluating whether an HTTP attack probe caused a genuine security vulnerability, unauthorized state transition, or backend execution, versus a harmless input reflection.

<BASELINE_TRANSACTION>
<METHOD>{base_method}</METHOD>
<URL>{base_url}</URL>
<STATUS>{base_status}</STATUS>
<HEADERS>
{base_headers}
</HEADERS>
<BODY_SAMPLE>
{base_body}
</BODY_SAMPLE>
</BASELINE_TRANSACTION>

<ATTACK_PROBE_TRANSACTION>
<METHOD>{probe_method}</METHOD>
<URL>{probe_url}</URL>
<TARGET_PARAMETER>{target_param}</TARGET_PARAMETER>
<INJECTED_PAYLOAD>{injected_payload}</INJECTED_PAYLOAD>
<STATUS>{probe_status}</STATUS>
<HEADERS>
{probe_headers}
</HEADERS>
<BODY_SAMPLE>
{probe_body}
</BODY_SAMPLE>
</ATTACK_PROBE_TRANSACTION>

<HYPOTHESIS_INTENT>
<VULNERABILITY_CLASS>{vulnerability_family}</VULNERABILITY_CLASS>
<EXPECTED_EXECUTION_ARTIFACT>{expected_artifact}</EXPECTED_EXECUTION_ARTIFACT>
</HYPOTHESIS_INTENT>

=== THE 7-QUESTION VERIFICATION GATE (Mandatory Falsification) ===
Before asserting 'is_vulnerable: true', strictly apply the 7-Question Gate:
1. REPRODUCIBLE HTTP EXECUTION: Can an attacker execute this step-by-step with real, concrete HTTP parameters (no theoretical preconditions)?
2. PRIVILEGE & ACCESS INTEGRITY: Does this action violate trust boundaries? (An admin performing admin actions is NOT a flaw; a non-privileged user or anonymous caller performing privileged mutations IS).
3. DIFFERENTIAL WIRE EFFECT: Does the probe response exhibit measurable divergence from the baseline (status code shift, quantitative length delta, diagnostic stack trace, or state change) rather than typical dynamic timestamps/session tokens?
4. ACTIVE EXECUTION SINK VS HARMLESS REFLECTION: Is the payload actively interpreted by a backend sink (database engine, template evaluator, shell parser, deserializer, browser script execution context) rather than harmlessly echoed back in a read-only string/error message without execution?
5. INDEPENDENT PROOF ARTIFACT: Can you quote a concrete execution artifact from the response (database error dialect, system identifier, leaked secret, or differential state confirmation)? If the response is simply a generic 200 OK or 400 Bad Request with no leaked data or state mutation, it is NOT vulnerable.
6. THE LAYER-ORDERING TRAP: A validation error (HTTP 400 'field required' or 'invalid format') does NOT prove an authentication bypass! Many web stacks evaluate body schemas before auth middleware. Only classify auth bypass if protected resources or state mutations are achieved.
7. HARMLESS REFLECTION GUARD: If the parameter is merely echoed back passively inside an error message (e.g. 'Invalid query: <payload>') or read-only display form WITHOUT backend execution, state change, or contextual escape, classify is_raw_reflection as TRUE and is_vulnerable as FALSE.

Output strict JSON with these exact fields:
{{
  "is_vulnerable": true/false,
  "confidence": 0.0 to 1.0,
  "is_raw_reflection": true/false,
  "execution_proof": "verbatim substring copied directly from probe body/headers without wrapper labels or paraphrasing",
  "reasoning": "technical explanation of why this constitutes a real flaw or harmless reflection based on the 7-Question Gate"
}}
"""


    def __init__(self, llm_client: Any = None):
        self.llm_client = llm_client

    async def evaluate(
        self,
        base_req: Dict[str, Any],
        base_resp: Dict[str, Any],
        probe_req: Dict[str, Any],
        probe_resp: Dict[str, Any],
        target_param: str,
        injected_payload: str,
        vulnerability_family: str,
        expected_artifact: Optional[str] = None,
    ) -> CriticJudgment:
        """
        Asynchronously evaluate baseline vs probe transactions via the Cognitive Critic.
        """
        base_body = str(base_resp.get("body") or base_resp.get("body_sample") or "")
        probe_body = str(probe_resp.get("body") or probe_resp.get("body_sample") or "")
        raw_b_status = base_resp.get("status") if base_resp.get("status") is not None else base_resp.get("status_code")
        base_status = raw_b_status if raw_b_status is not None else 200
        raw_p_status = probe_resp.get("status") if probe_resp.get("status") is not None else probe_resp.get("status_code")
        probe_status = raw_p_status if raw_p_status is not None else 200

        # Invariant: If probe failed at network/transport level (HTTP 0) or connection refused, reject immediately (Flaw #1)
        if probe_status == 0 or probe_resp.get("error"):
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.99,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="Network connection failed or destination host unreachable (HTTP 0). Cannot verify vulnerability.",
            )

        # Fast pre-check: If identical response bodies and status, no differential
        if probe_body == base_body and probe_status == base_status:
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.99,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="Probe response is byte-for-byte identical to baseline transaction.",
            )

        # Check for naive reflection: if payload is in probe_body but not baseline, and nothing else changed
        clean_probe = probe_body.replace(injected_payload, "")
        probe_ct = str((probe_resp.get("headers") or {}).get("content-type") or "").lower()
        is_executable_markup = (
            any(m in probe_ct for m in ("text/html", "image/svg+xml", "application/xhtml+xml"))
            or probe_body.strip().lower().startswith(("<!doctype html", "<html", "<head", "<body"))
        )
        if clean_probe == base_body and not is_executable_markup:
            # Pure reflection in non-markup protocol response with zero backend divergence
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.95,
                is_raw_reflection=True,
                execution_proof="",
                reasoning=f"Injected payload '{injected_payload}' is reflected verbatim in a non-markup response with zero backend execution side-effects.",
            )

        # If LLM client is available, perform cognitive inference
        if self.llm_client:
            try:
                base_hdrs_str = "\n".join(f"  {k}: {v}" for k, v in (base_req.get("headers") or {}).items())
                probe_hdrs_str = "\n".join(f"  {k}: {v}" for k, v in (probe_resp.get("headers") or {}).items())

                # Extract divergent window if difference occurs deeper in response
                divergent_focus = ""
                if base_body != probe_body:
                    diff_idx = 0
                    min_len = min(len(base_body), len(probe_body))
                    while diff_idx < min_len and base_body[diff_idx] == probe_body[diff_idx]:
                        diff_idx += 1
                    if diff_idx > 4000:
                        start_w = max(0, diff_idx - 150)
                        end_w = min(len(probe_body), diff_idx + 2000)
                        divergent_focus = f"\n\n[DIVERGENT CONTENT REGION AROUND CHAR {diff_idx}]:\n{probe_body[start_w:end_w]}"

                prompt = self.CRITIC_PROMPT_TEMPLATE.format(
                    base_method=base_req.get("method", "GET"),
                    base_url=base_req.get("url", ""),
                    base_status=base_status,
                    base_headers=base_hdrs_str[:600],
                    base_body=base_body[:4000],
                    probe_method=probe_req.get("method", "GET"),
                    probe_url=probe_req.get("url", ""),
                    target_param=target_param,
                    injected_payload=injected_payload,
                    probe_status=probe_status,
                    probe_headers=probe_hdrs_str[:600],
                    probe_body=(probe_body[:6000] + divergent_focus),
                    vulnerability_family=vulnerability_family,
                    expected_artifact=expected_artifact or "None specified",
                )

                raw_resp = ""
                if hasattr(self.llm_client, "get_response"):
                    raw_resp = await self.llm_client.get_response(prompt)
                elif hasattr(self.llm_client, "generate"):
                    res = self.llm_client.generate(prompt)
                    raw_resp = await res if hasattr(res, "__await__") else res

                # Model-Agnostic Response Extraction: Support ChatResponse, string, dict, or choice objects
                raw_text = ""
                if hasattr(raw_resp, "text") and raw_resp.text:
                    raw_text = raw_resp.text
                elif hasattr(raw_resp, "content") and raw_resp.content:
                    raw_text = raw_resp.content if isinstance(raw_resp.content, str) else str(raw_resp.content)
                elif isinstance(raw_resp, str):
                    raw_text = raw_resp
                elif hasattr(raw_resp, "choices") and raw_resp.choices:
                    choice = raw_resp.choices[0]
                    raw_text = choice.message.content if hasattr(choice, "message") and hasattr(choice.message, "content") else str(choice)
                else:
                    raw_text = str(raw_resp) if raw_resp else ""

                if raw_text:
                    # Strip reasoning blocks (e.g. <think>...</think>) from reasoning models
                    cleaned = re.sub(r"(?s)<think>.*?</think>", "", raw_text).strip()
                    cleaned = re.sub(r"(?s)<thinking>.*?</thinking>", "", cleaned).strip()

                    # Robust JSON extraction: Handle markdown code fences or outermost JSON braces
                    clean_json = cleaned
                    if "```json" in clean_json:
                        clean_json = clean_json.split("```json", 1)[1].split("```", 1)[0].strip()
                    elif "```" in clean_json:
                        clean_json = clean_json.split("```", 1)[1].split("```", 1)[0].strip()
                    else:
                        start_idx = clean_json.find("{")
                        end_idx = clean_json.rfind("}")
                        if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                            clean_json = clean_json[start_idx:end_idx + 1].strip()
                        elif start_idx != -1:
                            clean_json = clean_json[start_idx:].strip()

                    data = None
                    try:
                        data = json.loads(clean_json)
                    except Exception:
                        try:
                            from json_repair import repair_json
                            repaired = repair_json(clean_json, return_objects=True)
                            if isinstance(repaired, dict):
                                data = repaired
                        except Exception:
                            pass

                    if not isinstance(data, dict):
                        # Regex extraction fallback for truncated LLM responses (e.g. token limits or unclosed strings)
                        vuln_m = re.search(r'"is_vulnerable"\s*:\s*(true|false)', clean_json, re.IGNORECASE)
                        if vuln_m:
                            is_vuln_val = vuln_m.group(1).lower() == "true"
                            conf_m = re.search(r'"confidence"\s*:\s*([0-9]*\.?[0-9]+)', clean_json)
                            refl_m = re.search(r'"is_raw_reflection"\s*:\s*(true|false)', clean_json, re.IGNORECASE)
                            proof_m = re.search(r'"execution_proof"\s*:\s*"([^"]*)', clean_json)
                            reason_m = re.search(r'"reasoning"\s*:\s*"([^"]*)', clean_json)
                            data = {
                                "is_vulnerable": is_vuln_val,
                                "confidence": float(conf_m.group(1)) if conf_m else 0.5,
                                "is_raw_reflection": refl_m.group(1).lower() == "true" if refl_m else False,
                                "execution_proof": proof_m.group(1).strip() if proof_m else "",
                                "reasoning": reason_m.group(1).strip() if reason_m else "Extracted from partial LLM response.",
                            }
                        else:
                            raise ValueError("Unparseable LLM critic response")

                    if "is_vulnerable" not in data and "candidate_hypotheses" in data:
                        raise ValueError("Mock LLM returned hypothesis response instead of critic evaluation")

                    is_vuln = bool(data.get("is_vulnerable", False))
                    exec_proof = str(data.get("execution_proof", "")).strip()
                    confidence = float(data.get("confidence", 0.5))
                    is_raw_refl = bool(data.get("is_raw_reflection", False))
                    reasoning = str(data.get("reasoning", ""))

                    # Mandatory Observable Evidence Verification Gate (AGENTS.md Section 9 & 7-Question Gate):
                    # An LLM assertion alone is NOT proof of vulnerability. Observable execution proof must be grounded in the wire response.
                    if is_vuln and not is_raw_refl:
                        probe_lower = probe_body.lower()
                        v_fam_lower = (vulnerability_family or "").lower()
                        allow_base = any(k in v_fam_lower for k in ("diff", "differential", "boolean", "bola", "idor"))

                        # 1 & 2. Execution Proof Grounding & Baseline Absence (format/JSON-spacing tolerant)
                        grounded_ok, ground_reason = verify_execution_proof_grounded(
                            exec_proof=exec_proof,
                            probe_body=probe_body,
                            probe_headers=probe_resp.get("headers") or {},
                            baseline_body=base_body,
                            baseline_headers=base_resp.get("headers") or {},
                            allow_baseline_overlap=allow_base,
                        )
                        if not grounded_ok:
                            logger.warning(
                                f"[CognitiveResponseCritic 🛡️ Evidence Gate] LLM asserted vulnerability on '{target_param}' with "
                                f"execution_proof '{exec_proof[:60]}' failed grounding ({ground_reason}). Suppressing ungrounded assertion."
                            )
                            return self._evaluate_differential_fallback(
                                base_resp=base_resp, probe_resp=probe_resp, injected_payload=injected_payload,
                                vulnerability_family=vulnerability_family, expected_artifact=expected_artifact,
                                base_req=base_req, probe_req=probe_req,
                            )

                        # 3. Dynamic Canary Echo Oracle: Verify hypothesis-declared expected artifact or dynamic canary token
                        if expected_artifact and str(expected_artifact).strip():
                            exp_art_clean = str(expected_artifact).strip().lower()
                            if exp_art_clean not in probe_lower:
                                logger.warning(
                                    f"[CognitiveResponseCritic 🛡️ Evidence Gate] Hypothesis-declared expected artifact '{expected_artifact}' "
                                    f"absent from probe response body for '{target_param}'. Suppressing ungrounded assertion."
                                )
                                return self._evaluate_differential_fallback(
                                    base_resp=base_resp, probe_resp=probe_resp, injected_payload=injected_payload,
                                    vulnerability_family=vulnerability_family, expected_artifact=expected_artifact,
                                    base_req=base_req, probe_req=probe_req,
                                )

                    return CriticJudgment(
                        is_vulnerable=is_vuln,
                        confidence=confidence,
                        is_raw_reflection=is_raw_refl,
                        execution_proof=exec_proof,
                        reasoning=reasoning,
                    )
            except Exception as e:
                logger.debug(f"[CognitiveResponseCritic] LLM evaluation notice ({e}); using differential fallback")

        return self._evaluate_differential_fallback(
            base_resp=base_resp,
            probe_resp=probe_resp,
            injected_payload=injected_payload,
            vulnerability_family=vulnerability_family,
            expected_artifact=expected_artifact,
            base_req=base_req,
            probe_req=probe_req,
        )

    @staticmethod
    def _normalize_body_for_jitter(body: str) -> str:
        """
        Strips benign dynamic noise from response bodies:
        - Timestamps (ISO dates, timestamps, GMT strings)
        - UUIDs and hex hashes (anti-replay nonces, cachebusters)
        - Dynamic CSRF tokens
        """
        if not body:
            return ""
        # Strip UUIDs
        text = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "UUID_NORMALIZED", body)
        # Strip ISO-8601 timestamps
        text = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?", "TIME_NORMALIZED", text)
        # Strip standard HTTP date format
        text = re.sub(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT", "HTTP_DATE_NORMALIZED", text)
        # Strip long hex tokens (often CSRF / session nonces)
        text = re.sub(r"\b[0-9a-fA-F]{32,64}\b", "HEX_TOKEN_NORMALIZED", text)
        return text

    def _evaluate_differential_fallback(
        self,
        base_resp: Dict[str, Any],
        probe_resp: Dict[str, Any],
        injected_payload: str,
        vulnerability_family: str,
        expected_artifact: Optional[str] = None,
        base_req: Optional[Dict[str, Any]] = None,
        probe_req: Optional[Dict[str, Any]] = None,
    ) -> CriticJudgment:
        base_body = str(base_resp.get("body") or base_resp.get("body_sample") or "")
        probe_body = str(probe_resp.get("body") or probe_resp.get("body_sample") or "")
        raw_b_status = base_resp.get("status") if base_resp.get("status") is not None else base_resp.get("status_code")
        base_status = raw_b_status if raw_b_status is not None else 200
        raw_p_status = probe_resp.get("status") if probe_resp.get("status") is not None else probe_resp.get("status_code")
        probe_status = raw_p_status if raw_p_status is not None else 200

        # Invariant: If probe failed at network/transport level (HTTP 0) or connection refused, reject immediately (Flaw #1)
        if probe_status == 0 or probe_resp.get("error"):
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.99,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="Network connection failed or destination host unreachable (HTTP 0). Cannot verify vulnerability.",
            )

        # Fast pre-check: If identical response bodies and status, no differential
        if probe_body == base_body and probe_status == base_status:
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.99,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="No differential between baseline and probe.",
            )

        # Normalize bodies to filter out dynamic timestamp/nonce jitter
        norm_base = self._normalize_body_for_jitter(base_body)
        norm_probe = self._normalize_body_for_jitter(probe_body)

        # Check if normalized response is identical (proves differential was merely timestamp/nonce jitter)
        if norm_base == norm_probe and probe_status == base_status:
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.95,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="Divergence between baseline and probe is solely attributable to dynamic timestamp, CSRF token, or nonce jitter.",
            )

        # Check if expected artifact exists in probe body and was absent from baseline
        clean_exp = (expected_artifact or "").strip()
        clean_lower = clean_exp.lower()
        GENERIC_ORACLE_PHRASES = (
            "none specified", "ok", "success", "200", "valid",
            "http 200 ok with a valid response body", "valid response"
        )
        REJECTION_PHRASES = (
            "not correct", "try again", "incorrect", "denied",
            "failed", "unsuccessful", "solution is not correct", "please try again", "access denied"
        )
        is_rejection_text = any(rp in clean_lower for rp in REJECTION_PHRASES)
        is_generic_phrase = clean_lower in GENERIC_ORACLE_PHRASES or any(f" {gp} " in f" {clean_lower} " for gp in GENERIC_ORACLE_PHRASES)
        # Status Code Oracle (AGENTS.md Section 4.6 & VerificationOracleType.STATUS_EQUALS)
        if clean_exp.isdigit() and int(clean_exp) == probe_status and int(clean_exp) != base_status:
            exp_code = int(clean_exp)
            # Layer-Ordering Trap Guard: Status shifts to 400, 404, 405, 422, or 500 without concrete error artifacts
            # represent standard gateway/parser rejections, NOT confirmed security vulnerabilities.
            if exp_code in (400, 404, 405, 422, 500):
                return CriticJudgment(
                    is_vulnerable=False,
                    confidence=0.85,
                    is_raw_reflection=False,
                    reasoning=f"Status shift to HTTP {probe_status} is a client/gateway syntax rejection (Layer-Ordering Trap check: parser rejection is not an authorization or logic breach).",
                )
            return CriticJudgment(
                is_vulnerable=True,
                confidence=0.88,
                is_raw_reflection=False,
                execution_proof=f"HTTP Status {probe_status} (shifted from baseline HTTP {base_status})",
                reasoning=f"Probe successfully induced target status code HTTP {probe_status} from baseline HTTP {base_status}.",
            )

        exp_words = [w for w in clean_lower.split() if len(w) >= 3]
        has_regex_match = False
        if clean_exp and not is_generic_phrase:
            try:
                has_regex_match = bool(re.search(clean_exp, probe_body, re.IGNORECASE))
                if has_regex_match and re.search(clean_exp, base_body, re.IGNORECASE):
                    has_regex_match = False
            except Exception:
                has_regex_match = False

        has_expected = bool(
            clean_exp
            and not is_generic_phrase
            and (
                clean_lower in probe_body.lower()
                or (exp_words and all(w in probe_body.lower() for w in exp_words))
                or has_regex_match
            )
            and not (
                clean_lower in base_body.lower()
                or (exp_words and all(w in base_body.lower() for w in exp_words))
            )
        )

        resp_headers = {str(k).lower(): str(v) for k, v in (probe_resp.get("headers") or {}).items()}
        loc_header = str(resp_headers.get("location") or "").strip()
        is_3xx = probe_status in (301, 302, 303, 307, 308)

        # Protocol Inversion Oracle: Reflective Origin with credentialed access (RFC 6454 / W3C CORS)
        acao = resp_headers.get("access-control-allow-origin", "").strip()
        acac = resp_headers.get("access-control-allow-credentials", "").lower().strip()
        req_headers = {str(k).lower(): str(v) for k, v in (probe_req.get("headers") or {}).items()} if isinstance(probe_req, dict) else {}
        sent_origin = req_headers.get("origin", "").strip()
        target_netloc = urllib.parse.urlparse(probe_req.get("url") or "").netloc.lower() if isinstance(probe_req, dict) else ""
        is_untrusted_sent_origin = bool(
            sent_origin and target_netloc and not urllib.parse.urlparse(sent_origin).netloc.lower().endswith(target_netloc)
        )
        if acao and (
            (is_untrusted_sent_origin and (acao == sent_origin or acao == "*") and acac == "true")
            or (is_untrusted_sent_origin and acao == sent_origin)
        ):
            return CriticJudgment(
                is_vulnerable=True,
                confidence=0.95,
                is_raw_reflection=False,
                execution_proof=f"Insecure CORS policy confirmed: Access-Control-Allow-Origin: {acao}",
                reasoning=f"Untrusted external origin reflected with credentialed access permitted ({acao}).",
            )

        # Open Redirect Protocol Oracle: Requires actual HTTP 3xx redirection to untrusted origin
        has_client_redir = any(k in probe_body.lower() for k in ("http-equiv=\"refresh\"", "http-equiv='refresh'", "window.location"))
        payload_domain = ""
        is_url_payload = (
            (str(injected_payload).strip().lower().startswith(("http://", "https://", "//")) or bool(loc_header))
            and not any(c in str(injected_payload) for c in ("<", ">", "{", "}", ";", "(", ")"))
        )
        if is_url_payload:
            try:
                payload_domain = urllib.parse.urlparse(injected_payload if "://" in str(injected_payload) else f"http://{injected_payload}").netloc.lower()
            except Exception:
                pass
        if payload_domain and (payload_domain in clean_lower or payload_domain in loc_header.lower()):
            redirects_to_payload = bool(
                payload_domain in loc_header.lower()
                or (has_client_redir and payload_domain in probe_body.lower())
            )
            if (is_3xx and redirects_to_payload) or (has_client_redir and redirects_to_payload):
                return CriticJudgment(
                    is_vulnerable=True,
                    confidence=0.95,
                    is_raw_reflection=False,
                    execution_proof=f"Location header redirected to '{loc_header or injected_payload}'",
                    reasoning=f"Open redirect verified: Server issued HTTP {probe_status} redirection to external destination '{loc_header}'.",
                )
            else:
                return CriticJudgment(
                    is_vulnerable=False,
                    confidence=0.95,
                    is_raw_reflection=False,
                    execution_proof="",
                    reasoning=f"Open redirect requires an active HTTP 3xx redirection or client-side redirect to the injected external domain. Status {probe_status} with error or missing redirect proves destination was rejected/blocked (7-Question Gate Rule 5).",
                )

        if has_expected:
            content_type = resp_headers.get("content-type", "").lower()
            is_html_markup = (
                any(h in content_type for h in ("text/html", "application/xhtml+xml", "image/svg+xml"))
                or probe_body.strip().lower().startswith(("<!doctype html", "<html", "<head", "<body"))
            )
            is_echo_of_payload = bool(
                expected_artifact
                and (
                    clean_lower in str(injected_payload).lower()
                    or str(injected_payload).lower() in clean_lower
                )
            )
            # Evaluate execution sink vs harmless reflection neutrally (7-Question Gate Rules 4 & 7)
            has_executable_markup = bool(
                re.search(r"<\s*[a-zA-Z][a-zA-Z0-9_-]*\b", str(injected_payload), re.IGNORECASE)
                or re.search(r"\bon\w+\s*=", str(injected_payload), re.IGNORECASE)
                or re.search(r"javascript:\s*\w+", str(injected_payload), re.IGNORECASE)
                or re.search(r"\b(?:alert|confirm|prompt)\s*\(", str(injected_payload), re.IGNORECASE)
            )

            # Reject static XML exception report DOCTYPE declarations as XXE execution
            if expected_artifact and expected_artifact.upper() in ("DOCTYPE", "<!DOCTYPE"):
                if "exception" in probe_body.lower() or "error" in probe_body.lower():
                    return CriticJudgment(
                        is_vulnerable=False,
                        confidence=0.95,
                        is_raw_reflection=False,
                        execution_proof="",
                        reasoning="Static XML DTD or DOCTYPE declaration in service exception report does not prove XXE entity expansion (7-Question Gate Rule 5).",
                    )

            # If the artifact is an echo of the injected payload:
            if is_echo_of_payload:
                if has_executable_markup and is_html_markup:
                    return CriticJudgment(
                        is_vulnerable=True,
                        confidence=0.95,
                        is_raw_reflection=False,
                        execution_proof=expected_artifact,
                        reasoning="Unencoded execution payload reflected in browser markup execution context (HTML/DOM).",
                    )
                # In structured JSON API bodies, mutating a state property (e.g. role: user -> role: admin)
                # or receiving an updated entity containing the mutated value confirms property assignment
                is_json_state_mutation = (
                    "json" in str((probe_resp.get("headers") or {}).get("content-type") or "").lower()
                    or (probe_body.strip().startswith(("{", "[")) and norm_base.strip().startswith(("{", "[")))
                ) and any(k in (vulnerability_family or "").lower() for k in ("mass_assignment", "property_tamper", "privilege_tamper", "state_mutation"))
                if is_json_state_mutation and norm_probe != norm_base and probe_status in (200, 201):
                    return CriticJudgment(
                        is_vulnerable=True,
                        confidence=0.92,
                        is_raw_reflection=False,
                        execution_proof=f"Structured JSON body mutated attribute to '{clean_exp}' (baseline differed)",
                        reasoning=f"State mutation confirmed: server accepted and returned mutated property '{clean_exp}' in JSON response.",
                    )
                return CriticJudgment(
                    is_vulnerable=False,
                    confidence=0.92,
                    is_raw_reflection=True,
                    execution_proof="",
                    reasoning=f"Injected execution probe '{injected_payload}' is merely reflected in the response without backend execution side-effects (7-Question Gate Rule 4 & 7).",
                )

            # 7-Question Gate Rule 5 & 6: HTTP 4xx client errors representing input validation rejections
            if probe_status in (400, 401, 403, 404, 405, 406, 422):
                if is_echo_of_payload and has_executable_markup and is_html_markup:
                    return CriticJudgment(
                        is_vulnerable=True,
                        confidence=0.90,
                        is_raw_reflection=False,
                        execution_proof=clean_exp,
                        reasoning=f"Unencoded execution payload reflected in HTTP {probe_status} error page markup context.",
                    )
                return CriticJudgment(
                    is_vulnerable=False,
                    confidence=0.95,
                    is_raw_reflection=False,
                    execution_proof="",
                    reasoning=f"HTTP {probe_status} response confirms application rejected the input or route does not exist (7-Question Gate Rule 5 & 6).",
                )

            # HTTP 5xx Server Error Disambiguation (AGENTS.md Section 4.3 & 9.2):
            # An unhandled 500 crash or schema binding exception does NOT prove mass assignment, privilege escalation, or BOLA.
            # HTTP 500 is only acceptable proof if the vulnerability is explicit SQL syntax error or command execution output.
            v_check = (vulnerability_family or "").lower()
            if probe_status >= 500:
                is_crash_only = any(k in v_check for k in ("mass_assignment", "privilege_escalation", "bola", "idor", "auth", "business_logic", "csrf"))
                if is_crash_only:
                    return CriticJudgment(
                        is_vulnerable=False,
                        confidence=0.95,
                        is_raw_reflection=False,
                        execution_proof="",
                        reasoning=f"HTTP {probe_status} Internal Server Error represents an unhandled application exception or schema crash, not a proven authorization or mass assignment bypass (AGENTS.md Section 4.3 & 9.2).",
                    )

            # If the independent artifact was NOT present in baseline and NOT present in payload, it confirms genuine execution proof
            return CriticJudgment(
                is_vulnerable=True,
                confidence=0.90,
                is_raw_reflection=False,
                execution_proof=clean_exp or expected_artifact,
                reasoning="Expected independent execution artifact confirmed in probe response absent from baseline (7-Question Gate Rule 5).",
            )

        # 7-Question Gate Rule 5: Generic HTTP 500 status crash is NOT proof of vulnerability
        if probe_status >= 500 and not clean_exp:
            return CriticJudgment(
                is_vulnerable=False,
                confidence=0.95,
                is_raw_reflection=False,
                execution_proof="",
                reasoning="HTTP 500 Internal Server Error represents an unhandled application exception or missing route crash, not a proven vulnerability (7-Question Gate Rule 5).",
            )

        # Generalized Differential Content & State Mutation Oracle (AGENTS.md Invariant 8: Oracle 1 & 4)
        v_norm = (vulnerability_family or "").lower().replace("-", "_").replace(" ", "_")
        len_delta = abs(len(norm_probe) - len(norm_base))
        if norm_probe != norm_base:
            # Status code shift (e.g. 403/401 unauthorized baseline vs 200 OK probe) -> Proven Auth / Injection Bypass
            if probe_status in (200, 201) and base_status in (400, 401, 403, 404):
                # AGENTS.md Section 4.6 & Verification Oracle Contracts: Client-side injections (XSS) cannot be verified via status shift alone
                is_client_side_only = any(k in v_norm for k in ("xss", "cross_site_scripting", "dom", "html_injection"))
                if not is_client_side_only:
                    return CriticJudgment(
                        is_vulnerable=True,
                        confidence=0.90,
                        is_raw_reflection=False,
                        execution_proof=f"Status code shift from HTTP {base_status} to HTTP {probe_status}",
                        reasoning=f"Restricted baseline status {base_status} successfully bypassed to accessible status {probe_status} with active payload.",
                    )

            clean_probe = norm_probe.replace(str(injected_payload), "")

            # 1. Expected Execution Artifact Confirmed
            if clean_exp and clean_exp in clean_probe and clean_exp not in norm_base:
                return CriticJudgment(
                    is_vulnerable=True,
                    confidence=0.85,
                    is_raw_reflection=False,
                    execution_proof=clean_exp,
                    reasoning=f"Expected execution artifact '{clean_exp}' confirmed in probe response absent from baseline (7-Question Gate Rule 5).",
                )

            # 2. Cross-Tenant Object Access Oracle (BOLA / IDOR):
            is_bola_idor = any(k in v_norm for k in ("bola", "idor", "broken_object_level_authorization", "access_control"))
            if is_bola_idor and probe_status in (200, 201) and base_status in (200, 201):
                req_url = str((probe_req.get("url") if probe_req else "") or (base_req.get("url") if base_req else "")).lower()

                # Filter non-tenant metadata, documentation, and static asset routes via MIME types & standard extensions (AGENTS.md Section 5.1 & 9.4)
                resp_ct = str(resp_headers.get("content-type") or "").lower()
                STATIC_MIME_TYPES = ("text/css", "application/javascript", "image/", "font/", "audio/", "video/")
                STATIC_METADATA_EXTS = (
                    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
                    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot",
                    "swagger", "openapi", "api-docs", "/v2/api-docs", "/v3/api-docs", "robots.txt",
                    "application-configuration"
                )
                if any(t in resp_ct for t in STATIC_MIME_TYPES) or any(ext in req_url for ext in STATIC_METADATA_EXTS):
                    return CriticJudgment(
                        is_vulnerable=False,
                        confidence=0.95,
                        is_raw_reflection=False,
                        execution_proof="",
                        reasoning="Endpoint represents public documentation metadata or static asset bundle. Multi-tenant BOLA/IDOR is inapplicable (AGENTS.md Section 9.4).",
                    )

                # Public endpoints without authenticated tenant context represent standard public lookups
                has_auth = bool(
                    (probe_req and any(k.lower() in ("authorization", "cookie", "x-auth-token") for k in probe_req.get("headers", {})))
                    or (base_req and any(k.lower() in ("authorization", "cookie", "x-auth-token") for k in base_req.get("headers", {})))
                )
                if not has_auth:
                    return CriticJudgment(
                        is_vulnerable=False,
                        confidence=0.90,
                        is_raw_reflection=False,
                        execution_proof="",
                        reasoning="Anonymous resource retrieval across distinct identifiers represents normal public catalog lookup, not cross-tenant BOLA/IDOR (7-Question Gate Rule 1 & 4).",
                    )

                # An empty collection or empty object (e.g. data: []) is NOT a cross-tenant data leak
                is_empty_collection = bool(
                    re.search(r'["\']data["\']\s*:\s*\[\s*\]', clean_probe)
                    or clean_probe.strip() in ('{"status":"success","data":[]}', '{"data":[]}', '[]', '{}')
                )
                if is_empty_collection:
                    return CriticJudgment(
                        is_vulnerable=False,
                        confidence=0.95,
                        is_raw_reflection=False,
                        execution_proof="",
                        reasoning="Empty collection returned for query identifier. No private tenant resource data disclosed.",
                    )

                # Without LLM semantic evaluation, never fall back to hardcoded English noun wordlists (AGENTS.md §3.2/§3.3)
                return CriticJudgment(
                    is_vulnerable=False,
                    confidence=0.35,
                    is_raw_reflection=False,
                    execution_proof="",
                    reasoning="LLM evaluation unavailable for cross-tenant BOLA differential; marked inconclusive without heuristic keyword matching.",
                )

            # 3. Contrastive Control Differential (Oracle 1: Boolean / Order-By Differential):
            # A secondary payload was executed (e.g. ASC vs DESC or TRUE vs FALSE) producing distinct query results
            has_contrastive_control = False
            if base_req and probe_req:
                has_contrastive_control = bool(base_req.get("url") != probe_req.get("url") or base_req.get("data") != probe_req.get("data"))

            is_diff_vuln = any(k in v_norm for k in ("boolean", "differential", "order_by", "sql_injection", "sqli"))
            if has_contrastive_control and is_diff_vuln and probe_status in (200, 201) and base_status in (200, 201):
                import difflib
                matcher = difflib.SequenceMatcher(None, clean_probe, norm_base, autojunk=False)
                if matcher.ratio() < 0.95:
                    return CriticJudgment(
                        is_vulnerable=True,
                        confidence=0.85,
                        is_raw_reflection=False,
                        execution_proof=f"Contrastive differential divergence verified: Structure shift (similarity={matcher.ratio():.2f}, len_delta={len_delta})",
                        reasoning=f"Contrasting boolean/order-by probes produced divergent response structures (similarity={matcher.ratio():.2f}).",
                    )

        return CriticJudgment(
            is_vulnerable=False,
            confidence=0.70,
            is_raw_reflection=False,
            execution_proof="",
            reasoning="No significant differential behavior or backend execution detected.",
        )

    def evaluate_sync(
        self,
        base_req: Dict[str, Any],
        base_resp: Dict[str, Any],
        probe_req: Dict[str, Any],
        probe_resp: Dict[str, Any],
        target_param: str,
        injected_payload: str,
        vulnerability_family: str,
        expected_artifact: Optional[str] = None,
    ) -> CriticJudgment:
        """Synchronous adapter; async callers must await evaluate directly."""
        import asyncio
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(
                self.evaluate(
                    base_req, base_resp, probe_req, probe_resp,
                    target_param, injected_payload, vulnerability_family, expected_artifact
                )
            )
        raise RuntimeError(
            "evaluate_sync cannot run inside an event loop; await evaluate instead"
        )
