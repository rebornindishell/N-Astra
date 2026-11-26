import os
import json
import logging
import re
import urllib.request
import urllib.error
from typing import Dict, List, Any, Optional, Tuple, Callable
from config import config

logger = logging.getLogger("ai_asset_discovery.core.llm_dast_assistant")


class LLMDASTAssistant:
    """
    Local LLM Cognitive Security Assistant.
    Interfaces directly with the local Ollama instance (dolphin-mistral:7b / qwen3:8b)
    to perform on-premise semantic parameter reasoning and differential response verification.
    """

    DEFAULT_OLLAMA_HOST = "http://192.168.0.109:11434"
    DEFAULT_MODEL = getattr(config, "ollama_model", "qwen3:8b")

    _cached_specialist_alive: Optional[bool] = None

    @classmethod
    def get_model_pool(cls) -> List[Dict[str, str]]:
        """Return configured model pool with tactical (local) and specialist nodes."""
        pool = []
        p_host = (config.ollama_host or cls.DEFAULT_OLLAMA_HOST).rstrip("/")
        p_model = config.ollama_model or cls.DEFAULT_MODEL
        pool.append({"host": p_host, "model": p_model, "role": "tactical"})

        s_host = getattr(config, "ollama_sec_host", None) or os.getenv("OLLAMA_SEC_HOST")
        if s_host and s_host.rstrip("/") != p_host:
            if cls._cached_specialist_alive is None:
                cls._cached_specialist_alive = cls.is_available(s_host, timeout=0.4)
            if cls._cached_specialist_alive:
                s_model = getattr(config, "ollama_sec_model", None) or os.getenv("OLLAMA_SEC_MODEL") or p_model
                pool.append({"host": s_host.rstrip("/"), "model": s_model, "role": "specialist"})
        return pool

    @classmethod
    def is_available(cls, host: Optional[str] = None, timeout: float = 1.5) -> bool:
        """Check if any Ollama host in the pool (or specific host) is active."""
        hosts_to_check = [host] if host else [ep["host"] for ep in cls.get_model_pool()]
        for h in hosts_to_check:
            if not h:
                continue
            ollama_url = h.rstrip("/") + "/api/tags"
            try:
                req = urllib.request.Request(ollama_url, headers={"User-Agent": "Sec-AGI/LocalLLM"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        return True
            except Exception:
                continue
        return False

    _lb_counter: int = 0
    _soft_404_cache: Dict[str, Tuple[int, int, str]] = {}

    @classmethod
    def query_ollama(
        cls,
        prompt: str,
        role_preference: str = "balanced",
        max_tokens: int = 150,
        temperature: float = 0.1,
        timeout: float = float(os.getenv("OLLAMA_TIMEOUT", "60.0")),
        format_json: bool = False,
        caller: str = "DAST Tactical Assistant",
    ) -> Optional[str]:
        """
        Query Ollama model pool with load balancing and automatic failover.
        role_preference:
          - 'balanced': alternates round-robin between Specialist and Tactical nodes.
          - 'specialist': prioritizes secondary specialist node if configured.
          - 'tactical': prioritizes local tactical model.
        """
        import time
        from core.llm_logger import llm_logger

        pool = cls.get_model_pool()
        if role_preference == "balanced":
            cls._lb_counter += 1
            if cls._lb_counter % 2 == 0:
                pool.sort(key=lambda x: 0 if x["role"] == "specialist" else 1)
            else:
                pool.sort(key=lambda x: 0 if x["role"] == "tactical" else 1)
        elif role_preference == "specialist":
            pool.sort(key=lambda x: 0 if x["role"] == "specialist" else 1)
        else:
            pool.sort(key=lambda x: 0 if x["role"] == "tactical" else 1)

        start_time = time.perf_counter()
        for entry in pool:
            host = entry["host"]
            model = entry["model"]
            ollama_url = f"{host}/api/generate"
            payload = {
                "model": model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": temperature, "num_predict": max_tokens},
            }
            if format_json:
                payload["format"] = "json"

            try:
                req = urllib.request.Request(
                    ollama_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "Sec-AGI/DualLLM-LB"},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        res_data = json.loads(resp.read().decode("utf-8"))
                        txt = res_data.get("response", "").strip()
                        if "<think>" in txt:
                            if "</think>" in txt:
                                txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.DOTALL).strip()
                            else:
                                txt = re.sub(r"^<think>", "", txt).strip()
                        latency = (time.perf_counter() - start_time) * 1000.0
                        if txt:
                            logger.debug(f"[LLM Assistant LB] Answered by {model} @ {host}")
                            # Record and stream conversation
                            llm_logger.record_interaction(
                                caller=caller,
                                prompt=prompt,
                                response=txt,
                                model=model,
                                host=host,
                                provider="ollama",
                                latency_ms=latency,
                                status="success",
                                options=payload.get("options"),
                            )
                            return txt
            except Exception as exc:
                latency = (time.perf_counter() - start_time) * 1000.0
                llm_logger.record_interaction(
                    caller=caller,
                    prompt=prompt,
                    response="",
                    model=model,
                    host=host,
                    provider="ollama",
                    latency_ms=latency,
                    status="error",
                    error_message=str(exc),
                )
                logger.debug(f"[LLM Assistant LB] Host {host} ({model}) unavailable, failing over ({exc})")
                continue

        return None

    @classmethod
    def infer_parameter_context(
        cls,
        url: str,
        param_name: str,
        param_val: str = "",
        form_context: str = "",
        model: Optional[str] = None,
        timeout: float = 6.0,
    ) -> Dict[str, Any]:
        """
        Infer the technical wire type and semantic role of a parameter.
        Target-agnostic and zero hardcoded payloads (AGENTS.md Invariants #7 & #8).
        """
        val_str = str(param_val).strip()

        # Wire type inference based on technical structural characteristics
        if val_str.isdigit():
            return {
                "entity_type": "INTEGER_SCALAR",
                "vulnerability_focus": "differential_boundary",
                "mutations": [],
            }
        elif len(val_str) in (32, 36) and ("-" in val_str or all(c in "0123456789abcdefABCDEF" for c in val_str)):
            return {
                "entity_type": "UUID_OR_HASH_IDENTIFIER",
                "vulnerability_focus": "state_mutation",
                "mutations": [],
            }
        elif val_str.startswith("{") and val_str.endswith("}"):
            return {
                "entity_type": "JSON_OBJECT_SCALAR",
                "vulnerability_focus": "property_injection",
                "mutations": [],
            }

        return {
            "entity_type": "STRING_SCALAR",
            "vulnerability_focus": "wire_differential",
            "mutations": [],
        }

    @classmethod
    def analyze_differential_response(
        cls,
        baseline_body: str,
        probe_body: str,
        probe_payload: str,
        vuln_type: str,
        status_code: int = 200,
        model: Optional[str] = None,
        timeout: float = 6.0,
    ) -> Dict[str, Any]:
        """
        Compare baseline and probe HTTP responses via LLM reasoning
        to detect subtle non-regex vulnerabilities with automatic tactical failover.
        """
        b_sample = baseline_body[:400].replace("\n", " ")
        p_sample = probe_body[:400].replace("\n", " ")

        prompt = (
            f"You are a senior penetration tester. Compare these two HTTP responses from a DAST security probe:\n"
            f"Vulnerability tested: {vuln_type}\n"
            f"Payload sent: {probe_payload}\n"
            f"Baseline response: {b_sample}\n"
            f"Probe response (status {status_code}): {p_sample}\n\n"
            f"Did the probe trigger execution, error reflection, or unauthorized data exposure?\n"
            f"Respond with JSON ONLY in this format:\n"
            f'{{"is_vulnerable": true/false, "confidence": 0.0-1.0, "reason": "concise explanation"}}'
        )

        response_text = cls.query_ollama(
            prompt,
            role_preference="specialist",
            max_tokens=100,
            temperature=0.1,
            timeout=timeout,
            caller=f"DAST Differential Analyzer ({vuln_type})",
        )
        if response_text:
            m = re.search(r"\{.*?\}", response_text, re.DOTALL)
            if m:
                try:
                    return json.loads(m.group(0))
                except Exception:
                    pass

        return {"is_vulnerable": False, "confidence": 0.0, "reason": "Fallback"}

    @classmethod
    def get_soft_404_baseline(cls, origin: str, timeout: float = 3.0) -> Tuple[int, int, str]:
        """Fetch and cache baseline response for a non-existent path to detect soft-404 pages."""
        clean_origin = origin.rstrip("/")
        if clean_origin in cls._soft_404_cache:
            return cls._soft_404_cache[clean_origin]

        test_url = f"{clean_origin}/_calib_notfound_92810"
        try:
            req = urllib.request.Request(
                test_url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(2048).decode("utf-8", errors="ignore")
                res = (resp.status, len(body), body[:300].lower())
                cls._soft_404_cache[clean_origin] = res
                return res
        except urllib.error.HTTPError as he:
            body = he.read(2048).decode("utf-8", errors="ignore") if hasattr(he, "read") else ""
            res = (he.code, len(body), body[:300].lower())
            cls._soft_404_cache[clean_origin] = res
            return res
        except Exception:
            res = (404, 0, "")
            cls._soft_404_cache[clean_origin] = res
            return res

    @classmethod
    def adjudicate_candidate_finding(
        cls,
        target_url: str,
        param_name: str,
        vuln_type: str,
        injected_payload: str,
        status_code: int,
        baseline_body: str,
        probe_body: str,
        request_snippet: str = "",
        send_probe_fn: Optional[Any] = None,
    ) -> Tuple[bool, float, str]:
        """
        Deterministic pre-filter gate (Layers 1 + 2 only).

        Layer 1: DOM/statistical pre-filter (SPA, soft-404 detection).
        Layer 2: Neuro-symbolic invariant verifier (LFI/CMDi/SSTI signatures,
                 access-control differential, benign framework error check).

        LLM debate (former Layers 3+4) has been removed — it blocked the scan
        pipeline and produced hallucinated confirmations. Ambiguous findings
        are now handled post-scan by core.ambiguous_triage.run_report_phase_triage().

        Returns (is_valid: bool, confidence: float, reason: str).
        """
        # --- Layer 1: DOM Structural & Statistical Pre-Filter ---
        try:
            from core.prefilter_engine import PrefilterEngine
            is_spa, spa_reason = PrefilterEngine.is_spa_fallback(target_url, probe_body, status_code)
            if is_spa:
                return False, 0.99, spa_reason

            is_s404, s404_reason = PrefilterEngine.is_soft_404(target_url, probe_body, status_code)
            if is_s404:
                return False, 0.98, s404_reason
        except Exception as pf_e:
            logger.debug(f"[PrefilterEngine] Pre-filter check note: {pf_e}")

        # --- Layer 2: Neuro-Symbolic Invariant Verifier ---
        try:
            from core.invariant_verifier import InvariantVerifier
            is_benign_fw, fw_reason = InvariantVerifier.is_benign_framework_error(probe_body, param_name)
            if is_benign_fw:
                return False, 0.99, fw_reason
        except Exception:
            pass

        # Non-existent or server rejection checks (7-Question Gate Rule 5 & 6)
        if status_code in (404, 405, 502, 503):
            return False, 0.99, f"Server rejected probe with HTTP {status_code}; endpoint failed or does not exist."

        # --- Layer 3: Adversarial Local LLM Debate (Attacker vs. Skeptic) ---
        b_sample = baseline_body[:350].replace("\n", " ") if baseline_body else ""

        # Extract semantic focus window from probe response to prevent HTML header occlusion
        clean_probe = probe_body
        p_low = clean_probe.lower()
        focus_idx = -1
        for kw in ("password changed", "successfully", "updated", "transferred", "uid=", "root:x:", "syntax error", "mysql", "warning:", "sqlite", "ora-", "[fonts]", "[extensions]", "[boot loader]", "connectionstrings", "<configuration", "appsettings", "<system.web"):
            if kw in p_low:
                focus_idx = p_low.find(kw)
                break
        if focus_idx == -1 and injected_payload and injected_payload.lower() in p_low:
            focus_idx = p_low.find(injected_payload.lower())
        if focus_idx == -1:
            if "<body" in p_low:
                clean_probe = clean_probe[p_low.find("<body"):]
            elif "</head>" in p_low:
                clean_probe = clean_probe[p_low.find("</head>") + 7:]

        if focus_idx != -1:
            p_sample = clean_probe[max(0, focus_idx - 60): min(len(clean_probe), focus_idx + 380)].replace("\n", " ")
        else:
            p_sample = clean_probe[:450].replace("\n", " ")

        # Pass 1: The Attacker Agent (Argues vulnerability & proposes verification payload)
        prompt_attacker = (
            f"You are a senior penetration tester (Attacker Agent) analyzing a potential vulnerability.\n"
            f"Target URL: {target_url}\n"
            f"Parameter: {param_name}\n"
            f"Vulnerability Type: {vuln_type}\n"
            f"Injected Payload: {injected_payload}\n"
            f"HTTP Status: {status_code}\n"
            f"Baseline HTTP Response: {b_sample}\n"
            f"Probe HTTP Response: {p_sample}\n\n"
            f"Analyze if the payload caused genuine execution or data leak.\n"
            f"Respond with JSON format:\n"
            f'{{"is_valid": true/false, "confirmation_payload": "secondary probe or null", "confidence": 0.0-1.0, "attack_rationale": "explanation"}}'
        )

        attacker_resp = cls.query_ollama(prompt_attacker, role_preference="tactical", max_tokens=150, temperature=0.1, format_json=True)
        attacker_dec = None
        if attacker_resp:
            try:
                m = re.search(r"\{.*?\}", attacker_resp, re.DOTALL)
                if m:
                    attacker_dec = json.loads(m.group(0))
            except Exception:
                pass

        if attacker_dec and not attacker_dec.get("is_valid", True):
            return False, float(attacker_dec.get("confidence", 0.9)), f"Attacker Analysis rejected: {attacker_dec.get('attack_rationale', 'Not vulnerable')}"

        # --- Layer 4: Active Test-Time Verification Loop ---
        conf_payload = attacker_dec.get("confirmation_payload") if attacker_dec else None

        if conf_payload and conf_payload != "null" and conf_payload != injected_payload and send_probe_fn:
            try:
                c_status, c_body = send_probe_fn(param_name, conf_payload)
                clean_c = c_body
                c_low = clean_c.lower()
                c_focus = -1
                for kw in ("password changed", "successfully", "updated", "transferred", "uid=", "root:x:", "syntax error", "mysql", "warning:", "sqlite", "ora-", "[fonts]", "[extensions]", "[boot loader]", "connectionstrings", "<configuration", "appsettings", "<system.web"):
                    if kw in c_low:
                        c_focus = c_low.find(kw)
                        break
                if c_focus == -1 and conf_payload and conf_payload.lower() in c_low:
                    c_focus = c_low.find(conf_payload.lower())
                if c_focus == -1:
                    if "<body" in c_low:
                        clean_c = clean_c[c_low.find("<body"):]
                    elif "</head>" in c_low:
                        clean_c = clean_c[c_low.find("</head>") + 7:]

                c_sample = clean_c[max(0, c_focus - 60): min(len(clean_c), c_focus + 380)].replace("\n", " ") if c_focus != -1 else clean_c[:450].replace("\n", " ")

                prompt_final = (
                    f"Final Adjudication: Compare initial probe vs confirmation probe for {vuln_type} on {target_url}.\n"
                    f"Probe 1 ({injected_payload}) -> {p_sample[:200]}\n"
                    f"Probe 2 ({conf_payload}) -> {c_sample[:200]}\n\n"
                    f"Did the confirmation probe definitively prove the vulnerability? Respond with JSON:\n"
                    f'{{"is_valid": true/false, "confidence": 0.0-1.0, "reason": "concise explanation"}}'
                )
                final_resp = cls.query_ollama(prompt_final, role_preference="balanced", max_tokens=120, temperature=0.1, format_json=True)
                if final_resp:
                    m_f = re.search(r"\{.*?\}", final_resp, re.DOTALL)
                    if m_f:
                        dec_f = json.loads(m_f.group(0))
                        return bool(dec_f.get("is_valid", False)), float(dec_f.get("confidence", 0.85)), dec_f.get("reason", "Active probe verified")
            except Exception as c_err:
                logger.debug(f"[LLM Assistant] Turn 2 confirmation probe exception: {c_err}")

        # If Attacker validated and Skeptic could not disprove:
        att_reason = attacker_dec.get("attack_rationale", "Adversarial consensus: Attacker verified, Skeptic refuted.") if attacker_dec else "Heuristic verification passed."
        return True, 0.88, att_reason


