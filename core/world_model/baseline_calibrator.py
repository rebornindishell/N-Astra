"""
Empirical Benign Baseline Calibrator.
Executes unmutated baseline probes against a target Operation to establish ground-truth
stability, measure network latency jitter (mean +- sigma), mask dynamic noise, and
record naturally reflected input parameters.
"""

import asyncio
import hashlib
import html
import json
import logging
import math
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Optional, Union

from core.domain.models import BaselineProfile, InputVector, Observation, Operation, SessionIdentity
from core.world_model.noise_masker import NoiseMasker

logger = logging.getLogger("ai_asset_discovery.world_model.baseline_calibrator")


class BaselineCalibrator:
    """
    Calibrates an empirical benign baseline profile for an Operation before security probing.
    """

    @classmethod
    def is_waf_soft_challenge(cls, status_code: int, headers: Dict[str, str], body_text: str) -> bool:
        """
        Detects if an HTTP 200/403/404/503 response is an interstitial WAF challenge/captcha page
        or soft-blocked error page (e.g. Cloudflare Turnstile, AWS WAF captcha, Akamai Bot Manager,
        F5 BIG-IP ASM "Request Rejected", ShieldSquare) to prevent poisoning the benign baseline.
        """
        if not body_text:
            return False
        body_lower = body_text.lower()
        challenge_markers = (
            "cf-turnstile",
            "window._cf_chl_opt",
            "challenge-platform",
            "/cdn-cgi/challenge-platform",
            "checking your browser before accessing",
            "just a moment...",
            "aws waf challenge",
            "awswafcaptcha",
            "shieldsquare",
            "hcaptcha.com/1/api.js",
            "recaptcha/api.js",
            "attention required! | cloudflare",
            # F5 BIG-IP ASM Soft 200/404/403 Rejection Signatures
            "the requested url was rejected",
            "<title>request rejected</title>",
            "request rejected",
            "your support id is",
            "please consult with your administrator",
            "f5 networks",
        )
        if any(marker in body_lower for marker in challenge_markers):
            return True

        # Check F5 ASM & WAF Response Headers / Cookies
        if headers:
            h_lower = {k.lower(): str(v).lower() for k, v in headers.items()}
            if "x-cnection" in h_lower or "x-wa-info" in h_lower:
                return True
            cookie_val = h_lower.get("set-cookie", "")
            if "bigipserver" in cookie_val or "ts01" in cookie_val:
                if any(m in body_lower for m in ("rejected", "support id", "forbidden")):
                    return True
        return False

    @classmethod
    async def calibrate(
        cls,
        operation: Operation,
        transport_sender: Callable[..., Any],
        session_identity: Optional[SessionIdentity] = None,
        sample_count: int = 2
    ) -> BaselineProfile:
        """
        Executes sample_count benign probes of the unmutated operation,
        measuring response stability, latency jitter, and reflected parameters.

        Args:
            operation: The target Operation to calibrate.
            transport_sender: An async callable with signature:
                              async (method: str, url: str, headers: dict, body: any) -> Observation
            session_identity: Optional active authentication session context.
            sample_count: Number of benign probes to calibrate jitter (default 2).
        """
        # Idempotency safety guard: Destructive operations must only be sampled once to avoid double mutation
        if operation.method.upper() in {"DELETE"} or (operation.is_state_mutating and sample_count > 1):
            sample_count = 1
            logger.info(f"[BaselineCalibrator] Operation {operation.method} is state-mutating. Restricting baseline sample_count to 1 to preserve idempotency.")

        if sample_count < 1:
            sample_count = 1

        # 1. Prepare Request Parameters & Headers
        req_headers = dict(operation.headers)
        if session_identity and session_identity.is_active:
            req_headers.update(session_identity.headers)
            if session_identity.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in session_identity.cookies.items())
                if "Cookie" in req_headers:
                    req_headers["Cookie"] = f"{req_headers['Cookie']}; {cookie_str}"
                else:
                    req_headers["Cookie"] = cookie_str

            # Auto-inject CSRF token for state-mutating operations if available and not present
            if session_identity.csrf_token and (operation.is_state_mutating or operation.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}):
                has_csrf = any(k.lower() in {"x-csrftoken", "x-xsrf-token", "x-csrf-token", "requestverificationtoken"} for k in req_headers)
                if not has_csrf:
                    req_headers["X-CSRFToken"] = session_identity.csrf_token
                    req_headers["X-XSRF-TOKEN"] = session_identity.csrf_token

        # Regenerate volatile idempotency and tracing headers to prevent cached server replays
        for h_name in list(req_headers.keys()):
            if h_name.lower() in {"idempotency-key", "x-idempotency-key", "x-request-id", "x-correlation-id", "client-request-id"}:
                req_headers[h_name] = str(uuid.uuid4())

        observations: List[Observation] = []
        latencies: List[float] = []

        # 2. Execute Benign Sample Probes with Rate-Limit & WAF Soft-Challenge Resilience
        for sample_idx in range(sample_count):
            try:
                obs: Observation = await transport_sender(
                    method=operation.method,
                    url=operation.url,
                    headers=req_headers,
                    body=operation.body
                )

                # Check for rate limiting / WAF challenge (HTTP 429 or 503 with Retry-After)
                if obs.status_code == 429 or (obs.status_code == 503 and "retry-after" in {k.lower() for k in obs.headers}):
                    retry_header = obs.headers.get("Retry-After", obs.headers.get("retry-after", "2"))
                    try:
                        wait_sec = float(retry_header)
                    except ValueError:
                        wait_sec = 2.0
                    wait_sec = min(wait_sec, 5.0)
                    logger.warning(f"[BaselineCalibrator] Rate-limit (429) hit. Backing off for {wait_sec:.1f}s before retry...")
                    await asyncio.sleep(wait_sec)
                    obs = await transport_sender(
                        method=operation.method,
                        url=operation.url,
                        headers=req_headers,
                        body=operation.body
                    )

                # Check for interstitial WAF soft-challenge (e.g. Turnstile / Captcha masquerading as 200 OK)
                if cls.is_waf_soft_challenge(obs.status_code, obs.headers, obs.body_text):
                    logger.warning(
                        f"[BaselineCalibrator] Interstitial WAF challenge/captcha detected for {operation.url}. "
                        f"Backing off to avoid baseline poisoning..."
                    )
                    await asyncio.sleep(2.0)
                    obs = await transport_sender(
                        method=operation.method,
                        url=operation.url,
                        headers=req_headers,
                        body=operation.body
                    )
                    if cls.is_waf_soft_challenge(obs.status_code, obs.headers, obs.body_text):
                        raise RuntimeError(
                            f"[BaselineCalibrator] Operation {operation.method} {operation.url} is blocked by WAF soft-challenge/captcha. "
                            f"Cannot calibrate valid baseline."
                        )

                observations.append(obs)
                latencies.append(obs.elapsed_seconds * 1000.0)
            except Exception as e:
                logger.warning(f"[BaselineCalibrator] Sample {sample_idx + 1} probe encounter: {e}")

        if not observations:
            raise RuntimeError(f"Baseline calibration failed completely for {operation.method} {operation.url}")

        # 3. Calculate Latency Mean & Jitter (Standard Deviation)
        mean_latency = sum(latencies) / len(latencies)
        if len(latencies) > 1:
            variance = sum((l - mean_latency) ** 2 for l in latencies) / (len(latencies) - 1)
            jitter = math.sqrt(variance)
        else:
            jitter = 0.0

        ref_obs = observations[0]

        # 4. Compute Noise-Masked Structural Hash
        structural_hash = ""
        if ref_obs.body_json is not None:
            masked_json = NoiseMasker.mask_volatile_leaf_values(ref_obs.body_json)
            canonical_str = json.dumps(masked_json, sort_keys=True)
            structural_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:16]
        elif ref_obs.body_text:
            clean_text = ref_obs.body_text.strip()
            structural_hash = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()[:16]

        # 5. Detect Naturally Reflected Parameters
        reflected_params: List[str] = []
        body_sample = ref_obs.body_text or ""

        if body_sample and operation.input_vectors:
            for vec in operation.input_vectors:
                val = vec.baseline_value
                if val is not None:
                    str_val = str(val).strip()
                    if len(str_val) >= 2:  # Ignore trivial 1-char values
                        # Check verbatim, URL-encoded, or HTML-escaped reflection
                        enc_url = urllib.parse.quote(str_val)
                        enc_html = html.escape(str_val)
                        if (str_val in body_sample or enc_url in body_sample or enc_html in body_sample):
                            reflected_params.append(vec.name)

        session_ctx = session_identity.context_id if session_identity else None

        profile = BaselineProfile(
            operation_id=operation.id,
            status_code=ref_obs.status_code,
            content_length=len(body_sample.encode("utf-8")),
            headers=dict(ref_obs.headers),
            body_text_sample=body_sample[:1000],
            body_json=ref_obs.body_json,
            structural_hash=structural_hash,
            mean_latency_ms=round(mean_latency, 2),
            latency_jitter_ms=round(jitter, 2),
            reflected_parameters=list(set(reflected_params)),
            session_context_id=session_ctx,
            sample_count=len(observations)
        )

        logger.info(
            f"[BaselineCalibrator] Calibrated {operation.method} {operation.url} -> "
            f"Status {profile.status_code}, Length {profile.content_length}b, "
            f"Latency {profile.mean_latency_ms}ms (±{profile.latency_jitter_ms}ms), "
            f"Reflected: {profile.reflected_parameters}"
        )
        return profile

    @classmethod
    def calibrate_from_envelope(cls, envelope: Any) -> BaselineProfile:
        """
        Calibrates an empirical BaselineProfile directly from an existing ContextEnvelope
        or captured HTTP interaction, applying NoiseMasker for dynamic field neutralization
        and extracting natural parameter reflections.
        """
        req = getattr(envelope, "request", {}) or {}
        if isinstance(envelope, dict):
            req = envelope.get("request", {}) or {}
            resp = envelope.get("response", {}) or {}
            env_id = envelope.get("envelope_id", "env_calib")
            identity_role = envelope.get("identity_role", "anonymous")
        else:
            resp = getattr(envelope, "response", {}) or {}
            env_id = getattr(envelope, "envelope_id", "env_calib")
            identity_role = getattr(envelope, "identity_role", "anonymous")

        status_code = resp.get("status_code", 200)
        resp_headers = dict(resp.get("headers", {}) or {})
        body_sample = resp.get("body_sample", "") or resp.get("body", "") or ""
        latency_ms = float(resp.get("latency_ms", 100.0) or 100.0)
        latency_jitter = 25.0

        samples = getattr(envelope, "wire_traffic_samples", None) or (envelope.get("wire_traffic_samples") if isinstance(envelope, dict) else None)
        if isinstance(samples, list) and samples:
            latencies = [float(s.get("latency_ms", 100.0)) for s in samples if isinstance(s, dict) and "latency_ms" in s]
            if latencies:
                latency_ms = sum(latencies) / len(latencies)
                if len(latencies) > 1:
                    variance = sum((x - latency_ms) ** 2 for x in latencies) / (len(latencies) - 1)
                    latency_jitter = math.sqrt(variance)

        # Parse JSON if possible to compute noise-masked structural hash
        body_json = None
        if body_sample:
            try:
                body_json = json.loads(body_sample)
            except Exception:
                body_json = None

        structural_hash = ""
        if body_json is not None:
            masked_json = NoiseMasker.mask_volatile_leaf_values(body_json)
            canonical_str = json.dumps(masked_json, sort_keys=True)
            structural_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:16]
        elif body_sample:
            clean_text = body_sample.strip()
            structural_hash = hashlib.sha256(clean_text.encode("utf-8")).hexdigest()[:16]

        # Detect naturally reflected input parameters from query/body/path
        reflected_params: List[str] = []
        if body_sample and isinstance(req, dict):
            all_params: Dict[str, Any] = {}
            if req.get("query_params") and isinstance(req["query_params"], dict):
                all_params.update(req["query_params"])
            if req.get("body_params") and isinstance(req["body_params"], dict):
                all_params.update(req["body_params"])
            if req.get("path_params") and isinstance(req["path_params"], dict):
                all_params.update(req["path_params"])

            for p_name, p_val in all_params.items():
                if p_val is not None:
                    str_val = str(p_val).strip()
                    if len(str_val) >= 2:
                        enc_url = urllib.parse.quote(str_val)
                        enc_html = html.escape(str_val)
                        if str_val in body_sample or enc_url in body_sample or enc_html in body_sample:
                            reflected_params.append(str(p_name))


        profile = BaselineProfile(
            operation_id=env_id,
            status_code=status_code,
            content_length=len(body_sample.encode("utf-8")),
            headers=resp_headers,
            body_text_sample=body_sample[:1000],
            body_json=body_json,
            structural_hash=structural_hash,
            mean_latency_ms=round(latency_ms, 2),
            latency_jitter_ms=round(latency_jitter, 2),
            reflected_parameters=list(set(reflected_params)),
            session_context_id=identity_role,
            sample_count=1,
        )
        return profile

