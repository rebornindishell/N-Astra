import re
import time
import uuid
import urllib.parse
from typing import Dict, List, Any, Optional, Tuple
from .models import ContextEnvelope, NON_DATA_PARAMETERS
from .normalizer import EndpointNormalizer

# Static extensions that represent non-executable media, client-side bundles, or formatting assets
STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".map", ".mp4", ".mp3", ".webm", ".pdf",
    ".js", ".mjs", ".cjs", ".wasm"
)

# Known analytics, telemetry, or ad domains
IGNORABLE_TRACKER_HOSTS = (
    "google-analytics", "doubleclick", "googletagmanager", "pagead2",
    "facebook.net", "clarity.ms", "hotjar", "analytics", "telemetry"
)

# Structural segment patterns for RESTful path parameters (e.g., /api/users/1042)
INTEGER_ID_PATTERN = re.compile(r"^\d{1,12}$")
UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def parse_body_payload(post_data: Any, content_type: str = "") -> Dict[str, Any]:
    """
    Parses request body across JSON (object and array), multipart/form-data (RFC 7578),
    and standard URL-encoded form data without corrupting boundary delimiter tokens.
    """
    if not post_data:
        return {}
    if isinstance(post_data, dict):
        return post_data
    if isinstance(post_data, (bytes, bytearray)):
        post_data = post_data.decode("utf-8", errors="ignore")
    elif not isinstance(post_data, str):
        if hasattr(post_data, "items"):
            return dict(post_data)
        return {"raw": str(post_data)}

    trimmed = post_data.strip()
    if not trimmed:
        return {}

    ct_low = (content_type or "").lower()

    # 1. JSON Payloads (Object {...} or Array [...])
    if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")) or "json" in ct_low:
        try:
            import json
            parsed = json.loads(trimmed)
            if isinstance(parsed, dict):
                return parsed
            elif isinstance(parsed, list):
                flattened = {}
                for idx, item in enumerate(parsed[:20]):
                    if isinstance(item, dict):
                        for k, v in item.items():
                            flattened[str(k)] = v
                    else:
                        flattened[f"item_{idx}"] = item
                return flattened
        except Exception:
            try:
                import ast
                parsed_ast = ast.literal_eval(trimmed)
                if isinstance(parsed_ast, dict):
                    return parsed_ast
            except Exception:
                pass

    # 2. RFC 7578 Multipart / form-data boundary parser
    if "multipart" in ct_low or "boundary=" in ct_low or "WebKitFormBoundary" in trimmed or trimmed.startswith("--"):
        multipart_dict = {}
        multipart_files = {}
        name_pattern = re.compile(r'name=["\']?([^"\'\r\n;]+)["\']?', re.IGNORECASE)
        filename_pattern = re.compile(r'filename=["\']?([^"\'\r\n;]+)["\']?', re.IGNORECASE)
        ct_pattern = re.compile(r'Content-Type:\s*([^\r\n;]+)', re.IGNORECASE)
        parts = re.split(r"--+[a-zA-Z0-9_\-]+", trimmed)
        for part in parts:
            part = part.strip()
            if not part:
                continue
            match = name_pattern.search(part)
            if match:
                field_name = match.group(1).strip()
                body_split = re.split(r"\r?\n\r?\n", part, maxsplit=1)
                part_headers = body_split[0] if body_split else ""
                field_val = body_split[1].strip() if len(body_split) > 1 else ""
                field_val = re.sub(r"--+$", "", field_val).strip()
                if field_name:
                    multipart_dict[field_name] = field_val
                    fn_m = filename_pattern.search(part_headers)
                    if fn_m:
                        ct_m = ct_pattern.search(part_headers)
                        multipart_files[field_name] = {
                            "filename": fn_m.group(1).strip(),
                            "content_type": ct_m.group(1).strip() if ct_m else "application/octet-stream",
                        }
        if multipart_files:
            multipart_dict["_multipart_files"] = multipart_files
        if multipart_dict:
            return multipart_dict

    # 3. URL-encoded key=value pairs
    if "=" in trimmed and not trimmed.startswith("<"):
        try:
            qs = urllib.parse.parse_qs(trimmed, keep_blank_values=True)
            return {k: v[0] if len(v) == 1 else v for k, v in qs.items()}
        except Exception:
            pass

    return {"raw": post_data}


class DeterministicTriageEngine:
    """
    High-speed deterministic structural filter (Loop 1).
    Strictly complies with AGENTS.md Invariants #2 and #7:
    - Zero keyword regexes for vulnerability/parameter pre-classification
    - Discards static media assets and third-party telemetry
    - Retains all dynamic attack surfaces and passes raw transactions to Loop 2 (LLM + RAG).
    """

    def __init__(self, target_domain: Optional[str] = None):
        self.target_domain = target_domain.lower() if target_domain else None
        self._seen_endpoint_signatures = set()

    def process_transaction(
        self,
        raw_tx: Dict[str, Any],
        ui_action: Optional[Dict[str, Any]] = None,
        identity_role: str = "anonymous",
        user_id: Optional[str] = None,
        client_state: Optional[Dict[str, Any]] = None,
    ) -> ContextEnvelope:
        """
        Transforms a raw network transaction into an enriched ContextEnvelope.
        Classifies it structurally as 'boring', 'interesting', or 'security_candidate'.
        """
        raw_url = raw_tx.get("url", "")
        method = (raw_tx.get("method") or "GET").upper()
        headers = {str(k).lower(): str(v) for k, v in (raw_tx.get("headers") or {}).items()}
        resp_headers = {str(k).lower(): str(v) for k, v in (raw_tx.get("response_headers") or {}).items()}
        status = raw_tx.get("status", 200)
        post_data = raw_tx.get("post_data") if raw_tx.get("post_data") is not None else (raw_tx.get("body") or raw_tx.get("data") or "")
        sample_body = raw_tx.get("sample_body") or {}
        if not post_data and sample_body and isinstance(sample_body, dict):
            if "application/json" in headers.get("content-type", "").lower():
                post_data = json.dumps(sample_body)
            else:
                post_data = urllib.parse.urlencode(sample_body, safe="<>[]")
                if "content-type" not in headers:
                    headers["content-type"] = "application/x-www-form-urlencoded"
        response_body = raw_tx.get("response_body") or ""

        parsed = urllib.parse.urlparse(raw_url)
        path = parsed.path or "/"
        query_dict = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        flat_query = {k: v[0] if len(v) == 1 else v for k, v in query_dict.items()}

        # Parse JSON, Multipart (RFC 7578), or form body
        ct_header = headers.get("content-type", "").lower()
        body_dict = parse_body_payload(post_data, ct_header)

        # 1. Deterministic Boring Filter
        is_boring, boring_reason = self._is_boring(parsed, raw_url)

        # 2. Structural Parameter Identification
        semantic_vars = {}
        candidate_reasons = []

        all_params = {}
        all_params.update(flat_query)
        if isinstance(body_dict, dict):
            all_params.update(body_dict)

        for p_name, p_val in all_params.items():
            if p_name == "_multipart_files":
                continue
            if str(p_name).lower() in NON_DATA_PARAMETERS or any(nd in str(p_name).lower() for nd in ("csrf", "xsrf", "submit", "btn_")):
                continue
            # Record parameter presence structurally without heuristic flaw categorization
            val_str = str(p_val)
            if INTEGER_ID_PATTERN.match(val_str) or UUID_PATTERN.match(val_str):
                semantic_vars[p_name] = "entity_key"
                candidate_reasons.append(f"Entity identifier parameter '{p_name}={val_str}' discovered")
            else:
                semantic_vars[p_name] = "input_parameter"
                candidate_reasons.append(f"Controllable input parameter '{p_name}' discovered")

        # Structural path-based entity check (e.g. /api/users/1042/profile, /ftp/legal.md)
        path_segments = [s for s in path.split("/") if s]
        has_path_id = False
        path_vars = {}
        STATIC_BUNDLE_EXTS = (".css", ".js", ".map", ".woff", ".woff2", ".ico")
        HEX_ID_PATTERN = re.compile(r"^[0-9a-fA-F]{24,32}$")

        for idx, seg in enumerate(path_segments):
            seg_low = seg.lower()
            if any(seg_low.endswith(ext) for ext in STATIC_BUNDLE_EXTS) or any(c in seg for c in ('"', '\\', '%')):
                continue

            # Pure technical structural type recognition: Integer ID, UUID, Mongo/Hex ObjectID, or runtime coerced placeholder
            is_entity = False
            if INTEGER_ID_PATTERN.match(seg) or UUID_PATTERN.match(seg) or HEX_ID_PATTERN.match(seg) or seg_low in ("nan", "undefined", "null"):
                is_entity = True
                semantic_vars[f"path_id_{seg}"] = "entity_key"
                candidate_reasons.append(f"Structural entity identifier '{seg}' in URL path segment")
                path_vars[f"path_id_{idx}"] = seg
                has_path_id = True
            elif idx == len(path_segments) - 1 and len(path_segments) >= 2 and "." in seg and not seg.startswith("."):
                SCRIPT_CONTROLLER_EXTS = (".mvc", ".php", ".jsp", ".do", ".action", ".asp", ".aspx", ".cgi", ".html", ".htm")
                if not any(seg_low.endswith(ext) for ext in SCRIPT_CONTROLLER_EXTS):
                    # Controllable document or file resource parameter (e.g. /ftp/legal.md, /download/file.pdf, /docs/report.txt)
                    is_entity = True
                    semantic_vars[f"path_id_{seg}"] = "file_path"
                    candidate_reasons.append(f"Controllable file resource path segment '{seg}' discovered")
                    path_vars[f"path_id_{idx}"] = seg
                    has_path_id = True

        # Check for dynamic resource path depth (e.g. /api/resource/identifier)
        has_resource_path = len(path_segments) >= 2 and not any(
            path_segments[-1].lower().endswith(ext) for ext in (".html", ".htm", ".css", ".js", ".png", ".jpg", ".svg")
        )
        if has_resource_path and not has_path_id:
            candidate_reasons.append(f"Resource entity operation path depth ({len(path_segments)}) discovered")

        # 3. Structural Wire & State-Modifying Operations (RFC 7231 / RFC 8259)
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            candidate_reasons.append(f"State-modifying HTTP method '{method}'")

        # Technical MIME and structured protocol detection
        resp_ct = resp_headers.get("content-type", "").lower()
        accept_header = headers.get("accept", "").lower()
        is_structured_data = any(
            mime in ct_header or mime in resp_ct or mime in accept_header
            for mime in ("application/json", "application/xml", "text/xml", "application/problem+json")
        ) or bool(raw_tx.get("is_json")) or (isinstance(post_data, str) and post_data.strip().startswith(("{", "[")))

        has_structured_entities = False
        if is_structured_data and response_body and len(response_body.strip()) > 10:
            trimmed_resp = response_body.strip()
            if (trimmed_resp.startswith("{") and trimmed_resp.endswith("}")) or (trimmed_resp.startswith("[") and trimmed_resp.endswith("]")):
                try:
                    import json
                    parsed_json = json.loads(trimmed_resp)
                    if isinstance(parsed_json, dict) and any(isinstance(v, (dict, list)) for v in parsed_json.values()):
                        has_structured_entities = True
                    elif isinstance(parsed_json, list) and len(parsed_json) > 0:
                        has_structured_entities = True
                    elif isinstance(parsed_json, dict) and len(parsed_json) >= 2:
                        has_structured_entities = True
                except Exception:
                    pass

        if is_structured_data:
            candidate_reasons.append(f"Structured technical wire protocol detected ({ct_header or resp_ct or 'json/xml'})")
        if has_structured_entities:
            candidate_reasons.append("Structured entity collection or record returned in response body")

        # 4. Structural Security Signals in Status Code
        if status in (500, 502, 503) and not is_boring:
            candidate_reasons.append(f"Server-side error status ({status}) observed")

        # 4.5 Compute Controllability-First, Method-Neutral Priority Score
        p_score = 40.0

        # Input Attack Surface Density
        param_count = len(all_params)
        if param_count == 1:
            p_score += 20.0
        elif param_count == 2:
            p_score += 35.0
        elif param_count >= 3:
            p_score += 45.0

        # Entity identifier parameter bonuses (e.g. id=1042, user_id=UUID)
        entity_key_count = sum(1 for v in semantic_vars.values() if v == "entity_key")
        if entity_key_count > 0:
            p_score += min(entity_key_count * 15.0, 30.0)

        # REST Structural Entity in URL Path
        if has_path_id:
            p_score += 30.0
        elif has_resource_path:
            p_score += 15.0

        # Technical Wire Protocol and Content-Type Richness
        if is_structured_data:
            p_score += 15.0
        if has_structured_entities:
            p_score += 20.0
        if "multipart" in ct_header or (post_data and "WebKitFormBoundary" in str(post_data)):
            p_score += 15.0

        # Technical Structured Wire Protocol & State-Modifying Intent (Zero-Drop Policy)
        is_state_modifying = method in ("POST", "PUT", "PATCH", "DELETE")
        is_structured_wire = is_structured_data or has_structured_entities or any(
            mime in ct_header for mime in ("json", "xml", "graphql", "protobuf", "grpc", "x-ndjson")
        ) or path.endswith((".json", ".xml", ".yaml", ".yml", ".graphql", ".gql"))
        has_attack_surface = bool(all_params) or has_path_id or has_structured_entities or is_state_modifying or is_structured_wire

        if is_state_modifying:
            if all_params or has_path_id or is_structured_wire:
                p_score += 15.0
            else:
                candidate_reasons.append(f"State-modifying HTTP method '{method}' on '{path}' (autonomous payload synthesis target)")

        if is_structured_wire and not is_boring:
            p_score += 10.0
            if not any("structured" in r.lower() or "wire" in r.lower() for r in candidate_reasons):
                candidate_reasons.append(f"Structured technical wire protocol detected on '{path}'")

        # Parameterless Deprioritization (Only applies to purely static non-structured GET views)
        if is_boring:
            p_score -= 25.0
        elif not has_attack_surface and method == "GET" and not is_structured_wire:
            p_score -= 15.0

        # 5. Final Structural Classification (Pre-Flight Benign Baseline Health Gate)
        is_parameterized_route = bool(has_path_id or path_vars or "{" in raw_url or re.search(r"(?<=/):[a-zA-Z0-9_]+", path))
        is_broken_baseline = (status in (500, 502, 503, 504, 410)) or (status == 404 and not is_parameterized_route)
        is_auth_required = (status in (401, 403))
        is_transport_event = ("/socket.io" in path.lower() or "transport=polling" in parsed.query.lower() or "eio=" in parsed.query.lower())

        classification = "boring"
        if is_broken_baseline:
            classification = "broken_baseline"
            candidate_reasons = [f"Baseline request returned HTTP {status} (quarantined from active security fuzzing)"]
            p_score = 0.0
        elif is_transport_event:
            classification = "transport_polling"
            candidate_reasons = ["Recurring WebSocket / Socket.IO transport event"]
            p_score = 5.0
        elif is_auth_required:
            classification = "authenticated_candidate"
            candidate_reasons = [f"Endpoint returned HTTP {status} Unauthorized/Forbidden. Flagged for authenticated re-evaluation when session credentials become available."]
            p_score = 35.0
        elif is_boring:
            classification = "boring"
            candidate_reasons = [boring_reason or "Static asset or parameterless view"]
            p_score = 10.0
        elif has_attack_surface:
            classification = "security_candidate"
        else:
            classification = "interesting"
        # Normalize operation using conservative EndpointNormalizer
        norm_op = EndpointNormalizer.normalize_http_operation(method, raw_url, all_params)
        canonical_op_id = norm_op.operation_id
        canonical_path = norm_op.canonical_path

        # Unique signature to avoid duplicate spam while protecting distinct dispatchers
        sig = f"{canonical_op_id}_{','.join(sorted(all_params.keys()))}_{classification}"
        self._seen_endpoint_signatures.add(sig)

        # Infer business action from UI context if present
        business_action = None
        if ui_action:
            lbl = ui_action.get("description") or ui_action.get("label") or ui_action.get("text") or ""
            act_type = ui_action.get("action_type") or ui_action.get("type") or "action"
            business_action = f"{act_type.title()}: {lbl}"

        return ContextEnvelope(
            envelope_id=f"env_{uuid.uuid4().hex[:10]}",
            timestamp=time.time(),
            source="browser",
            ui_action=ui_action,
            business_action=business_action,
            identity_role=identity_role,
            user_id=user_id,
            client_state=client_state or {"url": raw_url, "path": path},
            request={
                "method": method,
                "url": raw_url,
                "path": path,
                "headers": headers,
                "query_params": flat_query,
                "body_params": body_dict,
                "path_params": path_vars,
                "raw_body": post_data,
            },
            response={
                "status_code": status,
                "headers": resp_headers or raw_tx.get("response_headers") or {},
                "body_sample": response_body[:2000],
                "latency_ms": raw_tx.get("latency_ms", 0),
            },
            semantic_variables=semantic_vars,
            triage_classification=classification,
            triage_reasons=candidate_reasons if candidate_reasons else ([boring_reason] if is_boring else []),
            priority_score=p_score,
            investigation_status="candidate" if classification == "security_candidate" else "uninspected",
        )

    def _is_boring(self, parsed: urllib.parse.ParseResult, raw_url: str) -> Tuple[bool, str]:
        """Checks if URL is a static asset or third-party telemetry."""
        path_lower = parsed.path.lower()
        host_lower = parsed.netloc.lower()

        # Check domain restrictions
        if self.target_domain and self.target_domain not in host_lower:
            return True, "External third-party domain"

        # Check telemetry / ad hosts
        if any(ign in host_lower for ign in IGNORABLE_TRACKER_HOSTS):
            return True, "Telemetry or Ad tracker host"

        # Check static asset extensions
        if any(path_lower.endswith(ext) for ext in STATIC_EXTENSIONS):
            return True, "Static asset extension in path"

        # Check invalid routes, CSS pseudo-classes, or third-party vendor SDKs (Flaw #14, #15)
        if EndpointNormalizer.is_invalid_or_pseudo_route(raw_url):
            return True, "CSS pseudo-class, vendor SDK, or invalid route artifact"

        # Recurring WebSocket polling plumbing
        if "/socket.io" in path_lower and ("transport=polling" in parsed.query.lower() or "eio=" in parsed.query.lower()):
            return True, "Recurring WebSocket polling plumbing"

        return False, ""
