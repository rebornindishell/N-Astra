"""
CDP & Playwright Wire Traffic Interceptor.
Captures 100% of background HTTP/XHR/Fetch/WebSocket requests and responses stimulated by browser interactions.
Converts raw traffic into target-agnostic Operation and Observation domain models.
"""

import asyncio
import base64
from collections import Counter
import hashlib
from enum import Enum
import json
import logging
import re
import time
import uuid
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse, urljoin, unquote

logger = logging.getLogger("ai_asset_discovery.wire_interceptor")


class CorrelationType(str, Enum):
    """Classification of action-to-network request attribution confidence."""
    EXPLICIT_CONTEXT = "explicit_context"          # Action context active, timing tight, non-polling
    CDP_INITIATOR = "cdp_initiator"                # Direct user event or script initiator
    LOW_CONFIDENCE_FALLBACK = "low_confidence_fallback" # Weak temporal proximity or ambiguous context
    UNASSOCIATED_BACKGROUND = "unassociated_background" # Background poll, interval timer, or no action context

from core.domain.models import InputLocation, InputVector, Observation, Operation, StructuralType
from core.world_model.keypath_mutator import KeyPathMutator
from core.world_model.path_resolver import PathResolver
from core.world_model.request_ingestor import RequestIngestor


class WireInterceptor:
    """
    Listens to page network events via Playwright CDP/network listeners,
    extracting clean structured API operations and response observations.
    """

    # Static media assets to ignore from security operational graph
    _IGNORED_EXTENSIONS: Set[str] = {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".css", ".map"
    }

    # Meta-syntactic template placeholders in uncompiled client SPA templates (e.g. {{href}}, ${val})
    _CLIENT_TEMPLATE_PATTERN: re.Pattern = re.compile(
        r"(\{\{.*?\}\}|\$\{.*?\}|\[\[.*?\]\]|<%.*?%>|<#.*?#>|__.*?__)"
    )

    def __init__(
        self,
        target_base_url: str,
        allow_sister_subdomains: bool = True,
        extra_allowed_hosts: Optional[Set[str]] = None
    ):
        self.target_base_url = target_base_url
        parsed = urlparse(target_base_url)
        self.allowed_host = parsed.netloc.lower()
        self.allow_sister_subdomains = allow_sister_subdomains
        self.root_domain = self.extract_root_domain(self.allowed_host)
        self.extra_allowed_hosts: Set[str] = set(h.lower().strip() for h in (extra_allowed_hosts or set()) if h.strip())
        self.operations: Dict[str, Operation] = {}
        self.contract_documents: Dict[str, Dict[str, Any]] = {}
        self.observations: List[Observation] = []
        self._pending_requests: Dict[str, Dict[str, Any]] = {}
        self._request_start_times: Dict[int, float] = {}
        self.discovered_js_endpoints: List[Any] = []
        self.active_in_flight: int = 0
        self._idle_event: asyncio.Event = asyncio.Event()
        self._idle_event.set()
        self.har_entries: List[Dict[str, Any]] = []

        # Action-to-Network Correlation State
        self.active_action_context: Optional[Dict[str, Any]] = None
        self._action_context_token: Optional[str] = None
        self._request_action_contexts: Dict[int, Dict[str, Any]] = {}
        self._request_correlation_info: Dict[int, Dict[str, Any]] = {}
        self.on_observation_callback: Optional[Any] = None
        self.recent_action_observations: List[Dict[str, Any]] = []
        self.unassociated_observations: List[Dict[str, Any]] = []
        self._endpoint_request_history: Dict[str, List[float]] = {}
        self._known_polling_endpoints: Set[str] = set()

    def set_action_context(self, context: Dict[str, Any]) -> None:
        """Sets the active UI action context for causally tagging outgoing network wire events with an isolated token."""
        token = str(uuid.uuid4())
        ctx = dict(context)
        ctx["token"] = token
        ctx.setdefault("timestamp", time.time())
        self.active_action_context = ctx
        self._action_context_token = token

    def clear_action_context(self) -> None:
        """Clears the active UI action context and invalidates token to prevent cross-action contamination."""
        self.active_action_context = None
        self._action_context_token = None

    def _detect_background_poll(self, method: str, url: str, now: float) -> bool:
        """
        Detects periodic background polling requests (e.g. heartbeat, notifications, basket refresh).
        Checks if the endpoint has repeated history with regular time intervals.
        """
        try:
            parsed = urlparse(url)
            norm_key = f"{method}:{parsed.path.lower()}"
            if norm_key in self._known_polling_endpoints:
                return True

            history = self._endpoint_request_history.setdefault(norm_key, [])
            history.append(now)
            if len(history) > 10:
                history.pop(0)

            # Need at least 3 occurrences to establish a periodic polling signature
            if len(history) >= 3:
                intervals = [history[i] - history[i - 1] for i in range(1, len(history))]
                avg_interval = sum(intervals) / len(intervals)
                if avg_interval <= 0.05:
                    self._known_polling_endpoints.add(norm_key)
                    return True
                elif 0.05 < avg_interval <= 60.0:
                    variance = max(abs(inv - avg_interval) for inv in intervals)
                    if (variance / avg_interval) <= 0.5:
                        self._known_polling_endpoints.add(norm_key)
                        return True

            return False
        except Exception:
            return False

    def get_recent_action_observations(self, action_id: str) -> List[Dict[str, Any]]:
        """Returns wire observations associated with the given action_id."""
        return [
            obs for obs in self.recent_action_observations
            if (obs.get("action_context") or {}).get("action_id") == action_id
        ]

    def get_unassociated_observations(self) -> List[Dict[str, Any]]:
        """Returns background or unassociated network observations that were not causally triggered by UI actions."""
        return list(self.unassociated_observations)

    async def wait_for_wire_idle(self, timeout: float = 2.0) -> None:
        """
        Asynchronously waits until all in-flight HTTP responses have settled and been ingested.
        Eliminates the race condition between UI step completion and wire operation capture.
        """
        try:
            await asyncio.wait_for(self._idle_event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            pass

    @classmethod
    def extract_root_domain(cls, host: str) -> str:
        """Extracts the registered domain from a hostname (e.g. api.acme.com -> acme.com)."""
        host_no_port = host.split(":")[0].strip()
        if not host_no_port or host_no_port.replace(".", "").isdigit() or host_no_port == "localhost":
            return host_no_port

        parts = host_no_port.split(".")
        if len(parts) >= 2:
            if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "edu"}:
                return ".".join(parts[-3:])
            return ".".join(parts[-2:])
        return host_no_port

    def attach_to_page(self, page: Any) -> None:
        """Attaches request, response, requestfailed, and websocket event listeners to a Playwright Page instance."""
        page.on("request", self._handle_request)
        page.on("response", self._handle_response)
        page.on("requestfailed", self._handle_request_failed)
        try:
            page.on("websocket", self._handle_websocket)
        except Exception:
            pass

    def _handle_websocket(self, ws: Any) -> None:
        """Attaches framesent and framereceived listeners to intercepted WebSocket connections."""
        try:
            ws_url = getattr(ws, "url", "")
            if not self._is_in_scope(ws_url):
                return

            def on_frame_sent(payload: Any) -> None:
                self._process_ws_frame(ws_url, "SENT", payload)

            def on_frame_received(payload: Any) -> None:
                self._process_ws_frame(ws_url, "RECEIVED", payload)

            ws.on("framesent", on_frame_sent)
            ws.on("framereceived", on_frame_received)
        except Exception as e:
            logger.debug(f"[WireInterceptor] WS attach notice: {e}")

    def _process_ws_frame(self, ws_url: str, direction: str, payload: Any) -> None:
        """Processes and logs sent and received WebSocket frames as first-class wire operations and observations."""
        try:
            frame_text = payload if isinstance(payload, str) else (payload.decode("utf-8", errors="replace") if isinstance(payload, (bytes, bytearray)) else str(payload))
            frame_json = None
            if frame_text.strip().startswith(("{", "[")):
                try:
                    frame_json = json.loads(frame_text)
                except Exception:
                    pass

            op_key = f"WS:{urlparse(ws_url).path or '/'}"
            if op_key not in self.operations:
                op = Operation(
                    id=op_key,
                    method="WS",
                    url=ws_url,
                    path_template=urlparse(ws_url).path or "/",
                    headers={"Upgrade": "websocket", "Connection": "Upgrade"}
                )
                self.operations[op_key] = op

            obs = Observation(
                operation_id=op_key,
                status_code=101,
                elapsed_seconds=0.0,
                headers={"x-ws-direction": direction},
                body_text=frame_text[:10000],
                body_json=frame_json,
                timestamp=time.time()
            )
            self.observations.append(obs)

            obs_payload = {
                "url": ws_url,
                "method": f"WS_{direction}",
                "status": 101,
                "headers": {"direction": direction},
                "response_headers": {},
                "post_data": frame_text if direction == "SENT" else None,
                "response_body": frame_text if direction == "RECEIVED" else "",
                "operation_id": op_key,
                "elapsed_seconds": 0.0,
                "action_context": self.active_action_context,
                "correlation_type": CorrelationType.EXPLICIT_CONTEXT.value if self.active_action_context else CorrelationType.UNASSOCIATED_BACKGROUND.value,
                "correlation_confidence": 0.9 if self.active_action_context else 0.5,
                "is_background_poll": False,
            }
            if self.active_action_context:
                self.recent_action_observations.append(obs_payload)
            else:
                self.unassociated_observations.append(obs_payload)

            if self.on_observation_callback:
                try:
                    self.on_observation_callback(obs_payload)
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"[WireInterceptor] WS frame handling notice: {e}")

    def _is_in_scope(self, url: str) -> bool:
        """Ensures intercepted URL belongs to the target host, allowed sister microservices, or explicit extra hosts."""
        try:
            parsed = urlparse(url)
            req_host = parsed.netloc.lower()
            if not req_host:
                return False

            req_host_no_port = req_host.split(":")[0]

            # 1. Exact host match
            if req_host == self.allowed_host or req_host_no_port == self.allowed_host.split(":")[0]:
                return True

            # 2. Explicit extra allowed hosts (e.g. cloud API gateway, auth provider)
            if req_host in self.extra_allowed_hosts or req_host_no_port in self.extra_allowed_hosts:
                return True

            # 3. Sister subdomains on same root domain (e.g. api.acme.com vs app.acme.com)
            if self.allow_sister_subdomains and self.root_domain:
                root_no_port = self.root_domain.split(":")[0]
                # Filter third-party trackers, CDNs and telemetry
                if any(t in req_host_no_port for t in ("google-analytics", "doubleclick", "sentry.io", "segment.io", "datadoghq")):
                    return False
                if req_host_no_port == root_no_port or req_host_no_port.endswith(f".{root_no_port}"):
                    return True

            return False
        except Exception:
            return False

    def _should_ignore_resource(self, url: str) -> bool:
        """Filters out static assets, uncompiled SPA templates, and recursive path loops."""
        if not url:
            return True

        # 1. Reject uncompiled client-side SPA templates (e.g. {{href}}, ${item.id})
        if self._CLIENT_TEMPLATE_PATTERN.search(url):
            return True

        path = urlparse(url).path.lower()

        # 2. Reject recursive path loops (e.g. /openapi.json/openapi.json/...)
        segments = [s for s in path.split("/") if s]
        if segments and any(segments.count(s) > 2 for s in set(segments)):
            return True

        # 3. Reject static binary/media/style extensions
        for ext in self._IGNORED_EXTENSIONS:
            if path.endswith(ext):
                return True
        return False

    def _handle_request(self, request: Any) -> None:
        """Invoked when the browser initiates an HTTP request."""
        try:
            url = request.url
            if not self._is_in_scope(url) or self._should_ignore_resource(url):
                return

            req_accept = (getattr(request, "headers", {}).get("accept") or "").lower()
            is_stream_req = "text/event-stream" in req_accept or "multipart/x-mixed-replace" in req_accept

            if not is_stream_req:
                self.active_in_flight += 1
                self._idle_event.clear()

            req_obj_id = id(request)
            now = time.time()
            self._request_start_times[req_obj_id] = now

            req_method = request.method.upper()
            is_poll = self._detect_background_poll(req_method, url, now)

            action_ctx = None
            corr_type = CorrelationType.UNASSOCIATED_BACKGROUND
            confidence = 0.0

            if self.active_action_context and not is_poll:
                t_action = self.active_action_context.get("timestamp", now)
                delta = now - t_action
                if 0.0 <= delta <= 2.5:
                    action_ctx = dict(self.active_action_context)
                    corr_type = CorrelationType.EXPLICIT_CONTEXT
                    confidence = 0.95
                else:
                    action_ctx = dict(self.active_action_context)
                    corr_type = CorrelationType.LOW_CONFIDENCE_FALLBACK
                    confidence = 0.35
            elif is_poll:
                corr_type = CorrelationType.UNASSOCIATED_BACKGROUND
                confidence = 0.05
            else:
                corr_type = CorrelationType.UNASSOCIATED_BACKGROUND
                confidence = 0.0

            if action_ctx:
                self._request_action_contexts[req_obj_id] = action_ctx

            self._request_correlation_info[req_obj_id] = {
                "action_context": action_ctx,
                "correlation_type": corr_type,
                "correlation_confidence": confidence,
                "is_background_poll": is_poll,
            }

            self._pending_requests[url] = {
                "id": f"{request.method}:{url}:{now}",
                "method": req_method,
                "url": url,
                "headers": dict(request.headers),
                "post_data": request.post_data,
                "start_time": now,
                "action_context": action_ctx,
                "correlation_type": corr_type,
            }
        except Exception:
            pass

    def _handle_request_failed(self, request: Any) -> None:
        """Invoked when a request is cancelled, aborted, or encounters a transport failure."""
        try:
            req_obj_id = id(request)
            self._request_start_times.pop(req_obj_id, None)
            url = getattr(request, "url", "")
            if url:
                self._pending_requests.pop(url, None)

            req_accept = (getattr(request, "headers", {}).get("accept") or "").lower()
            is_stream_req = "text/event-stream" in req_accept or "multipart/x-mixed-replace" in req_accept

            if self._is_in_scope(url) and not self._should_ignore_resource(url) and not is_stream_req:
                self.active_in_flight = max(0, self.active_in_flight - 1)
                if self.active_in_flight == 0:
                    self._idle_event.set()
        except Exception:
            pass

    async def _handle_response(self, response: Any) -> None:
        """Invoked when the browser receives an HTTP response."""
        url = response.url
        in_scope = self._is_in_scope(url) and not self._should_ignore_resource(url)
        try:
            if not in_scope:
                return

            # Lookup start time via request object identity (immune to URL collisions)
            req_obj_id = id(response.request)
            start_time = self._request_start_times.pop(req_obj_id, None)
            if start_time is None:
                req_meta = self._pending_requests.pop(url, None)
                start_time = req_meta["start_time"] if req_meta else time.time()
            else:
                self._pending_requests.pop(url, None)

            elapsed = max(0.001, time.time() - start_time)

            status = response.status
            headers = {str(k).lower(): str(v) for k, v in dict(response.headers).items()}
            body_text = ""
            body_json = None

            # Safely extract response body text with dynamic international charset decoding
            content_type = headers.get("content-type", "").lower()
            detected_encoding = "utf-8"
            if "charset=" in content_type:
                charset_match = re.search(r'charset=([a-zA-Z0-9_\-]+)', content_type)
                if charset_match:
                    detected_encoding = charset_match.group(1).lower()

            # Guard against persistent streams (SSE, chunked feeds) hanging response.body()
            is_stream = any(s in content_type for s in ("text/event-stream", "multipart/x-mixed-replace"))

            if not is_stream:
                try:
                    body_bytes = await response.body()

                    # Tier 3: Blackbox Protobuf & gRPC-Web Wire Ingestion
                    is_protobuf = any(p in content_type for p in ("application/x-protobuf", "application/protobuf", "application/grpc-web"))
                    if is_protobuf and body_bytes:
                        try:
                            import blackboxprotobuf
                            raw_payload = body_bytes
                            # gRPC-Web 5-byte frame prefix: 1 byte flag (0x00=data, 0x80=trailer), 4 bytes length
                            if "grpc-web" in content_type and len(body_bytes) >= 5:
                                raw_payload = body_bytes[5:]
                            decoded_dict, typedef = blackboxprotobuf.decode_message(raw_payload)
                            body_json = decoded_dict
                            body_text = json.dumps(decoded_dict, default=str)
                        except Exception as pb_err:
                            logger.debug(f"[WireInterceptor] Protobuf decode notice: {pb_err}")

                    if not body_json:
                        try:
                            body_text = body_bytes.decode(detected_encoding, errors="replace")
                        except (LookupError, UnicodeDecodeError):
                            body_text = body_bytes.decode("utf-8", errors="replace")

                        if "application/json" in content_type or body_text.strip().startswith(("{", "[")):
                            try:
                                body_json = json.loads(body_text)
                            except Exception:
                                pass
                except Exception:
                    pass

            # Check if this is a client-side JavaScript script bundle
            url_path = urlparse(url).path.lower()
            is_js_bundle = url_path.endswith((".js", ".mjs")) or "javascript" in content_type

            if is_js_bundle:
                # Guard against freezing the event loop on massive framework runtimes (e.g. Flutter main.dart.js, canvaskit, wasm)
                skip_runtime_js = any(kw in url_path for kw in ("dart.js", "canvaskit", "flutter.js", "wasm_exec", ".min.js.map"))
                if body_text and len(body_text) <= 500_000 and not skip_runtime_js:
                    try:
                        from core.js_ast_extractor import JSASTExtractor
                        extractor = JSASTExtractor()
                        ast_result = extractor.parse_code(body_text, source_url=url)
                        for ep in ast_result.endpoints:
                            self.discovered_js_endpoints.append(ep)
                            if ep.path.startswith("http://") or ep.path.startswith("https://"):
                                full_ep_url = ep.path
                            else:
                                full_ep_url = urljoin(self.target_base_url, ep.path)

                            ast_op_key = f"{ep.method.upper()}:{unquote(urlparse(full_ep_url).path)}"
                            if ast_op_key not in self.operations:
                                ast_op = RequestIngestor.from_wire_intercept(
                                    method=ep.method.upper(),
                                    url=full_ep_url,
                                    headers={"Content-Type": "application/json"} if ep.request_body else {},
                                    post_data=json.dumps(ep.request_body) if ep.request_body else None
                                )
                                ast_op.id = ast_op_key
                                self.operations[ast_op_key] = ast_op
                    except Exception:
                        pass
                return

            # Extract request parameters directly from Playwright Request object
            req = response.request
            method = req.method.upper() if req else "GET"
            post_data = None
            if req:
                try:
                    post_data = req.post_data
                except Exception:
                    post_data = None
            req_headers = dict(req.headers) if req else {}

            # Tier 3: Decode protobuf/grpc-web in request if present
            req_content_type = (req_headers.get("content-type") or "").lower()
            if any(p in req_content_type for p in ("application/x-protobuf", "application/protobuf", "application/grpc-web")):
                try:
                    import blackboxprotobuf
                    raw_post = getattr(req, "post_data_buffer", None)
                    if raw_post:
                        payload = raw_post
                        if "grpc-web" in req_content_type and len(payload) >= 5:
                            payload = payload[5:]
                        decoded_post, _ = blackboxprotobuf.decode_message(payload)
                        post_data = json.dumps(decoded_post, default=str)
                except Exception:
                    pass

            # Delegate parsing and normalization to enterprise RequestIngestor
            operation = RequestIngestor.from_wire_intercept(
                method=method,
                url=url,
                headers=req_headers,
                post_data=post_data
            )

            # Build collision-free operation key with unquoted IRI path
            raw_path = operation.path_template if operation.path_template else urlparse(url).path
            base_route = unquote(raw_path)
            op_key = f"{method}:{base_route}"

            # If GraphQL operation, distinguish by operationName
            if "graphql" in url.lower() and post_data:
                try:
                    graphql_meta = json.loads(post_data)
                    op_name = graphql_meta.get("operationName")
                    if op_name:
                        op_key = f"{method}:{base_route}#{op_name}"
                except Exception:
                    pass
            elif operation.query_params:
                # Include distinguishing query parameters for parameter-routed apps (e.g. ?page=checkout vs ?page=catalog)
                sorted_pairs = "&".join(f"{k}={v}" for k, v in sorted((str(k), str(v)) for k, v in operation.query_params.items()))
                op_key = f"{method}:{base_route}?{sorted_pairs}"

            operation.id = op_key
            self.operations[op_key] = operation

            # Causal Action-to-Network Correlation
            corr_info = self._request_correlation_info.pop(req_obj_id, None)
            if corr_info:
                action_ctx = corr_info.get("action_context")
                corr_type = corr_info.get("correlation_type", CorrelationType.UNASSOCIATED_BACKGROUND)
                confidence = corr_info.get("correlation_confidence", 0.0)
                is_poll = corr_info.get("is_background_poll", False)
            else:
                action_ctx = self._request_action_contexts.pop(req_obj_id, None)
                corr_type = CorrelationType.EXPLICIT_CONTEXT if action_ctx else CorrelationType.UNASSOCIATED_BACKGROUND
                confidence = 0.95 if action_ctx else 0.0
                is_poll = False

            # Record Observation
            obs_item = Observation(
                operation_id=op_key,
                status_code=status,
                elapsed_seconds=elapsed,
                headers=headers,
                body_text=body_text[:10000],  # Bound text length for token sanity
                body_json=body_json,
                timestamp=time.time()
            )
            if action_ctx and corr_type == CorrelationType.EXPLICIT_CONTEXT:
                setattr(obs_item, "action_context", action_ctx)
                setattr(obs_item, "correlation_confidence", confidence)
                setattr(obs_item, "correlation_type", str(corr_type))
            self.observations.append(obs_item)

            # Package and publish real-time observation dict
            obs_payload = {
                "url": url,
                "method": method,
                "status": status,
                "headers": req_headers,
                "response_headers": headers,
                "post_data": post_data,
                "response_body": body_text,
                "operation_id": op_key,
                "elapsed_seconds": elapsed,
                "action_context": action_ctx if (action_ctx and corr_type == CorrelationType.EXPLICIT_CONTEXT) else None,
                "correlation_type": corr_type.value if hasattr(corr_type, "value") else str(corr_type),
                "correlation_confidence": confidence,
                "is_background_poll": is_poll,
            }
            if action_ctx and corr_type == CorrelationType.EXPLICIT_CONTEXT:
                self.recent_action_observations.append(obs_payload)
            else:
                self.unassociated_observations.append(obs_payload)

            if self.on_observation_callback:
                try:
                    self.on_observation_callback(obs_payload)
                except Exception as cb_err:
                    logger.debug(f"[WireInterceptor] observation callback notice: {cb_err}")

            # Record HAR Entry (Vercel derive-client / HTTP Archive Standard)
            try:
                req_obj = response.request
                har_entry = {
                    "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(start_time)),
                    "time": round(elapsed * 1000.0, 2),
                    "request": {
                        "method": req_obj.method.upper(),
                        "url": req_obj.url,
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": str(k), "value": str(v)} for k, v in req_obj.headers.items()],
                        "queryString": [],
                        "cookies": [],
                        "headersSize": -1,
                        "bodySize": len(req_obj.post_data or "") if req_obj.post_data else 0,
                        "postData": {
                            "mimeType": req_obj.headers.get("content-type", "application/octet-stream"),
                            "text": req_obj.post_data or ""
                        } if req_obj.post_data else None
                    },
                    "response": {
                        "status": status,
                        "statusText": getattr(response, "status_text", "") or "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": str(k), "value": str(v)} for k, v in headers.items()],
                        "cookies": [],
                        "content": {
                            "size": len(body_text),
                            "mimeType": content_type,
                            "text": body_text[:100000]
                        },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": len(body_text)
                    },
                    "cache": {},
                    "timings": {
                        "send": 0,
                        "wait": round(elapsed * 1000.0, 2),
                        "receive": 0
                    }
                }
                self.har_entries.append(har_entry)
            except Exception:
                pass
        except Exception:
            pass
        finally:
            if in_scope and not is_stream:
                self.active_in_flight = max(0, self.active_in_flight - 1)
                if self.active_in_flight == 0:
                    self._idle_event.set()

    def record_api_exchange(
        self, *, operation_id: str, method: str, url: str,
        request_headers: Dict[str, str], request_body: Optional[bytes],
        status: int, response_headers: Dict[str, str], response_body: bytes,
        started_at: float, elapsed: float, identity_id: str,
        response_header_items: Optional[List[Dict[str, str]]] = None,
    ) -> Observation:
        """Record a real context.request exchange using the browser's evidence owner.

        APIRequestContext exposes decoded entity bytes, not the TCP/compressed wire
        representation. Preserve those bytes losslessly and label them accordingly.
        """
        if not self._is_in_scope(url):
            raise ValueError("API exchange is outside the interceptor scope")
        headers = {str(k).lower(): str(v) for k, v in response_headers.items()}
        repeated_headers = None
        if response_header_items is not None:
            counts = Counter(item["name"].lower() for item in response_header_items)
            repeated_headers = sorted(name for name, count in counts.items() if count > 1)
        text = response_body.decode("utf-8", errors="replace")
        try:
            body_json = json.loads(text)
        except (ValueError, UnicodeError):
            body_json = None
        action = {"action": "api_request", "identity_id": identity_id,
                  "operation_id": operation_id, "timestamp": started_at}
        observation = Observation(
            operation_id=operation_id, status_code=status, elapsed_seconds=elapsed,
            request_url=url, request_method=method,
            headers=headers, body_text=text, body_json=body_json,
            timestamp=started_at + elapsed, action_context=action,
            correlation_confidence=1.0, correlation_type="explicit_context",
            identity_id=identity_id,
            body_sha256=hashlib.sha256(response_body).hexdigest(),
            repeated_response_headers=repeated_headers,
        )
        # Preserve all bytes before publishing a derived world-model view.
        self.har_entries.append({
            "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_at)),
            "time": elapsed * 1000,
            "request": {
                "method": method, "url": url, "httpVersion": "",
                "headers": [{"name": k, "value": v} for k, v in request_headers.items()],
                "queryString": [], "cookies": [], "headersSize": -1,
                "bodySize": len(request_body or b""),
                "postData": {"mimeType": request_headers.get("content-type", ""),
                             "text": (request_body or b"").decode("utf-8", errors="replace"),
                             "_bytesBase64": base64.b64encode(request_body or b"").decode("ascii")},
                "_headerCapture": "explicit headers plus current context cookies; transport defaults unavailable",
            },
            "response": {
                "status": status, "statusText": "", "httpVersion": "",
                "headers": response_header_items if response_header_items is not None else
                [{"name": k, "value": v} for k, v in response_headers.items()],
                "cookies": [], "redirectURL": headers.get("location", ""),
                "headersSize": -1, "bodySize": len(response_body),
                "content": {"size": len(response_body), "mimeType": headers.get("content-type", ""),
                            "text": base64.b64encode(response_body).decode("ascii"), "encoding": "base64",
                            "_representation": "Playwright decoded entity bytes",
                            "_sha256": observation.body_sha256},
            },
            "cache": {}, "timings": {"send": -1, "wait": elapsed * 1000, "receive": -1},
            "_identityId": identity_id, "_operationId": operation_id,
        })
        self.observations.append(observation)
        payload = {"url": url, "method": method, "status": status,
                   "headers": request_headers, "response_headers": headers,
                   "post_data": (request_body or b"").decode("utf-8", errors="replace"),
                   "response_body": text, "operation_id": operation_id,
                   "elapsed_seconds": elapsed, "action_context": action,
                   "identity_id": identity_id, "correlation_type": "explicit_context",
                   "correlation_confidence": 1.0, "is_background_poll": False}
        self.recent_action_observations.append(payload)
        if self.on_observation_callback:
            try:
                self.on_observation_callback(payload)
            except Exception as exc:
                logger.warning("API evidence retained; world-model ingestion failed (%s)", type(exc).__name__)
        return observation

    def get_discovered_operations(self) -> List[Operation]:
        """Returns all deduplicated API operations discovered on the wire."""
        return list(self.operations.values())

    def get_observations(self) -> List[Observation]:
        """Returns all wire response observations in chronological order."""
        return list(self.observations)

    def get_har_data(self) -> Dict[str, Any]:
        """Returns the complete session wire trace formatted as standard HAR 1.2 archive."""
        return {
            "log": {
                "version": "1.2",
                "creator": {
                    "name": "Antigravity Autonomous Browser Engine",
                    "version": "2.0"
                },
                "pages": [],
                "entries": list(self.har_entries)
            }
        }

    def export_har(self, file_path: str) -> bool:
        """Exports all intercepted network traffic into a standalone .har file."""
        try:
            import os
            from pathlib import Path
            p = Path(file_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(self.get_har_data(), f, indent=2)
            return True
        except Exception:
            return False
