"""
CDP In-Flight Request Tampering Interceptor (Capability 18).
Attaches directly to Chromium DevTools Protocol (CDP) session using Fetch.enable.
Intercepts live in-flight HTTP/XHR/Fetch requests before leaving the browser engine,
enabling header, parameter, body, and URL tampering with deadlock-free error recovery.
"""

import asyncio
import base64
import logging
from typing import Any, Callable, Dict, List, Optional, Set
from playwright.async_api import CDPSession, Page

logger = logging.getLogger("ai_asset_discovery.cdp_interceptor")


class CDPInFlightInterceptor:
    """
    Manages in-flight request tampering via CDP Fetch domain.
    Provides infallible error recovery to prevent Playwright network deadlocks.
    """

    def __init__(self, default_timeout_seconds: float = 5.0):
        self.default_timeout_seconds = default_timeout_seconds
        self.cdp_session: Optional[CDPSession] = None
        self.page: Optional[Page] = None
        self.is_enabled: bool = False
        self.tamper_callback: Optional[Callable[..., Any]] = None

        # Telemetry & Reliability counters
        self.tampered_count: int = 0
        self.continued_count: int = 0
        self.failed_count: int = 0
        self._handled_request_ids: Set[str] = set()

    async def attach_to_page(self, page: Page) -> CDPSession:
        """
        Creates and binds a low-level CDP session to the specified Playwright page.
        """
        self.page = page
        self.cdp_session = await page.context.new_cdp_session(page)
        return self.cdp_session

    async def enable_tampering(
        self,
        patterns: Optional[List[Dict[str, str]]] = None,
        tamper_callback: Optional[Callable[..., Any]] = None
    ) -> None:
        """
        Enables Fetch domain interception in CDP and binds the event handler.
        Guarantees that all paused requests are resolved.
        """
        if not self.cdp_session:
            if not self.page:
                raise RuntimeError("Cannot enable tampering: no Page or CDP session attached.")
            self.cdp_session = await self.page.context.new_cdp_session(self.page)

        self.tamper_callback = tamper_callback
        request_patterns = patterns or [{"urlPattern": "*", "requestStage": "Request"}]

        # Bind event handler
        self.cdp_session.on("Fetch.requestPaused", self._handle_request_paused_event)

        # Enable Fetch domain
        await self.cdp_session.send("Fetch.enable", {"patterns": request_patterns})
        self.is_enabled = True
        logger.info("[CDP Interceptor] In-flight Fetch tampering enabled with deadlock-free recovery.")

    def _handle_request_paused_event(self, event: Dict[str, Any]) -> None:
        """
        Synchronous trampoline from CDP event emitter that schedules an independent
        async task per paused request, eliminating head-of-line blocking.
        """
        asyncio.create_task(self._process_paused_request(event))

    async def _process_paused_request(self, event: Dict[str, Any]) -> None:
        """
        Processes a single paused request with infallible fallback.
        Ensures Fetch.continueRequest or Fetch.fulfillRequest is ALWAYS called.
        """
        request_id = event.get("requestId")
        if not request_id or not self.cdp_session:
            return

        resolved = False

        try:
            if self.tamper_callback:
                try:
                    # Execute callback with strict timeout guard
                    coro_or_result = self.tamper_callback(event)
                    if asyncio.iscoroutine(coro_or_result):
                        modifications = await asyncio.wait_for(
                            coro_or_result,
                            timeout=self.default_timeout_seconds
                        )
                    else:
                        modifications = coro_or_result

                    if modifications and isinstance(modifications, dict):
                        # 1. Custom synthetic fulfillment
                        if "fulfill" in modifications:
                            fulfill_spec = modifications["fulfill"]
                            fulfill_params: Dict[str, Any] = {
                                "requestId": request_id,
                                "responseCode": fulfill_spec.get("responseCode", 200),
                            }
                            if "responseHeaders" in fulfill_spec:
                                raw_headers = fulfill_spec["responseHeaders"]
                                if isinstance(raw_headers, dict):
                                    fulfill_params["responseHeaders"] = [
                                        {"name": k, "value": str(v)} for k, v in raw_headers.items()
                                    ]
                                elif isinstance(raw_headers, list):
                                    fulfill_params["responseHeaders"] = raw_headers

                            if "body" in fulfill_spec:
                                raw_body = fulfill_spec["body"]
                                if isinstance(raw_body, str):
                                    fulfill_params["body"] = base64.b64encode(raw_body.encode("utf-8")).decode("ascii")
                                elif isinstance(raw_body, bytes):
                                    fulfill_params["body"] = base64.b64encode(raw_body).decode("ascii")

                            await self.cdp_session.send("Fetch.fulfillRequest", fulfill_params)
                            self.tampered_count += 1
                            resolved = True
                            return

                        # 2. In-flight request mutation
                        continue_params: Dict[str, Any] = {"requestId": request_id}
                        if "url" in modifications:
                            continue_params["url"] = str(modifications["url"])
                        if "method" in modifications:
                            continue_params["method"] = str(modifications["method"]).upper()

                        if "headers" in modifications:
                            raw_h = modifications["headers"]
                            replace_all = modifications.get("replace_all_headers", False)
                            orig_req_headers = event.get("request", {}).get("headers", {})

                            if replace_all:
                                if isinstance(raw_h, dict):
                                    continue_params["headers"] = [
                                        {"name": k, "value": str(v)} for k, v in raw_h.items()
                                    ]
                                elif isinstance(raw_h, list):
                                    continue_params["headers"] = raw_h
                            else:
                                # Safe merge: preserve session cookies, authorization tokens, content-type
                                merged_h = {k: str(v) for k, v in orig_req_headers.items()}
                                if isinstance(raw_h, dict):
                                    for k, v in raw_h.items():
                                        merged_h[k] = str(v)
                                elif isinstance(raw_h, list):
                                    for item in raw_h:
                                        if isinstance(item, dict) and "name" in item and "value" in item:
                                             merged_h[item["name"]] = str(item["value"])

                                continue_params["headers"] = [
                                    {"name": k, "value": str(v)}
                                    for k, v in merged_h.items()
                                    if not k.startswith(":")  # Exclude HTTP/2 pseudo-headers (:authority, :path, :method, :scheme)
                                ]

                        # Handle post_data or postData body tampering
                        tampered_body = modifications.get("post_data") or modifications.get("postData")
                        if tampered_body is not None:
                            if isinstance(tampered_body, str):
                                body_bytes = tampered_body.encode("utf-8")
                            elif isinstance(tampered_body, bytes):
                                body_bytes = tampered_body
                            else:
                                body_bytes = str(tampered_body).encode("utf-8")

                            continue_params["postData"] = base64.b64encode(body_bytes).decode("ascii")

                            # Synchronize or recalculate Content-Length to prevent backend request truncation / smuggling
                            if "headers" in continue_params:
                                updated_headers = []
                                for h_entry in continue_params["headers"]:
                                    if h_entry["name"].lower() == "content-length":
                                        updated_headers.append({"name": "Content-Length", "value": str(len(body_bytes))})
                                    else:
                                        updated_headers.append(h_entry)
                                continue_params["headers"] = updated_headers

                        # Ensure all headers in continue_params are sanitized against HTTP/2 pseudo-headers
                        if "headers" in continue_params:
                            continue_params["headers"] = [
                                h for h in continue_params["headers"]
                                if not h["name"].startswith(":")
                            ]

                        await self.cdp_session.send("Fetch.continueRequest", continue_params)
                        self.tampered_count += 1
                        resolved = True
                        return

                except asyncio.TimeoutError:
                    logger.warning(f"[CDP Interceptor] Tamper callback timed out for request {request_id}. Falling back to default continuation.")
                    self.failed_count += 1
                except Exception as cb_err:
                    logger.warning(f"[CDP Interceptor] Tamper callback error for request {request_id}: {cb_err}. Falling back to default continuation.")
                    self.failed_count += 1

            # Default safe continuation
            await self.cdp_session.send("Fetch.continueRequest", {"requestId": request_id})
            self.continued_count += 1
            resolved = True

        except Exception as e:
            logger.debug(f"[CDP Interceptor] Exception in requestPaused handler: {e}")
            self.failed_count += 1
            if not resolved and self.cdp_session:
                try:
                    await self.cdp_session.send("Fetch.continueRequest", {"requestId": request_id})
                    resolved = True
                except Exception:
                    pass
        finally:
            if not resolved and self.cdp_session:
                # Ultimate fail-safe guarantee: Never allow unhandled pause to hang Chromium
                try:
                    await self.cdp_session.send("Fetch.continueRequest", {"requestId": request_id})
                except Exception:
                    pass

    async def disable_tampering(self) -> None:
        """
        Disables Fetch domain in CDP cleanly.
        """
        if self.cdp_session and self.is_enabled:
            try:
                await self.cdp_session.send("Fetch.disable")
            except Exception as e:
                logger.debug(f"[CDP Interceptor] Error during Fetch.disable: {e}")
            finally:
                self.is_enabled = False
                logger.info("[CDP Interceptor] In-flight Fetch tampering disabled.")

    async def detach(self) -> None:
        """
        Detaches CDP session cleanly.
        """
        await self.disable_tampering()
        if self.cdp_session:
            try:
                await self.cdp_session.detach()
            except Exception:
                pass
            self.cdp_session = None
        self.page = None
