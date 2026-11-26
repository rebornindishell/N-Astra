import asyncio
import json
import logging
import math
import re
import uuid
import urllib.request
import urllib.error
from contextvars import ContextVar
from typing import Any, List, Dict, Mapping, Optional, Sequence

from agent_framework import (
    BaseChatClient,
    FunctionInvocationLayer,
    ChatResponse,
    Message,
    Content,
    FunctionTool,
)

logger = logging.getLogger("ai_asset_discovery.llm.ollama_client")
_response_options = ContextVar("local_llm_response_options", default={})

class ModelSelectionError(ValueError):
    retryable = False


class LocalOllamaChatClient(FunctionInvocationLayer, BaseChatClient):
    """
    Custom MAF-compliant Local Ollama Chat Client.
    Inherits from FunctionInvocationLayer and BaseChatClient.
    Connects to the configured local inference endpoint and delegates
    tool execution natively to MAF's FunctionInvocationLayer.
    """

    def __init__(self, host: Optional[str] = None, model: Optional[str] = None,
                 think: Optional[bool] = None, num_ctx: Optional[int] = None,
                 repeat_penalty: Optional[float] = None, **kwargs):
        super().__init__(**kwargs)
        if host is None or model is None:
            from config import config
            host = config.ollama_host if host is None else host
            model = config.ollama_model if model is None else model
        if not isinstance(host, str) or not host.strip() or not isinstance(model, str) or not model.strip():
            raise ValueError("A local inference host and model must be configured")
        self.host = host.strip().rstrip("/")
        self.model = model
        self._validate_runtime_controls(think, num_ctx, repeat_penalty)
        self.think = think
        self.num_ctx = num_ctx
        self.repeat_penalty = repeat_penalty

    @staticmethod
    def _validate_runtime_controls(think, num_ctx, repeat_penalty=None) -> None:
        if think is not None and not isinstance(think, bool):
            raise ValueError("think must be a boolean or None")
        if num_ctx is not None and (type(num_ctx) is not int or num_ctx <= 0):
            raise ValueError("num_ctx must be a positive integer")
        if repeat_penalty is not None and (
            type(repeat_penalty) not in (int, float) or not math.isfinite(repeat_penalty) or repeat_penalty <= 0
        ):
            raise ValueError("repeat_penalty must be a finite positive number")

    async def get_response(
        self,
        messages: Sequence[Any],
        **kwargs: Any,
    ) -> ChatResponse:
        if isinstance(messages, str):
            messages = [messages]
        norm_messages: List[Message] = []
        for m in messages:
            if isinstance(m, Message):
                norm_messages.append(m)
            elif isinstance(m, dict):
                role = str(m.get("role", "user"))
                content_str = str(m.get("content", ""))
                norm_messages.append(Message(role=role, contents=[Content("text", text=content_str)]))
            elif isinstance(m, str):
                norm_messages.append(Message(role="user", contents=[Content("text", text=m)]))
            else:
                norm_messages.append(Message(role="user", contents=[Content("text", text=str(m))]))
        think = kwargs.get("think", self.think)
        num_ctx = kwargs.get("num_ctx", self.num_ctx)
        repeat_penalty = kwargs.get("repeat_penalty", self.repeat_penalty)
        self._validate_runtime_controls(think, num_ctx, repeat_penalty)
        # Preserve request-local transport options across framework option normalization.
        options_token = _response_options.set({
            "schema": kwargs.get("format") or kwargs.get("schema") or kwargs.get("response_format"),
            "request_timeout": kwargs.get("request_timeout"),
            "max_tokens": kwargs.get("max_tokens"),
            "think": think,
            "num_ctx": num_ctx,
            "repeat_penalty": repeat_penalty,
        })
        try:
            try:
                return await super().get_response(norm_messages, **kwargs)
            except TypeError:
                return await self._inner_get_response(norm_messages, **kwargs)
        finally:
            _response_options.reset(options_token)

    def _convert_tools(self, tools: Sequence[Any]) -> List[Dict[str, Any]]:
        ollama_tools = []
        for tool in tools:
            if hasattr(tool, "to_json_schema_spec"):
                spec = tool.to_json_schema_spec()
                ollama_tools.append({
                    "type": "function",
                    "function": {
                        "name": spec.get("name"),
                        "description": spec.get("description", ""),
                        "parameters": spec.get("parameters", {}),
                    }
                })
            elif isinstance(tool, dict) and "function" in tool:
                ollama_tools.append(tool)
            elif isinstance(tool, dict) and "name" in tool:
                ollama_tools.append({
                    "type": "function",
                    "function": {
                        "name": tool.get("name"),
                        "description": tool.get("description", ""),
                        "parameters": tool.get("parameters", {}),
                    }
                })
        return ollama_tools

    def _convert_messages(self, messages: Sequence[Any]) -> List[Dict[str, Any]]:
        if isinstance(messages, str):
            messages = [messages]
        ollama_messages = []
        for msg in messages:
            if isinstance(msg, dict):
                ollama_messages.append({
                    "role": str(msg.get("role", "user")).lower(),
                    "content": str(msg.get("content", "")),
                })
                continue
            elif isinstance(msg, str):
                ollama_messages.append({"role": "user", "content": msg})
                continue

            role_str = str(getattr(msg, "role", "user")).lower()
            
            # Aggregate text and tool calls/results
            text_parts = []
            tool_calls = []
            tool_result_content = None

            contents = getattr(msg, "contents", [msg]) if hasattr(msg, "contents") else [msg]
            for content in contents:
                if isinstance(content, str):
                    text_parts.append(content)
                elif hasattr(content, "text") and content.text:
                    text_parts.append(content.text)
                elif hasattr(content, "type"):
                    type_str = str(content.type).lower()
                    if "function_call" in type_str or "tool_call" in type_str:
                        name = getattr(content, "name", "")
                        args = getattr(content, "arguments", {})
                        if isinstance(args, str):
                            try:
                                args = json.loads(args)
                            except Exception:
                                pass
                        tool_calls.append({
                            "id": getattr(content, "call_id", str(uuid.uuid4())),
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": args,
                            }
                        })
                    elif "function_result" in type_str or "tool_result" in type_str:
                        result_data = getattr(content, "result", "")
                        tool_result_content = json.dumps(result_data) if not isinstance(result_data, str) else result_data

            if role_str == "tool" or tool_result_content is not None:
                ollama_messages.append({
                    "role": "tool",
                    "content": tool_result_content or "\n".join(text_parts),
                })
            else:
                entry: Dict[str, Any] = {
                    "role": role_str,
                    "content": "\n".join(text_parts),
                }
                if tool_calls:
                    entry["tool_calls"] = tool_calls
                ollama_messages.append(entry)

        return ollama_messages

    async def _inner_get_response(
        self,
        messages: Sequence[Message],
        tools: Optional[Sequence[FunctionTool]] = None,
        tool_choice: Optional[Any] = None,
        **kwargs: Any,
    ) -> ChatResponse:
        ollama_messages = self._convert_messages(messages)
        import time
        now = time.time()
        if getattr(self, "_circuit_broken_until", 0) > now:
            raise RuntimeError(f"Ollama host {self.host} is temporarily unreachable (circuit breaker active)")

        def _prepare_and_send(target_host: str, target_model: str):
            # Auto-detect whether host is llama-server / OpenAI-compatible or Ollama
            is_openai_api = False
            available_models = []
            # Explicit Ollama controls select the existing native transport;
            # an OpenAI-compatible endpoint must not silently ignore them.
            native_controls = (_response_options.get().get("think") is not None
                               or _response_options.get().get("num_ctx") is not None
                               or _response_options.get().get("repeat_penalty") is not None)
            if not native_controls:
                try:
                    chk_req = urllib.request.Request(f"{target_host}/v1/models")
                    with urllib.request.urlopen(chk_req, timeout=1.5) as chk_res:
                        if chk_res.status == 200:
                            is_openai_api = True
                            try:
                                m_data = json.loads(chk_res.read().decode("utf-8"))
                                available_models = [m.get("id") for m in m_data.get("data", []) if m.get("id")]
                            except Exception:
                                pass
                except Exception:
                    pass

            if not is_openai_api:
                try:
                    chk_req = urllib.request.Request(f"{target_host}/api/tags")
                    with urllib.request.urlopen(chk_req, timeout=1.5) as chk_res:
                        if chk_res.status == 200:
                            m_data = json.loads(chk_res.read().decode("utf-8"))
                            available_models = [m.get("name") for m in m_data.get("models", []) if m.get("name")]
                except Exception:
                    pass

            # Resolve the requested model or its standard untagged :latest alias.
            # Never replace it with a fuzzy match or an arbitrary loaded model.
            active_model = target_model
            if available_models:
                if target_model in available_models:
                    active_model = target_model
                elif ":" not in target_model and target_model + ":latest" in available_models:
                    active_model = target_model + ":latest"
                else:
                    raise ModelSelectionError(f"Requested model {target_model!r} is unavailable at the configured endpoint")

            # Constrained Decoding Support (CDM)
            schema_arg = kwargs.get("schema") or kwargs.get("format") or kwargs.get("response_format") or _response_options.get().get("schema")

            if is_openai_api:
                payload: Dict[str, Any] = {
                    "model": active_model,
                    "messages": ollama_messages,
                    "stream": False,
                    "temperature": 0.2,
                    "max_tokens": int(_response_options.get().get("max_tokens") or 2048),
                    "presence_penalty": 0.1,
                    "frequency_penalty": 0.1,
                }
                if tools:
                    converted_tools = self._convert_tools(tools)
                    if converted_tools:
                        payload["tools"] = converted_tools

                if schema_arg:
                    if hasattr(schema_arg, "model_json_schema"):
                        payload["response_format"] = {
                            "type": "json_schema",
                            "json_schema": {
                                "name": getattr(schema_arg, "__name__", "StructuredOutput"),
                                "schema": schema_arg.model_json_schema(),
                                "strict": True,
                            },
                        }
                    elif isinstance(schema_arg, dict):
                        payload["response_format"] = schema_arg
                    elif schema_arg == "json":
                        payload["response_format"] = {"type": "json_object"}

                endpoint = f"{target_host}/v1/chat/completions"
            else:
                payload: Dict[str, Any] = {
                    "model": active_model,
                    "messages": ollama_messages,
                    "stream": False,
                    "options": {
                        "num_ctx": int(_response_options.get().get("num_ctx") or 16384),
                        "num_predict": int(_response_options.get().get("max_tokens") or 4096),
                        "temperature": 0.5,
                        "repeat_penalty": (_response_options.get()["repeat_penalty"]
                                           if _response_options.get().get("repeat_penalty") is not None else 1.2),
                        "repeat_last_n": 512,
                    }
                }
                if _response_options.get().get("think") is not None:
                    payload["think"] = _response_options.get()["think"]
                if tools:
                    converted_tools = self._convert_tools(tools)
                    if converted_tools:
                        payload["tools"] = converted_tools

                if schema_arg:
                    if hasattr(schema_arg, "model_json_schema"):
                        payload["format"] = schema_arg.model_json_schema()
                    else:
                        payload["format"] = schema_arg

                endpoint = f"{target_host}/api/chat"

            data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                endpoint,
                data=data,
                headers={"Content-Type": "application/json"}
            )
            import os
            to = min(float(os.getenv("OLLAMA_TIMEOUT", "300.0")), float(_response_options.get().get("request_timeout") or os.getenv("OLLAMA_TIMEOUT", "300.0")))
            with urllib.request.urlopen(req, timeout=to) as resp:
                return json.loads(resp.read().decode("utf-8")), active_model, target_host

        def _is_host_reachable(host_url: str, timeout: float = 1.5) -> bool:
            try:
                import socket
                import urllib.parse
                parsed = urllib.parse.urlparse(host_url)
                h = parsed.hostname or "127.0.0.1"
                p = parsed.port or (443 if parsed.scheme == "https" else 80)
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                err = s.connect_ex((h, p))
                s.close()
                return err == 0
            except Exception:
                return False

        def _do_http_call():
            target_host = self.host
            target_model = self.model

            # Active Health-Check & Automatic Local Failover (Flaw #17)
            # If configured remote host is unreachable on LAN, instantly failover to local loopback
            if target_host not in ("http://127.0.0.1:11434", "http://localhost:11434"):
                if not _is_host_reachable(target_host, timeout=1.5):
                    local_host = "http://127.0.0.1:11434"
                    if _is_host_reachable(local_host, timeout=1.0):
                        logger.warning(
                            f"[OllamaClient ⚠️] Primary host {target_host} is unreachable. "
                            f"Failing over to local host: {local_host}"
                        )
                        target_host = local_host

            logger.debug(f"[OllamaClient] Dispatching request to Ollama host: {target_host} (Model: {target_model})")
            return _prepare_and_send(target_host, target_model)

        import time
        from core.llm_logger import llm_logger

        start_time = time.perf_counter()
        try:
            resp_data, active_model_used, active_host_used = await asyncio.to_thread(_do_http_call)
        except urllib.error.HTTPError as he:
            latency = (time.perf_counter() - start_time) * 1000.0
            err_body = he.read().decode("utf-8", errors="ignore")
            logger.error(f"Local LLM HTTP error {he.code}: {err_body}")
            llm_logger.record_interaction(
                caller="MAF Agent (Local LLM)",
                prompt=ollama_messages,
                response="",
                model=self.model,
                host=self.host,
                provider="ollama",
                latency_ms=latency,
                status="error",
                error_message=f"HTTP {he.code}: {err_body}",
                tools=converted_tools if tools else None,
            )
            raise RuntimeError(f"Ollama API returned HTTP {he.code}: {err_body}")
        except Exception as exc:
            self._consecutive_failures = (0 if isinstance(exc, ModelSelectionError) else
                                          getattr(self, "_consecutive_failures", 0) + 1)
            if self._consecutive_failures >= 3:
                self._circuit_broken_until = time.time() + 30.0
            latency = (time.perf_counter() - start_time) * 1000.0
            logger.error("Local inference request failed: %s", exc)
            llm_logger.record_interaction(
                caller="MAF Agent (Ollama)",
                prompt=ollama_messages,
                response="",
                model=self.model,
                host=self.host,
                provider="ollama",
                latency_ms=latency,
                status="error",
                error_message=str(exc),
                tools=converted_tools if tools else None,
            )
            raise

        self._consecutive_failures = 0
        latency = (time.perf_counter() - start_time) * 1000.0
        if "choices" in resp_data and len(resp_data["choices"]) > 0:
            message_obj = resp_data["choices"][0].get("message", {})
        else:
            message_obj = resp_data.get("message", {})
        content_text = message_obj.get("content", "")
        # Strip <think>...</think> reasoning blocks from Qwen / DeepSeek models
        if "<think>" in content_text:
            if "</think>" in content_text:
                content_text = re.sub(r"<think>.*?</think>", "", content_text, flags=re.DOTALL).strip()
            else:
                content_text = ""

        # Only final response content can become executable model output.
        raw_tool_calls = message_obj.get("tool_calls", [])

        contents: List[Content] = []
        if content_text:
            contents.append(Content("text", text=content_text))

        for tc in raw_tool_calls:
            fn = tc.get("function", {})
            call_id = tc.get("id") or str(uuid.uuid4())
            fn_name = fn.get("name", "")
            fn_args = fn.get("arguments", {})
            if isinstance(fn_args, str):
                try:
                    fn_args = json.loads(fn_args)
                except Exception:
                    pass
            contents.append(
                Content(
                    "function_call",
                    name=fn_name,
                    arguments=fn_args,
                    call_id=call_id,
                )
            )

        # Log conversation to central audit trail and web stream
        llm_logger.record_interaction(
            caller="MAF Agent (Ollama)",
            prompt=ollama_messages,
            response=content_text or (json.dumps(raw_tool_calls) if raw_tool_calls else ""),
            model=resp_data.get("model", active_model_used),
            host=active_host_used,
            provider="ollama",
            latency_ms=latency,
            status="success",
            tools=converted_tools if tools else None,
        )

        resp_msg = Message(
            role="assistant",
            contents=contents if contents else [Content("text", text="")],
        )

        return ChatResponse(
            messages=[resp_msg],
            model=resp_data.get("model", active_model_used),
            response_id=str(uuid.uuid4()),
            additional_properties={"transport_metadata": {
                "model": resp_data.get("model", active_model_used),
                "finish_reason": (resp_data.get("choices") or [{}])[0].get("finish_reason") or resp_data.get("done_reason"),
                "prompt_tokens": resp_data.get("prompt_eval_count", (resp_data.get("usage") or {}).get("prompt_tokens")),
                "completion_tokens": resp_data.get("eval_count", (resp_data.get("usage") or {}).get("completion_tokens")),
                "total_duration_ns": resp_data.get("total_duration"),
                "load_duration_ns": resp_data.get("load_duration"),
                "thinking_requested": _response_options.get().get("think"),
                "context_requested": _response_options.get().get("num_ctx"),
                "repeat_penalty_requested": _response_options.get().get("repeat_penalty"),
                "transport": "openai_compatible" if "choices" in resp_data else "ollama_native",
                "thinking_output_present": bool(message_obj.get("thinking") or message_obj.get("reasoning_content")),
                "final_output_characters": len(content_text),
            }},
        )
