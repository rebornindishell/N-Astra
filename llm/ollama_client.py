import asyncio
import json
import logging
import re
import uuid
import urllib.request
import urllib.error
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


class LocalOllamaChatClient(FunctionInvocationLayer, BaseChatClient):
    """
    Custom MAF-compliant Local Ollama Chat Client.
    Inherits from FunctionInvocationLayer and BaseChatClient.
    Connects to local Ollama REST API (http://localhost:11434) and delegates
    tool execution natively to MAF's FunctionInvocationLayer.
    """

    def __init__(self, host: str = "http://localhost:11434", model: str = "qwen3:8b", **kwargs):
        super().__init__(**kwargs)
        self.host = host.rstrip("/")
        self.model = model

    async def get_response(
        self,
        messages: Sequence[Any],
        **kwargs: Any,
    ) -> ChatResponse:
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
        return await super().get_response(norm_messages, **kwargs)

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
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": ollama_messages,
            "stream": False,
            "options": {
                "num_predict": 512,
                "temperature": 0.2,
            }
        }

        if tools:
            converted_tools = self._convert_tools(tools)
            if converted_tools:
                payload["tools"] = converted_tools

        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.host}/api/chat",
            data=data,
            headers={"Content-Type": "application/json"}
        )

        def _do_http_call():
            import os
            to = float(os.getenv("OLLAMA_TIMEOUT", "145.0"))
            with urllib.request.urlopen(req, timeout=to) as resp:
                return json.loads(resp.read().decode("utf-8"))

        import time
        from core.llm_logger import llm_logger

        start_time = time.perf_counter()
        try:
            resp_data = await asyncio.to_thread(_do_http_call)
        except urllib.error.HTTPError as he:
            latency = (time.perf_counter() - start_time) * 1000.0
            err_body = he.read().decode("utf-8", errors="ignore")
            logger.error(f"Ollama HTTP error {he.code}: {err_body}")
            llm_logger.record_interaction(
                caller="MAF Agent (Ollama)",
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
            latency = (time.perf_counter() - start_time) * 1000.0
            logger.error(f"Failed to communicate with Ollama: {exc}")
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

        latency = (time.perf_counter() - start_time) * 1000.0
        message_obj = resp_data.get("message", {})
        content_text = message_obj.get("content", "")
        # Strip <think>...</think> reasoning blocks from Qwen / DeepSeek models
        if "<think>" in content_text and "</think>" in content_text:
            content_text = re.sub(r"<think>.*?</think>", "", content_text, flags=re.DOTALL).strip()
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
            model=resp_data.get("model", self.model),
            host=self.host,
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
            model=resp_data.get("model", self.model),
            response_id=str(uuid.uuid4()),
        )
