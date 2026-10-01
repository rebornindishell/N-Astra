import json
import logging
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from config import config

logger = logging.getLogger("ai_asset_discovery.core.llm_logger")


class LLMConversationLogger:
    """
    Centralized Audit Logger and Real-Time Streamer for all platform <-> LLM conversations.
    Records every prompt requested, model parameters, and raw LLM completions.
    Persists atomically to JSONL and broadcasts events over the server SSE bus.
    """

    _instance: Optional["LLMConversationLogger"] = None
    _lock = threading.Lock()

    def __init__(self):
        self._history: List[Dict[str, Any]] = []
        self._max_memory_history = 300
        self._log_file: Path = config.output_dir / "llm_conversations.jsonl"
        self._active_target: Optional[str] = None
        self._ensure_log_file()

    @classmethod
    def get_instance(cls) -> "LLMConversationLogger":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def set_active_target(self, target: str):
        """Optionally set current target scope to create target-specific log files."""
        self._active_target = target

    def _ensure_log_file(self):
        try:
            self._log_file.parent.mkdir(parents=True, exist_ok=True)
            if not self._log_file.exists():
                self._log_file.touch()
        except Exception as exc:
            logger.warning(f"Failed to initialize LLM conversation log file: {exc}")

    def record_interaction(
        self,
        caller: str,
        prompt: Union[str, List[Dict[str, Any]], Dict[str, Any]],
        response: Union[str, Dict[str, Any]],
        model: str,
        host: Optional[str] = None,
        provider: str = "ollama",
        latency_ms: float = 0.0,
        status: str = "success",
        error_message: Optional[str] = None,
        target: Optional[str] = None,
        tools: Optional[List[Any]] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Record an LLM request/response interaction, persist to disk, and stream to Web UI.
        """
        now = datetime.now()
        timestamp_iso = now.isoformat()
        timestamp_display = now.strftime("%H:%M:%S")

        interaction_id = f"llm_{int(time.time() * 1000)}_{os.urandom(2).hex()}"
        active_target = target or self._active_target or ""

        # Normalize prompt representation
        clean_prompt = prompt
        if isinstance(prompt, list):
            # Formatted list of message dicts
            formatted_messages = []
            for m in prompt:
                if isinstance(m, dict):
                    formatted_messages.append({"role": m.get("role", "user"), "content": m.get("content", "")})
                else:
                    formatted_messages.append({"role": "user", "content": str(m)})
            clean_prompt = formatted_messages
        elif isinstance(prompt, str):
            clean_prompt = prompt.strip()

        # Normalize response representation
        clean_response = response
        if isinstance(response, str):
            clean_response = response.strip()

        record = {
            "id": interaction_id,
            "timestamp": timestamp_iso,
            "display_time": timestamp_display,
            "caller": caller,
            "provider": provider,
            "model": model,
            "host": host or config.ollama_host,
            "target": active_target,
            "latency_ms": round(latency_ms, 2),
            "status": status,
            "error": error_message,
            "request": {
                "prompt": clean_prompt,
                "tools": tools or [],
                "options": options or {},
            },
            "response": clean_response,
        }

        # 1. Update in-memory ring buffer
        with self._lock:
            self._history.append(record)
            if len(self._history) > self._max_memory_history:
                self._history.pop(0)

        # 2. Append atomically to global disk file
        try:
            with open(self._log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception as exc:
            logger.error(f"Failed to write interaction to {self._log_file}: {exc}")

        # 3. If target is active, append to target-specific raw/llm_conversations.jsonl
        if active_target:
            try:
                target_raw_dir = config.output_dir / active_target / "raw"
                target_raw_dir.mkdir(parents=True, exist_ok=True)
                target_file = target_raw_dir / "llm_conversations.jsonl"
                with open(target_file, "a", encoding="utf-8") as tf:
                    tf.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception:
                pass

        # 4. Stream to Web UI via event_bus
        self._broadcast_event(record)

        return record

    def _broadcast_event(self, record: Dict[str, Any]):
        try:
            from server.events import event_bus

            # A. Broadcast dedicated structured LLM event for the UI stream
            event_bus.emit(
                event_type="llm_interaction",
                data=record,
                agent_name=record.get("caller", "LocalLLM"),
            )

            # B. Format a human-readable snippet for the Mission Terminal console
            display_time = record.get("display_time", "")
            caller = record.get("caller", "LLM")
            model = record.get("model", "ollama")
            lat = record.get("latency_ms", 0)

            # Extract short preview text for terminal
            req_preview = ""
            raw_req = record.get("request", {}).get("prompt", "")
            if isinstance(raw_req, str):
                req_preview = (raw_req[:90] + "...") if len(raw_req) > 90 else raw_req
            elif isinstance(raw_req, list) and raw_req:
                last_m = raw_req[-1]
                cnt = last_m.get("content", "") if isinstance(last_m, dict) else str(last_m)
                req_preview = (cnt[:90] + "...") if len(cnt) > 90 else cnt

            resp_preview = ""
            raw_resp = record.get("response", "")
            if isinstance(raw_resp, str):
                resp_preview = (raw_resp[:120] + "...") if len(raw_resp) > 120 else raw_resp
            elif isinstance(raw_resp, dict):
                resp_preview = json.dumps(raw_resp)[:120]

            terminal_msg = (
                f"[{display_time}] [LLM DIALOGUE] [{caller}] -> {model} ({lat}ms) | "
                f"REQ: \"{req_preview}\" => RESP: \"{resp_preview}\""
            )

            event_bus.emit(
                event_type="terminal_log",
                data={
                    "message": terminal_msg,
                    "level": "info",
                    "caller": caller,
                    "model": model,
                },
                agent_name="LLM-Telemetry",
            )
        except Exception as exc:
            logger.debug(f"Event broadcasting skipped: {exc}")

    def get_recent_conversations(self, limit: int = 50, caller_filter: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return cached conversations with optional filtering."""
        with self._lock:
            # If in-memory is empty, try hydrating from disk
            if not self._history and self._log_file.exists():
                try:
                    lines = self._log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    for line in lines[-self._max_memory_history:]:
                        if line.strip():
                            self._history.append(json.loads(line))
                except Exception:
                    pass

            items = list(self._history)

        if caller_filter:
            items = [x for x in items if caller_filter.lower() in str(x.get("caller", "")).lower()]

        return items[-limit:]

    def clear(self):
        """Clears memory and empties disk log."""
        with self._lock:
            self._history.clear()
            try:
                if self._log_file.exists():
                    self._log_file.write_text("", encoding="utf-8")
            except Exception:
                pass


# Global singleton logger
llm_logger = LLMConversationLogger.get_instance()
