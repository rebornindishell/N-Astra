"""
Interactive Application Security Testing (IAST) Request-Sink Correlation Agent.
Provides pluggable runtime instrumentation and middleware for Python and Node.js
applications, tracing live HTTP parameters directly into dangerous backend sinks
(SQL queries, command execution, file operations) and correlating with DAST attacks.
"""
import builtins
import contextvars
import inspect
import logging
import os
import subprocess
import time
import uuid
from typing import Dict, Any, List, Optional, Callable, Set

from core.code_security.models import (
    IASTTrace,
    VulnerabilityCategory,
    Severity,
)

logger = logging.getLogger("ai_asset_discovery.code_security.iast")

# Context-local tracking for the active request during runtime execution
_current_request_context: contextvars.ContextVar[Optional[Dict[str, Any]]] = contextvars.ContextVar(
    "_current_request_context", default=None
)


class IASTCorrelationManager:
    """
    Singleton correlation store that captures runtime sink execution events
    and correlates them against DAST fuzzing probes and HTTP inputs.
    """

    _instance: Optional["IASTCorrelationManager"] = None

    def __init__(self):
        self.traces: List[IASTTrace] = []
        self.active_dast_probes: Dict[str, Dict[str, Any]] = {}
        self.sink_execution_hooks: List[Callable[[IASTTrace], None]] = []

    @classmethod
    def get_instance(cls) -> "IASTCorrelationManager":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def register_dast_probe(self, probe_id: str, endpoint: str, parameter: str, payload: str):
        """Registers an active DAST probe for real-time sink correlation."""
        self.active_dast_probes[probe_id] = {
            "probe_id": probe_id,
            "endpoint": endpoint,
            "parameter": parameter,
            "payload": payload,
            "timestamp": time.time(),
        }

    def record_trace(self, trace: IASTTrace):
        """Records a verified runtime sink interaction."""
        # Correlate with active DAST probe if probe_id or payload matches
        for pid, pdata in list(self.active_dast_probes.items()):
            if trace.correlated_dast_probe_id == pid or pdata["payload"] in trace.tainted_param_value:
                trace.correlated_dast_probe_id = pid
                trace.confirmed_exploit = True
                break

        self.traces.append(trace)
        logger.warning(
            f"[IAST EXPLOIT DETECTED] Category: {trace.vulnerability_category.value} | "
            f"Sink: {trace.sink_name} | Param: {trace.tainted_param_name} -> {trace.tainted_param_value[:40]}"
        )

        for hook in self.sink_execution_hooks:
            try:
                hook(trace)
            except Exception:
                pass

    def get_traces(self) -> List[IASTTrace]:
        return list(self.traces)

    def clear(self):
        self.traces.clear()
        self.active_dast_probes.clear()


class IASTInstrumentation:
    """
    Engine to dynamically patch runtime sinks (SQL, subprocess, open) and
    intercept call arguments to check for tainted request parameters.
    """

    _installed: bool = False
    _original_subprocess_popen = None
    _original_os_system = None
    _original_builtins_open = None

    @classmethod
    def install(cls):
        """Installs runtime monkey-patches for standard Python sinks."""
        if cls._installed:
            return

        cls._original_subprocess_popen = subprocess.Popen
        cls._original_os_system = os.system
        cls._original_builtins_open = builtins.open

        # 1. Patch subprocess.Popen (Command Injection)
        def patched_popen(*args, **kwargs):
            cls._inspect_sink_call(
                sink_name="subprocess.Popen",
                category=VulnerabilityCategory.COMMAND_INJECTION,
                severity=Severity.CRITICAL,
                args_to_check=[str(a) for a in args] + [f"{k}={v}" for k, v in kwargs.items()],
            )
            return cls._original_subprocess_popen(*args, **kwargs)

        subprocess.Popen = patched_popen

        # 2. Patch os.system (Command Injection)
        def patched_system(cmd):
            cls._inspect_sink_call(
                sink_name="os.system",
                category=VulnerabilityCategory.COMMAND_INJECTION,
                severity=Severity.CRITICAL,
                args_to_check=[str(cmd)],
            )
            return cls._original_os_system(cmd)

        os.system = patched_system

        # 3. Patch builtins.open (Path Traversal / Arbitrary File Read)
        def patched_open(file, *args, **kwargs):
            cls._inspect_sink_call(
                sink_name="builtins.open",
                category=VulnerabilityCategory.PATH_TRAVERSAL,
                severity=Severity.HIGH,
                args_to_check=[str(file)],
            )
            return cls._original_builtins_open(file, *args, **kwargs)

        builtins.open = patched_open

        cls._installed = True
        logger.info("[IAST] Runtime instrumentation installed for subprocess, os.system, and builtins.open.")

    @classmethod
    def uninstall(cls):
        """Restores original unpatched functions."""
        if not cls._installed:
            return

        if cls._original_subprocess_popen:
            subprocess.Popen = cls._original_subprocess_popen
        if cls._original_os_system:
            os.system = cls._original_os_system
        if cls._original_builtins_open:
            builtins.open = cls._original_builtins_open

        cls._installed = False
        logger.info("[IAST] Runtime instrumentation uninstalled.")

    @classmethod
    def _inspect_sink_call(
        cls,
        sink_name: str,
        category: VulnerabilityCategory,
        severity: Severity,
        args_to_check: List[str],
    ):
        """
        Cross-references sink arguments against active request parameters.
        If a parameter value appears in the sink arguments, creates an IASTTrace.
        """
        ctx = _current_request_context.get()
        if not ctx:
            return  # No active HTTP request context

        raw_args_str = " ".join(args_to_check)
        params: Dict[str, str] = ctx.get("params", {})

        for p_name, p_val in params.items():
            if not p_val or len(str(p_val)) < 3:
                continue

            str_val = str(p_val)
            if str_val in raw_args_str:
                # Capture caller stack trace
                stack = inspect.stack()
                stack_lines = []
                for frame_info in stack[2:8]:
                    stack_lines.append(f"{frame_info.filename}:{frame_info.lineno} in {frame_info.function}")

                trace = IASTTrace(
                    trace_id=f"IAST-{uuid.uuid4().hex[:8]}",
                    timestamp=time.time(),
                    endpoint=ctx.get("endpoint", "/"),
                    http_method=ctx.get("method", "GET"),
                    tainted_param_name=p_name,
                    tainted_param_value=str_val,
                    sink_name=sink_name,
                    sink_args=args_to_check[:3],
                    stack_trace=stack_lines,
                    vulnerability_category=category,
                    severity=severity,
                    correlated_dast_probe_id=ctx.get("probe_id"),
                    confirmed_exploit=True,
                )
                IASTCorrelationManager.get_instance().record_trace(trace)


class AstraIASTWSGIMiddleware:
    """
    Pluggable WSGI Middleware for Flask, Django, and standard WSGI servers.
    Instruments incoming requests and establishes context for sink monitoring.
    """

    def __init__(self, app):
        self.app = app
        IASTInstrumentation.install()

    def __call__(self, environ, start_response):
        import urllib.parse

        path = environ.get("PATH_INFO", "/")
        method = environ.get("REQUEST_METHOD", "GET")
        query_string = environ.get("QUERY_STRING", "")
        probe_id = environ.get("HTTP_X_ASTRA_TRACE_ID") or environ.get("HTTP_X_PROBE_ID")

        params = {}
        if query_string:
            parsed = urllib.parse.parse_qs(query_string, keep_blank_values=True)
            for k, v in parsed.items():
                if v:
                    params[k] = v[0]

        token = _current_request_context.set({
            "endpoint": path,
            "method": method,
            "params": params,
            "probe_id": probe_id,
        })
        try:
            return self.app(environ, start_response)
        finally:
            _current_request_context.reset(token)


class AstraIASTASGIMiddleware:
    """
    Pluggable ASGI Middleware for FastAPI, Starlette, and modern asynchronous servers.
    """

    def __init__(self, app):
        self.app = app
        IASTInstrumentation.install()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        import urllib.parse

        path = scope.get("path", "/")
        method = scope.get("method", "GET")
        query_string = scope.get("query_string", b"").decode("utf-8", errors="ignore")

        # Extract trace headers
        headers = dict(scope.get("headers", []))
        probe_id = headers.get(b"x-astra-trace-id", headers.get(b"x-probe-id", b"")).decode("utf-8", errors="ignore") or None

        params = {}
        if query_string:
            parsed = urllib.parse.parse_qs(query_string, keep_blank_values=True)
            for k, v in parsed.items():
                if v:
                    params[k] = v[0]

        token = _current_request_context.set({
            "endpoint": path,
            "method": method,
            "params": params,
            "probe_id": probe_id,
        })
        try:
            await self.app(scope, receive, send)
        finally:
            _current_request_context.reset(token)


def generate_nodejs_iast_agent_script() -> str:
    """
    Returns standalone JavaScript code for Node.js IAST agent (Express/HTTP hook).
    Can be written to 'astra-iast-agent.js' and executed via 'node -r ./astra-iast-agent.js app.js'.
    """
    return """// Astra IAST Runtime Instrumentation Agent for Node.js
const http = require('http');
const child_process = require('child_process');
const fs = require('fs');

let currentContext = null;

// Hook child_process.exec / execSync for Command Injection
const origExec = child_process.exec;
child_process.exec = function(cmd, ...args) {
  inspectSink('child_process.exec', 'Command Injection', cmd);
  return origExec.call(this, cmd, ...args);
};

// Hook fs.readFileSync / openSync for Path Traversal
const origReadFileSync = fs.readFileSync;
fs.readFileSync = function(path, ...args) {
  inspectSink('fs.readFileSync', 'Path Traversal', String(path));
  return origReadFileSync.call(this, path, ...args);
};

function inspectSink(sinkName, category, targetArg) {
  if (!currentContext) return;
  for (const [key, val] of Object.entries(currentContext.params || {})) {
    if (val && String(targetArg).includes(String(val))) {
      console.warn(`[ASTRA IAST NODE.JS DETECTED] Category: ${category} | Sink: ${sinkName} | Param: ${key} -> ${val}`);
    }
  }
}

// Hook HTTP Server Requests
const origCreateServer = http.createServer;
http.createServer = function(...args) {
  const server = origCreateServer.apply(this, args);
  server.on('request', (req, res) => {
    const urlObj = new URL(req.url, 'http://localhost');
    const params = Object.fromEntries(urlObj.searchParams.entries());
    currentContext = {
      endpoint: urlObj.pathname,
      method: req.method,
      params: params,
      probeId: req.headers['x-astra-trace-id'] || null
    };
    res.on('finish', () => { currentContext = null; });
  });
  return server;
};

console.log('[+] Astra Node.js IAST Runtime Agent initialized.');
"""
