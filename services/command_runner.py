import json
import logging
import subprocess
import time
from typing import List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.command_runner")


_SYSTEM_RESOLVERS_FILE = None


def get_system_resolvers_file() -> Optional[str]:
    """
    Detect the active operating system DNS server IPs and write them to a
    reusable resolvers file for tools like Nuclei, Katana, and HTTPX.
    This ensures internal enterprise / lab domain names resolve correctly in Go tools.
    """
    global _SYSTEM_RESOLVERS_FILE
    import os
    if _SYSTEM_RESOLVERS_FILE and os.path.isfile(_SYSTEM_RESOLVERS_FILE):
        return _SYSTEM_RESOLVERS_FILE

    resolvers = []
    try:
        import subprocess, re
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", "Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses"],
            timeout=3,
            text=True,
            errors="ignore",
        )
        for line in out.split():
            line = line.strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", line) and line not in ("127.0.0.1", "0.0.0.0"):
                resolvers.append(line)
    except Exception as e:
        logger.debug(f"Resolver detection error: {e}")

    if not resolvers:
        resolvers = ["8.8.8.8", "1.1.1.1"]

    import tempfile
    res_path = os.path.join(tempfile.gettempdir(), "projectdiscovery_resolvers.txt")
    with open(res_path, "w", encoding="utf-8") as rf:
        rf.write("\n".join(resolvers) + "\n")

    _SYSTEM_RESOLVERS_FILE = res_path
    logger.info(f"Initialized active system DNS resolvers for Go scanners: {resolvers} (file: {res_path})")
    return _SYSTEM_RESOLVERS_FILE


class CommandResult:
    def __init__(
        self,
        command: List[str],
        exit_code: int,
        stdout: str,
        stderr: str,
        duration_seconds: float,
        error: Optional[str] = None,
    ):
        self.command = command
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.duration_seconds = duration_seconds
        self.error = error

    @property
    def is_success(self) -> bool:
        return self.exit_code == 0 and self.error is None


def run_command_safe(
    cmd_args: List[str],
    timeout: Optional[int] = 300,
    cwd: Optional[str] = None,
    stdin_input: Optional[str] = None,
    live_log_path: Optional[str] = None,
    stream_output: bool = False,
) -> CommandResult:
    """
    Safely execute external commands with optional live unbuffered file streaming
    and real-time terminal output so long-running scans can be monitored interactively.
    """
    logger.info(f"Executing command: {' '.join(cmd_args)}")
    start_time = time.time()

    import os
    import sys
    from config import config

    env = os.environ.copy()
    if getattr(config, "proxy", None):
        proxy_val = config.proxy
        if not proxy_val.startswith("http"):
            proxy_val = f"http://{proxy_val}"
        env["HTTP_PROXY"] = proxy_val
        env["HTTPS_PROXY"] = proxy_val
        env["ALL_PROXY"] = proxy_val

    from pathlib import Path
    tool_bin = Path(cmd_args[0]).name
    cmd_str = " ".join(cmd_args)

    # Central raw tools execution log file
    global_log_path = config.output_dir / "raw_tools_execution.log"
    global_log_path.parent.mkdir(parents=True, exist_ok=True)
    global_log_fh = None
    try:
        global_log_fh = open(global_log_path, "a", encoding="utf-8", buffering=1)
        global_log_fh.write(f"\n--- [TOOL EXEC {time.strftime('%Y-%m-%d %H:%M:%S')}] {cmd_str} ---\n")
    except Exception:
        pass

    try:
        from server.events import event_bus
        event_bus.emit(
            "tool_executing",
            {"tool": tool_bin, "command": cmd_str},
            agent_name=tool_bin,
        )
        event_bus.emit(
            "terminal_log",
            {"message": f"[{time.strftime('%H:%M:%S')}] [TOOL_START] {cmd_str}", "level": "info"},
            agent_name=tool_bin,
        )
    except Exception:
        pass

    try:
        if live_log_path or stream_output:
            # Real-time streaming execution via Popen
            if live_log_path:
                os.makedirs(os.path.dirname(os.path.abspath(live_log_path)), exist_ok=True)
            log_fh = open(live_log_path, "a", encoding="utf-8", buffering=1) if live_log_path else None
            if log_fh:
                log_fh.write(f"\n--- [CMD START {time.strftime('%Y-%m-%d %H:%M:%S')}] {cmd_str} ---\n")
                log_fh.flush()

            proc = subprocess.Popen(
                cmd_args,
                stdin=subprocess.PIPE if stdin_input is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,  # Merge stderr into stdout stream for unified live monitoring
                encoding="utf-8",
                errors="replace",
                shell=False,
                cwd=cwd,
                env=env,
                bufsize=1,
            )

            if stdin_input and proc.stdin:
                try:
                    proc.stdin.write(stdin_input)
                    proc.stdin.flush()
                    proc.stdin.close()
                except Exception:
                    pass

            import queue
            import threading

            out_q = queue.Queue()

            def reader_thread(pipe, q):
                try:
                    for l in iter(pipe.readline, ''):
                        q.put(l)
                except Exception:
                    pass
                finally:
                    try:
                        pipe.close()
                    except Exception:
                        pass

            r_thread = threading.Thread(target=reader_thread, args=(proc.stdout, out_q), daemon=True)
            r_thread.start()

            stdout_lines = []
            while True:
                if timeout and (time.time() - start_time) > timeout:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    partial_out = "".join(stdout_lines)
                    raise subprocess.TimeoutExpired(cmd_args, timeout, output=partial_out)
                try:
                    line = out_q.get(timeout=0.2)
                    stdout_lines.append(line)
                    if log_fh:
                        log_fh.write(line)
                        log_fh.flush()
                    if global_log_fh:
                        global_log_fh.write(line)
                        global_log_fh.flush()
                    # Smart console formatting: suppress massive JSON response bodies from cluttering terminal
                    clean_display_line: Optional[str] = None
                    stripped = line.strip()
                    if stripped.startswith("{") and stripped.endswith("}"):
                        try:
                            j_obj = json.loads(stripped)
                            if "template-id" in j_obj or "template_id" in j_obj:
                                t_id = j_obj.get("template-id") or j_obj.get("template_id")
                                info = j_obj.get("info", {})
                                name = info.get("name") if isinstance(info, dict) else t_id
                                sev = (info.get("severity") if isinstance(info, dict) else "INFO") or "INFO"
                                m_url = j_obj.get("matched-at") or j_obj.get("matched_at") or j_obj.get("url") or ""
                                clean_display_line = f"    [+] [{tool_bin}] {name} [{sev.upper()}] -> {m_url}\n"
                            elif "response" in j_obj or "body" in j_obj or "endpoint" in j_obj or len(stripped) > 200:
                                # Crawled URLs, raw responses, or verbose tool JSON objects are suppressed from terminal
                                clean_display_line = None
                            else:
                                clean_display_line = line
                        except Exception:
                            clean_display_line = line
                    else:
                        clean_display_line = line

                    if stream_output and clean_display_line:
                        try:
                            sys.stdout.write(clean_display_line)
                            sys.stdout.flush()
                        except UnicodeEncodeError:
                            safe_line = clean_display_line.encode(sys.stdout.encoding or "utf-8", errors="replace").decode(sys.stdout.encoding or "utf-8", errors="replace")
                            sys.stdout.write(safe_line)
                            sys.stdout.flush()
                        except Exception:
                            pass

                    # Stream live output to web dashboard terminal!
                    try:
                        from server.events import event_bus
                        msg_line = (clean_display_line or "").rstrip("\r\n")
                        if msg_line:
                            event_bus.emit(
                                "terminal_log",
                                {"message": f"[{tool_bin}] {msg_line}", "level": "info", "tool": tool_bin},
                                agent_name=tool_bin,
                            )
                    except Exception:
                        pass
                except queue.Empty:
                    if proc.poll() is not None and out_q.empty():
                        break

            if log_fh:
                log_fh.write(f"--- [CMD END Exit Code: {proc.returncode}] ---\n\n")
                log_fh.flush()
                log_fh.close()

            if global_log_fh:
                global_log_fh.write(f"--- [CMD END Exit Code: {proc.returncode}] ---\n\n")
                global_log_fh.flush()
                global_log_fh.close()

            proc.wait()
            duration = round(time.time() - start_time, 2)
            stdout_text = "".join(stdout_lines)

            try:
                from server.events import event_bus
                event_bus.emit(
                    "terminal_log",
                    {
                        "message": f"[{time.strftime('%H:%M:%S')}] [TOOL_COMPLETE] {tool_bin} finished (exit: {proc.returncode}, duration: {duration}s)",
                        "level": "success" if proc.returncode == 0 else "warning",
                    },
                    agent_name=tool_bin,
                )
            except Exception:
                pass

            return CommandResult(
                command=cmd_args,
                exit_code=proc.returncode or 0,
                stdout=stdout_text,
                stderr="",
                duration_seconds=duration,
            )

        # Standard non-streaming capture
        proc = subprocess.run(
            cmd_args,
            input=stdin_input,
            stdin=subprocess.DEVNULL if stdin_input is None else None,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
            cwd=cwd,
            env=env,
        )
        duration = round(time.time() - start_time, 2)

        if global_log_fh:
            if proc.stdout:
                global_log_fh.write(proc.stdout)
            if proc.stderr:
                global_log_fh.write(proc.stderr)
            global_log_fh.write(f"--- [CMD END Exit Code: {proc.returncode}] ---\n\n")
            global_log_fh.flush()
            global_log_fh.close()
        
        try:
            from server.events import event_bus
            snippet = (proc.stdout or proc.stderr or "").strip()
            event_bus.emit(
                "tool_output",
                {
                    "tool": tool_bin,
                    "command": cmd_str,
                    "exit_code": proc.returncode,
                    "duration": duration,
                    "output_snippet": snippet[:400] if snippet else "Command completed with 0 output bytes.",
                },
                agent_name=tool_bin,
            )
            # Emit preview to terminal
            if snippet:
                preview_lines = snippet.splitlines()[:10]
                for pl in preview_lines:
                    event_bus.emit(
                        "terminal_log",
                        {"message": f"[{tool_bin}] {pl}", "level": "info", "tool": tool_bin},
                        agent_name=tool_bin,
                    )
            event_bus.emit(
                "terminal_log",
                {
                    "message": f"[{time.strftime('%H:%M:%S')}] [TOOL_COMPLETE] {tool_bin} finished (exit: {proc.returncode}, duration: {duration}s)",
                    "level": "success" if proc.returncode == 0 else "warning",
                },
                agent_name=tool_bin,
            )
        except Exception:
            pass

        return CommandResult(
            command=cmd_args,
            exit_code=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            duration_seconds=duration,
        )
    except FileNotFoundError:
        duration = round(time.time() - start_time, 2)
        err_msg = f"Executable not found: '{cmd_args[0]}'"
        logger.error(err_msg)
        return CommandResult(
            command=cmd_args,
            exit_code=127,
            stdout="",
            stderr=err_msg,
            duration_seconds=duration,
            error=err_msg,
        )
    except subprocess.TimeoutExpired as exc:
        duration = round(time.time() - start_time, 2)
        err_msg = f"Command timed out after {timeout} seconds: '{cmd_args[0]}'"
        logger.error(err_msg)
        partial_stdout = getattr(exc, "output", "") or ""
        if isinstance(partial_stdout, bytes):
            partial_stdout = partial_stdout.decode("utf-8", errors="replace")
        return CommandResult(
            command=cmd_args,
            exit_code=124,
            stdout=partial_stdout,
            stderr=err_msg,
            duration_seconds=duration,
            error=err_msg,
        )
    except Exception as exc:
        duration = round(time.time() - start_time, 2)
        err_msg = f"Unexpected command execution error: {exc}"
        logger.error(err_msg)
        return CommandResult(
            command=cmd_args,
            exit_code=1,
            stdout="",
            stderr=err_msg,
            duration_seconds=duration,
            error=err_msg,
        )
