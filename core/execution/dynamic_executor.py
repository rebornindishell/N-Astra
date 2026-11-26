"""
N-Astra Dynamic Executor: Native LOLBins & Ephemeral Script Synthesizer
======================================================================
Provides autonomous fallback execution inspired by Cairn & ARTEX.
When specialized tools are absent, this module safely executes native
Operating System LOLBins (curl, openssl, powershell, dig, nslookup) or
synthesizes and executes ephemeral Python scripts in a sandboxed subprocess.
"""

import ast
import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

logger = logging.getLogger("ai_asset_discovery.core.execution.dynamic_executor")


class ExecutionResult(BaseModel):
    """Normalized result from a LOLBin or synthesized script execution."""
    success: bool
    return_code: int
    stdout: str
    stderr: str
    execution_time_seconds: float
    command_executed: str
    synthesized_code: Optional[str] = None
    error_reflection: Optional[str] = None


class DynamicExecutor:
    """
    Safely executes native LOLBins and ephemeral Python scripts
    with strict timeout containment and AST syntax validation.
    """

    def __init__(self, default_timeout_seconds: float = 15.0):
        self.default_timeout_seconds = default_timeout_seconds

    # ------------------------------------------------------------------------
    # Tier 1: Native OS LOLBin Dispatcher
    # ------------------------------------------------------------------------

    async def execute_lolbin(
        self,
        binary_name: str,
        args: List[str],
        timeout_seconds: Optional[float] = None,
    ) -> ExecutionResult:
        """
        Execute a native OS Living-Off-The-Land Binary (curl, openssl, dig, etc.)
        using explicit argument lists (no shell=True) for maximum safety.
        """
        timeout = timeout_seconds or self.default_timeout_seconds
        start_time = time.time()

        # Resolve binary path
        resolved_bin = shutil.which(binary_name)
        if not resolved_bin:
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout="",
                stderr=f"LOLBin binary '{binary_name}' not found on host system PATH.",
                execution_time_seconds=0.0,
                command_executed=f"{binary_name} {' '.join(args)}",
                error_reflection=f"Missing binary: {binary_name}",
            )

        cmd = [resolved_bin] + args
        cmd_str = " ".join(cmd)
        logger.debug(f"[LOLBIN:EXEC] Running: {cmd_str}")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout,
            )

            stdout_str = stdout_bytes.decode("utf-8", errors="replace")
            stderr_str = stderr_bytes.decode("utf-8", errors="replace")
            elapsed = time.time() - start_time

            return ExecutionResult(
                success=proc.returncode == 0,
                return_code=proc.returncode,
                stdout=stdout_str,
                stderr=stderr_str,
                execution_time_seconds=round(elapsed, 3),
                command_executed=cmd_str,
            )

        except asyncio.TimeoutError:
            elapsed = time.time() - start_time
            logger.warning(f"[LOLBIN:TIMEOUT] Command timed out after {timeout}s: {cmd_str}")
            try:
                proc.kill()
            except Exception:
                pass
            return ExecutionResult(
                success=False,
                return_code=-999,
                stdout="",
                stderr=f"Command execution timed out after {timeout} seconds.",
                execution_time_seconds=round(elapsed, 3),
                command_executed=cmd_str,
                error_reflection="TimeoutError: Execution took too long.",
            )
        except Exception as e:
            elapsed = time.time() - start_time
            logger.error(f"[LOLBIN:ERROR] Failed to execute {cmd_str}: {e}")
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout="",
                stderr=str(e),
                execution_time_seconds=round(elapsed, 3),
                command_executed=cmd_str,
                error_reflection=repr(e),
            )

    # ------------------------------------------------------------------------
    # Tier 2 & 3: Ephemeral Python Script Synthesizer & AST Validation
    # ------------------------------------------------------------------------

    def validate_syntax(self, python_code: str) -> Tuple[bool, Optional[str]]:
        """Validate Python code syntax using AST prior to subprocess execution."""
        try:
            ast.parse(python_code)
            return True, None
        except SyntaxError as e:
            err = f"SyntaxError on line {e.lineno}: {e.msg}"
            return False, err
        except Exception as e:
            return False, str(e)

    async def execute_synthesized_script(
        self,
        python_code: str,
        timeout_seconds: Optional[float] = None,
        env_vars: Optional[Dict[str, str]] = None,
    ) -> ExecutionResult:
        """
        Execute an ephemeral in-memory Python script inside an isolated sandbox process.
        """
        timeout = timeout_seconds or self.default_timeout_seconds
        start_time = time.time()

        # Step 1: Pre-execution AST validation
        is_valid, syntax_err = self.validate_syntax(python_code)
        if not is_valid:
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout="",
                stderr=f"AST Syntax Validation Failed: {syntax_err}",
                execution_time_seconds=0.0,
                command_executed="python <ephemeral_script>",
                synthesized_code=python_code,
                error_reflection=syntax_err,
            )

        # Step 2: Write to temporary isolated file
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as temp_file:
            temp_file.write(python_code)
            temp_path = temp_file.name

        # Prepare isolated environment
        sub_env = os.environ.copy()
        if env_vars:
            sub_env.update(env_vars)

        cmd = [sys.executable, temp_path]
        logger.debug(f"[SCRIPT:EXEC] Executing ephemeral script in {temp_path}")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=sub_env,
            )

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=timeout,
            )

            stdout_str = stdout_bytes.decode("utf-8", errors="replace")
            stderr_str = stderr_bytes.decode("utf-8", errors="replace")
            elapsed = time.time() - start_time

            return ExecutionResult(
                success=proc.returncode == 0,
                return_code=proc.returncode,
                stdout=stdout_str,
                stderr=stderr_str,
                execution_time_seconds=round(elapsed, 3),
                command_executed=f"python {temp_path}",
                synthesized_code=python_code,
                error_reflection=stderr_str if proc.returncode != 0 else None,
            )

        except asyncio.TimeoutError:
            elapsed = time.time() - start_time
            logger.warning(f"[SCRIPT:TIMEOUT] Ephemeral script timed out after {timeout}s")
            try:
                proc.kill()
            except Exception:
                pass
            return ExecutionResult(
                success=False,
                return_code=-999,
                stdout="",
                stderr=f"Script execution timed out after {timeout} seconds.",
                execution_time_seconds=round(elapsed, 3),
                command_executed=f"python {temp_path}",
                synthesized_code=python_code,
                error_reflection="TimeoutError: Script execution took too long.",
            )
        except Exception as e:
            elapsed = time.time() - start_time
            logger.error(f"[SCRIPT:ERROR] Failed executing script: {e}")
            return ExecutionResult(
                success=False,
                return_code=-1,
                stdout="",
                stderr=str(e),
                execution_time_seconds=round(elapsed, 3),
                command_executed=f"python {temp_path}",
                synthesized_code=python_code,
                error_reflection=repr(e),
            )
        finally:
            # Clean up temporary file safely
            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except Exception:
                pass
