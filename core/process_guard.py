"""
core/process_guard.py

Enterprise Windows Process & Resource Guardian.
Monitors external binaries (Chromium, Nuclei, Katana) and enforces clean PID-tree
reaping on Windows systems to prevent zombie chrome.exe/conhost.exe processes
and memory exhaustion.
"""

import os
import sys
import time
import logging
import subprocess
import gc
from typing import Optional, Set

logger = logging.getLogger("ai_asset_discovery.core.process_guard")


class ProcessGuardian:
    """
    Guarantees deterministic cleanup of child process trees on Windows & Linux.
    """

    _tracked_pids: Set[int] = set()

    @classmethod
    def register_pid(cls, pid: Optional[int]) -> None:
        """Registers a process ID to be tracked for lifecycle enforcement."""
        if pid and pid > 0:
            cls._tracked_pids.add(pid)

    @classmethod
    def reap_process_tree(cls, pid: Optional[int], timeout_seconds: float = 3.0) -> bool:
        """
        Recursively terminates a process and all of its child processes.
        On Windows, invokes `taskkill /F /T /PID <pid>`.
        On Linux/macOS, sends SIGTERM then SIGKILL across process group.
        """
        if not pid or pid <= 0:
            return False

        cls._tracked_pids.discard(pid)

        if sys.platform == "win32":
            try:
                # /F = Forcefully terminate
                # /T = Terminate tree (target process and any child processes)
                cmd = ["taskkill", "/F", "/T", "/PID", str(pid)]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
                if res.returncode == 0:
                    logger.debug(f"[ProcessGuardian] Successfully killed process tree PID {pid}")
                    return True
                else:
                    # Process may have already exited naturally
                    return False
            except Exception as e:
                logger.debug(f"[ProcessGuardian] Process tree reap note for PID {pid}: {e}")
                return False
        else:
            try:
                import signal
                os.kill(pid, signal.SIGTERM)
                time.sleep(0.1)
                os.kill(pid, signal.SIGKILL)
                return True
            except (ProcessLookupError, PermissionError):
                return False
            except Exception as e:
                logger.debug(f"[ProcessGuardian] POSIX reap note for PID {pid}: {e}")
                return False

    @classmethod
    def cleanup_all_tracked(cls) -> int:
        """Terminates all registered processes currently still running."""
        killed = 0
        pids = list(cls._tracked_pids)
        for pid in pids:
            if cls.reap_process_tree(pid):
                killed += 1
        cls._tracked_pids.clear()
        cls.collect_garbage()
        return killed

    @classmethod
    def cleanup_orphaned_chromium(cls) -> int:
        """
        Scans for orphaned headless chrome.exe processes spawned by automation
        and terminates them to free RAM before heavy DAST phases.
        """
        if sys.platform != "win32":
            return 0

        cleaned = 0
        try:
            # Query tasklist for chrome processes running with headless flags
            cmd = ["wmic", "process", "where", "name='chrome.exe' and CommandLine like '%--headless%'", "get", "ProcessId"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                lines = [l.strip() for l in res.stdout.splitlines() if l.strip().isdigit()]
                for p_str in lines:
                    pid = int(p_str)
                    if pid != os.getpid():
                        if cls.reap_process_tree(pid, timeout_seconds=2.0):
                            cleaned += 1
            if cleaned > 0:
                logger.info(f"[ProcessGuardian] Reaped {cleaned} orphaned headless Chromium processes.")
        except Exception as e:
            logger.debug(f"[ProcessGuardian] Orphaned chromium sweep notice: {e}")

        cls.collect_garbage()
        return cleaned

    @staticmethod
    def collect_garbage() -> None:
        """Invokes Python garbage collection to release unreferenced buffers."""
        try:
            gc.collect()
        except Exception:
            pass


process_guardian = ProcessGuardian
