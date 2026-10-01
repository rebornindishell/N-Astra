import asyncio
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Any, Optional
from config import config, resolve_binary
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.core.tool_runner")


class SingleToolRunner:
    """
    Ad-Hoc Tool Runner & History Manager.
    Executes individual security tools, persists execution logs per target,
    and supports custom Python PoC verification scripts and Burp Suite Pro.
    """

    @staticmethod
    async def run_tool(
        tool_name: str,
        target: str,
        custom_args: Optional[str] = None,
        timeout: int = 180,
    ) -> Dict[str, Any]:
        tool_clean = tool_name.lower().strip()
        target_clean = target.strip()
        start_time = time.time()
        result: Dict[str, Any] = {}

        # 1. Burp Suite Pro Active Scan Integration
        if tool_clean in ("burp", "burp_scan", "burp_dast"):
            from integrations.burp.burp_client import BurpSuiteClient
            burp = BurpSuiteClient(base_url=config.burp_base_url, api_key=config.burp_api_key)
            is_conn, msg = await asyncio.to_thread(burp.test_connection)
            if not is_conn:
                result = {
                    "tool": "burp_scan",
                    "target": target_clean,
                    "exit_code": 1,
                    "duration": round(time.time() - start_time, 2),
                    "raw_output": f"[-] Burp Suite REST API Offline: {msg}\nEnsure Burp Suite Pro REST API is running on {config.burp_base_url}",
                }
            else:
                scan_res = await asyncio.to_thread(burp.trigger_active_scan, [target_clean])
                task_id = scan_res.get("task_id")
                # Wait briefly and fetch issues
                await asyncio.sleep(2)
                issues = await asyncio.to_thread(burp.fetch_scan_issues, task_id)
                duration = round(time.time() - start_time, 2)
                result = {
                    "tool": "burp_scan",
                    "target": target_clean,
                    "exit_code": 0,
                    "duration": duration,
                    "task_id": task_id,
                    "issues": issues,
                    "raw_output": f"[+] Burp Suite DAST Active Scan Triggered (Task ID: {task_id})\n"
                                 f"Target: {target_clean}\n"
                                 f"Issues identified: {len(issues)}\n\n"
                                 + json.dumps(issues, indent=2),
                }

        # 2. Custom Python PoC Script Sandbox Runner
        elif tool_clean in ("python_poc", "custom_python_poc", "python_script"):
            script_code = custom_args or ""
            if not script_code.strip():
                script_code = f"""import requests
# Non-destructive test against {target_clean}
try:
    r = requests.get('{target_clean if target_clean.startswith('http') else 'http://' + target_clean}', timeout=5)
    print(f"[+] Status Code: {{r.status_code}}")
    print(f"[+] Response Headers: {{dict(r.headers)}}")
    print(f"[+] Server: {{r.headers.get('server', 'Unknown')}}")
except Exception as e:
    print(f"[-] Request error: {{e}}")
"""
            with tempfile.NamedTemporaryFile(suffix=".py", mode="w", encoding="utf-8", delete=False) as tf:
                tf.write(script_code)
                temp_script_path = tf.name

            try:
                proc = await asyncio.to_thread(
                    subprocess.run,
                    [sys.executable, temp_script_path],
                    capture_output=True,
                    text=True,
                    timeout=min(timeout, 20),
                )
                duration = round(time.time() - start_time, 2)
                stdout = proc.stdout.strip()
                stderr = proc.stderr.strip()
                result = {
                    "tool": "custom_python_poc",
                    "target": target_clean,
                    "exit_code": proc.returncode,
                    "duration": duration,
                    "executed_script": script_code,
                    "raw_output": stdout or stderr or "PoC executed with no stdout.",
                }
            except subprocess.TimeoutExpired:
                result = {
                    "tool": "custom_python_poc",
                    "target": target_clean,
                    "exit_code": 124,
                    "duration": 20.0,
                    "raw_output": "[-] PoC script timed out after 20 seconds.",
                }
            except Exception as exc:
                result = {
                    "tool": "custom_python_poc",
                    "target": target_clean,
                    "exit_code": 1,
                    "duration": round(time.time() - start_time, 2),
                    "raw_output": f"[-] Execution error: {exc}",
                }
            finally:
                try:
                    os.unlink(temp_script_path)
                except Exception:
                    pass

        # 3. Brainstorm AI-Guided Context-Aware Fuzzer
        elif tool_clean in ("brainstorm", "brainstorm_fuzzer", "ai_fuzzer"):
            from core.brainstorm_fuzzer import BrainstormAIFuzzer
            candidate_paths = await BrainstormAIFuzzer.predict_paths(
                target_clean,
                existing_paths=[],
                tech_stack=[custom_args or "General Web"]
            )
            probe_results = await asyncio.to_thread(BrainstormAIFuzzer.probe_paths, target_clean, candidate_paths)
            duration = round(time.time() - start_time, 2)
            result = {
                "tool": "brainstorm_fuzzer",
                "target": target_clean,
                "exit_code": 0,
                "duration": duration,
                "predicted_paths": candidate_paths,
                "discovered_endpoints": probe_results,
                "raw_output": f"=== Brainstorm AI Fuzzer on {target_clean} ===\n"
                             f"Predicted {len(candidate_paths)} high-probability paths using local LLM.\n"
                             f"Discovered {len(probe_results)} active endpoints:\n" +
                             "\n".join([f"  [{r.get('status_code')}] {r.get('url')}" for r in probe_results]),
            }

        # 4. AI Nuclei Template Generator & Scanner
        elif tool_clean in ("ai_nuclei", "nuclei_generator", "ai_template", "ai_nuclei_generator"):
            from core.ai_nuclei_generator import AINucleiTemplateEngine
            prompt_desc = custom_args or f"Vulnerability check for {target_clean}"
            gen_res = await AINucleiTemplateEngine.generate_template(prompt_desc)
            yaml_code = gen_res.get("yaml_content", "")
            
            scan_res = await asyncio.to_thread(AINucleiTemplateEngine.validate_and_scan, yaml_code, target_clean)
            duration = round(time.time() - start_time, 2)
            result = {
                "tool": "ai_nuclei_generator",
                "target": target_clean,
                "exit_code": scan_res.get("exit_code", 0),
                "duration": duration,
                "generated_template": yaml_code,
                "findings": scan_res.get("findings", []),
                "raw_output": f"=== AI-Synthesized Nuclei Template ===\n{yaml_code}\n\n=== Scan Results ===\n{scan_res.get('raw_output')}",
            }

        # 5. HexStrike Intelligent Strategy Engine
        elif tool_clean in ("hexstrike", "hexstrike_strategy", "strategy"):
            from core.hexstrike_decision_engine import HexStrikeDecisionEngine
            techs = [t.strip() for t in (custom_args or "Nginx, FastAPI").split(",")]
            plan = HexStrikeDecisionEngine.optimize_scan_strategy(target_clean, detected_techs=techs)
            duration = round(time.time() - start_time, 2)
            result = {
                "tool": "hexstrike_strategy",
                "target": target_clean,
                "exit_code": 0,
                "duration": duration,
                "strategy_plan": plan,
                "raw_output": f"=== HexStrike AI Strategy Optimizer ===\n" + json.dumps(plan, indent=2),
            }

        # 6. CVE Search Tool
        elif tool_clean in ("cve_search", "cve"):
            from tools.search_tools import search_cve_advisories
            cve_res = search_cve_advisories(target_clean)
            result = {
                "tool": "cve_search",
                "target": target_clean,
                "exit_code": 0,
                "duration": round(time.time() - start_time, 2),
                "raw_output": cve_res,
                "parsed_data": json.loads(cve_res) if cve_res.startswith("{") else {},
            }

        # 7. Headless Browser SPA Inspection Tool
        elif tool_clean in ("browser_spa", "playwright"):
            from tools.browser_tools import inspect_spa_page_async
            browser_res = await inspect_spa_page_async(target_clean)
            result = {
                "tool": "browser_spa",
                "target": target_clean,
                "exit_code": 0,
                "duration": round(time.time() - start_time, 2),
                "raw_output": browser_res,
                "parsed_data": json.loads(browser_res) if browser_res.startswith("{") else {},
            }

        # 8. Binary Tools (subfinder, httpx, naabu, nuclei, katana, dnsx, tlsx, nmap)
        else:
            bin_path = resolve_binary(tool_clean)
            if not shutil.which(bin_path) and not Path(bin_path).is_file():
                result = {
                    "tool": tool_clean,
                    "target": target_clean,
                    "exit_code": 127,
                    "error": f"Binary '{tool_clean}' not found on system PATH.",
                    "raw_output": f"Error: '{tool_clean}' is not recognized as an executable.",
                }
            else:
                if str(bin_path).endswith(".py"):
                    cmd = [sys.executable, str(bin_path)]
                else:
                    cmd = [str(bin_path)]

                if tool_clean == "subfinder":
                    cmd.extend(["-d", target_clean, "-silent"])
                elif tool_clean == "httpx":
                    cmd.extend(["-u", target_clean, "-silent", "-status-code", "-title", "-tech-detect", "-timeout", "5", "-no-color"])
                elif tool_clean == "naabu":
                    cmd.extend(["-host", target_clean, "-silent", "-timeout", "1000"])
                elif tool_clean == "katana":
                    cmd.extend(["-u", target_clean, "-silent", "-jc", "-ct", "5"])
                elif tool_clean == "nuclei":
                    cmd.extend(["-u", target_clean, "-silent", "-severity", "info,low,medium,high,critical", "-duc", "-ni", "-timeout", "5"])
                elif tool_clean == "sqlmap":
                    cmd.extend(["-u", target_clean, "--batch", "--random-agent"])
                elif tool_clean == "dalfox":
                    cmd.extend(["url", "-u", target_clean, "--silence"])
                elif tool_clean == "dnsx":
                    cmd.extend(["-d", target_clean, "-silent", "-a", "-resp"])
                elif tool_clean == "tlsx":
                    cmd.extend(["-u", target_clean, "-silent", "-san", "-cn", "-mm"])
                elif tool_clean == "nmap":
                    cmd.extend(["-sV", target_clean])

                if custom_args:
                    extra_tokens = [tok.strip() for tok in custom_args.split() if tok.strip()]
                    cmd.extend(extra_tokens)

                logger.info(f"[TOOL RUNNER] Executing: {' '.join(cmd)}")
                res = await asyncio.to_thread(run_command_safe, cmd, timeout=timeout)
                duration = round(time.time() - start_time, 2)
                output_str = res.stdout.strip() or res.stderr.strip() or ("Command completed with no output." if res.is_success else f"Error: Exit code {res.exit_code}")

                result = {
                    "tool": tool_clean,
                    "target": target_clean,
                    "command": " ".join(cmd),
                    "exit_code": res.exit_code,
                    "duration": duration,
                    "raw_output": output_str,
                    "is_success": res.is_success,
                }

        # Auto-Save Run History
        try:
            SingleToolRunner.save_run_history(target_clean, result)
        except Exception as e:
            logger.debug(f"Failed to persist tool run history: {e}")

        return result

    @staticmethod
    def save_run_history(target: str, result: Dict[str, Any]) -> Path:
        clean_target = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0] or "general"
        history_dir = config.output_dir / clean_target / "tool_runs"
        history_dir.mkdir(parents=True, exist_ok=True)

        timestamp = int(time.time())
        tool_name = result.get("tool", "tool")
        run_id = f"{timestamp}_{tool_name}"
        result["run_id"] = run_id
        result["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S")

        file_path = history_dir / f"{run_id}.json"
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        return file_path

    @staticmethod
    def list_run_history(target: Optional[str] = None) -> List[Dict[str, Any]]:
        runs = []
        base_dir = config.output_dir
        if not base_dir.exists():
            return []

        target_dirs = [base_dir / target] if target else [d for d in base_dir.iterdir() if d.is_dir()]
        for td in target_dirs:
            runs_dir = td / "tool_runs"
            if runs_dir.is_dir():
                for f in sorted(runs_dir.glob("*.json"), reverse=True):
                    try:
                        with open(f, "r", encoding="utf-8") as rf:
                            data = json.load(rf)
                            runs.append({
                                "run_id": data.get("run_id") or f.stem,
                                "target": data.get("target") or td.name,
                                "tool": data.get("tool", "tool"),
                                "exit_code": data.get("exit_code", 0),
                                "duration": data.get("duration", 0),
                                "timestamp": data.get("timestamp") or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(f.stat().st_mtime)),
                                "file_path": str(f),
                            })
                    except Exception:
                        pass
        return runs

    @staticmethod
    def get_run_details(run_id: str) -> Optional[Dict[str, Any]]:
        base_dir = config.output_dir
        for f in base_dir.rglob(f"{run_id}.json"):
            if f.is_file():
                try:
                    with open(f, "r", encoding="utf-8") as rf:
                        return json.load(rf)
                except Exception:
                    pass
        return None

    @staticmethod
    def delete_run(run_id: str) -> bool:
        base_dir = config.output_dir
        for f in base_dir.rglob(f"{run_id}.json"):
            if f.is_file():
                f.unlink(missing_ok=True)
                return True
        return False
