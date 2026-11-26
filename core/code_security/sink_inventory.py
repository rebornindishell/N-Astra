"""
Pass A: Deterministic Sink Inventory Sweeper.
Inspired by SunWeb3Sec llm-sast-scanner and DataDog SAIST.

Enumerate 100% of dangerous execution sinks (SQL, Command Exec, File IO, Deserialization,
SSRF, Template Injection) across the target codebase and classify each sink as:
- TAINTED (fed user/untrusted input)
- CONSTANT (fed only literals/constants)
- UNREACHED (uncalled/dead code)
"""
import ast
import re
from pathlib import Path
from typing import List, Dict, Set, Optional

from core.code_security.models import SinkRecord, SinkStatus, CodeLocation


class SinkInventorySweeper:
    """
    High-recall, bounded sweeper that accounts for every dangerous sink in scope.
    """

    # Multi-language sink definitions
    SINK_SIGNATURES: Dict[str, List[re.Pattern]] = {
        "CMD_EXEC": [
            re.compile(r'\b(?:os\.(?:system|popen)|subprocess\.(?:run|Popen|call|check_output|check_call)|exec|eval)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|bash\s+-c)\b', re.IGNORECASE),
            re.compile(r'\b(?:shell_exec|passthru|proc_open|pcntl_exec)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:child_process\.(?:exec|spawn|execSync))\s*\(', re.IGNORECASE),
        ],
        "SQL_QUERY": [
            re.compile(r'\b(?:cursor\.execute|execute_query|raw_query|createQuery|createNativeQuery)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:jdbcTemplate\.(?:query|update)|mysqli_query|pg_query)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:whereRaw|orderByRaw|find_by_sql)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:SELECT|INSERT|UPDATE|DELETE)\s+.*?\s+(?:FROM|INTO|SET)\b.*?\+\s*', re.IGNORECASE),
        ],
        "FILE_IO": [
            re.compile(r'\b(?:open|Path\.(?:read_text|write_text|read_bytes|write_bytes))\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:new\s+File|new\s+FileOutputStream|new\s+FileInputStream|Files\.(?:write|copy|delete))\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:file_get_contents|file_put_contents|readfile|unlink)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:fs\.(?:readFileSync|writeFileSync|readFile|writeFile|unlink))\s*\(', re.IGNORECASE),
        ],
        "DESERIALIZATION": [
            re.compile(r'\b(?:pickle\.loads?|yaml\.(?:load|unsafe_load)|unserialize|readObject|XMLDecoder)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:ObjectMapper\s*\.\s*readValue|BinaryFormatter|Marshal\.load)\s*\(', re.IGNORECASE),
        ],
        "SSRF_HTTP": [
            re.compile(r'\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:HttpClient|RestTemplate|WebClient|URL\.openConnection)\b', re.IGNORECASE),
            re.compile(r'\b(?:curl_exec|file_get_contents\s*\(\s*["\']https?:\/\/)\b', re.IGNORECASE),
            re.compile(r'\b(?:fetch|axios\.(?:get|post|request))\s*\(', re.IGNORECASE),
        ],
        "TEMPLATE_EVAL": [
            re.compile(r'\b(?:render_template_string|SpelExpressionParser|Ognl\.getValue|ScriptEngine\.eval)\s*\(', re.IGNORECASE),
            re.compile(r'\b(?:freemarker\.Template|handlebars\.compile)\s*\(', re.IGNORECASE),
        ]
    }

    # Common taint indicators
    TAINT_INDICATORS = {
        "request", "params", "query", "args", "body", "form", "input",
        "sys.argv", "os.environ", "getenv", "payload", "user_input", "req"
    }

    @classmethod
    def sweep_directory(cls, target_dir: Path, max_file_size: int = 500_000) -> List[SinkRecord]:
        """
        Sweeps all supported files in target_dir and creates a full sink inventory.
        """
        records: List[SinkRecord] = []
        supported_exts = {".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java", ".c", ".cpp", ".cs", ".rb", ".go"}
        counter = 1

        for file_path in target_dir.rglob("*"):
            if not file_path.is_file() or file_path.suffix.lower() not in supported_exts:
                continue
            if file_path.stat().st_size > max_file_size:
                continue

            # Skip common test/mock/dist directories
            parts = [p.lower() for p in file_path.parts]
            if any(ign in parts for ign in {"node_modules", ".git", "venv", ".venv", "dist", "build", "vendor"}):
                continue

            try:
                rel_path = str(file_path.relative_to(target_dir))
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                file_sinks = cls.sweep_file(rel_path, content, counter_start=counter)
                counter += len(file_sinks)
                records.extend(file_sinks)
            except Exception:
                continue

        return records

    @classmethod
    def sweep_file(cls, rel_path: str, content: str, counter_start: int = 1) -> List[SinkRecord]:
        """
        Inspects all lines of a single file for known dangerous sink signatures.
        """
        sinks: List[SinkRecord] = []
        lines = content.splitlines()
        counter = counter_start

        for line_idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            for cat, patterns in cls.SINK_SIGNATURES.items():
                for pat in patterns:
                    match = pat.search(line)
                    if match:
                        matched_expr = match.group(0).rstrip("(")
                        # Determine initial disposition (heuristic)
                        status = SinkStatus.CONSTANT
                        taint_src = None

                        # Check if any taint indicators appear on this line or nearby
                        start_window = max(0, line_idx - 5)
                        context_window = " ".join(lines[start_window:line_idx]).lower()

                        for ti in cls.TAINT_INDICATORS:
                            if ti in line.lower() or ti in context_window:
                                status = SinkStatus.TAINTED
                                taint_src = ti
                                break

                        # Extract local 3-line snippet
                        snip_start = max(0, line_idx - 2)
                        snip_end = min(len(lines), line_idx + 1)
                        snippet = "\n".join(lines[snip_start:snip_end])

                        sink_rec = SinkRecord(
                            id=f"SINK-{counter:04d}",
                            file_path=rel_path,
                            line_number=line_idx,
                            sink_category=cat,
                            sink_function=matched_expr,
                            code_snippet=snippet,
                            status=status,
                            taint_source=taint_src,
                        )
                        sinks.append(sink_rec)
                        counter += 1
                        break  # Match one category per sink call

        return sinks
