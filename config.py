import os
import shutil
import sys
from pathlib import Path
from typing import Dict, Optional
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv()


def resolve_binary(name: str) -> str:
    """
    Resolve executable path dynamically from Go bin, PATH, virtual environments,
    or common install locations.
    """
    user_home = Path.home()

    # Prioritize dedicated tool binaries (e.g. ProjectDiscovery Go binaries)
    # over generic PATH or Python wrapper scripts (like Python312/Scripts/httpx.EXE)
    go_paths = [
        user_home / "go" / "bin" / f"{name}.exe",
        user_home / "go" / "bin" / name,
    ]
    for gp in go_paths:
        if gp.exists():
            return str(gp)

    found = shutil.which(name)
    if found:
        return found

    # Check known local discovery paths
    project_root = Path(__file__).resolve().parent
    candidate_paths = [
        user_home / "Downloads" / "dalfox-v3.2.2-windows-x86_64" / "dalfox-v3.2.2-windows-x86_64" / f"{name}.exe",
        user_home / "Downloads" / "sqlmap-1.10" / "sqlmap-1.10" / f"{name}.py",
        user_home / "Downloads" / "sqlmap-1.10" / "sqlmap-1.10" / name,
        project_root / "venv" / "Scripts" / f"{name}.exe",
        project_root / "venv" / "bin" / name,
        Path("venv") / "Scripts" / f"{name}.exe",
        Path("venv") / "bin" / name,
    ]
    for p in candidate_paths:
        if p.exists():
            return str(p)

    return name


class AppConfig(BaseModel):
    llm_provider: str = Field(default_factory=lambda: os.getenv("LLM_PROVIDER", "ollama"))
    ollama_host: str = Field(default_factory=lambda: os.getenv("OLLAMA_HOST", os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")))
    ollama_model: str = Field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen3:8b"))
    ollama_sec_host: Optional[str] = Field(default_factory=lambda: os.getenv("OLLAMA_SEC_HOST", None))
    ollama_sec_model: Optional[str] = Field(default_factory=lambda: os.getenv("OLLAMA_SEC_MODEL", None))
    ollama_timeout: float = Field(default_factory=lambda: float(os.getenv("OLLAMA_TIMEOUT", "300.0")))
    gemini_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("GEMINI_API_KEY", os.getenv("GOOGLE_API_KEY", None)))
    gemini_model: str = Field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-3.6-flash"))
    lmstudio_base_url: str = Field(default_factory=lambda: os.getenv("LMSTUDIO_BASE_URL", "http://127.0.0.1:1234/v1"))
    lmstudio_model: str = Field(default_factory=lambda: os.getenv("LMSTUDIO_MODEL", ""))
    output_dir: Path = Field(default_factory=lambda: Path(os.getenv("OUTPUT_DIR", "output")))
    log_level: str = Field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))
    proxy: Optional[str] = Field(default_factory=lambda: os.getenv("HTTP_PROXY", os.getenv("PROXY", None)))

    # Tool executable paths dynamically resolved via PATH
    subfinder_path: str = Field(default_factory=lambda: resolve_binary("subfinder"))
    httpx_path: str = Field(default_factory=lambda: resolve_binary("httpx"))
    nuclei_path: str = Field(default_factory=lambda: resolve_binary("nuclei"))
    naabu_path: str = Field(default_factory=lambda: resolve_binary("naabu"))
    katana_path: str = Field(default_factory=lambda: resolve_binary("katana"))
    dnsx_path: str = Field(default_factory=lambda: resolve_binary("dnsx"))
    tlsx_path: str = Field(default_factory=lambda: resolve_binary("tlsx"))
    ffuf_path: str = Field(default_factory=lambda: resolve_binary("ffuf"))
    dalfox_path: str = Field(default_factory=lambda: resolve_binary("dalfox"))
    sqlmap_path: str = Field(default_factory=lambda: resolve_binary("sqlmap"))
    arjun_path: str = Field(default_factory=lambda: resolve_binary("arjun"))
    vespasian_path: str = Field(default_factory=lambda: resolve_binary("vespasian"))

    # Burp Suite Pro Configuration
    burp_base_url: str = Field(default_factory=lambda: os.getenv("BURP_BASE_URL", "http://127.0.0.1:1337"))
    burp_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("BURP_API_KEY", None))
    burp_proxy_url: str = Field(default_factory=lambda: os.getenv("BURP_PROXY_URL", "http://127.0.0.1:8080"))
    burp_mcp_port: int = Field(default_factory=lambda: int(os.getenv("BURP_MCP_PORT", "9876")))
    nvd_api_key: Optional[str] = Field(default_factory=lambda: os.getenv("NVD_API_KEY", None))

    # External wordlist / template paths
    seclists_path: Path = Field(
        default_factory=lambda: Path(
            os.getenv(
                "SECLISTS_PATH",
                str(Path.home() / "Downloads" / "SecLists-master" / "SecLists-master"),
            )
        )
    )
    nuclei_dast_templates_path: Path = Field(
        default_factory=lambda: Path(
            os.getenv(
                "NUCLEI_DAST_TEMPLATES_PATH",
                str(
                    (Path.home() / "nuclei-templates" / "dast")
                    if (Path.home() / "nuclei-templates" / "dast").exists()
                    else (Path.home() / "Documents" / "dast" / "nuclei-dast-templates-yaml")
                ),
            )
        )
    )
    nuclei_templates_dir: Path = Field(
        default_factory=lambda: Path(
            os.getenv(
                "NUCLEI_TEMPLATES_DIR",
                str(Path.home() / "nuclei-templates"),
            )
        )
    )
    nuclei_rag_db: Path = Field(
        default_factory=lambda: Path(
            os.getenv(
                "NUCLEI_RAG_DB",
                "data/nuclei_templates_index.db",
            )
        )
    )

    def resolve_binary(self, name: str) -> str:
        return resolve_binary(name)


config = AppConfig()


def verify_environment() -> Dict[str, bool]:
    """Diagnostic check verifying Python, MAF, Ollama, and security tools."""
    results = {}
    print("[+] Phase 0 — Environment Validation")
    print(f"    - Python Version: {sys.version.split()[0]}")

    # 1. MAF
    try:
        import agent_framework
        print(f"    - MAF Version: {getattr(agent_framework, '__version__', 'Installed')}")
        results["maf"] = True
    except ImportError as e:
        print(f"    [!] MAF Error: {e}")
        results["maf"] = False

    # 2. Active LLM Provider
    provider = config.llm_provider.lower().strip()
    if provider == "gemini":
        gemini_key = config.gemini_api_key or os.getenv("GEMINI_API_KEY")
        if gemini_key:
            print(f"    - LLM Provider: Google Gemini ({config.gemini_model})")
            print(f"    - Gemini API Key configured: True ({gemini_key[:6]}...{gemini_key[-4:]})")
            results["gemini"] = True
            results["model"] = True
        else:
            print(f"    [!] Gemini API Key missing. Set GEMINI_API_KEY in .env")
            results["gemini"] = False
            results["model"] = False
    elif provider == "ollama":
        try:
            import requests
            r = requests.get(f"{config.ollama_host}/api/tags", timeout=15)
            if r.status_code == 200:
                models = [m.get("name") for m in r.json().get("models", [])]
                print(f"    - Ollama Connected: {config.ollama_host}")
                model_exists = any(config.ollama_model in m for m in models)
                print(f"    - Model '{config.ollama_model}' present: {model_exists}")
                results["ollama"] = True
                results["model"] = model_exists
            else:
                print(f"    [!] Ollama returned status code {r.status_code}")
                results["ollama"] = False
                results["model"] = False
        except Exception as e:
            print(f"    [!] Ollama Connection Error: {e}")
            results["ollama"] = False
            results["model"] = False
    else:
        print(f"    - LLM Provider: {provider}")
        results[provider] = True
        results["model"] = True

    # 3. Security Tools (PATH Resolution)
    tools = {
        "subfinder": config.subfinder_path,
        "httpx (ProjectDiscovery)": config.httpx_path,
        "naabu": config.naabu_path,
        "nuclei": config.nuclei_path,
        "katana": config.katana_path,
        "dalfox (XSS Scanner)": config.dalfox_path,
        "sqlmap (SQLi Engine)": config.sqlmap_path,
        "arjun (Param Discovery)": config.arjun_path,
        "ffuf (Content Fuzzer)": config.ffuf_path,
        "vespasian (API Reconstructor)": config.vespasian_path,
    }

    for name, path in tools.items():
        resolved = shutil.which(path) or (Path(path).is_file() if path else False)
        is_available = bool(resolved)
        display_path = shutil.which(path) or path
        print(f"    - Binary '{name}': {'FOUND (' + str(display_path) + ')' if is_available else 'MISSING'}")
        results[name] = is_available

    return results
