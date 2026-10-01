import shutil
import sys
from pathlib import Path
from typing import Dict, List, Tuple, Any

ALL_SUPPORTED_TOOLS: Dict[str, Dict[str, str]] = {
    "brainstorm_fuzzer": {
        "category": "AI / Intelligent Fuzzing",
        "description": "AI-guided context-aware path & backup file predictor (Invicti Brainstorm)",
        "install_note": "Integrated native Python + Local LLM engine (Ready)",
    },
    "ai_nuclei_generator": {
        "category": "AI / Template Synthesis",
        "description": "Automated natural language & CVE Nuclei YAML generator & scanner (Nuclei-API)",
        "install_note": "Integrated native Python + Local LLM engine (Ready)",
    },
    "hexstrike_strategy": {
        "category": "AI / Strategy & Optimization",
        "description": "Intelligent tool selection & parameter optimization engine (HexStrike v6.0)",
        "install_note": "Integrated native Python engine (Ready)",
    },
    "subfinder": {
        "category": "EASM / Recon",
        "description": "Fast passive subdomain enumeration",
        "install_go": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "install_winget": "winget install ProjectDiscovery.Subfinder",
    },
    "httpx": {
        "category": "Web / Probing",
        "description": "HTTP probing, status codes & technology detection",
        "install_go": "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "install_winget": "winget install ProjectDiscovery.httpx",
    },
    "naabu": {
        "category": "Network / Ports",
        "description": "Fast SYN/CONNECT port scanning engine",
        "install_go": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "install_winget": "winget install ProjectDiscovery.naabu",
    },
    "nuclei": {
        "category": "Vulnerability Assessor",
        "description": "Fast template-based vulnerability scanner (CLI Stage 1)",
        "install_go": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "install_winget": "winget install ProjectDiscovery.nuclei",
    },
    "nuclei_dast_server": {
        "category": "DAST / Live Server",
        "description": "Nuclei v3 persistent live DAST server daemon (-dts, -dast)",
        "install_note": "Integrated Nuclei daemon service (Ready)",
    },
    "katana": {
        "category": "Web / Crawler",
        "description": "Next-generation web crawler & JavaScript endpoint parser",
        "install_go": "go install -v github.com/projectdiscovery/katana/cmd/katana@latest",
        "install_winget": "winget install ProjectDiscovery.katana",
    },
    "nmap": {
        "category": "Network / Infrastructure",
        "description": "Comprehensive network mapper & service version detector",
        "install_winget": "winget install Insecure.Nmap",
    },
    "playwright": {
        "category": "Headless Browser",
        "description": "Headless Chromium browser for dynamic SPA DOM testing",
        "install_pip": "pip install playwright && playwright install chromium",
    },
    "burp": {
        "category": "Web / DAST & Proxy",
        "description": "Burp Suite Professional / Enterprise REST API & DAST Scanner",
        "install_note": "Ensure Burp Suite Pro REST API or extension is listening on configured port (e.g. 1337 or 8080)",
    },
    "dnsx": {
        "category": "DNS Intelligence",
        "description": "Multi-purpose DNS resolution and wildcard filter",
        "install_go": "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    },
    "tlsx": {
        "category": "TLS Intelligence",
        "description": "Fast TLS certificate collector and SAN extractor",
        "install_go": "go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
    },
    "arjun": {
        "category": "API / Parameter Discovery",
        "description": "Hidden HTTP parameter discovery suite",
        "install_pip": "pip install arjun",
    },
    "trufflehog": {
        "category": "Secrets & Supply Chain",
        "description": "Deep git repository secret scanner",
        "install_go": "go install github.com/trufflesecurity/trufflehog/v3@latest",
    },
}


def get_all_tools_registry() -> List[Dict[str, Any]]:
    """Returns the live status, resolved path, and install guidance for all tools."""
    from config import resolve_binary
    registry = []
    for name, info in ALL_SUPPORTED_TOOLS.items():
        # Native AI modules are always built-in
        if name in ("brainstorm_fuzzer", "ai_nuclei_generator", "hexstrike_strategy"):
            is_installed = True
            resolved_path = "Native Engine (Built-In AI Module)"
        elif name == "playwright":
            try:
                import playwright
                is_installed = True
                resolved_path = "Python Package (playwright)"
            except ImportError:
                is_installed = False
                resolved_path = "Not installed in venv"
        elif name == "nuclei_dast_server":
            from core.nuclei_dast_server import nuclei_dast_server
            nuclei_bin = resolve_binary("nuclei")
            has_nuclei = shutil.which(nuclei_bin) is not None or Path(nuclei_bin).is_file()
            is_running = nuclei_dast_server.is_running()
            is_installed = has_nuclei
            resolved_path = f"Nuclei v3 DAST Daemon ({'Active on :9055' if is_running else 'Standby'})" if has_nuclei else "Nuclei v3 binary required"
        elif name == "burp":
            from integrations.burp.burp_client import BurpSuiteClient
            is_installed = True
            resolved_path = "REST/GraphQL Integration Client"
        else:
            resolved = resolve_binary(name)
            is_installed = shutil.which(resolved) is not None or Path(resolved).is_file()
            resolved_path = resolved if is_installed else "Not found in PATH"

        registry.append({
            "name": name,
            "category": info.get("category", "General"),
            "description": info.get("description", ""),
            "is_installed": is_installed,
            "resolved_path": resolved_path,
            "install_guide": info.get("install_go") or info.get("install_pip") or info.get("install_winget") or info.get("install_note", "Install via package manager"),
        })
    return registry


def verify_required_tools(tools: List[str]) -> Tuple[bool, List[str]]:
    missing = [t for t in tools if not shutil.which(t)]
    return (len(missing) == 0, missing)
