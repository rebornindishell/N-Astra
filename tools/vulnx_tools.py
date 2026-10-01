import json
import logging
import shutil
from typing import List, Dict, Any, Optional
from config import config, resolve_binary
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.vulnx_tools")


def search_vulnerabilities_raw(software_queries: List[str], proxy: Optional[str] = None, timeout: int = 30) -> List[Dict[str, Any]]:
    """
    Query vulnx CLI (ProjectDiscovery CVE search tool) to passively identify High/Critical CVEs matching software versions.
    """
    vulnerabilities: List[Dict[str, Any]] = []
    if not shutil.which("vulnx"):
        logger.debug("vulnx binary not found in PATH, skipping passive CVE database search")
        return vulnerabilities

    vulnx_bin = resolve_binary("vulnx")
    effective_proxy = proxy or getattr(config, "proxy", None)

    for query in software_queries[:10]:
        if not query or len(query) < 3:
            continue
        clean_q = query.split("/")[0].strip()
        cmd = [vulnx_bin, "search", clean_q, "--json", "--silent"]
        if effective_proxy:
            p_url = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
            cmd.extend(["--proxy", p_url])
        res = run_command_safe(cmd, timeout=timeout)
        if res.is_success and res.stdout:
            try:
                data_json = json.loads(res.stdout)
                cve_items = data_json.get("data", []) if isinstance(data_json, dict) else (data_json if isinstance(data_json, list) else [])
                for item in cve_items:
                    if isinstance(item, dict):
                        cve_id = item.get("cve_id") or item.get("doc_id") or item.get("id")
                        severity = (item.get("severity") or "HIGH").upper()
                        summary = item.get("description") or item.get("summary") or item.get("name") or ""
                        if cve_id:
                            vulnerabilities.append({
                                "cve_id": cve_id,
                                "severity": severity,
                                "summary": summary[:200],
                                "query": query,
                                "source": "vulnx",
                            })
            except Exception as exc:
                logger.warning(f"Failed to parse vulnx output for {query}: {exc}")
                continue

    return vulnerabilities
