"""
tools/vespasian_tools.py

Vespasian SPA Crawling & Automated OpenAPI 3.0 Contract Generation Wrapper.
Leverages Praetorian's Vespasian to intercept client-side XHR/Fetch network
traffic in modern Single Page Applications (SPAs) and generate typed REST specifications.
"""

import json
import logging
import os
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config
from services.command_runner import run_command_safe

logger = logging.getLogger("ai_asset_discovery.tools.vespasian_tools")


def get_vespasian_executable() -> Optional[str]:
    """
    Dynamically locates the vespasian binary across PATH, Go bin, and config.
    """
    configured = getattr(config, "vespasian_path", None)
    if configured and Path(configured).exists():
        return str(configured)

    which_path = shutil.which("vespasian") or shutil.which("vespasian.exe")
    if which_path:
        return which_path

    # Common Go bin paths
    go_bin_win = Path.home() / "go" / "bin" / "vespasian.exe"
    if go_bin_win.exists():
        return str(go_bin_win)

    go_bin_nix = Path.home() / "go" / "bin" / "vespasian"
    if go_bin_nix.exists():
        return str(go_bin_nix)

    return None


def run_vespasian_spec_discovery(
    target_url: str,
    output_dir: Optional[Path] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout_str: str = "3m",
    depth: int = 3,
    max_pages: int = 50,
    headless: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Executes 'vespasian scan <url>' with headless browser interception and authentication headers.
    Reconstructs typed OpenAPI specifications directly from runtime SPA network activity.
    
    Returns:
        Dict containing the parsed OpenAPI specification, or None if discovery failed.
    """
    vespasian_bin = get_vespasian_executable()
    if not vespasian_bin:
        logger.debug("[Vespasian] Executable not found. Skipping dynamic SPA specification discovery.")
        return None

    out_dir = output_dir or (config.output_dir / "vespasian")
    out_dir.mkdir(parents=True, exist_ok=True)
    spec_output_file = out_dir / "vespasian_openapi.json"

    # Clean old run artifact if present
    if spec_output_file.exists():
        try:
            spec_output_file.unlink()
        except Exception:
            pass

    cmd = [
        vespasian_bin,
        "scan",
        target_url,
        "--dangerous-allow-private",  # Essential for lab subnets & internal RFC1918 addresses
        "--scope=same-origin",
        "--api-type=auto",
        "-o", str(spec_output_file),
        f"--timeout={timeout_str}",
        f"--depth={depth}",
        f"--max-pages={max_pages}",
        "--no-banner",
    ]

    if headers:
        for k, v in headers.items():
            if k and v:
                cmd.extend(["--header", f"{k}: {v}"])

    if headless:
        cmd.append("--headless")

    logger.info(f"[Vespasian] Initiating headless SPA exploration & API reconstruction against {target_url}...")
    # Allow 30s buffer over timeout_str
    exec_timeout = 210
    result = run_command_safe(cmd, timeout=exec_timeout)

    if spec_output_file.exists() and spec_output_file.stat().st_size > 50:
        try:
            content = spec_output_file.read_text(encoding="utf-8", errors="replace")
            spec_data = json.loads(content)
            if isinstance(spec_data, dict) and ("paths" in spec_data or "openapi" in spec_data or "swagger" in spec_data):
                logger.info(f"[Vespasian] Successfully reconstructed OpenAPI spec with {len(spec_data.get('paths', {}))} paths.")
                return spec_data
        except Exception as parse_err:
            logger.warning(f"[Vespasian] Failed to parse generated specification: {parse_err}")

    # If scan didn't output a spec directly, try crawl + generate
    logger.debug("[Vespasian] Direct scan yielded no specification, attempting crawl & generate fallback...")
    capture_file = out_dir / "vespasian_capture.json"
    crawl_cmd = [
        vespasian_bin,
        "crawl",
        target_url,
        "--scope=same-origin",
        "-o", str(capture_file),
        f"--timeout={timeout_str}",
        f"--depth={depth}",
        f"--max-pages={max_pages}",
        "--no-banner",
    ]
    if headers:
        for k, v in headers.items():
            if k and v:
                crawl_cmd.extend(["--header", f"{k}: {v}"])
    if headless:
        crawl_cmd.append("--headless")

    crawl_res = run_command_safe(crawl_cmd, timeout=exec_timeout)
    if capture_file.exists() and capture_file.stat().st_size > 50:
        gen_cmd = [
            vespasian_bin,
            "generate",
            "rest",
            str(capture_file),
            "-o", str(spec_output_file),
            "--no-banner",
        ]
        run_command_safe(gen_cmd, timeout=60)
        if spec_output_file.exists() and spec_output_file.stat().st_size > 50:
            try:
                content = spec_output_file.read_text(encoding="utf-8", errors="replace")
                spec_data = json.loads(content)
                if isinstance(spec_data, dict) and ("paths" in spec_data or "openapi" in spec_data or "swagger" in spec_data):
                    logger.info(f"[Vespasian] Fallback generate produced OpenAPI spec with {len(spec_data.get('paths', {}))} paths.")
                    return spec_data
            except Exception:
                pass

    logger.debug(f"[Vespasian] No valid OpenAPI specification generated. Output: {result.stdout[:200] if result.stdout else ''}")
    return None


def import_capture_to_json(
    input_file: str,
    output_capture_path: str,
    format_type: str = "har",
    timeout: int = 45,
) -> bool:
    """
    Import traffic capture from external sources (har, burp, mitmproxy) using Vespasian.
    Generates a normalized intermediate capture file.
    """
    vespasian_bin = get_vespasian_executable()
    if not vespasian_bin or not Path(vespasian_bin).exists():
        logger.debug(f"Vespasian binary not found. Skipping import.")
        return False

    if not Path(input_file).exists() or Path(input_file).stat().st_size == 0:
        logger.warning(f"Input capture file '{input_file}' does not exist or is empty.")
        return False

    cmd = [
        vespasian_bin,
        "import",
        format_type,
        input_file,
        "-o", str(output_capture_path),
        "--no-banner",
    ]

    try:
        logger.info(f"[*] Running Vespasian import ({format_type}) from {input_file} -> {output_capture_path}...")
        proc = run_command_safe(cmd, timeout=timeout)
        if proc.returncode == 0 and Path(output_capture_path).exists() and Path(output_capture_path).stat().st_size > 0:
            return True
        logger.warning(f"Vespasian import exited with code {proc.returncode}: {proc.stderr}")
    except Exception as exc:
        logger.warning(f"Vespasian import error: {exc}")

    return False


def generate_api_specification(
    capture_file: str,
    output_spec_path: str,
    api_type: str = "rest",
    deduplicate: bool = True,
    allow_private: bool = True,
    timeout: int = 45,
) -> Optional[str]:
    """
    Generate API specifications (OpenAPI 3.0 / GraphQL / WSDL) from a captured traffic file.
    Returns the output spec path if successful.
    """
    vespasian_bin = get_vespasian_executable()
    if not vespasian_bin or not Path(vespasian_bin).exists():
        logger.debug("Vespasian binary not found. Skipping specification generation.")
        return None

    if not Path(capture_file).exists() or Path(capture_file).stat().st_size == 0:
        logger.warning(f"Input capture file '{capture_file}' does not exist or is empty.")
        return None

    cmd = [
        vespasian_bin,
        "generate",
        api_type,
        capture_file,
        "-o", str(output_spec_path),
        "--no-banner",
    ]
    if deduplicate:
        cmd.append("--deduplicate")
    if allow_private:
        cmd.append("--dangerous-allow-private")

    try:
        logger.info(f"[*] Generating {api_type.upper()} specification via Vespasian -> {output_spec_path}...")
        proc = run_command_safe(cmd, timeout=timeout)
        if proc.returncode == 0 and Path(output_spec_path).exists() and Path(output_spec_path).stat().st_size > 0:
            logger.info(f"[+] Successfully generated API specification: {output_spec_path}")
            return str(output_spec_path)
        logger.warning(f"Vespasian generate exited with code {proc.returncode}: {proc.stderr}")
    except Exception as exc:
        logger.warning(f"Vespasian generate error: {exc}")

    return None


def reconstruct_api_schema_from_har(
    har_file_path: str,
    output_dir: Path,
    api_type: str = "rest",
) -> Optional[str]:
    """
    Convenience orchestrator: Imports a HAR file and generates an OpenAPI/GraphQL specification.
    """
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    capture_path = str(out_dir / "vespasian_capture.json")
    spec_extension = "json" if api_type == "rest" else ("graphql" if api_type == "graphql" else "wsdl")
    spec_path = str(out_dir / f"openapi.{spec_extension}")

    imported = import_capture_to_json(har_file_path, capture_path, format_type="har")
    if not imported:
        return None

    return generate_api_specification(capture_path, spec_path, api_type=api_type)


def convert_transactions_to_har(transactions: List[Dict[str, Any]], har_path: Path) -> Path:
    """
    Converts network transactions captured by Playwright/Katana into a valid minimal HAR 1.2 structure
    for instant ingestion by Vespasian import without performing a redundant crawl.
    """
    import time
    entries = []
    for tx in transactions:
        req = tx.get("request", {})
        resp = tx.get("response", {})
        url = req.get("endpoint") or req.get("url") or ""
        if not url:
            continue
        method = req.get("method", "GET").upper()
        headers_list = [{"name": str(k), "value": str(v)} for k, v in (req.get("headers") or {}).items()]
        
        post_data = None
        body = req.get("body")
        if body:
            post_data = {
                "mimeType": "application/json" if str(body).strip().startswith(("{", "[")) else "application/x-www-form-urlencoded",
                "text": str(body),
            }

        entries.append({
            "startedDateTime": tx.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "time": 50,
            "request": {
                "method": method,
                "url": url,
                "httpVersion": "HTTP/1.1",
                "headers": headers_list,
                "queryString": [],
                "postData": post_data,
                "headersSize": -1,
                "bodySize": len(str(body)) if body else 0,
            },
            "response": {
                "status": resp.get("status_code", 200),
                "statusText": "OK",
                "httpVersion": "HTTP/1.1",
                "headers": [],
                "content": {"size": 0, "mimeType": "application/json"},
                "headersSize": -1,
                "bodySize": 0,
            },
            "cache": {},
            "timings": {"send": 0, "wait": 50, "receive": 0},
        })

    har_obj = {
        "log": {
            "version": "1.2",
            "creator": {"name": "N-Astra-SPACrawler", "version": "1.0"},
            "entries": entries,
        }
    }
    har_path.parent.mkdir(parents=True, exist_ok=True)
    har_path.write_text(json.dumps(har_obj, indent=2), encoding="utf-8")
    return har_path


def reconstruct_from_captured_traffic(
    transactions: List[Dict[str, Any]],
    output_dir: Path,
    api_type: str = "rest",
) -> Optional[Dict[str, Any]]:
    """
    Instantly reconstructs typed API specifications from live SPA network transactions
    captured during crawling, bypassing slow redundant browser exploration.
    Supports:
      - 'rest': OpenAPI 3.0 specification (JSON)
      - 'graphql': GraphQL Schema Definition Language (SDL)
      - 'soap': SOAP WSDL specification (XML)
    """
    if not transactions:
        return None

    har_file = output_dir / "spa_traffic.har"
    convert_transactions_to_har(transactions, har_file)
    spec_path_str = reconstruct_api_schema_from_har(str(har_file), output_dir, api_type=api_type)
    if spec_path_str and Path(spec_path_str).exists() and Path(spec_path_str).stat().st_size > 50:
        try:
            content = Path(spec_path_str).read_text(encoding="utf-8", errors="replace")
            if api_type == "rest":
                return json.loads(content)
            elif api_type == "graphql":
                try:
                    return json.loads(content)
                except Exception:
                    return {"type": "graphql_sdl", "schema": content, "path": spec_path_str}
            elif api_type == "soap":
                return {"type": "soap_wsdl", "xml": content, "path": spec_path_str}
        except Exception as e:
            logger.debug(f"[Vespasian] Schema parse notice ({api_type}): {e}")
    return None


def reconstruct_all_api_schemas(
    transactions: List[Dict[str, Any]],
    output_dir: Path,
) -> Dict[str, Any]:
    """
    Analyzes captured traffic and automatically extracts all present protocols:
    - OpenAPI 3.0 for REST routes
    - GraphQL SDL if GraphQL queries/mutations are present
    - SOAP WSDL if XML/SOAP envelopes are present
    """
    results: Dict[str, Any] = {
        "openapi": None,
        "graphql": None,
        "soap": None,
    }
    if not transactions:
        return results

    # 1. Reconstruct REST OpenAPI 3.0
    results["openapi"] = reconstruct_from_captured_traffic(transactions, output_dir, api_type="rest")

    # 2. Check for GraphQL traffic
    has_graphql = any(
        "/graphql" in (tx.get("request", {}).get("endpoint") or "").lower()
        or "query" in str(tx.get("request", {}).get("body") or "").lower()
        for tx in transactions
    )
    if has_graphql:
        logger.info("[Vespasian] Detected GraphQL traffic in SPA capture; generating GraphQL SDL schema...")
        results["graphql"] = reconstruct_from_captured_traffic(transactions, output_dir, api_type="graphql")

    # 3. Check for SOAP traffic
    has_soap = any(
        any(k in (tx.get("request", {}).get("endpoint") or "").lower() for k in ("/soap", "/ws", "?wsdl"))
        or any(k in str(tx.get("request", {}).get("body") or "").lower() for k in ("<soap:", "<soapenv:", "soapaction"))
        for tx in transactions
    )
    if has_soap:
        logger.info("[Vespasian] Detected SOAP traffic in SPA capture; generating SOAP WSDL...")
        results["soap"] = reconstruct_from_captured_traffic(transactions, output_dir, api_type="soap")

    return results



