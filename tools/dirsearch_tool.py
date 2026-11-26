"""
Dirsearch Pre-Authentication Discovery Tool (Phase 4).

Executes targeted pre-authentication content and sensitive path discovery
prior to deep authentication and authenticated crawling:
1. Wraps local dirsearch.exe with strict rate-limiting (--max-rate 20, -t 8).
2. Uses the curated data/sensitive_preauth.txt wordlist.
3. Automatically falls back to native differential fuzzer (tools.fuzz_tools) if dirsearch CLI fails.
4. Identifies:
   - Sensitive disclosures (.env, .git, backups, actuator) -> Verified findings.
   - API specifications (swagger.json, openapi.json, api-docs) -> Ingested by APIAuthEngine.
   - Alternate login portals -> Ingested into authentication candidate pool.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.tools.dirsearch_tool")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DEFAULT_WORDLIST = DATA_DIR / "sensitive_preauth.txt"


class DirsearchTool:
    """
    Orchestrates pre-authentication content discovery using dirsearch CLI or native differential fallback.
    """

    def __init__(self, binary_path: Optional[str] = None):
        self.binary_path = binary_path or shutil.which("dirsearch") or "dirsearch"
        self._is_available: Optional[bool] = None

    def is_available(self) -> bool:
        if self._is_available is None:
            try:
                proc = subprocess.run(
                    [self.binary_path, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                self._is_available = proc.returncode == 0 or "dirsearch" in proc.stdout.lower() or "dirsearch" in proc.stderr.lower()
            except Exception:
                self._is_available = False
        return self._is_available

    def run_preauth_discovery(
        self,
        target_url: str,
        wordlist_path: Optional[str] = None,
        max_rate: int = 20,
        threads: int = 8,
        timeout: int = 60,
        proxy: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes pre-auth discovery against the target root.

        Returns:
            Dict containing:
                - discovered_endpoints (List[str]): All status 200/204/301/302 paths.
                - api_specs (List[str]): Discovered Swagger / OpenAPI endpoints.
                - sensitive_hits (List[Dict[str, Any]]): Information disclosure findings.
                - login_endpoints (List[str]): Discovered login/auth pages.
        """
        clean_url = target_url.strip().rstrip("/")
        wl = Path(wordlist_path or DEFAULT_WORDLIST)
        if not wl.exists():
            wl = DATA_DIR / "dirsearch_common.txt"

        results: Dict[str, Any] = {
            "discovered_endpoints": [],
            "api_specs": [],
            "sensitive_hits": [],
            "login_endpoints": [],
        }

        # 1. Attempt via dirsearch CLI
        if self.is_available():
            try:
                cli_results = self._run_cli(clean_url, wl, max_rate, threads, timeout, proxy)
                if cli_results:
                    return cli_results
            except Exception as e:
                logger.warning(f"[Dirsearch] CLI execution notice: {e}, falling back to native fuzzer.")

        # 2. Fallback to native smart differential fuzzer
        try:
            return self._run_native_fallback(clean_url, wl, proxy)
        except Exception as e:
            logger.error(f"[Dirsearch] Native fuzzer error: {e}")
            return results

    def _run_cli(
        self,
        target_url: str,
        wordlist_path: Path,
        max_rate: int,
        threads: int,
        timeout: int,
        proxy: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_out:
            tmp_json = Path(tmp_out.name)

        try:
            cmd = [
                self.binary_path,
                "-u", target_url,
                "-w", str(wordlist_path),
                "-t", str(threads),
                "--max-rate", str(max_rate),
                "-i", "200,204,301,302,307,401,403",
                "-q",
                "--format", "json",
                "-o", str(tmp_json),
            ]
            if proxy:
                cmd.extend(["--proxy", proxy])

            logger.info(f"[Dirsearch] Launching pre-auth scan on {target_url} (rate: {max_rate} rps)...")
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

            if tmp_json.exists() and tmp_json.stat().st_size > 0:
                with open(tmp_json, "r", encoding="utf-8") as jf:
                    data = json.load(jf)
                return self._parse_dirsearch_json(data, target_url, proxy=proxy)
        finally:
            if tmp_json.exists():
                try:
                    os.unlink(tmp_json)
                except Exception:
                    pass
        return None

    def _parse_dirsearch_json(self, data: Any, base_url: str, proxy: Optional[str] = None) -> Dict[str, Any]:
        discovered: List[str] = []
        api_specs: List[str] = []
        sensitive: List[Dict[str, Any]] = []
        logins: List[str] = []

        from core.redirect_resolver import RedirectResolver
        wildcard_prof = RedirectResolver.calibrate_wildcard(base_url, proxy=proxy)

        results_list = []
        if isinstance(data, dict):
            # dirsearch json format is {"results": [...]} or keyed by url
            for k, v in data.items():
                if isinstance(v, list):
                    results_list.extend(v)
                elif isinstance(v, dict) and "url" in v:
                    results_list.append(v)
        elif isinstance(data, list):
            results_list = data

        for item in results_list:
            if not isinstance(item, dict):
                continue
            url = item.get("url") or item.get("path")
            if not url:
                continue
            if not url.startswith("http"):
                url = urllib.parse.urljoin(base_url.rstrip("/") + "/", url.lstrip("/"))

            status = item.get("status", 200)
            length = item.get("content-length", 0)
            redirect_target = (item.get("redirect") or item.get("location") or "").strip()
            url_low = url.lower()

            # ORACLE GATE: Reject 301/302 redirects to 404 or error pages
            if status in (301, 302, 303, 307, 308):
                if RedirectResolver.is_location_404_indicator(redirect_target):
                    logger.debug(f"[Dirsearch Filter] Discarded 302 redirecting to 404/error: {url} -> {redirect_target}")
                    continue
                if wildcard_prof and wildcard_prof.is_wildcard_redirect:
                    if wildcard_prof.wildcard_location:
                        wc_clean = wildcard_prof.wildcard_location.strip()
                        if redirect_target == wc_clean or urllib.parse.urljoin(base_url, redirect_target) == urllib.parse.urljoin(base_url, wc_clean):
                            logger.debug(f"[Dirsearch Filter] Discarded wildcard 302 redirect: {url} -> {redirect_target}")
                            continue
                    if wildcard_prof.is_path_preserving_redirect:
                        u_path = urllib.parse.urlparse(url).path.lstrip("/")
                        if u_path and u_path in redirect_target:
                            logger.debug(f"[Dirsearch Filter] Discarded path-preserving wildcard redirect: {url} -> {redirect_target}")
                            continue
                    if wildcard_prof.wildcard_length and abs(length - wildcard_prof.wildcard_length) <= 50:
                        logger.debug(f"[Dirsearch Filter] Discarded baseline length matching wildcard redirect: {url}")
                        continue

                # Terminal verification for surviving redirects
                term_res = RedirectResolver.resolve_terminal_response(url, proxy=proxy)
                if not term_res.is_valid or term_res.terminal_status == 404 or term_res.is_soft_404:
                    logger.debug(f"[Dirsearch Filter] Discarded terminal 404 redirect: {url} -> {term_res.terminal_url}")
                    continue

            discovered.append(url)

            # Classify API Spec
            if any(k in url_low for k in ("swagger", "openapi", "api-docs", "graphql")):
                api_specs.append(url)

            # Classify Login / Auth Route
            if any(k in url_low for k in ("login", "signin", "authenticate", "setup.php", "install.php")):
                logins.append(url)

            # Classify High-Severity Information Disclosure
            if status == 200:
                if any(k in url_low for k in (".git/head", ".env", "backup.sql", "dump.sql", "database.sql", "actuator/env", "actuator/health", "phpinfo.php", "web.config")):
                    sensitive.append({
                        "name": f"Exposed Sensitive Path / File ({url_low.split('/')[-1]})",
                        "vulnerability_type": "information_disclosure",
                        "severity": "HIGH",
                        "matched_at": url,
                        "status_code": status,
                        "length": length,
                        "description": f"Pre-authentication directory discovery revealed an accessible sensitive file: '{url}' (Status {status}, Length {length}).",
                    })

        return {
            "discovered_endpoints": list(dict.fromkeys(discovered)),
            "api_specs": list(dict.fromkeys(api_specs)),
            "sensitive_hits": sensitive,
            "login_endpoints": list(dict.fromkeys(logins)),
        }

    def _run_native_fallback(
        self,
        target_url: str,
        wordlist_path: Path,
        proxy: Optional[str],
    ) -> Dict[str, Any]:
        """Native differential path discovery when dirsearch binary is unavailable."""
        from tools.fuzz_tools import fuzz_paths_raw
        obs = fuzz_paths_raw([target_url], wordlist_path=str(wordlist_path), proxy=proxy)

        discovered = []
        api_specs = []
        sensitive = []
        logins = []

        for o in obs:
            u = o.url
            u_low = u.lower()
            discovered.append(u)

            if any(k in u_low for k in ("swagger", "openapi", "api-docs", "graphql")):
                api_specs.append(u)

            if any(k in u_low for k in ("login", "signin", "setup.php", "install.php")):
                logins.append(u)

            if o.status_code == 200:
                if any(k in u_low for k in (".git", ".env", "backup", "sql", "actuator", "phpinfo")):
                    sensitive.append({
                        "name": f"Exposed Sensitive Asset ({u_low.split('/')[-1]})",
                        "vulnerability_type": "information_disclosure",
                        "severity": "HIGH",
                        "matched_at": u,
                        "status_code": o.status_code,
                        "description": f"Native differential fuzzer verified accessible asset: '{u}'.",
                    })

        return {
            "discovered_endpoints": list(dict.fromkeys(discovered)),
            "api_specs": list(dict.fromkeys(api_specs)),
            "sensitive_hits": sensitive,
            "login_endpoints": list(dict.fromkeys(logins)),
        }


# Global Singleton
dirsearch_tool = DirsearchTool()


def run_preauth_discovery(
    target_url: str,
    wordlist_path: Optional[str] = None,
    max_rate: int = 20,
    threads: int = 8,
    timeout: int = 60,
    proxy: Optional[str] = None,
) -> Dict[str, Any]:
    return dirsearch_tool.run_preauth_discovery(
        target_url=target_url,
        wordlist_path=wordlist_path,
        max_rate=max_rate,
        threads=threads,
        timeout=timeout,
        proxy=proxy,
    )
