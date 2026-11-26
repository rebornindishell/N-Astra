import json
import logging
import os
import re
import urllib.parse
import urllib.request
from typing import Dict, List, Any, Optional, Tuple, Set
from core.logic_auditor.models import LogicFinding

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.cve_detector")

# Regex to detect version numbers (e.g. 2.4.49, 1.18.0, 8.5.32, 18.12.10, 5.8, 2021.1)
VERSION_REGEX = re.compile(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-zA-Z0-9_\-\.]*))\b")

# Regex to capture product/version or product-version pairs across arbitrary text/headers.
# Supports standard SemVer (2.4.49, 1.18.0) and wildcard/masked patterns (8.0.x, x.x.2.3432.x).
PRODUCT_VERSION_REGEX = re.compile(
    r"\b([a-zA-Z0-9_\-\.]{2,30})[/ \-vV:]{1,3}((?:[xX\*0-9]+\.)+[xX\*0-9]+(?:[a-zA-Z0-9_\-\.]*))\b"
)


def normalize_wildcard_version(ver: str) -> str:
    """
    Normalizes wildcard or masked versions by stripping leading/trailing wildcard characters:
    - '8.0.x' -> '8.0'
    - 'x.x.2.3432.x' -> '2.3432'
    - '2.4.*' -> '2.4'
    """
    v = ver.strip()
    v = re.sub(r"^(?:[xX\*]+[\.\-_]?)+", "", v)
    v = re.sub(r"(?:[\.\-_]+[xX\*]+)+$", "", v)
    return v

# HTML meta generator extractor (e.g. <meta name="generator" content="WordPress 5.8">)
META_GENERATOR_REGEX = re.compile(
    r'<meta\s+[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)

# Generic non-product tokens to ignore
NON_PRODUCT_TOKENS = {
    "http", "https", "utf-8", "iso-8859-1", "gzip", "deflate", "br",
    "keep-alive", "chunked", "nosniff", "sameorigin", "deny",
    "bytes", "max-age", "s-maxage", "public", "private", "no-cache",
    "no-store", "must-revalidate", "content-length", "content-type",
    "set-cookie", "cookie", "date", "etag", "expires", "last-modified",
    "connection", "accept-ranges", "vary", "x-frame-options",
}


class SoftwareVersionCVEDetector:
    """
    AI-Native & RFC-Compliant Software Version to Known CVE Correlation Engine.
    
    Strictly complies with AGENTS.md & Engineering Constitution:
    1. Zero Header Name Hardcoding: Inspects ALL response headers dynamically,
       never restricting detection to a static list of 5 or 6 names.
    2. Deep Surface Extraction: Inspects HTML response bodies (<meta name="generator">,
       inline powered-by footers, copyright versions) and external technology observations.
    3. Authoritative CVE Intelligence: Directly utilizes NIST NVD 2.0 API with the
       NVD_API_KEY from .env, backed by the CISA KEV (Known Exploited Vulnerabilities) catalog.
    4. Zero Vulnx Dependency: Eliminates reliance on unconfigured external CLI tools.
    """

    def __init__(self, nvd_api_key: Optional[str] = None, timeout: int = 6, offline_mode: bool = False):
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")
        self.timeout = timeout
        self.offline_mode = offline_mode or os.getenv("CVE_OFFLINE_MODE", "0").lower() in ("1", "true", "yes")
        self._cve_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._preload_local_cache()

    def _preload_local_cache(self) -> None:
        """Preloads local persistent offline CVE cache from data/cve_cache.json without requiring external network."""
        from pathlib import Path
        cache_path = Path("data/cve_cache.json")
        if cache_path.is_file():
            try:
                raw_data = json.loads(cache_path.read_text(encoding="utf-8"))
                for key, val in raw_data.items():
                    if isinstance(val, dict) and "cves" in val:
                        norm_cves = []
                        for c in val["cves"]:
                            c_id = c.get("id") or c.get("cve_id")
                            if c_id and c_id.startswith("CVE-"):
                                norm_cves.append({
                                    "cve_id": c_id,
                                    "cvss": c.get("cvss", "N/A"),
                                    "summary": c.get("summary", ""),
                                    "is_cisa_kev": c.get("is_cisa_kev", False),
                                    "source": "Local Persistent Offline Cache",
                                })
                        if norm_cves:
                            self._cve_cache[key.lower().strip()] = norm_cves
                logger.debug(f"[CVEDetector] Preloaded {len(self._cve_cache)} offline technology:version records from {cache_path}")
            except Exception as e:
                logger.debug(f"[CVEDetector] Local cache preload notice: {e}")

    def extract_software_from_headers(self, headers: Dict[str, Any]) -> List[Tuple[str, str, str]]:
        """
        Dynamically extracts (product, version, raw_proof) from ALL response headers.
        Does NOT rely on a closed list of header names (e.g. checks custom headers like
        X-Drupal-Cache, X-Varnish, X-Jenkins, Via, X-Mod-Pagespeed, Server, etc.).
        """
        results: List[Tuple[str, str, str]] = []
        seen: Set[Tuple[str, str]] = set()

        STANDARD_METADATA_HEADERS = {
            "content-type", "content-length", "cookie", "set-cookie", "date",
            "etag", "expires", "last-modified", "cache-control", "pragma",
            "host", "connection", "accept-encoding", "accept-language",
            "access-control-allow-origin", "vary", "location", "strict-transport-security"
        }

        for h_name, h_val in (headers or {}).items():
            if not h_val or not isinstance(h_val, (str, int, float)) or str(h_name).lower() in STANDARD_METADATA_HEADERS:
                continue

            h_str = str(h_val).strip()
            if len(h_str) < 3:
                continue

            # First attempt: standard product/version regex across header value
            matches = PRODUCT_VERSION_REGEX.findall(h_str)
            for raw_prod, raw_ver in matches:
                p_clean = raw_prod.strip().lower()
                v_clean = raw_ver.strip()

                if p_clean in NON_PRODUCT_TOKENS or len(p_clean) < 2 or len(v_clean) < 2 or not any(c.isdigit() for c in v_clean):
                    continue

                sig = (p_clean, v_clean)
                if sig not in seen:
                    seen.add(sig)
                    results.append((p_clean, v_clean, f"Header '{h_name}: {h_str}'"))

            # Second attempt: check if header value directly parses as a versioned product signature
            try:
                from tools.search_tools import parse_tech_and_version
                p_parsed, v_parsed = parse_tech_and_version(h_str)
            except Exception:
                p_parsed, v_parsed = None, None
            if p_parsed and v_parsed:
                p_clean = p_parsed.strip().lower()
                v_clean = v_parsed.strip()
                if p_clean not in NON_PRODUCT_TOKENS and len(p_clean) >= 2 and len(v_clean) >= 2 and any(c.isdigit() for c in v_clean):
                    sig = (p_clean, v_clean)
                    if sig not in seen:
                        seen.add(sig)
                        results.append((p_clean, v_clean, f"Header '{h_name}: {h_str}'"))

        return results

    def extract_software_from_body(self, body: str) -> List[Tuple[str, str, str]]:
        """
        Extracts software product and semver pairs from raw response body samples:
        - <meta name="generator" content="...">
        - Inline 'Powered by <product> <version>' footers
        - Framework header banners in initial HTML
        """
        results: List[Tuple[str, str, str]] = []
        if not body or not isinstance(body, str):
            return results

        seen: Set[Tuple[str, str]] = set()
        sample = body[:4096]  # Inspect first 4KB for metadata and generator tags

        # 1. Meta Generator tags
        for gen_content in META_GENERATOR_REGEX.findall(sample):
            matches = PRODUCT_VERSION_REGEX.findall(gen_content)
            for raw_prod, raw_ver in matches:
                p_clean = raw_prod.strip().lower()
                v_clean = raw_ver.strip()
                if p_clean not in NON_PRODUCT_TOKENS and len(p_clean) >= 2:
                    sig = (p_clean, v_clean)
                    if sig not in seen:
                        seen.add(sig)
                        results.append((p_clean, v_clean, f"Meta Generator: '{gen_content}'"))

        # 2. Inline version signatures (e.g. "Powered by Jenkins 2.426.2", "Grafana v8.3.0", "Apache Spark 3.5.0")
        for match in re.finditer(r"(?:powered by|running|version|built with)\s+([a-zA-Z0-9_\-\.]+)[/ \-vV]{1,2}([0-9]+\.[0-9]+(?:\.[0-9]+)?)", sample, re.IGNORECASE):
            raw_prod, raw_ver = match.group(1), match.group(2)
            p_clean = raw_prod.strip().lower()
            v_clean = raw_ver.strip()
            if p_clean not in NON_PRODUCT_TOKENS and len(p_clean) >= 2:
                sig = (p_clean, v_clean)
                if sig not in seen:
                    seen.add(sig)
                    results.append((p_clean, v_clean, f"Body Signature: '{match.group(0)}'"))

        return results

    def parse_technology_observations(self, technologies: List[str]) -> List[Tuple[str, str, str]]:
        """
        Parses structured technology observations from Wappalyzer, HTTPX, or Nuclei.
        Examples: 'Apache Tomcat:8.5.32', 'WordPress 5.8', 'Drupal:8.5.0', 'ActiveMQ:5.17.3'
        """
        results: List[Tuple[str, str, str]] = []
        seen: Set[Tuple[str, str]] = set()

        for tech in technologies or []:
            if not tech or not isinstance(tech, str):
                continue

            matches = PRODUCT_VERSION_REGEX.findall(tech)
            for raw_prod, raw_ver in matches:
                p_clean = raw_prod.strip().lower()
                v_clean = raw_ver.strip()
                if p_clean not in NON_PRODUCT_TOKENS:
                    sig = (p_clean, v_clean)
                    if sig not in seen:
                        seen.add(sig)
                        results.append((p_clean, v_clean, f"Technology Observation: '{tech}'"))

        return results

    def query_cves(self, product: str, version: str) -> List[Dict[str, Any]]:
        """
        Queries official CVE records for a detected product and version using
        nvdlib (official NIST NVD 2.0 Python client).

        Uses NVD_API_KEY from environment for 50 req/30s rate limit (vs 5/30s without key).
        Falls back to search_cve_advisories if nvdlib is unavailable.
        """
        cache_key = f"{product.lower().strip()}:{version.strip()}"
        if cache_key in self._cve_cache:
            return self._cve_cache[cache_key]

        has_wildcard = any(c in version for c in ("x", "X", "*"))
        norm_ver = normalize_wildcard_version(version) if has_wildcard else version
        norm_key = f"{product.lower().strip()}:{norm_ver.strip()}"
        if norm_key in self._cve_cache:
            return self._cve_cache[norm_key]

        cves: List[Dict[str, Any]] = []

        # --- Offline Mode (Zero External Network Calls) ---
        if self.offline_mode:
            try:
                from cve_bin_tool.cvedb import CVEDB
                from cve_bin_tool.cve_scanner import CVEScanner
                from cve_bin_tool.util import ProductInfo

                db = CVEDB()
                if db.check_db_exists():
                    pairs = db.get_vendor_product_pairs(product.lower()) or [{"vendor": product.lower(), "product": product.lower()}]
                    with CVEScanner() as scanner:
                        for pair in pairs:
                            p_info = ProductInfo(
                                vendor=pair.get("vendor", ""),
                                product=pair.get("product", product.lower()),
                                version=norm_ver or version,
                                location="wire",
                                purl="",
                            )
                            scanner.get_cves(p_info, triage_data={"paths": ["wire"]})
                            raw_results = scanner.all_cve_data.get(p_info, {}).get("cves", [])
                            for item in raw_results:
                                c_id = getattr(item, "cve_number", None) or getattr(item, "id", str(item))
                                cves.append({
                                    "cve_id": c_id,
                                    "cvss": getattr(item, "score", None) or getattr(item, "cvss", "N/A"),
                                    "summary": getattr(item, "description", ""),
                                    "is_cisa_kev": False,
                                    "source": "cve-bin-tool (OpenSSF Offline SQLite)",
                                    "is_wildcard": has_wildcard,
                                    "normalized_version": norm_ver,
                                })
                    if cves:
                        self._cve_cache[cache_key] = cves
                        return cves
            except Exception as ce:
                logger.debug(f"[CVEDetector] cve-bin-tool offline scan notice: {ce}")

            self._cve_cache[cache_key] = cves
            return cves

        # --- Primary path: nvdlib (official NVD 2.0 REST API client) ---
        try:
            import nvdlib  # type: ignore

            keyword = f"{product} {version}".strip()
            results = nvdlib.searchCVE(
                keywordSearch=keyword,
                key=self.nvd_api_key or None,
                delay=0.6 if self.nvd_api_key else 6.0,
                limit=20,
            )

            # If wildcard/masked version yielded 0 results, retry with normalized version (e.g. '8.0.x' -> '8.0', 'x.x.2.3432.x' -> '2.3432')
            if not results and has_wildcard and norm_ver and norm_ver != version:
                norm_keyword = f"{product} {norm_ver}".strip()
                logger.debug(f"[CVEDetector] Retrying wildcard query '{keyword}' as '{norm_keyword}'")
                results = nvdlib.searchCVE(
                    keywordSearch=norm_keyword,
                    key=self.nvd_api_key or None,
                    delay=0.6 if self.nvd_api_key else 6.0,
                    limit=20,
                )
            for r in results:
                cve_id = r.id if hasattr(r, "id") else getattr(r, "cve_id", None)
                if not cve_id:
                    continue

                # Extract CVSS using the unified .score convenience attribute
                # r.score returns [version_label, score_float, severity_str] or None
                cvss_val: float = 7.5
                severity_label: str = "HIGH"
                if hasattr(r, "score") and r.score:
                    try:
                        cvss_val = float(r.score[1])
                        severity_label = str(r.score[2]).upper()
                    except (TypeError, IndexError, ValueError):
                        pass
                elif hasattr(r, "v31score") and r.v31score:
                    try:
                        cvss_val = float(r.v31score)
                    except (TypeError, ValueError):
                        pass

                # CISA KEV flag (nvdlib surfaces cisaExploitAdd when present)
                is_kev = bool(getattr(r, "cisaExploitAdd", None))

                summary = ""
                if hasattr(r, "descriptions") and r.descriptions:
                    for d in r.descriptions:
                        if getattr(d, "lang", "") == "en":
                            summary = d.value
                            break
                    if not summary:
                        summary = r.descriptions[0].value if r.descriptions else ""

                cves.append({
                    "cve_id": cve_id,
                    "cvss": cvss_val,
                    "summary": summary,
                    "is_cisa_kev": is_kev,
                    "source": "nvdlib / NIST NVD 2.0",
                    "is_wildcard": has_wildcard,
                    "normalized_version": norm_ver,
                })

            logger.debug(f"[CVEDetector] nvdlib returned {len(cves)} CVEs for '{keyword}'")

        except ImportError:
            # --- Fallback path: search_cve_advisories if nvdlib is not installed ---
            logger.debug("[CVEDetector] nvdlib not available, falling back to search_cve_advisories")
            try:
                from tools.search_tools import search_cve_advisories
                res_str = search_cve_advisories(technology=product, version=version)
                res_data = json.loads(res_str)
                raw_cves = res_data.get("cves", [])
                for c in raw_cves:
                    cve_id = c.get("id")
                    if not cve_id:
                        continue
                    cves.append({
                        "cve_id": cve_id,
                        "cvss": c.get("cvss", "N/A"),
                        "summary": c.get("summary", ""),
                        "is_cisa_kev": c.get("is_cisa_kev", False),
                        "source": "NIST NVD + CISA KEV (fallback)",
                    })
            except Exception as fe:
                logger.debug(f"[CVEDetector] Fallback CVE query notice for {product} {version}: {fe}")

        except Exception as e:
            logger.debug(f"[CVEDetector] nvdlib query notice for '{product} {version}': {e}")

        self._cve_cache[cache_key] = cves
        return cves

    def audit_transaction(
        self,
        url: str,
        response_headers: Dict[str, Any],
        response_body: str = "",
        external_techs: Optional[List[str]] = None,
        workflow_id: str = "version_audit",
    ) -> List[LogicFinding]:
        """
        Comprehensive passive CVE audit across headers, body, and external tech detections.
        Produces verified LogicFinding records with CVSS severity, CISA KEV tags, and NVD references.
        """
        findings: List[LogicFinding] = []
        seen_cves: Set[str] = set()

        # Combine all dynamic observation channels
        candidates: List[Tuple[str, str, str]] = []
        candidates.extend(self.extract_software_from_headers(response_headers))
        if response_body:
            candidates.extend(self.extract_software_from_body(response_body))
        if external_techs:
            candidates.extend(self.parse_technology_observations(external_techs))

        for product, version, proof in candidates:
            cve_records = self.query_cves(product, version)
            for cve in cve_records:
                cve_id = cve["cve_id"]
                if cve_id in seen_cves:
                    continue
                seen_cves.add(cve_id)

                is_kev = cve.get("is_cisa_kev", False)
                cvss_raw = str(cve.get("cvss", ""))
                try:
                    cvss_val = float(cvss_raw) if cvss_raw != "N/A" else 7.5
                except ValueError:
                    cvss_val = 7.5

                if is_kev or cvss_val >= 9.0:
                    severity = "CRITICAL"
                elif cvss_val >= 7.0:
                    severity = "HIGH"
                elif cvss_val >= 4.0:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

                title = f"{'🚨 [CISA KEV] ' if is_kev else ''}Known CVE: {cve_id} in {product.title()} {version}"
                summary = cve.get("summary") or f"Vulnerability disclosed in {product.title()} version {version}."

                is_wildcard = cve.get("is_wildcard", False) or any(c in version for c in ("x", "X", "*"))
                norm_v = cve.get("normalized_version") or normalize_wildcard_version(version)
                wildcard_note = (
                    f"\n\n⚠️ Wildcard / Masked Version: Target banner exposes masked version '{version}'. "
                    f"Vulnerabilities for branch '{norm_v}' are listed, but actual exposure is subject to "
                    f"the specific installed patch/build level."
                    if is_wildcard else ""
                )

                finding = LogicFinding(
                    finding_id=f"cve_{cve_id.lower().replace('-', '_')}",
                    title=title,
                    severity=severity,
                    vulnerability_type="cve_exposure",
                    workflow_id=workflow_id,
                    endpoint=url,
                    parameter=None,
                    description=(
                        f"Target endpoint '{url}' exposes software version '{product.title()} {version}'.\n\n"
                        f"Wire Evidence: {proof}\n\n"
                        f"NIST NVD Advisory ({cve_id}):\n"
                        f"- CVSS Score: {cve.get('cvss', 'N/A')}\n"
                        f"- CISA KEV Catalog: {'Yes (Actively Exploited in the Wild)' if is_kev else 'No'}\n"
                        f"- Summary: {summary}"
                        f"{wildcard_note}"
                    ),
                    proof_of_concept=f"Observed Proof: {proof}\nNVD Link: https://nvd.nist.gov/vuln/detail/{cve_id}",
                    remediation=f"Upgrade {product.title()} to the latest secure release and suppress technical version banners.",
                    cvss_score=cvss_val,
                )
                findings.append(finding)

        return findings

    def audit_response_for_cves(
        self,
        url: str,
        response_headers: Dict[str, Any],
        workflow_id: str = "version_audit",
    ) -> List[LogicFinding]:
        """Backward-compatible entrypoint for response header auditing."""
        return self.audit_transaction(url=url, response_headers=response_headers, workflow_id=workflow_id)
