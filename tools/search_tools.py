import json
import logging
import os
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from agent_framework import FunctionTool
from config import config

logger = logging.getLogger("ai_asset_discovery.tools.search_tools")


def search_web(query: str, max_results: int = 5) -> str:
    """
    Search the public web for security advisories, software technologies, documentation, and intelligence.
    Returns structured search snippets.
    
    Args:
        query: Search query (e.g. 'Apache HTTP Server 2.4.49 vulnerabilities CVE' or 'target.com tech stack')
        max_results: Maximum number of search results to return (default: 5)
    """
    logger.info(f"Executing web research search: {query}")
    results = []
    
    # 1. DuckDuckGo HTML / Lite API
    try:
        encoded_query = urllib.parse.quote_plus(query)
        url = f"https://html.duckduckgo.com/html/?q={encoded_query}"
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            }
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            html = response.read().decode("utf-8", errors="ignore")
            
            # Simple regex parser for DuckDuckGo HTML results
            pattern = re.compile(
                r'<a class="result__url"[^>]*href="([^"]+)"[^>]*>.*?</a>.*?<a class="result__snippet"[^>]*>(.*?)</a>',
                re.DOTALL | re.IGNORECASE
            )
            matches = pattern.findall(html)
            
            for link, snippet in matches[:max_results]:
                # Clean snippet tags
                clean_snippet = re.sub(r"<[^>]+>", "", snippet).strip()
                clean_link = link.strip()
                if "duckduckgo.com/l/?" in clean_link:
                    # Parse real redirect target
                    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(clean_link).query)
                    if "uddg" in parsed:
                        clean_link = parsed["uddg"][0]
                results.append({
                    "title": f"Web Result: {query}",
                    "url": clean_link,
                    "snippet": clean_snippet
                })
    except Exception as e:
        logger.warning(f"DuckDuckGo search error: {e}")

    # 2. Fallback: Wikipedia search for tech details if query mentions technologies
    if not results:
        try:
            encoded_query = urllib.parse.quote_plus(query)
            wiki_url = f"https://en.wikipedia.org/w/api.php?action=opensearch&search={encoded_query}&limit={max_results}&namespace=0&format=json"
            req = urllib.request.Request(wiki_url, headers={"User-Agent": "SecAssessmentAgent/1.0"})
            with urllib.request.urlopen(req, timeout=5) as response:
                data = json.loads(response.read().decode("utf-8"))
                if len(data) >= 4:
                    titles, snippets, links = data[1], data[2], data[3]
                    for t, s, l in zip(titles, snippets, links):
                        results.append({"title": t, "url": l, "snippet": s})
        except Exception as e:
            logger.warning(f"Wikipedia lookup fallback error: {e}")

    if not results:
        return json.dumps({
            "status": "completed",
            "query": query,
            "results_count": 0,
            "message": "No direct search snippets returned. Check connectivity or refine query.",
            "results": []
        })

    return json.dumps({
        "status": "success",
        "query": query,
        "results_count": len(results),
        "results": results
    }, indent=2)


def parse_tech_and_version(tech_str: str) -> tuple[str, Optional[str]]:
    """
    Extract canonical software name and version from HTTP headers or tool signatures.
    Examples:
      'Apache/2.4.41' -> ('Apache', '2.4.41')
      'PHP:7.4.3' -> ('PHP', '7.4.3')
      'nginx/1.18.0' -> ('nginx', '1.18.0')
      'WordPress:5.8.1' -> ('WordPress', '5.8.1')
      'Microsoft-IIS/10.0' -> ('Microsoft-IIS', '10.0')
      'Ubuntu' -> ('Ubuntu', None)
    """
    if not tech_str or not isinstance(tech_str, str):
        return ("", None)

    clean = tech_str.strip()

    # 1. Separator ':' e.g. PHP:7.4.3
    if ":" in clean:
        parts = clean.split(":", 1)
        name = parts[0].strip()
        ver = parts[1].strip()
        if any(c.isdigit() for c in ver):
            return (name, ver)
        return (name, None)

    # 2. Separator '/' e.g. Apache/2.4.41 or Apache/2.4.41 (Ubuntu)
    if "/" in clean:
        token = clean.split()[0]
        if "/" in token:
            name, ver = token.split("/", 1)
            ver = ver.strip().rstrip(");,")
            if any(c.isdigit() for c in ver):
                return (name, ver)
            return (name, None)

    # 3. Separator ' ' with version number e.g. "WordPress 5.8.1"
    parts = clean.split()
    if len(parts) >= 2 and any(c.isdigit() for c in parts[1]):
        return (parts[0], parts[1].rstrip(");,"))

    return (clean, None)


# In-memory and persistent CVE cache
_CVE_CACHE_FILE = Path("data/cve_cache.json")
_CVE_MEMORY_CACHE: Dict[str, Dict[str, Any]] = {}
_NVD_LAST_REQUEST_TIME: float = 0.0
_NVD_BACKOFF_UNTIL: float = 0.0

# In-memory and persistent CISA KEV cache
_CISA_KEV_FILE = Path("data/cisa_kev.json")
_CISA_KEV_DATA: Optional[List[Dict[str, Any]]] = None


def _load_cve_cache():
    global _CVE_MEMORY_CACHE
    if not _CVE_MEMORY_CACHE and _CVE_CACHE_FILE.is_file():
        try:
            with open(_CVE_CACHE_FILE, "r", encoding="utf-8") as f:
                _CVE_MEMORY_CACHE = json.load(f)
        except Exception:
            _CVE_MEMORY_CACHE = {}


def _save_cve_cache():
    try:
        _CVE_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(_CVE_CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(_CVE_MEMORY_CACHE, f, indent=2)
    except Exception:
        pass


def _load_cisa_kev_catalog() -> List[Dict[str, Any]]:
    """Loads or fetches the CISA Known Exploited Vulnerabilities catalog (cached for 7 days)."""
    global _CISA_KEV_DATA
    if _CISA_KEV_DATA is not None:
        return _CISA_KEV_DATA

    if _CISA_KEV_FILE.is_file():
        try:
            # Check age
            mtime = _CISA_KEV_FILE.stat().st_mtime
            if time.time() - mtime < 7 * 86400:
                with open(_CISA_KEV_FILE, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    _CISA_KEV_DATA = data.get("vulnerabilities", [])
                    return _CISA_KEV_DATA
        except Exception:
            pass

    # Download from CISA
    try:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "SecAssessmentAgent/1.0"}
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulnerabilities", [])
            if vulns:
                _CISA_KEV_FILE.parent.mkdir(parents=True, exist_ok=True)
                with open(_CISA_KEV_FILE, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
                _CISA_KEV_DATA = vulns
                return _CISA_KEV_DATA
    except Exception as e:
        logger.debug(f"CISA KEV catalog sync notice: {e}")

    _CISA_KEV_DATA = []
    return _CISA_KEV_DATA


GENERIC_NON_PRODUCT_TOKENS = {
    "tlb", "waf", "cdn", "api", "rest", "json", "html", "http", "https",
    "server", "proxy", "cloud", "loadbalancer", "balancer", "gateway",
    "app", "application", "service", "client", "tcp", "udp", "ip", "dns",
    "ssl", "tls", "dav", "xml", "ajax", "web", "hsts", "cookie",
}


def search_cve_advisories(technology: str, version: Optional[str] = None) -> str:
    """
    Search for known CVEs and security advisories for a specific software product and version.
    Features:
    - Persistent caching to eliminate redundant API requests
    - NIST NVD 2.0 API rate-limiting guard with API key support
    - CISA KEV (Known Exploited Vulnerabilities) verification
    - DuckDuckGo threat intelligence fallback
    
    Args:
        technology: Name of software or framework (e.g. 'nginx', 'apache', 'openssh', 'wordpress')
        version: Optional version string (e.g. '1.18.0' or '2.4.49')
    """
    global _NVD_LAST_REQUEST_TIME, _NVD_BACKOFF_UNTIL

    if not technology:
        return json.dumps({"status": "error", "message": "No technology specified"})

    tech_clean = technology.strip()
    tech_lower = tech_clean.lower()
    ver_clean = version.strip() if version else None

    # Without an explicit software version, do not perform speculative CVE mapping
    # to prevent false-positive hallucinations (e.g. mapping Tomcat RCE to unversioned Apache, or Flash Player to Play)
    if not ver_clean:
        return json.dumps({
            "status": "success",
            "technology": technology,
            "version": None,
            "cve_count": 0,
            "cves": [],
            "message": f"Software '{technology}' detected without specific version banner. Version disclosure required for deterministic CVE mapping.",
            "source": "NVD NIST + CISA KEV",
        }, indent=2)

    cache_key = f"{tech_lower}:{ver_clean or ''}"
    _load_cve_cache()
    if cache_key in _CVE_MEMORY_CACHE:
        return json.dumps(_CVE_MEMORY_CACHE[cache_key], indent=2)

    logger.info(f"Querying CVE intelligence for technology: {technology} (Version: {version})")
    query = f"{technology} {version if version else ''}".strip()
    items = []

    # 1. Check CISA KEV Catalog for Known Actively Exploited Vulnerabilities
    kev_catalog = _load_cisa_kev_catalog()
    tech_l = technology.lower().strip()
    ver_l = version.lower().strip() if version else ""
    tech_tokens = set(re.findall(r"[a-zA-Z0-9]+", tech_l))

    for entry in kev_catalog:
        prod_l = entry.get("product", "").lower()
        vuln_name = entry.get("vulnerabilityName", "").lower()
        desc_l = entry.get("shortDescription", "").lower()
        prod_tokens = set(re.findall(r"[a-zA-Z0-9]+", prod_l + " " + vuln_name))

        if (tech_tokens.issubset(prod_tokens) or tech_l == prod_l) and (ver_l and (ver_l in desc_l or ver_l in vuln_name)):
            items.append({
                "id": entry.get("cveID"),
                "cvss": 9.8,
                "summary": f"[CISA KEV] {entry.get('vulnerabilityName')}: {entry.get('shortDescription')[:200]}",
                "is_cisa_kev": True,
            })
            if len(items) >= 4:
                break

    # 1b. If Air-Gapped Offline Mode is enforced, query local cve-bin-tool / cache and avoid external network
    if os.getenv("CVE_OFFLINE_MODE", "0").lower() in ("1", "true", "yes"):
        try:
            from core.logic_auditor.cve_detector import SoftwareVersionCVEDetector
            detector = SoftwareVersionCVEDetector(offline_mode=True)
            off_cves = detector.query_cves(technology, ver_clean or "")
            for oc in off_cves:
                c_id = oc.get("cve_id")
                if c_id and not any(x.get("id") == c_id for x in items):
                    items.append({
                        "id": c_id,
                        "cvss": oc.get("cvss", "N/A"),
                        "summary": oc.get("summary", ""),
                        "is_cisa_kev": oc.get("is_cisa_kev", False),
                    })
        except Exception as e:
            logger.debug(f"[Offline CVE Lookup Notice] {e}")

        result = {
            "status": "success",
            "technology": technology,
            "version": ver_clean,
            "cve_count": len(items),
            "cves": items,
            "source": "Offline Local CVE Cache / cve-bin-tool",
        }
        _CVE_MEMORY_CACHE[cache_key] = result
        return json.dumps(result, indent=2)

    # 2. NIST NVD 2.0 API via nvdlib with exact version applicability mapping
    nvd_api_key = getattr(config, "nvd_api_key", None) or os.getenv("NVD_API_KEY")
    nvdlib_success = False

    try:
        import nvdlib
        from packaging.version import parse as parse_ver

        logger.info(f"Querying NVD via nvdlib for {query} (API Key: {'configured' if nvd_api_key else 'none'})")
        nvd_results = nvdlib.searchCVE(
            keywordSearch=f"{technology} {version}" if version else technology,
            limit=8,
            key=nvd_api_key,
            delay=0.6 if nvd_api_key else 6.0,
        )

        for r in nvd_results:
            cve_id = getattr(r, "id", None)
            if not cve_id or any(x.get("id") == cve_id for x in items):
                continue

            # Extract CVSS score
            cvss = "N/A"
            for attr in ("v31score", "v30score", "v2score"):
                val = getattr(r, attr, None)
                if val is not None:
                    cvss = val
                    break

            # Extract summary
            desc_text = "No summary"
            if hasattr(r, "descriptions") and r.descriptions:
                for d in r.descriptions:
                    if getattr(d, "lang", "") == "en":
                        desc_text = getattr(d, "value", "No summary")
                        break

            # Exact Version Mapping: If target version is known, verify against CPE configurations
            is_applicable = True
            if ver_clean:
                try:
                    target_v = parse_ver(ver_clean)
                    cpe_matches_found = False
                    version_matched = False

                    if hasattr(r, "configurations") and r.configurations:
                        for config_node in r.configurations:
                            nodes = getattr(config_node, "nodes", []) or []
                            for node in nodes:
                                cpe_matches = getattr(node, "cpeMatch", []) or []
                                for cpe in cpe_matches:
                                    if getattr(cpe, "vulnerable", False):
                                        cpe_matches_found = True
                                        v_start_inc = getattr(cpe, "versionStartIncluding", None)
                                        v_start_exc = getattr(cpe, "versionStartExcluding", None)
                                        v_end_inc = getattr(cpe, "versionEndIncluding", None)
                                        v_end_exc = getattr(cpe, "versionEndExcluding", None)

                                        in_range = True
                                        if v_start_inc and target_v < parse_ver(v_start_inc):
                                            in_range = False
                                        if v_start_exc and target_v <= parse_ver(v_start_exc):
                                            in_range = False
                                        if v_end_inc and target_v > parse_ver(v_end_inc):
                                            in_range = False
                                        if v_end_exc and target_v >= parse_ver(v_end_exc):
                                            in_range = False

                                        if in_range:
                                            version_matched = True
                                            break
                                if version_matched:
                                    break
                            if version_matched:
                                break

                    if cpe_matches_found and not version_matched:
                        is_applicable = False
                except Exception:
                    pass

            if is_applicable:
                items.append({
                    "id": cve_id,
                    "cvss": cvss,
                    "summary": desc_text[:250] + ("..." if len(desc_text) > 250 else ""),
                    "is_cisa_kev": False,
                })

        nvdlib_success = True
    except Exception as nvd_err:
        logger.debug(f"nvdlib query note: {nvd_err}")

    # Fallback: direct urllib REST request if nvdlib query failed or encountered network error
    if not nvdlib_success:
        now = time.time()
        min_cooldown = 0.6 if nvd_api_key else 6.0
        if now >= _NVD_BACKOFF_UNTIL:
            elapsed = now - _NVD_LAST_REQUEST_TIME
            if elapsed < min_cooldown:
                wait_time = min_cooldown - elapsed
                if wait_time <= 2.5:
                    time.sleep(wait_time)

            try:
                _NVD_LAST_REQUEST_TIME = time.time()
                nvd_query = urllib.parse.quote(query)
                url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={nvd_query}&resultsPerPage=6"
                headers = {"User-Agent": "SecAssessmentAgent/1.0"}
                if nvd_api_key:
                    headers["apiKey"] = nvd_api_key.strip()

                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=6) as response:
                    data = json.loads(response.read().decode("utf-8"))
                    vulns = data.get("vulnerabilities", [])
                    for v_entry in vulns:
                        cve_obj = v_entry.get("cve", {})
                        cve_id = cve_obj.get("id")
                        if not cve_id or any(x.get("id") == cve_id for x in items):
                            continue

                        descriptions = cve_obj.get("descriptions", [])
                        desc_text = "No summary"
                        for d in descriptions:
                            if d.get("lang") == "en":
                                desc_text = d.get("value", "No summary")
                                break
                        metrics = cve_obj.get("metrics", {})
                        cvss = "N/A"
                        for m_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                            m_list = metrics.get(m_key, [])
                            if m_list:
                                cvss = m_list[0].get("cvssData", {}).get("baseScore", "N/A")
                                break

                        items.append({
                            "id": cve_id,
                            "cvss": cvss,
                            "summary": desc_text[:250] + ("..." if len(desc_text) > 250 else ""),
                            "is_cisa_kev": False,
                        })
            except urllib.error.HTTPError as he:
                if he.code in (403, 429):
                    logger.warning(f"NIST NVD rate limit reached (HTTP {he.code}). Activating 30s cooldown.")
                    _NVD_BACKOFF_UNTIL = time.time() + 30.0
            except Exception as e:
                logger.debug(f"NIST NVD fallback lookup note: {e}")

    # 3. Fallback to advisory search if no items found
    if not items:
        web_res = search_web(f"{query} security vulnerabilities CVE advisory", max_results=3)
        try:
            parsed_w = json.loads(web_res)
            w_results = parsed_w.get("results", []) if isinstance(parsed_w, dict) else []
            for w in w_results:
                cve_match = re.search(r"\bCVE-\d{4}-\d{4,7}\b", f"{w.get('url', '')} {w.get('snippet', '')}", re.IGNORECASE)
                extracted_id = cve_match.group(0).upper() if cve_match else "ADVISORY-REF"
                items.append({
                    "id": extracted_id,
                    "cvss": "MEDIUM",
                    "summary": w.get("snippet", "")[:250],
                    "url": w.get("url"),
                })
        except Exception:
            pass

    result_payload = {
        "status": "success",
        "technology": technology,
        "version": version,
        "cve_count": len(items),
        "cves": items,
        "source": "NVD NIST + CISA KEV",
    }

    _CVE_MEMORY_CACHE[cache_key] = result_payload
    _save_cve_cache()
    return json.dumps(result_payload, indent=2)


def fetch_page_content(url: str, max_length: int = 3000) -> str:
    """
    Fetch and extract clean text from a web page or advisory URL for threat intelligence analysis.
    
    Args:
        url: The web URL to fetch
        max_length: Maximum characters to return (default: 3000)
    """
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            }
        )
        with urllib.request.urlopen(req, timeout=8) as response:
            html = response.read().decode("utf-8", errors="ignore")
            # Strip scripts, styles, and tags
            text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.DOTALL | re.IGNORECASE)
            text = re.sub(r"<[^>]+>", " ", text)
            text = re.sub(r"\s+", " ", text).strip()
            return json.dumps({
                "status": "success",
                "url": url,
                "content": text[:max_length] + ("\n...[truncated]" if len(text) > max_length else "")
            })
    except Exception as e:
        return json.dumps({"status": "error", "url": url, "error": str(e)})


search_web_tool = FunctionTool(
    name="search_web",
    description="Search the web for security advisories, CVEs, documentation, and intelligence.",
    func=search_web,
)

search_cve_tool = FunctionTool(
    name="search_cve_advisories",
    description="Search for known security vulnerabilities and CVE advisories for software/technologies.",
    func=search_cve_advisories,
)

fetch_page_tool = FunctionTool(
    name="fetch_page_content",
    description="Fetch text content from a web URL or advisory page.",
    func=fetch_page_content,
)
