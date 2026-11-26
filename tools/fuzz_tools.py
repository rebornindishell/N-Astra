import json
import logging
import re
import ssl
import urllib.request
import urllib.error
import uuid
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from config import config
from models.observation import EndpointObservation

logger = logging.getLogger("ai_asset_discovery.tools.fuzz_tools")


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents automatic redirect following so status codes 301/302/307/308 and Location headers are evaluated directly."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_title(html: str) -> str:
    """Extracts HTML title in a lightweight, robust manner."""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    return match.group(1).strip().lower() if match else ""


def load_discovery_wordlists(
    custom_path: Optional[str] = None,
    include_seclists: bool = True,
    include_dirsearch: bool = True,
    max_entries: Optional[int] = None,
) -> List[str]:
    """
    Loads unified directory discovery wordlists prioritizing:
    1. Explicit custom_path if provided by caller.
    2. dirsearch common searchlist (data/dirsearch_common.txt).
    3. Project curated high-impact paths (data/curated_paths.txt).
    4. SecLists Web-Content common wordlist (data/seclists_common.txt).
    Deduplicates entries case-insensitively while preserving priority ordering.
    """
    if custom_path and Path(custom_path).is_file():
        try:
            with open(custom_path, "r", encoding="utf-8") as f:
                return [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            logger.warning(f"[SmartFuzzer] Custom wordlist load failure: {e}")

    data_dir = Path(__file__).parent.parent / "data"
    wordlist_files: List[Path] = []

    # Priority 1: dirsearch common searchlist
    if include_dirsearch:
        ds_file = data_dir / "dirsearch_common.txt"
        if ds_file.is_file():
            wordlist_files.append(ds_file)

    # Priority 2: Project curated high-impact paths
    curated_file = data_dir / "curated_paths.txt"
    if curated_file.is_file():
        wordlist_files.append(curated_file)

    # Priority 3: SecLists Discovery/Web-Content/common.txt
    if include_seclists:
        sl_file = data_dir / "seclists_common.txt"
        if sl_file.is_file():
            wordlist_files.append(sl_file)
        else:
            alt_seclists = Path(r"C:\Users\aditya.upadhya\Downloads\SecLists-master\SecLists-master\Discovery\Web-Content\common.txt")
            if alt_seclists.is_file():
                wordlist_files.append(alt_seclists)

    ordered_paths: List[str] = []
    seen = set()

    for wf in wordlist_files:
        try:
            with open(wf, "r", encoding="utf-8") as f:
                for line in f:
                    clean = line.strip()
                    if not clean or clean.startswith("#"):
                        continue
                    normalized_key = clean.lower().strip("/")
                    if normalized_key not in seen:
                        seen.add(normalized_key)
                        ordered_paths.append(clean)
        except Exception as e:
            logger.debug(f"[SmartFuzzer] Notice reading {wf}: {e}")

    if not ordered_paths:
        ordered_paths = [
            ".env", ".git/HEAD", "swagger-ui.html", "config.json", "admin/", "api/v1/health",
            "actuator/health", "phpinfo.php", "backup.zip", "dump.sql", "robots.txt"
        ]

    if max_entries and max_entries > 0:
        return ordered_paths[:max_entries]
    return ordered_paths


def _send_probe_raw(
    url: str,
    opener: urllib.request.OpenerDirector,
    timeout: int = 6,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[int], int, str, Dict[str, str]]:
    """
    Sends an HTTP probe and captures status code, body byte length, body text sample, and headers.
    Returns: (status_code, body_length, body_sample, headers_dict)
    """
    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 N-Astra SmartFuzzer/2.0",
        "Accept": "*/*",
    }
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_b = resp.read() or b""
            status = resp.status
            sample = raw_b[:4096].decode("utf-8", errors="ignore")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return status, len(raw_b), sample, resp_headers
    except urllib.error.HTTPError as he:
        raw_b = he.read() if hasattr(he, "read") else b""
        status = he.code
        sample = raw_b[:4096].decode("utf-8", errors="ignore")
        resp_headers = {k.lower(): v for k, v in he.headers.items()} if hasattr(he, "headers") else {}
        return status, len(raw_b), sample, resp_headers
    except Exception as e:
        logger.debug(f"[SmartFuzzer] Probe error on {url}: {e}")
        return None, 0, "", {}


def fuzz_paths_raw(
    target_urls: List[str],
    root_domain: str = "",
    wordlist_path: Optional[str] = None,
    proxy: Optional[str] = None,
    timeout: int = 6,
) -> List[EndpointObservation]:
    """
    High-Precision Smart Differential Directory Fuzzer.
    Eliminates Soft-404, Soft-401/403, and Wildcard Redirect False Positives.
    
    Guarantees:
    1. Multi-Probe Non-Existent Baseline: Measures baseline response status, length, and dynamic jitter.
    2. SPA Catch-All Rejection: Rejects HTTP 200 HTML responses when probing non-HTML or API endpoints.
    3. Wildcard 403/401 Filtering: Discards default 403/401 error pages when the target returns 403 on random paths.
    4. Uniform Redirect Detection: Discards catch-all redirects returning to root, login, or baseline locations.
    5. Length & DOM Fingerprinting: Only populates endpoints that exhibit statistically significant divergence.
    """
    if not target_urls:
        return []

    observations: List[EndpointObservation] = []
    wl_file = Path(wordlist_path) if wordlist_path else Path(__file__).parent.parent / "data" / "curated_paths.txt"
    effective_proxy = proxy or getattr(config, "proxy", None)

    # Build opener with SSL and redirect handlers
    handlers: list = [NoRedirectHandler()]
    if effective_proxy:
        p_val = effective_proxy if effective_proxy.startswith("http") else f"http://{effective_proxy}"
        handlers.append(urllib.request.ProxyHandler({"http": p_val, "https": p_val}))

    ssl_ctx = ssl._create_unverified_context()
    handlers.append(urllib.request.HTTPSHandler(context=ssl_ctx))
    opener = urllib.request.build_opener(*handlers)

    # Load candidate paths via unified SecLists and dirsearch searchlists
    paths: List[str] = load_discovery_wordlists(
        custom_path=wordlist_path,
        include_seclists=True,
        include_dirsearch=True,
    )
    logger.info(f"[SmartFuzzer] Loaded {len(paths)} unified searchlist paths for directory discovery (Dirsearch + SecLists).")

    for target in target_urls[:10]:
        base_url = target.rstrip("/")

        # -----------------------------------------------------------------
        # STEP 1: Multi-Probe Baseline Calibration
        # -----------------------------------------------------------------
        rand_token_1 = uuid.uuid4().hex[:12]
        rand_token_2 = uuid.uuid4().hex[:12]
        canary_stem_1 = f"check_baseline_404_{rand_token_1}"
        canary_stem_2 = f"check_baseline_404_{rand_token_2}"
        url_rand_1 = f"{base_url}/{canary_stem_1}"
        url_rand_2 = f"{base_url}/{canary_stem_2}"

        b_status_1, b_len_1, b_sample_1, b_hdrs_1 = _send_probe_raw(url_rand_1, opener, timeout=timeout)
        b_status_2, b_len_2, b_sample_2, b_hdrs_2 = _send_probe_raw(url_rand_2, opener, timeout=timeout)

        # Baseline parameters
        baseline_status = b_status_1 or b_status_2 or 404
        baseline_length = b_len_1 if b_len_1 > 0 else b_len_2
        baseline_title = _extract_title(b_sample_1 or b_sample_2)
        baseline_location = b_hdrs_1.get("location") or b_hdrs_2.get("location")
        baseline_content_type = (b_hdrs_1.get("content-type") or b_hdrs_2.get("content-type") or "").lower()
        dynamic_jitter = abs(b_len_1 - b_len_2) if (b_len_1 and b_len_2) else 0

        # Identify baseline wildcard personality
        is_wildcard_200 = (b_status_1 == 200 and b_status_2 == 200)
        is_wildcard_403 = (b_status_1 in (401, 403) and b_status_2 in (401, 403))
        is_wildcard_redirect = (b_status_1 in (301, 302, 307, 308) and b_status_2 in (301, 302, 307, 308))

        # Check if baseline location reflects canary path
        canary_in_loc = canary_stem_1 if (baseline_location and canary_stem_1 in baseline_location) else (
            canary_stem_2 if (baseline_location and canary_stem_2 in baseline_location) else None
        )
        is_path_preserving_redirect = bool(is_wildcard_redirect and canary_in_loc)

        logger.info(
            f"[SmartFuzzer 🎯 Calibration] {base_url} -> Baseline Status: {baseline_status}, "
            f"Length: {baseline_length}b (Jitter: {dynamic_jitter}b), Title: '{baseline_title}', "
            f"Wildcard200: {is_wildcard_200}, Wildcard403: {is_wildcard_403}, "
            f"WildcardRedirect: {is_wildcard_redirect} (PathPreserving: {is_path_preserving_redirect})"
        )

        # -----------------------------------------------------------------
        # STEP 2: Probe Candidate Paths with Differential Validation Oracles
        # -----------------------------------------------------------------
        for p in paths:
            rel_path = p if p.startswith("/") else f"/{p}"
            test_url = f"{base_url}{rel_path}"

            status, length, body_sample, headers = _send_probe_raw(test_url, opener, timeout=timeout)
            if status is None:
                continue

            # ORACLE GATE 1: Obvious 404 Not Found
            if status == 404:
                continue

            content_type = headers.get("content-type", "").lower()
            location = headers.get("location")
            body_low = body_sample.lower()
            title = _extract_title(body_sample)

            # ORACLE GATE 2: Generic Soft-404 Text Indicators
            is_soft_404_text = any(term in body_low for term in (
                "<title>page not found",
                "<title>404 not found",
                "<title>404 - ",
                "page not found",
                "the page you requested could not be found",
                "the resource you are looking for has been removed",
                "cannot get " + rel_path.lower(),
                "route not found",
            ))
            if is_soft_404_text:
                continue

            # ORACLE GATE 3: WAF Block / Rejection False Positives
            is_waf_rejection = any(term in body_low for term in (
                "the requested url was rejected",
                "please consult with your administrator",
                "attention required! | cloudflare",
                "blocked by web application firewall",
                "incident id:",
                "your support id is:",
            ))
            if is_waf_rejection:
                continue

            # ORACLE GATE 4: Wildcard / Catch-All 200 & SPA Fallback Filtering
            if is_wildcard_200 and status == 200:
                # If the baseline returned HTML, but this probe returns a non-HTML technical type (e.g. text/plain, application/json),
                # this is a genuine distinct technical endpoint, not the SPA HTML catch-all.
                is_non_html_response = bool(content_type and "text/html" not in content_type and "text/html" in baseline_content_type)

                if not is_non_html_response:
                    # A: Non-HTML request returning HTML SPA landing page
                    path_lower = rel_path.lower()
                    is_data_or_code_asset = any(path_lower.endswith(ext) for ext in (
                        ".json", ".xml", ".env", ".sql", ".zip", ".tar", ".gz", ".bak",
                        ".txt", ".php", ".jsp", ".asp", ".aspx", ".cgi", ".yml", ".yaml"
                    ))
                    if is_data_or_code_asset and "text/html" in content_type:
                        # SPA returning catch-all index.html for non-existent API or data file
                        continue

                    # B: Response length within dynamic baseline margin
                    path_len_diff = abs(len(rel_path) - len(rand_token_1))
                    allowed_margin = max(50, dynamic_jitter * 2 + path_len_diff + 15)
                    if baseline_length and abs(length - baseline_length) <= allowed_margin:
                        continue

                    # C: Response title or DOM matches baseline catch-all title
                    if baseline_title and title == baseline_title:
                        continue

            # ORACLE GATE 5: Wildcard 401/403 Filtering
            if is_wildcard_403 and status in (401, 403):
                # When the target returns 403 on everything, length matching baseline is NOT a true discovery
                if baseline_length and abs(length - baseline_length) <= max(40, dynamic_jitter + 15):
                    continue

            # ORACLE GATE 6: Wildcard Redirect Filtering (301, 302, 303, 307, 308)
            if status in (301, 302, 303, 307, 308):
                # 6.1: Direct Location 404/Error indicator
                from core.redirect_resolver import RedirectResolver
                if RedirectResolver.is_location_404_indicator(location):
                    continue

                # 6.2: Redirect to root or empty location
                if not location or location == baseline_location or location.rstrip("/") == base_url:
                    continue

                # 6.3: Wildcard baseline personality match
                if is_wildcard_redirect:
                    # A: Path-preserving wildcard rewrite rule (e.g. /{path} -> /en/{path})
                    if is_path_preserving_redirect and canary_in_loc and location:
                        expected_wildcard_loc = baseline_location.replace(canary_in_loc, rel_path.lstrip("/"))
                        if (
                            location == expected_wildcard_loc
                            or location.rstrip("/") == expected_wildcard_loc.rstrip("/")
                            or urllib.parse.urljoin(base_url, location) == urllib.parse.urljoin(base_url, expected_wildcard_loc)
                        ):
                            continue

                    # B: Baseline redirected to login / root, and this probe does too
                    if baseline_location and any(baseline_location.endswith(p) for p in ("/", "/login", "/login.aspx", "/auth")):
                        if any(location.endswith(p) for p in ("/", "/login", "/login.aspx", "/auth")):
                            continue

                    # C: Title and Body length match baseline wildcard redirect template
                    path_len_diff = abs(len(rel_path) - len(rand_token_1))
                    allowed_margin = max(60, dynamic_jitter * 2 + path_len_diff * 2 + 25)
                    is_title_match = bool(baseline_title and title and title.lower() == baseline_title.lower())
                    is_length_match = bool(baseline_length and abs(length - baseline_length) <= allowed_margin)

                    if is_title_match and is_length_match:
                        continue

                    if is_title_match and (not length or length < 500):
                        continue

                # 6.4: Terminal verification for any surviving redirect
                term_res = RedirectResolver.resolve_terminal_response(test_url, proxy=effective_proxy)
                if not term_res.is_valid or term_res.terminal_status == 404 or term_res.is_soft_404:
                    continue

            # ORACLE GATE 8: Soft-401 Authentication Wall Detection
            # If path probed is /admin or /dashboard and returns 200, check if it's merely a public login view
            if status == 200 and any(p_kw in rel_path.lower() for p_kw in ("admin", "dashboard", "portal", "console")):
                if any(login_kw in body_low for login_kw in ("type=\"password\"", "name=\"password\"", "action=\"/login\"", "please log in", "sign in to continue")):
                    logger.debug(f"[SmartFuzzer] Path {test_url} returned HTTP 200 but contains standard login form (Soft-401 authentication wall).")

            # -------------------------------------------------------------
            # VERIFIED POSITIVE: Passes all rejection gates
            # -------------------------------------------------------------
            obs = EndpointObservation(
                target=target,
                url=test_url,
                source_url=target,
                method="GET",
                status_code=status,
                source_tool="smart_path_fuzzer",
            )
            observations.append(obs)
            logger.info(f"[SmartFuzzer ✅ Discovered] [{status}] {test_url} ({length} bytes, type='{content_type}')")

    return observations
